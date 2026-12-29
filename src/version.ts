import type { Ecosystem } from "./types.js";

export type VersionResolution =
  | { kind: "pinned"; version: string }
  | { kind: "range-lower-bound"; version: string }
  /** `unresolved`: a version was asked for, but it has no lower bound we can read ("<5", "next"). */
  | { kind: "latest"; unresolved?: true }
  /** Not a registry dependency (git URL, local path, workspace...). Not checkable. */
  | { kind: "non-registry"; reason: string };

const NPM_NON_REGISTRY = /^(file:|link:|workspace:|portal:|git\+|git:|github:|gitlab:|bitbucket:|https?:|[\w.-]+\/[\w.-]+(#.*)?$)/;

/**
 * Turn a manifest version spec into a concrete version we can send to OSV.
 * Ranges resolve to their lower bound: that is a conservative approximation,
 * since the installed version may be newer (only a lockfile knows). Documented limitation.
 */
export function resolveVersion(ecosystem: Ecosystem, spec: string | undefined): VersionResolution {
  const s = (spec ?? "").trim();
  if (s === "" || s === "*" || s === "latest" || s === "x") return { kind: "latest" };
  return ecosystem === "npm" ? resolveNpm(s) : resolvePypi(s);
}

/**
 * Could the registry serve this version? Models invent versions as readily as package names,
 * and OSV answers "clean" for a version that was never published.
 * - pinned: the exact version must be published;
 * - range: at least one published version must reach its lower bound.
 * Returns true whenever we cannot tell: a false alarm is worse than a missed one here.
 */
export function versionExists(
  ecosystem: Ecosystem,
  spec: string | undefined,
  resolution: VersionResolution,
  published: readonly string[],
): boolean {
  if (published.length === 0) return true;
  if (resolution.kind === "pinned") {
    if (ecosystem === "npm") return published.includes(resolution.version.replace(/\+.*$/, ""));
    const wanted = normalizePypiVersion(resolution.version);
    return wanted === null || published.some((v) => normalizePypiVersion(v) === wanted);
  }
  if (resolution.kind === "range-lower-bound") {
    // "<5" has no lower bound, and "^99 || ^1" may be satisfied by another alternative.
    if (!/^\s*(?:[\^~=]|>=?|v?\d)/.test(spec ?? "") || spec?.includes("||")) return true;
    const floor = releaseNumbers(resolution.version);
    return published.some((v) => compareNumbers(releaseNumbers(v), floor) >= 0);
  }
  return true;
}

const PRE_RELEASE: Record<string, string> = { alpha: "a", beta: "b", c: "rc", pre: "rc", preview: "rc" };

/**
 * PEP 440 spelling variants: "2.0" = "2.0.0", "1.0-beta.1" = "1.0b1". Local labels ("+cu118") are dropped.
 * Returns null for forms we do not compare (post, dev, epochs).
 */
export function normalizePypiVersion(version: string): string | null {
  const m = version
    .toLowerCase()
    .replace(/^v/, "")
    .replace(/\+.*$/, "")
    .match(/^(\d+(?:\.\d+)*)(?:[-_.]?(alpha|beta|preview|pre|rc|a|b|c)[-_.]?(\d*))?$/);
  if (!m?.[1]) return null;
  const release = m[1].split(".").map(Number).join(".").replace(/(?:\.0)+$/, "");
  return m[2] ? `${release}${PRE_RELEASE[m[2]] ?? m[2]}${Number(m[3] || 0)}` : release;
}

function releaseNumbers(version: string): number[] {
  return (version.match(/^v?(\d+(?:\.\d+)*)/)?.[1] ?? "0").split(".").map(Number);
}

function compareNumbers(a: number[], b: number[]): number {
  for (let i = 0; i < Math.max(a.length, b.length); i++) {
    const diff = (a[i] ?? 0) - (b[i] ?? 0);
    if (diff !== 0) return diff;
  }
  return 0;
}

function resolveNpm(s: string): VersionResolution {
  if (s.startsWith("npm:")) return { kind: "non-registry", reason: `npm alias (${s})` };
  if (NPM_NON_REGISTRY.test(s)) return { kind: "non-registry", reason: `non-registry source (${s})` };

  if (/^=?v?\d+\.\d+\.\d+(-[0-9A-Za-z.-]+)?(\+[0-9A-Za-z.-]+)?$/.test(s)) {
    return { kind: "pinned", version: s.replace(/^=?v?/, "") };
  }
  // First version-looking token of the range: "^1.2.3", ">=1.2 <2", "1.x", "~2"
  const m = s.match(/(\d+)(?:\.(\d+|x|X|\*))?(?:\.(\d+|x|X|\*))?(-[0-9A-Za-z.-]+)?/);
  if (!m || s.startsWith("<")) return { kind: "latest", unresolved: true };
  const part = (p: string | undefined) => (p === undefined || /^[xX*]$/.test(p) ? "0" : p);
  return { kind: "range-lower-bound", version: `${m[1]}.${part(m[2])}.${part(m[3])}${m[4] ?? ""}` };
}

function resolvePypi(s: string): VersionResolution {
  // A bare "2.19.0" is not valid in requirements.txt, but it is what an agent passes to check_package.
  const exact = s.match(/^(?:===?)?\s*v?([0-9][0-9A-Za-z.+!-]*)$/);
  if (exact?.[1] && !exact[1].includes("*")) return { kind: "pinned", version: exact[1] };
  // Lower bound of ">=1.2,<2", "~=2.1", "==1.4.*", ">1.0", and of Poetry's "^1.2", "~1.2", "1.4.*"
  const m = s.match(/(?:>=|~=|==|>)\s*v?([0-9][0-9A-Za-z.!]*)/) ?? s.match(/^[\^~]?\s*v?([0-9][0-9A-Za-z.!]*)/);
  if (!m?.[1]) return { kind: "latest", unresolved: true };
  return { kind: "range-lower-bound", version: m[1].replace(/\.\*$/, "").replace(/\.$/, "") };
}
