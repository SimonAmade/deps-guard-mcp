import type { Ecosystem } from "./types.js";

export type VersionResolution =
  | { kind: "pinned"; version: string }
  | { kind: "range-lower-bound"; version: string }
  | { kind: "latest" }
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

function resolveNpm(s: string): VersionResolution {
  if (s.startsWith("npm:")) return { kind: "non-registry", reason: `npm alias (${s})` };
  if (NPM_NON_REGISTRY.test(s)) return { kind: "non-registry", reason: `non-registry source (${s})` };

  if (/^=?v?\d+\.\d+\.\d+(-[0-9A-Za-z.-]+)?(\+[0-9A-Za-z.-]+)?$/.test(s)) {
    return { kind: "pinned", version: s.replace(/^=?v?/, "") };
  }
  // First version-looking token of the range: "^1.2.3", ">=1.2 <2", "1.x", "~2"
  const m = s.match(/(\d+)(?:\.(\d+|x|X|\*))?(?:\.(\d+|x|X|\*))?(-[0-9A-Za-z.-]+)?/);
  if (!m) return { kind: "latest" };
  const part = (p: string | undefined) => (p === undefined || /^[xX*]$/.test(p) ? "0" : p);
  return { kind: "range-lower-bound", version: `${m[1]}.${part(m[2])}.${part(m[3])}${m[4] ?? ""}` };
}

function resolvePypi(s: string): VersionResolution {
  const exact = s.match(/^===?\s*([0-9][0-9A-Za-z.+!-]*)$/);
  if (exact?.[1] && !exact[1].includes("*")) return { kind: "pinned", version: exact[1] };
  // Lower bound of ">=1.2,<2", "~=2.1", "==1.4.*", ">1.0"
  const m = s.match(/(?:>=|~=|==|>)\s*([0-9][0-9A-Za-z.!]*)/);
  if (!m?.[1]) return { kind: "latest" };
  return { kind: "range-lower-bound", version: m[1].replace(/\.\*$/, "").replace(/\.$/, "") };
}
