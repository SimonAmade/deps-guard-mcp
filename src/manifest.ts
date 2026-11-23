import type { Ecosystem, PackageQuery } from "./types.js";

export class ManifestError extends Error {}

export function detectEcosystem(filename: string): Ecosystem {
  const base = filename.replace(/\\/g, "/").split("/").pop()!.toLowerCase();
  if (base === "package.json") return "npm";
  if (base.endsWith(".txt") || base.endsWith(".in")) return "PyPI";
  throw new ManifestError(
    `Unsupported manifest "${filename}". Supported: package.json, requirements*.txt / *.in.`,
  );
}

export function parseManifest(filename: string, content: string): PackageQuery[] {
  return detectEcosystem(filename) === "npm"
    ? parsePackageJson(content)
    : parseRequirements(content);
}

export function parsePackageJson(content: string): PackageQuery[] {
  let json: Record<string, unknown>;
  try {
    json = JSON.parse(content) as Record<string, unknown>;
  } catch (e) {
    throw new ManifestError(`package.json is not valid JSON: ${(e as Error).message}`);
  }
  const seen = new Map<string, PackageQuery>();
  for (const field of ["dependencies", "devDependencies", "optionalDependencies"]) {
    const deps = json[field];
    if (!deps || typeof deps !== "object") continue;
    for (const [name, spec] of Object.entries(deps as Record<string, unknown>)) {
      if (!seen.has(name)) {
        seen.set(name, { ecosystem: "npm", name, versionSpec: typeof spec === "string" ? spec : undefined });
      }
    }
  }
  return [...seen.values()];
}

const REQ_LINE = /^([A-Za-z0-9][A-Za-z0-9._-]*)\s*(?:\[[^\]]*\])?\s*(.*)$/;

export function parseRequirements(content: string): PackageQuery[] {
  const out = new Map<string, PackageQuery>();
  for (const raw of content.split(/\r?\n/)) {
    const line = raw.replace(/\s+#.*$/, "").replace(/^#.*$/, "").trim();
    if (!line) continue;
    if (line.startsWith("-")) continue; // -r other.txt, -e ., --index-url ...
    if (/^(\.|\/|[a-z+]+:\/\/)/i.test(line)) continue; // local paths, direct URLs
    const withoutMarker = line.split(";")[0]!.trim(); // env markers: ; python_version < "3.8"
    if (/\s@\s/.test(withoutMarker)) continue; // "name @ https://..." direct reference
    const m = withoutMarker.match(REQ_LINE);
    if (!m?.[1]) continue;
    const spec = m[2]?.replace(/[()\s]/g, "") || undefined;
    const key = m[1].toLowerCase();
    if (!out.has(key)) out.set(key, { ecosystem: "PyPI", name: m[1], versionSpec: spec });
  }
  return [...out.values()];
}
