import { getJson } from "../http.js";
import type { FetchFn } from "../types.js";
import type { RegistryLookup } from "./types.js";

interface NpmPackument {
  name: string;
  "dist-tags"?: { latest?: string };
  time?: Record<string, string>;
  versions?: Record<string, { deprecated?: string }>;
  repository?: string | { url?: string };
}

interface NpmDownloads {
  downloads: number;
}

export function npmDocUrl(name: string): string {
  // Scoped packages: "@scope/name" must become "@scope%2Fname" on the registry.
  return `https://registry.npmjs.org/${name.replace("/", "%2F")}`;
}

export function npmDownloadsUrl(name: string): string {
  // The downloads API takes the raw slash for scoped names.
  return `https://api.npmjs.org/downloads/point/last-week/${name}`;
}

export async function lookupNpm(fetchFn: FetchFn, name: string): Promise<RegistryLookup> {
  const doc = await getJson<NpmPackument>(fetchFn, npmDocUrl(name));
  if (doc === null) return null;

  const latest = doc["dist-tags"]?.latest;
  const repo = typeof doc.repository === "string" ? doc.repository : doc.repository?.url;

  let weeklyDownloads: number | undefined;
  try {
    weeklyDownloads = (await getJson<NpmDownloads>(fetchFn, npmDownloadsUrl(name)))?.downloads;
  } catch {
    // Download stats are a nice-to-have; never fail the whole check on them.
  }

  return {
    name: doc.name,
    createdAt: doc.time?.created,
    latestVersion: latest,
    versions: Object.keys(doc.versions ?? {}),
    weeklyDownloads,
    repository: repo || undefined,
    deprecated: latest ? doc.versions?.[latest]?.deprecated : undefined,
    yankedVersions: [],
  };
}
