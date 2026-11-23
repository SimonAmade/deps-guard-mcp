import { getJson } from "./http.js";
import type { Ecosystem, FetchFn, Severity } from "./types.js";

export const OSV_QUERY_URL = "https://api.osv.dev/v1/query";

export interface OsvVuln {
  id: string;
  summary?: string;
  aliases?: string[];
  database_specific?: { severity?: string };
}

/** Note: OSV answers `{}` (no `vulns` key at all) when a package is clean. */
interface OsvResponse {
  vulns?: OsvVuln[];
}

export async function queryOsv(
  fetchFn: FetchFn,
  ecosystem: Ecosystem,
  name: string,
  version: string,
): Promise<OsvVuln[]> {
  const res = await getJson<OsvResponse>(fetchFn, OSV_QUERY_URL, {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify({ package: { name, ecosystem }, version }),
  });
  return res?.vulns ?? [];
}

export interface GroupedVuln {
  ids: string[];
  summary?: string;
  severity: Severity;
  malicious: boolean;
}

const RANK: Record<Severity, number> = { critical: 4, high: 3, medium: 2, low: 1, info: 0 };

/**
 * OSV returns the same flaw once per database (GHSA-..., PYSEC-..., ...), linked by aliases.
 * Group entries that share an id or alias; keep the highest severity and the first summary.
 */
export function groupVulns(vulns: OsvVuln[]): GroupedVuln[] {
  const groups: { keys: Set<string>; vulns: OsvVuln[] }[] = [];
  for (const v of vulns) {
    const keys = new Set([v.id, ...(v.aliases ?? [])]);
    const hits = groups.filter((g) => [...keys].some((k) => g.keys.has(k)));
    const merged = { keys, vulns: [v] };
    for (const g of hits) {
      g.keys.forEach((k) => merged.keys.add(k));
      merged.vulns.push(...g.vulns);
      groups.splice(groups.indexOf(g), 1);
    }
    groups.push(merged);
  }
  return groups.map((g) => {
    const cves = [...g.keys].filter((k) => k.startsWith("CVE-")).sort();
    const own = g.vulns.map((v) => v.id).sort((a, b) => (a.startsWith("GHSA-") ? -1 : b.startsWith("GHSA-") ? 1 : a.localeCompare(b)));
    return {
      ids: [...own, ...cves],
      summary: g.vulns.find((v) => v.id.startsWith("GHSA-") && v.summary)?.summary ?? g.vulns.find((v) => v.summary)?.summary,
      severity: g.vulns.map(osvSeverity).reduce((a, b) => (RANK[b] > RANK[a] ? b : a)),
      malicious: g.vulns.some(isMaliciousAdvisory),
    };
  });
}

/** OpenSSF malicious-packages reports are published in OSV with MAL- ids. */
export function isMaliciousAdvisory(v: OsvVuln): boolean {
  return v.id.startsWith("MAL-");
}

export function osvSeverity(v: OsvVuln): Severity {
  if (isMaliciousAdvisory(v)) return "critical";
  switch (v.database_specific?.severity?.toUpperCase()) {
    case "CRITICAL":
      return "critical";
    case "HIGH":
      return "high";
    case "LOW":
      return "low";
    default:
      return "medium"; // MODERATE, MEDIUM, or unspecified
  }
}
