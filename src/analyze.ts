import { CONFIG } from "./config.js";
import { groupVulns, queryOsv } from "./osv.js";
import { lookupNpm } from "./registries/npm.js";
import { lookupPypi } from "./registries/pypi.js";
import type { RegistryInfo } from "./registries/types.js";
import { findTyposquat } from "./typosquat.js";
import type { FetchFn, PackageQuery, PackageReport, Severity, Signal, Verdict } from "./types.js";
import { resolveVersion, versionExists } from "./version.js";

export interface AnalyzeDeps {
  fetchFn: FetchFn;
  now?: Date;
}

const SEVERITY_RANK: Record<Severity, number> = { critical: 4, high: 3, medium: 2, low: 1, info: 0 };

/** Signals that describe supply-chain risk (as opposed to a known CVE). */
const SUPPLY_CHAIN_CODES = new Set(["typosquat", "new_package", "low_downloads"]);

export async function analyzePackage(q: PackageQuery, deps: AnalyzeDeps): Promise<PackageReport> {
  const now = deps.now ?? new Date();
  const report: PackageReport = {
    ecosystem: q.ecosystem,
    name: q.name,
    versionSpec: q.versionSpec,
    verdict: "ok",
    signals: [],
  };
  const add = (code: string, severity: Severity, message: string) =>
    report.signals.push({ code, severity, message });

  const resolution = resolveVersion(q.ecosystem, q.versionSpec);
  if (resolution.kind === "non-registry") {
    add("non_registry_source", "info", `Not checked: ${resolution.reason}.`);
    report.verdict = "unknown";
    return report;
  }

  // 1. Registry: does it exist?
  let info: RegistryInfo | null;
  try {
    info = q.ecosystem === "npm" ? await lookupNpm(deps.fetchFn, q.name) : await lookupPypi(deps.fetchFn, q.name);
  } catch (e) {
    add("registry_unreachable", "info", `Registry could not be reached (${(e as Error).message}). No conclusion drawn.`);
    report.verdict = "unknown";
    return report;
  }

  const typo = findTyposquat(q.ecosystem, q.name);

  if (info === null) {
    add(
      "not_found",
      "critical",
      `"${q.name}" does not exist on ${q.ecosystem}. It may be a hallucinated name: do not install it, ` +
        `anyone can register it later with malicious code.`,
    );
    if (typo) add("did_you_mean", "info", `Did you mean "${typo.target}"?`);
    report.verdict = "not_found";
    return report;
  }

  report.meta = {
    createdAt: info.createdAt,
    latestVersion: info.latestVersion,
    versionCount: info.versions.length,
    weeklyDownloads: info.weeklyDownloads,
    repository: info.repository,
  };

  // 2. Registry metadata signals
  const ageDays = info.createdAt ? (now.getTime() - Date.parse(info.createdAt)) / 86_400_000 : undefined;
  if (ageDays !== undefined) {
    const d = Math.max(0, Math.floor(ageDays));
    if (ageDays < CONFIG.newPackageHighDays) add("new_package", "high", `First published ${d} day(s) ago.`);
    else if (ageDays < CONFIG.newPackageMediumDays) add("new_package", "medium", `First published ${d} days ago.`);
  }

  const dl = info.weeklyDownloads;
  if (dl !== undefined) {
    if (dl < CONFIG.lowDownloadsMedium) add("low_downloads", "medium", `Only ${dl} downloads last week.`);
    else if (dl < CONFIG.lowDownloadsLow) add("low_downloads", "low", `${dl} downloads last week.`);
  }

  if (!info.repository) add("no_repository", "low", "No source repository linked.");
  if (info.deprecated) add("deprecated", "medium", `Latest version is deprecated: "${info.deprecated}".`);

  if (typo) {
    const established =
      (dl ?? 0) >= CONFIG.establishedWeeklyDownloads ||
      ((ageDays ?? 0) >= CONFIG.establishedAgeDays && info.versions.length >= CONFIG.establishedVersionCount);
    add(
      "typosquat",
      established ? "low" : "high",
      typo.distance === 0
        ? `Scoped copy of the popular package "${typo.target}".`
        : `Name is ${typo.distance} edit(s) away from the popular package "${typo.target}"` +
            (established ? " (but this package is itself established)." : "."),
    );
  }

  if (!versionExists(q.ecosystem, q.versionSpec, resolution, info.versions)) {
    add(
      "version_not_found",
      "critical",
      `No published version of "${info.name}" matches "${q.versionSpec}"` +
        (info.latestVersion ? ` (latest is ${info.latestVersion}).` : ".") +
        " The version may be hallucinated.",
    );
  }

  if (resolution.kind === "latest" && resolution.unresolved) {
    add(
      "version_not_checked",
      "low",
      `Requested version "${q.versionSpec}" could not be resolved: ` +
        `the result below is for the latest version${info.latestVersion ? ` (${info.latestVersion})` : ""}, not for yours.`,
    );
  }

  // 3. Known vulnerabilities / malicious reports (OSV)
  const version = resolution.kind === "latest" ? info.latestVersion : resolution.version;
  if (version) {
    report.versionChecked = version;
    report.versionSource = resolution.kind === "latest" ? "latest" : resolution.kind;
    if (info.yankedVersions.includes(version)) add("yanked_version", "medium", `Version ${version} was yanked.`);
    try {
      for (const g of groupVulns(await queryOsv(deps.fetchFn, q.ecosystem, info.name, version))) {
        const ids = g.ids.join(" / ");
        if (g.malicious) {
          add("known_malicious", "critical", `${ids}: reported as a malicious package. ${g.summary ?? ""}`.trim());
        } else {
          add("vulnerability", g.severity, `${ids}: ${g.summary ?? "no summary"}`);
        }
      }
    } catch (e) {
      add("osv_unreachable", "info", `Vulnerability database unreachable (${(e as Error).message}).`);
    }
  }

  report.signals.sort((a, b) => SEVERITY_RANK[b.severity] - SEVERITY_RANK[a.severity]);
  report.verdict = computeVerdict(report.signals);
  return report;
}

/** Priority: malicious > not_found > suspicious > vulnerable > warning > ok. (Missing packages and "unknown" are set earlier.) */
export function computeVerdict(signals: Signal[]): Verdict {
  if (signals.some((s) => s.code === "known_malicious")) return "malicious";
  if (signals.some((s) => s.code === "version_not_found")) return "not_found";
  if (signals.some((s) => SUPPLY_CHAIN_CODES.has(s.code) && SEVERITY_RANK[s.severity] >= SEVERITY_RANK.high)) {
    return "suspicious";
  }
  if (signals.some((s) => s.code === "vulnerability")) return "vulnerable";
  if (signals.some((s) => SEVERITY_RANK[s.severity] >= SEVERITY_RANK.low)) return "warning";
  return "ok";
}

/** Analyse many packages with bounded concurrency, preserving input order. */
export async function analyzeMany(queries: PackageQuery[], deps: AnalyzeDeps): Promise<PackageReport[]> {
  const results: PackageReport[] = new Array(queries.length);
  let next = 0;
  const worker = async () => {
    while (next < queries.length) {
      const i = next++;
      results[i] = await analyzePackage(queries[i]!, deps);
    }
  };
  await Promise.all(Array.from({ length: Math.min(CONFIG.concurrency, queries.length) }, worker));
  return results;
}

export const VERDICT_ORDER: Verdict[] = ["malicious", "not_found", "suspicious", "vulnerable", "warning", "unknown", "ok"];
