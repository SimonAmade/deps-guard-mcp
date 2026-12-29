import { VERDICT_ORDER } from "./analyze.js";
import type { PackageReport, Verdict } from "./types.js";

const ADVICE: Record<Verdict, string> = {
  malicious: "DO NOT INSTALL. Known malicious package.",
  not_found: "DO NOT INSTALL. Package or version does not exist (likely hallucinated).",
  suspicious: "Ask a human to verify before installing.",
  vulnerable: "Use a patched version.",
  warning: "Usable, but review the notes.",
  unknown: "Could not verify. Retry or check manually.",
  ok: "No issues found.",
};

export function formatReport(r: PackageReport): string {
  const version = r.versionChecked ? `@${r.versionChecked} (${r.versionSource})` : "";
  const lines = [`[${r.verdict.toUpperCase()}] ${r.ecosystem}:${r.name}${version} — ${ADVICE[r.verdict]}`];
  for (const s of r.signals) lines.push(`  - (${s.severity}) ${s.message}`);
  return lines.join("\n");
}

export function formatSummary(reports: PackageReport[]): string {
  const sorted = [...reports].sort((a, b) => VERDICT_ORDER.indexOf(a.verdict) - VERDICT_ORDER.indexOf(b.verdict));
  const counts = VERDICT_ORDER.map((v) => [v, reports.filter((r) => r.verdict === v).length] as const)
    .filter(([, n]) => n > 0)
    .map(([v, n]) => `${n} ${v}`)
    .join(", ");
  const detail = sorted.filter((r) => r.verdict !== "ok").map(formatReport);
  return [
    `Checked ${reports.length} package(s): ${counts || "none"}.`,
    ...(detail.length ? ["", ...detail] : []),
  ].join("\n");
}

export function isBlocking(r: PackageReport): boolean {
  return r.verdict === "malicious" || r.verdict === "not_found" || r.verdict === "suspicious";
}
