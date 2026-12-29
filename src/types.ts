export type Ecosystem = "npm" | "PyPI";

export type Severity = "critical" | "high" | "medium" | "low" | "info";

export type Verdict =
  /** OSV lists this package as a known malicious package (MAL-* advisory). */
  | "malicious"
  /** The package (registry 404) or the requested version does not exist. Classic LLM hallucination. */
  | "not_found"
  /** Exists, but supply-chain red flags (typosquat, brand-new, no usage...). */
  | "suspicious"
  /** Looks legitimate, but the checked version has known vulnerabilities (OSV). */
  | "vulnerable"
  /** Minor concerns only (deprecated, low usage, no repo link...). */
  | "warning"
  | "ok"
  /** We could not reach the registry. Never conflated with not_found. */
  | "unknown";

export interface Signal {
  code: string;
  severity: Severity;
  message: string;
}

export interface PackageQuery {
  ecosystem: Ecosystem;
  name: string;
  /** Raw version spec as written in the manifest (e.g. "^4.17.15", "==2.19.0"). Optional. */
  versionSpec?: string;
}

export interface PackageReport {
  ecosystem: Ecosystem;
  name: string;
  versionSpec?: string;
  /** Concrete version sent to OSV, and how it was obtained. */
  versionChecked?: string;
  versionSource?: "pinned" | "range-lower-bound" | "latest";
  verdict: Verdict;
  signals: Signal[];
  meta?: {
    createdAt?: string;
    latestVersion?: string;
    versionCount?: number;
    weeklyDownloads?: number;
    repository?: string;
  };
}

export type FetchFn = (input: string, init?: RequestInit) => Promise<Response>;
