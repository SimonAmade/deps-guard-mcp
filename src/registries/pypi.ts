import { getJson } from "../http.js";
import type { FetchFn } from "../types.js";
import type { RegistryLookup } from "./types.js";

interface PypiFile {
  upload_time_iso_8601?: string;
  yanked?: boolean;
}

interface PypiProject {
  info: {
    name: string;
    version?: string;
    home_page?: string | null;
    project_urls?: Record<string, string> | null;
  };
  releases?: Record<string, PypiFile[]>;
}

/** PEP 503 normalization: "Flask_Login" and "flask-login" are the same project. */
export function normalizePypiName(name: string): string {
  return name.toLowerCase().replace(/[-_.]+/g, "-");
}

const REPO_HOST = /^https?:\/\/(www\.)?(github\.com|gitlab\.com|bitbucket\.org|codeberg\.org)\//i;
const REPO_KEYS = /^(source|source code|repository|code|github|homepage)$/i;

function findRepository(info: PypiProject["info"]): string | undefined {
  const urls = Object.entries(info.project_urls ?? {});
  const byHost = urls.find(([, url]) => REPO_HOST.test(url));
  if (byHost) return byHost[1];
  const byKey = urls.find(([key]) => REPO_KEYS.test(key));
  if (byKey) return byKey[1];
  if (info.home_page && REPO_HOST.test(info.home_page)) return info.home_page;
  return undefined;
}

export async function lookupPypi(fetchFn: FetchFn, name: string): Promise<RegistryLookup> {
  const doc = await getJson<PypiProject>(
    fetchFn,
    `https://pypi.org/pypi/${encodeURIComponent(normalizePypiName(name))}/json`,
  );
  if (doc === null) return null;

  const releases = doc.releases ?? {};
  // Releases can have no files (placeholder versions): ignore them for dates.
  const uploadTimes = Object.values(releases)
    .flat()
    .map((f) => f.upload_time_iso_8601)
    .filter((t): t is string => Boolean(t))
    .sort();

  const yankedVersions = Object.entries(releases)
    .filter(([, files]) => files.length > 0 && files.every((f) => f.yanked))
    .map(([v]) => v);

  return {
    name: doc.info.name,
    createdAt: uploadTimes[0],
    latestVersion: doc.info.version,
    versions: Object.keys(releases),
    weeklyDownloads: undefined, // PyPI's JSON API no longer exposes download counts.
    repository: findRepository(doc.info),
    yankedVersions,
  };
}
