import type { FetchFn } from "./types.js";

const TIMEOUT_MS = 15_000;
const USER_AGENT = "deps-guard-mcp (+https://github.com/SimonAmade/deps-guard-mcp)";

export class HttpError extends Error {
  constructor(
    public readonly status: number,
    public readonly url: string,
  ) {
    super(`HTTP ${status} on ${url}`);
  }
}

/** Fetch JSON. Returns `null` on 404 (meaningful for registries), throws on anything else. */
export async function getJson<T>(
  fetchFn: FetchFn,
  url: string,
  init: RequestInit = {},
): Promise<T | null> {
  const res = await fetchFn(url, {
    ...init,
    headers: { "User-Agent": USER_AGENT, Accept: "application/json", ...(init.headers ?? {}) },
    signal: AbortSignal.timeout(TIMEOUT_MS),
  });
  if (res.status === 404) return null;
  if (!res.ok) throw new HttpError(res.status, url);
  return (await res.json()) as T;
}
