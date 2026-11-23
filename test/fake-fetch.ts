import type { FetchFn } from "../src/types.js";

type Route = { status?: number; body?: unknown } | ((init?: RequestInit) => { status?: number; body?: unknown });

/**
 * Minimal fetch replacement. Keys are exact URLs; OSV is keyed by "osv:<ecosystem>:<name>@<version>".
 * Unknown URLs throw, so a test can never silently hit the network.
 */
export function fakeFetch(routes: Record<string, Route>): FetchFn & { calls: string[] } {
  const calls: string[] = [];
  const fn = async (url: string, init?: RequestInit): Promise<Response> => {
    let key = url;
    if (url === "https://api.osv.dev/v1/query") {
      const q = JSON.parse(String(init?.body)) as { package: { name: string; ecosystem: string }; version: string };
      key = `osv:${q.package.ecosystem}:${q.package.name}@${q.version}`;
    }
    calls.push(key);
    const route = routes[key];
    if (route === undefined) {
      if (key.startsWith("osv:")) return json(200, {}); // OSV's real "clean" answer
      throw new Error(`fakeFetch: no route for ${key}`);
    }
    const r = typeof route === "function" ? route(init) : route;
    return json(r.status ?? 200, r.body ?? {});
  };
  return Object.assign(fn, { calls });
}

function json(status: number, body: unknown): Response {
  return new Response(JSON.stringify(body), { status, headers: { "Content-Type": "application/json" } });
}

const daysAgo = (now: Date, d: number) => new Date(now.getTime() - d * 86_400_000).toISOString();

/** Build an npm packument shaped like the real registry response. */
export function npmDoc(now: Date, o: { name: string; ageDays: number; versions?: string[]; repo?: boolean; deprecated?: string }) {
  const versions = o.versions ?? ["1.0.0"];
  const latest = versions[versions.length - 1]!;
  return {
    name: o.name,
    "dist-tags": { latest },
    time: { created: daysAgo(now, o.ageDays), modified: daysAgo(now, 1) },
    versions: Object.fromEntries(versions.map((v) => [v, v === latest && o.deprecated ? { deprecated: o.deprecated } : {}])),
    ...(o.repo === false ? {} : { repository: { type: "git", url: `git+https://github.com/x/${o.name}.git` } }),
  };
}

export function pypiDoc(now: Date, o: { name: string; ageDays: number; versions?: string[]; yanked?: string[]; repo?: boolean }) {
  const versions = o.versions ?? ["1.0.0"];
  return {
    info: {
      name: o.name,
      version: versions[versions.length - 1],
      home_page: null,
      project_urls: o.repo === false ? null : { Source: `https://github.com/x/${o.name}` },
    },
    releases: Object.fromEntries(
      versions.map((v, i) => [v, [{ upload_time_iso_8601: daysAgo(now, o.ageDays - i), yanked: o.yanked?.includes(v) ?? false }]]),
    ),
  };
}
