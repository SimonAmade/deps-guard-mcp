import { describe, expect, it } from "vitest";
import { analyzeMany, analyzePackage } from "../src/analyze.js";
import { fakeFetch, npmDoc, pypiDoc } from "./fake-fetch.js";

const now = new Date("2026-11-23T12:00:00Z");
const NPM = "https://registry.npmjs.org/";
const DL = "https://api.npmjs.org/downloads/point/last-week/";
const PYPI = (n: string) => `https://pypi.org/pypi/${n}/json`;

describe("analyzePackage", () => {
  it("flags a package that does not exist as not_found, and suggests the popular name", async () => {
    const fetchFn = fakeFetch({ [NPM + "expresss"]: { status: 404, body: { error: "Not found" } } });
    const r = await analyzePackage({ ecosystem: "npm", name: "expresss" }, { fetchFn, now });
    expect(r.verdict).toBe("not_found");
    expect(r.signals.map((s) => s.code)).toEqual(["not_found", "did_you_mean"]);
    expect(fetchFn.calls.some((c) => c.startsWith("osv:"))).toBe(false);
  });

  it("never turns a registry outage into not_found", async () => {
    const fetchFn = fakeFetch({ [NPM + "express"]: { status: 503 } });
    const r = await analyzePackage({ ecosystem: "npm", name: "express" }, { fetchFn, now });
    expect(r.verdict).toBe("unknown");
    expect(r.signals[0]?.code).toBe("registry_unreachable");
  });

  it("returns ok for an established, clean package (OSV answers {})", async () => {
    const fetchFn = fakeFetch({
      [NPM + "express"]: { body: npmDoc(now, { name: "express", ageDays: 5000, versions: ["4.21.2", "5.1.0"] }) },
      [DL + "express"]: { body: { downloads: 209_772_988 } },
    });
    const r = await analyzePackage({ ecosystem: "npm", name: "express" }, { fetchFn, now });
    expect(r.verdict).toBe("ok");
    expect(r.versionChecked).toBe("5.1.0");
    expect(r.versionSource).toBe("latest");
    expect(r.signals).toEqual([]);
  });

  it("reports vulnerabilities for the lower bound of a range, with CVE aliases", async () => {
    const fetchFn = fakeFetch({
      [NPM + "lodash"]: { body: npmDoc(now, { name: "lodash", ageDays: 5000, versions: ["4.17.15", "4.17.21"] }) },
      [DL + "lodash"]: { body: { downloads: 80_000_000 } },
      "osv:npm:lodash@4.17.15": {
        body: {
          vulns: [
            { id: "GHSA-35jh-r3h4-6jhm", aliases: ["CVE-2021-23337"], summary: "Command Injection in lodash", database_specific: { severity: "HIGH" } },
            { id: "GHSA-29mw-wpgm-hmr9", summary: "ReDoS in lodash", database_specific: { severity: "MODERATE" } },
          ],
        },
      },
    });
    const r = await analyzePackage({ ecosystem: "npm", name: "lodash", versionSpec: "^4.17.15" }, { fetchFn, now });
    expect(r.verdict).toBe("vulnerable");
    expect(r.versionSource).toBe("range-lower-bound");
    expect(r.signals.map((s) => s.severity)).toEqual(["high", "medium"]);
    expect(r.signals[0]?.message).toContain("CVE-2021-23337");
  });

  it("flags a version that was never published, even when OSV calls it clean", async () => {
    const fetchFn = fakeFetch({
      [NPM + "express"]: { body: npmDoc(now, { name: "express", ageDays: 5000, versions: ["4.21.2", "5.1.0"] }) },
      [DL + "express"]: { body: { downloads: 209_772_988 } },
    });
    const r = await analyzePackage({ ecosystem: "npm", name: "express", versionSpec: "99.0.0" }, { fetchFn, now });
    expect(r.verdict).toBe("not_found");
    expect(r.signals[0]).toMatchObject({ code: "version_not_found", severity: "critical" });
    expect(r.signals[0]?.message).toContain("latest is 5.1.0");
  });

  it("checks a bare PyPI version instead of silently answering for the latest one", async () => {
    const fetchFn = fakeFetch({
      [PYPI("requests")]: { body: pypiDoc(now, { name: "requests", ageDays: 5000, versions: ["2.19.0", "2.34.2"] }) },
      "osv:PyPI:requests@2.19.0": { body: { vulns: [{ id: "PYSEC-2018-28", summary: "Leaks credentials", database_specific: { severity: "HIGH" } }] } },
    });
    const r = await analyzePackage({ ecosystem: "PyPI", name: "requests", versionSpec: "2.19.0" }, { fetchFn, now });
    expect(r.versionChecked).toBe("2.19.0");
    expect(r.verdict).toBe("vulnerable");
  });

  it("says so when the requested version could not be checked", async () => {
    const fetchFn = fakeFetch({
      [PYPI("numpy")]: { body: pypiDoc(now, { name: "numpy", ageDays: 5000, versions: ["1.26.4", "2.4.0"] }) },
    });
    const r = await analyzePackage({ ecosystem: "PyPI", name: "numpy", versionSpec: "<2" }, { fetchFn, now });
    expect(r.verdict).toBe("warning");
    expect(r.signals.map((s) => s.code)).toEqual(["version_not_checked"]);
    expect(r.signals[0]?.message).toContain("2.4.0");
  });

  it("still reports a pulled malicious version as malicious", async () => {
    const fetchFn = fakeFetch({
      [NPM + "evil-pkg"]: { body: npmDoc(now, { name: "evil-pkg", ageDays: 400, versions: ["1.0.0"] }) },
      [DL + "evil-pkg"]: { body: { downloads: 5000 } },
      "osv:npm:evil-pkg@1.0.1": { body: { vulns: [{ id: "MAL-2026-1", summary: "Malicious code in evil-pkg" }] } },
    });
    const r = await analyzePackage({ ecosystem: "npm", name: "evil-pkg", versionSpec: "1.0.1" }, { fetchFn, now });
    expect(r.verdict).toBe("malicious");
  });

  it("puts a known malicious package above everything else", async () => {
    const fetchFn = fakeFetch({
      [NPM + "evil-pkg"]: { body: npmDoc(now, { name: "evil-pkg", ageDays: 400, versions: ["1.0.0"] }) },
      [DL + "evil-pkg"]: { body: { downloads: 5000 } },
      "osv:npm:evil-pkg@1.0.0": { body: { vulns: [{ id: "MAL-2026-1234", summary: "Malicious code in evil-pkg" }] } },
    });
    const r = await analyzePackage({ ecosystem: "npm", name: "evil-pkg" }, { fetchFn, now });
    expect(r.verdict).toBe("malicious");
    expect(r.signals[0]).toMatchObject({ code: "known_malicious", severity: "critical" });
  });

  it("marks a brand-new typosquat as suspicious even when OSV has nothing", async () => {
    const fetchFn = fakeFetch({
      [PYPI("reqeusts")]: { body: pypiDoc(now, { name: "reqeusts", ageDays: 6, repo: false }) },
    });
    const r = await analyzePackage({ ecosystem: "PyPI", name: "reqeusts" }, { fetchFn, now });
    expect(r.verdict).toBe("suspicious");
    const codes = r.signals.map((s) => s.code);
    expect(codes).toContain("typosquat");
    expect(codes).toContain("new_package");
    expect(codes).toContain("no_repository");
  });

  it("downgrades a similar name when that package is itself established (preact vs react-like names)", async () => {
    const fetchFn = fakeFetch({
      [NPM + "chalky"]: { body: npmDoc(now, { name: "chalky", ageDays: 3000, versions: Array.from({ length: 12 }, (_, i) => `1.0.${i}`) }) },
      [DL + "chalky"]: { body: { downloads: 200 } },
    });
    const r = await analyzePackage({ ecosystem: "npm", name: "chalky" }, { fetchFn, now });
    expect(r.signals.find((s) => s.code === "typosquat")?.severity).toBe("low");
    expect(r.verdict).toBe("warning");
  });

  it("flags deprecation and yanked versions as warnings", async () => {
    const fetchFn = fakeFetch({
      [NPM + "left-pad"]: { body: npmDoc(now, { name: "left-pad", ageDays: 4000, versions: ["1.3.0"], deprecated: "use String.prototype.padStart()" }) },
      [DL + "left-pad"]: { body: { downloads: 1_000_000 } },
      [PYPI("oldlib")]: { body: pypiDoc(now, { name: "oldlib", ageDays: 2000, versions: ["1.0", "1.1"], yanked: ["1.1"] }) },
    });
    const npm = await analyzePackage({ ecosystem: "npm", name: "left-pad" }, { fetchFn, now });
    expect(npm.verdict).toBe("warning");
    expect(npm.signals[0]?.code).toBe("deprecated");
    const py = await analyzePackage({ ecosystem: "PyPI", name: "oldlib", versionSpec: "==1.1" }, { fetchFn, now });
    expect(py.signals.map((s) => s.code)).toContain("yanked_version");
  });

  it("keeps going when download stats or OSV are down", async () => {
    const fetchFn = fakeFetch({
      [NPM + "express"]: { body: npmDoc(now, { name: "express", ageDays: 5000 }) },
      [DL + "express"]: { status: 500 },
      "osv:npm:express@1.0.0": { status: 502 },
    });
    const r = await analyzePackage({ ecosystem: "npm", name: "express" }, { fetchFn, now });
    expect(r.verdict).toBe("ok");
    expect(r.signals.map((s) => s.code)).toEqual(["osv_unreachable"]);
  });

  it("encodes scoped npm names for the registry but not for downloads", async () => {
    const fetchFn = fakeFetch({
      [NPM + "@types%2Fnode"]: { body: npmDoc(now, { name: "@types/node", ageDays: 3000 }) },
      [DL + "@types/node"]: { body: { downloads: 100_000_000 } },
    });
    const r = await analyzePackage({ ecosystem: "npm", name: "@types/node" }, { fetchFn, now });
    expect(r.verdict).toBe("ok");
  });

  it("does not query registries for non-registry sources", async () => {
    const fetchFn = fakeFetch({});
    const r = await analyzePackage({ ecosystem: "npm", name: "mylib", versionSpec: "file:../mylib" }, { fetchFn, now });
    expect(r.verdict).toBe("unknown");
    expect(fetchFn.calls).toEqual([]);
  });
});

describe("analyzeMany", () => {
  it("preserves input order", async () => {
    const fetchFn = fakeFetch({
      [NPM + "a-missing"]: { status: 404 },
      [NPM + "express"]: { body: npmDoc(now, { name: "express", ageDays: 5000 }) },
      [DL + "express"]: { body: { downloads: 1e8 } },
    });
    const r = await analyzeMany(
      [{ ecosystem: "npm", name: "express" }, { ecosystem: "npm", name: "a-missing" }],
      { fetchFn, now },
    );
    expect(r.map((x) => x.verdict)).toEqual(["ok", "not_found"]);
  });
});
