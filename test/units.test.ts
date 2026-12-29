import { describe, expect, it } from "vitest";
import { parsePackageJson, parseRequirements, detectEcosystem, ManifestError } from "../src/manifest.js";
import { editDistance, findTyposquat } from "../src/typosquat.js";
import { groupVulns } from "../src/osv.js";
import { normalizePypiVersion, resolveVersion, versionExists } from "../src/version.js";

describe("resolveVersion", () => {
  it.each([
    ["4.17.15", { kind: "pinned", version: "4.17.15" }],
    ["^4.17.15", { kind: "range-lower-bound", version: "4.17.15" }],
    ["~2", { kind: "range-lower-bound", version: "2.0.0" }],
    ["1.x", { kind: "range-lower-bound", version: "1.0.0" }],
    [">=1.2 <2", { kind: "range-lower-bound", version: "1.2.0" }],
    ["*", { kind: "latest" }],
    ["<5", { kind: "latest", unresolved: true }],
    ["next", { kind: "latest", unresolved: true }],
    [undefined, { kind: "latest" }],
  ])("npm %s", (spec, expected) => expect(resolveVersion("npm", spec)).toEqual(expected));

  it.each(["file:../x", "workspace:*", "github:user/repo", "user/repo#main", "git+https://x/y.git", "npm:other@1"])(
    "npm non-registry %s",
    (spec) => expect(resolveVersion("npm", spec).kind).toBe("non-registry"),
  );

  it.each([
    ["==2.19.0", { kind: "pinned", version: "2.19.0" }],
    [">=2.0,<3", { kind: "range-lower-bound", version: "2.0" }],
    ["~=1.4", { kind: "range-lower-bound", version: "1.4" }],
    ["==1.4.*", { kind: "range-lower-bound", version: "1.4" }],
    ["", { kind: "latest" }],
    // What agents actually send to check_package (seen in real sessions, 2026-12-29)
    ["2.19.0", { kind: "pinned", version: "2.19.0" }],
    ["v2.19.0", { kind: "pinned", version: "2.19.0" }],
    ["2.19.*", { kind: "range-lower-bound", version: "2.19" }],
    ["^2.19", { kind: "range-lower-bound", version: "2.19" }],
    ["<3", { kind: "latest", unresolved: true }],
    ["!=2.0", { kind: "latest", unresolved: true }],
  ])("PyPI %s", (spec, expected) => expect(resolveVersion("PyPI", spec)).toEqual(expected));
});

describe("versionExists", () => {
  const exists = (eco: "npm" | "PyPI", spec: string, published: string[]) =>
    versionExists(eco, spec, resolveVersion(eco, spec), published);
  const npm = ["4.21.2", "5.0.0-beta.1", "5.1.0"];
  const pypi = ["1.0b1", "2.0", "2.19.0", "2.1.0"];

  it.each([
    ["5.1.0", true],
    ["5.0.0-beta.1", true],
    ["5.1.0+build.7", true],
    ["99.0.0", false],
    ["5.1.1", false],
    ["^5.0.0", true], // 5.0.0 itself is not published, 5.1.0 satisfies it
    ["^99.0.0", false],
    [">=6", false],
    ["<6", true],
    ["^99 || ^4", true],
    ["*", true],
  ])("npm %s → %s", (spec, expected) => expect(exists("npm", spec, npm)).toBe(expected));

  it.each([
    ["==2.0.0", true],
    ["==2.1", true],
    ["==1.0-beta.1", true],
    ["==2.1.0+cu118", true],
    ["==2.0.post1", true], // form we do not compare: no conclusion
    ["==99.1", false],
    ["2.19.0", true],
    ["99.1", false],
    ["<3", true],
    ["~=2.19", true],
    [">=99", false],
  ])("PyPI %s → %s", (spec, expected) => expect(exists("PyPI", spec, pypi)).toBe(expected));

  it("draws no conclusion when the registry lists no version", () => {
    expect(exists("npm", "1.0.0", [])).toBe(true);
  });

  it("normalizes PEP 440 spellings", () => {
    expect(normalizePypiVersion("2.0.0")).toBe("2");
    expect(normalizePypiVersion("v1.0-RC.1")).toBe("1rc1");
    expect(normalizePypiVersion("10.0")).toBe("10");
    expect(normalizePypiVersion("1!2.0")).toBeNull();
  });
});

describe("typosquat", () => {
  it("counts an adjacent swap as a single edit", () => {
    expect(editDistance("requests", "reqeusts")).toBe(1);
    expect(editDistance("lodash", "lodahs")).toBe(1);
    expect(editDistance("axios", "axois")).toBe(1);
    expect(editDistance("express", "expresss")).toBe(1);
    expect(editDistance("kitten", "sitting")).toBe(3);
  });

  it("catches near-miss names", () => {
    expect(findTyposquat("npm", "axois")?.target).toBe("axios");
    expect(findTyposquat("npm", "expresss")?.target).toBe("express");
    expect(findTyposquat("PyPI", "reqeusts")?.target).toBe("requests");
    expect(findTyposquat("PyPI", "beautifulsoup5")?.target).toBe("beautifulsoup4");
  });

  it("catches a scoped copy of a popular name, but not @types", () => {
    expect(findTyposquat("npm", "@evil/lodash")).toEqual({ target: "lodash", distance: 0 });
    expect(findTyposquat("npm", "@types/lodash")).toBeNull();
  });

  it("does not compare the bare part of scoped names (regression: server vs semver)", () => {
    expect(findTyposquat("npm", "@modelcontextprotocol/server")).toBeNull();
  });

  it("ignores the popular package itself, PyPI spelling variants and short names", () => {
    expect(findTyposquat("npm", "express")).toBeNull();
    expect(findTyposquat("PyPI", "Python_Dateutil")).toBeNull();
    expect(findTyposquat("npm", "vuex")).toBeNull();
  });
});

describe("groupVulns", () => {
  it("merges GHSA and PYSEC entries for the same CVE, keeping the highest severity", () => {
    const g = groupVulns([
      { id: "GHSA-x84v-xcm2-53pg", aliases: ["CVE-2018-18074"], summary: "Insufficiently Protected Credentials", database_specific: { severity: "HIGH" } },
      { id: "PYSEC-2018-28", aliases: ["CVE-2018-18074", "GHSA-x84v-xcm2-53pg"] },
      { id: "GHSA-j8r2-6x86-q33q", aliases: ["CVE-2023-32681"], summary: "Proxy-Authorization leak", database_specific: { severity: "MODERATE" } },
    ]);
    expect(g).toHaveLength(2);
    expect(g[0]).toMatchObject({
      ids: ["GHSA-x84v-xcm2-53pg", "PYSEC-2018-28", "CVE-2018-18074"],
      severity: "high",
      summary: "Insufficiently Protected Credentials",
      malicious: false,
    });
  });

  it("merges entries linked only through a shared alias, and flags MAL- reports", () => {
    const g = groupVulns([
      { id: "A", aliases: ["CVE-1"] },
      { id: "B", aliases: ["CVE-2"] },
      { id: "MAL-2025-1", aliases: ["CVE-1", "CVE-2"] },
    ]);
    expect(g).toHaveLength(1);
    expect(g[0]?.malicious).toBe(true);
    expect(g[0]?.severity).toBe("critical");
  });
});

describe("manifests", () => {
  it("detects the ecosystem from the file name", () => {
    expect(detectEcosystem("app/package.json")).toBe("npm");
    expect(detectEcosystem("C:\\x\\requirements-dev.txt")).toBe("PyPI");
    expect(() => detectEcosystem("Cargo.toml")).toThrow(ManifestError);
  });

  it("reads all dependency groups of a package.json, without duplicates", () => {
    const deps = parsePackageJson(
      JSON.stringify({ dependencies: { express: "^5.1.0" }, devDependencies: { vitest: "5.1.1", express: "^4" } }),
    );
    expect(deps).toEqual([
      { ecosystem: "npm", name: "express", versionSpec: "^5.1.0" },
      { ecosystem: "npm", name: "vitest", versionSpec: "5.1.1" },
    ]);
  });

  it("rejects invalid JSON with a clear error", () => {
    expect(() => parsePackageJson("{ nope")).toThrow(/not valid JSON/);
  });

  it("parses requirements.txt edge cases", () => {
    const deps = parseRequirements(
      [
        "# comment",
        "requests==2.19.0  # pinned",
        "uvicorn[standard]>=0.30",
        'tomli>=2 ; python_version < "3.11"',
        "-r base.txt",
        "-e .",
        "--index-url https://example.org/simple",
        "mylib @ https://example.org/mylib.whl",
        "./local/pkg",
        "Django",
        "django>=4",
      ].join("\n"),
    );
    expect(deps).toEqual([
      { ecosystem: "PyPI", name: "requests", versionSpec: "==2.19.0" },
      { ecosystem: "PyPI", name: "uvicorn", versionSpec: ">=0.30" },
      { ecosystem: "PyPI", name: "tomli", versionSpec: ">=2" },
      { ecosystem: "PyPI", name: "Django", versionSpec: undefined },
    ]);
  });
});
