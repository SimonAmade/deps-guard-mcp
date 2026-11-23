#!/usr/bin/env node
// Same analysis outside MCP, e.g. in CI: `deps-guard package.json`. Exit code 1 on blocking verdicts.
import { readFile } from "node:fs/promises";
import { analyzeMany } from "./analyze.js";
import { formatSummary, isBlocking } from "./format.js";
import { ManifestError, parseManifest } from "./manifest.js";

async function main(): Promise<number> {
  const files = process.argv.slice(2);
  if (files.length === 0) {
    console.error("Usage: deps-guard <package.json|requirements.txt> [...more files]");
    return 2;
  }
  let blocking = false;
  for (const file of files) {
    try {
      const reports = await analyzeMany(parseManifest(file, await readFile(file, "utf8")), { fetchFn: fetch });
      console.log(`== ${file}\n${formatSummary(reports)}\n`);
      blocking ||= reports.some(isBlocking);
    } catch (e) {
      if (!(e instanceof ManifestError) && (e as NodeJS.ErrnoException).code !== "ENOENT") throw e;
      console.error(`${file}: ${(e as Error).message}`);
      return 2;
    }
  }
  return blocking ? 1 : 0;
}

main().then((code) => process.exit(code));
