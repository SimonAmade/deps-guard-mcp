import { McpServer } from "@modelcontextprotocol/server";
import * as z from "zod";
import { analyzeMany, analyzePackage } from "./analyze.js";
import { CONFIG } from "./config.js";
import { formatReport, formatSummary } from "./format.js";
import { ManifestError, parseManifest } from "./manifest.js";
import type { FetchFn } from "./types.js";

export const SERVER_INFO = { name: "deps-guard-mcp", version: "0.1.0" };

const ecosystem = z.enum(["npm", "PyPI"]).describe('Package ecosystem: "npm" or "PyPI".');

export function createServer(fetchFn: FetchFn = fetch): McpServer {
  const server = new McpServer(SERVER_INFO, { capabilities: { tools: {} } });

  server.registerTool(
    "check_package",
    {
      title: "Check a dependency before installing it",
      description:
        "Verify that an npm or PyPI package (and the requested version) exists, looks legitimate and has no known vulnerabilities. " +
        "Call this BEFORE recommending, adding or installing any dependency you have not verified in this " +
        "project, especially names you produced from memory: language models regularly invent plausible " +
        "package names, and attackers register them ('slopsquatting'). Verdicts: malicious, not_found, " +
        "suspicious, vulnerable, warning, unknown, ok. Never install a package whose verdict is malicious, " +
        "not_found or suspicious without explicit human approval.",
      inputSchema: z.object({
        ecosystem,
        name: z.string().min(1).max(214).describe("Exact package name, e.g. 'express' or '@types/node'."),
        version: z
          .string()
          .max(100)
          .optional()
          .describe("Version or range as written in the manifest, e.g. '4.17.15', '^4.17.15', '>=2.0'. Omit for latest."),
      }),
      annotations: { readOnlyHint: true, openWorldHint: true },
    },
    async ({ ecosystem, name, version }) => {
      const report = await analyzePackage({ ecosystem, name, versionSpec: version }, { fetchFn });
      return {
        content: [{ type: "text", text: `${formatReport(report)}\n\n${JSON.stringify(report, null, 2)}` }],
      };
    },
  );

  server.registerTool(
    "check_manifest",
    {
      title: "Check every dependency of a manifest",
      description:
        "Run check_package on every dependency of a package.json or requirements.txt. Pass the file name " +
        "and its full text content. Use it when reviewing a project, after generating a manifest, or before " +
        "running an install command. Returns a summary sorted by risk, with details only for non-ok packages.",
      inputSchema: z.object({
        filename: z.string().min(1).describe("e.g. 'package.json' or 'requirements-dev.txt'."),
        content: z.string().max(500_000).describe("Full text content of the manifest file."),
      }),
      annotations: { readOnlyHint: true, openWorldHint: true },
    },
    async ({ filename, content }) => {
      let queries;
      try {
        queries = parseManifest(filename, content);
      } catch (e) {
        if (e instanceof ManifestError) return { content: [{ type: "text", text: e.message }], isError: true };
        throw e;
      }
      const truncated = queries.length > CONFIG.maxManifestPackages;
      const reports = await analyzeMany(queries.slice(0, CONFIG.maxManifestPackages), { fetchFn });
      const note = truncated ? `\n\nOnly the first ${CONFIG.maxManifestPackages} of ${queries.length} packages were checked.` : "";
      return { content: [{ type: "text", text: formatSummary(reports) + note }] };
    },
  );

  return server;
}
