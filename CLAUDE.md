# deps-guard-mcp — instructions for coding agents

MCP server that checks whether npm / PyPI dependencies exist, look legitimate and are free of known vulnerabilities. Its main target is **dependency hallucination ("slopsquatting")** by LLMs.

## Stack
- TypeScript, Node ≥ 20, ESM only (`"type": "module"`, imports end in `.js`).
- MCP SDK **v2**: `@modelcontextprotocol/server` (NOT the v1 `@modelcontextprotocol/sdk`).
  - `registerTool(name, { inputSchema: z.object({...}) }, cb)` — the raw-shape form is deprecated.
  - Start with `serveStdio(factory)` from `@modelcontextprotocol/server/stdio`.
- zod v4, vitest, TypeScript 7 (`tsc`).

## Rules (these exist because they broke once)
1. **Never write an API call from memory.** Before using a package, SDK method or HTTP endpoint you have not used in this repo, check it: `npm view <pkg> version`, read the installed `.d.ts`, or `curl` the endpoint. Record surprises in `NOTES.md`.
2. **Never add a dependency without running it through this tool's own logic** (exists, maintained, official repo). Runtime deps are kept to the SDK and zod.
3. **stdout belongs to the MCP protocol.** No `console.log` in server code paths. Use `console.error` for diagnostics.
4. **A network failure is never "not found".** Only an HTTP 404 from a registry means the package does not exist. Anything else → verdict `unknown`. A version missing from the registry's own list is `not_found` too; when a spec cannot be judged, draw no conclusion.
5. **Tests never hit the network.** Every module takes a `fetchFn`; tests pass a fake router (`test/fake-fetch.ts`) with recorded response shapes.
6. Known API quirks (verified 2026-11-23):
   - OSV `/v1/query` returns `{}` (no `vulns` key) when clean.
   - npm downloads API returns 404 for unknown packages; scoped names keep the raw `/`.
   - npm registry document: scoped names need `/` encoded as `%2F`.
   - PyPI names are normalized per PEP 503 (`[-_.]+` → `-`, lowercase).
7. Keep thresholds in `src/config.ts`, not scattered in code.

## Commands
- `npm run build` · `npm test` · `npm run typecheck`
- `node dist/cli.js <package.json|requirements.txt>` — run the analysis outside MCP.

## Definition of done
Typecheck clean, tests green, and a `NOTES.md` entry if anything surprising happened.
