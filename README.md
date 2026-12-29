# deps-guard-mcp

An MCP server that stops AI coding agents from installing packages that **don't exist, are malicious, look like typosquats, or have known vulnerabilities**, for npm and PyPI.

## The problem

Language models regularly recommend package names, and versions, that do not exist. Attackers watch for those names, register them, and wait for someone to run `npm install` ("slopsquatting"). Typosquats (`axois` for `axios`) and plain old CVEs complete the picture.

`deps-guard` gives the agent a way to check before it installs anything.

```
[MALICIOUS] npm:axois@0.0.1-security (latest) — DO NOT INSTALL. Known malicious package.
  - (critical) MAL-2025-15245: reported as a malicious package. Malicious code in axois (npm)
  - (high) Name is 1 edit(s) away from the popular package "axios".
[NOT_FOUND] npm:express-jwt-validator-pro-xyz — DO NOT INSTALL. Package or version does not exist (likely hallucinated).
[NOT_FOUND] npm:express@99.0.0 (pinned) — DO NOT INSTALL. Package or version does not exist (likely hallucinated).
  - (critical) No published version of "express" matches "99.0.0" (latest is 5.3.0). The version may be hallucinated.
[VULNERABLE] PyPI:requests@2.19.0 (pinned) — Use a patched version.
  - (high) GHSA-x84v-xcm2-53pg / PYSEC-2018-28 / CVE-2018-18074: Insufficiently Protected Credentials in Requests
```
*(real output, 2026-12-29, shortened)*

## What it checks

| Source | Signal |
|---|---|
| npm registry / PyPI JSON API | Package exists? Requested version published? Age, number of versions, source repository, deprecation, yanked versions |
| npm downloads API | Weekly downloads |
| Local list of popular packages | Typosquatting: edit distance (adjacent swaps count as 1), scoped copies (`@evil/lodash`) |
| [OSV.dev](https://osv.dev) | Known vulnerabilities (deduplicated across GHSA/PYSEC/CVE) and **known malicious packages** (`MAL-*`) |

Verdicts, by priority: `malicious` › `not_found` › `suspicious` › `vulnerable` › `warning` › `ok`, plus `unknown` when a registry cannot be reached. **A network failure is never reported as `not_found`.**

No API key needed.

## Use it

```bash
git clone https://github.com/SimonAmade/deps-guard-mcp.git && cd deps-guard-mcp
npm ci && npm run build
```

**Claude Code**
```bash
claude mcp add deps-guard -- node /absolute/path/to/deps-guard-mcp/dist/index.js
```

**Any MCP client (JSON config)**
```json
{ "mcpServers": { "deps-guard": { "command": "node", "args": ["/absolute/path/to/deps-guard-mcp/dist/index.js"] } } }
```

Tools exposed:
- `check_package` `{ ecosystem: "npm" | "PyPI", name, version? }`
- `check_manifest` `{ filename, content }` for `package.json` and `requirements*.txt`

**As a CLI / in CI** (exit code 1 on `malicious`, `not_found` or `suspicious`):
```bash
node dist/cli.js package.json requirements.txt
```
This repository's own CI runs it on its own `package.json`.

## Do agents actually call it?

Tried on 2026-12-29 with fresh Claude Code sessions given ordinary tasks that never mention the tool (small sample, installs blocked):

| | Called it unprompted, before any install |
|---|---|
| Claude Opus 5.6 | 8 of 8 sessions |
| Claude Haiku 5.5 | 4 of 5 sessions |

Without the tool, Opus was already wary of the traps but could not confirm that a package did not exist, and Haiku tried to install the invented package in 2 of 4 sessions. `npm view` was blocked too, which put those sessions at a disadvantage.

## Known limitations

- **Ranges are checked at their lower bound.** `^4.17.15` is checked as `4.17.15`; the installed version may be newer and already patched. Reading lockfiles would fix this.
- **Specs without a lower bound** (`<5`, `next`) cannot be resolved: the latest version is checked instead, and the report says so.
- **Version existence** is not judged for `||` alternatives, upper-bound-only ranges (`<5`), or PyPI post/dev releases: no conclusion rather than a false alarm.
- **PyPI has no download counts** in its JSON API, so popularity there relies on age and release count only.
- **Typosquat detection uses a short hand-picked list** of popular packages. It trades recall for few false positives.
- **Private registries** are not supported: a private package will show as `not_found`.
- Manifests supported: `package.json`, `requirements*.txt`. Not yet `pyproject.toml`, `composer.json`, lockfiles.

## Built with AI

This project was built by piloting Claude Code (Opus 5.5, then Opus 5.6). The agent instructions are in [`CLAUDE.md`](CLAUDE.md); the full log of what worked and what broke is in [`NOTES.md`](NOTES.md) (in French). Highlights:

- **The agent's knowledge was out of date.** It planned to use the v1 MCP SDK; checking npm showed v2 had shipped with a different package layout and API. Rule added: verify every API against the registry or the installed `.d.ts` before writing code.
- **Live API probes caught what mocks would not.** OSV returns `{}` (not `vulns: []`) for clean packages.
- **Tests encoded the bug instead of catching it.** The first edit-distance tests asserted that `axois` → `axios` was distance 2, so the most common typo was never flagged. Fixed with Damerau distance.
- **A review found the tool missing its own target.** `express@99.0.0` came back `ok`: OSV has nothing to say about a version that was never published. Invented versions are now reported as `not_found`.
- **Real agents found a false "ok".** They send `2.19.0` for a PyPI package, not `==2.19.0`; the tool silently checked the latest version instead. Bare versions are now read as exact.
- **Dogfooding found a false positive.** Running the tool on its own `package.json` flagged `@modelcontextprotocol/server` as a typosquat of `semver`.

## Development

```bash
npm test          # vitest, no network (fake fetch with recorded response shapes)
npm run typecheck
npm run build
```

[MIT License](LICENSE).
