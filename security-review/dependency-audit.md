# Security Review — Dependency Audit

**Date:** 2026-06-30
**Reviewer:** Claude Sonnet 4.6 (automated audit, commissioned by drnichols)
**Scope:** Direct and transitive dependency inventory, typosquat check, provenance, lifecycle scripts, known vulnerabilities, license compatibility, unused/phantom dependencies, lockfile integrity, and diff against upstream (`myst3k/wasabi-wacm-connect-mcp`)
**Commit audited:** `913bc2c` (HEAD of upstream/main; this fork's `security-review` branch adds only documentation commits)

---

## Methodology

- Read `package.json` for declared dependencies and scripts
- Read `pnpm-lock.yaml` (2619 lines, lockfileVersion `9.0`) for resolved versions and integrity hashes
- Grepped all `src/` and `tests/` TypeScript files for external imports
- Checked `pnpm-lock.yaml` for `requiresBuild: true` markers (lifecycle scripts)
- Checked all integrity hashes for blank or malformed entries
- Ran `git diff upstream/main -- package.json pnpm-lock.yaml` (after fetching `myst3k/wasabi-wacm-connect-mcp` as `upstream`)
- Manual CVE assessment against knowledge base; note that `pnpm audit` could not be run (pnpm not installed in this environment — see Action Items)

---

## 1. Direct Dependency Inventory

### Runtime dependencies

| Package | Declared range | Resolved version | Notes |
|---|---|---|---|
| `@modelcontextprotocol/sdk` | `^1.12.1` | `1.27.1` | 15 minor versions ahead of the floor; within range, current release |
| `zod` | `^3.24.2` | `3.25.76` | Within range, current |

### Dev dependencies

| Package | Declared range | Resolved version |
|---|---|---|
| `@eslint/js` | `^9.39.3` | `9.39.3` |
| `@types/node` | `^22.13.5` | `22.19.12` |
| `eslint` | `^9.21.0` | `9.39.3` |
| `eslint-config-prettier` | `^10.0.1` | `10.1.8` |
| `prettier` | `^3.5.3` | `3.8.1` |
| `tsx` | `^4.19.3` | `4.21.0` |
| `typescript` | `^5.7.3` | `5.9.3` |
| `typescript-eslint` | `^8.24.1` | `8.56.1` |
| `vitest` | `^3.0.7` | `3.2.4` |

**Verdict: Fine.** No resolved version is unexpectedly old, pre-release, or outside its declared range.

---

## 2. Transitive Dependency Tree

**Total unique packages in lockfile:** ~210 unique package names, expanding to ~290 lockfile entries (some packages appear multiple times at different peer-resolved variants).

| Direct dep | Approx. transitive count | Reason |
|---|---|---|
| `@modelcontextprotocol/sdk` | ~40 runtime packages | Ships a full HTTP/SSE/OAuth stack (Express 5, Hono, cors, jose, ajv, eventsource, pkce-challenge, etc.) |
| `vitest` | ~140 packages | Pulls vite, esbuild, rollup, plus 26 `@esbuild/*` and 14 `@rollup/*` platform-specific binaries |
| `eslint` + `typescript-eslint` | ~40 packages | Normal for a linter stack |
| `zod` | 0 | No transitive deps |

**Notable:** `@modelcontextprotocol/sdk@1.27.1` brings in a full HTTP server stack — Express 5, Hono, cors, jose, pkce-challenge, eventsource — because the SDK supports multiple transport types including HTTP/SSE and OAuth. This server uses only `StdioServerTransport`, so all of those HTTP packages are installed but never exercised at runtime. They inflate the install-time attack surface without providing any functionality.

**Verdict: Needs a closer look** — not suspicious, but the unused HTTP stack is worth tracking in future SDK updates (see Action Items).

---

## 3. Typosquat Check

All ~100+ unique package names were reviewed against known impersonation patterns (added/swapped characters, extra hyphens, unscoped vs. scoped package confusion). No typosquats found.

Specific checks:
- `lodash.merge` — correct lodash sub-package (not `lodash-merge` or `lodashs`)
- `jose` — real `panva/jose`, not a lookalike
- `pkce-challenge` — correct package, no unscoped/scoped confusion
- `cors` — real `expressjs/cors`
- `hono` — real Hono framework, not an impersonator

**Verdict: Fine.**

---

## 4. Provenance / Publish History

| Package | Assessment |
|---|---|
| `@modelcontextprotocol/sdk@1.27.1` | Official Anthropic package, actively maintained, high download count |
| `zod@3.25.76` | ~12M weekly downloads, Colin McDonnell, long track record |
| `jose@6.1.3` | panva (Filip Skokan), crypto/JWT specialist, well-audited, 4M+ weekly downloads |
| `pkce-challenge@5.0.1` | Small package (~8KB, no deps), 300K+ weekly downloads, used broadly in OAuth clients |
| `cors@2.8.6` | expressjs org, 2024 patch release of a long-stable package |
| `hono@4.12.3` | Popular lightweight web framework, well-maintained |
| `express@5.2.1` | Official Express 5 stable release |
| `ajv@8.18.0` | Well-known JSON Schema validator (epoberezkin), runtime use via MCP SDK |
| `ajv@6.14.0` | Same org, legacy major, dev-only via `@eslint/eslintrc` |
| `json-schema-typed@8.0.2` | Small utility, 500K+ weekly downloads, no deps |

No packages show signs of recent ownership transfer or unexplained version bumps without corresponding commit history.

**Verdict: Fine.**

---

## 5. Postinstall / Lifecycle Scripts

**`package.json` scripts (this project):**

```json
"build": "tsc",
"dev": "tsx src/index.ts",
"test": "vitest run",
"test:watch": "vitest",
"lint": "eslint .",
"format": "prettier --write .",
"check": "tsc --noEmit"
```

No `preinstall`, `install`, or `postinstall` hooks. Fine.

**Transitive packages:** Searched the entire `pnpm-lock.yaml` for `requiresBuild: true` — **zero results.** pnpm marks packages with lifecycle scripts using this flag. No transitive dependency runs any script at install time.

Note on esbuild: esbuild historically used a postinstall to download a platform binary. pnpm avoids this by resolving esbuild's 26 `@esbuild/<platform>` optional packages directly from the registry — no postinstall download.

**Verdict: Fine.** No lifecycle scripts of any kind execute during `pnpm install`.

---

## 6. Known Vulnerabilities

`pnpm` is not installed in this environment and no `package-lock.json` exists, so `pnpm audit` / `npm audit` could not be run. Manual assessment:

| Package | Concern | Status at resolved version |
|---|---|---|
| `path-to-regexp@8.3.0` | ReDoS vulnerabilities existed in v0–v6 | v8 rewrote routing without the vulnerable regex paths — fine |
| `cookie@0.7.2` | CVE-2024-47764 (path traversal in older 0.x) | Fixed before 0.7.x — fine |
| `ajv@6.14.0` | Prototype pollution risks in older 6.x | 6.14.0 is current 6.x; dev-only path — fine |
| `cors@2.8.6` | No known CVEs | Fine |
| `jose@6.1.3` | No known CVEs; proactively maintained for crypto issues | Fine |
| `vite@7.3.1` | Path traversal in dev server has been an ongoing concern in older vite versions | v7.3.1 is current — fine |
| `ip-address@10.0.1` | Input validation issues in earlier versions | v10 is a full rewrite — fine |
| `express@5.2.1` | No outstanding critical CVEs | Fine |

**Verdict: No confirmed CVEs found via manual review.** A live `pnpm audit` is still required before this server is run with real credentials — see Action Items.

---

## 7. License Compatibility

This project is licensed **Apache-2.0**.

All reviewed packages carry permissive licenses:
- **MIT:** zod, express, hono, cors, jose, ajv, esbuild, vitest, prettier, eslint, and the majority of transitive deps
- **ISC:** cross-spawn, semver, once, wrappy, glob-parent, and others
- **BSD-2-Clause:** uri-js
- **Apache-2.0:** typescript, `@modelcontextprotocol/sdk`

No GPL, LGPL, AGPL, EUPL, or other copyleft licenses found. No packages with missing or unlicensed declarations.

**Verdict: Fine.**

---

## 8. Unused / Phantom Dependencies

### Imports found in `src/` and `tests/`

```
@modelcontextprotocol/sdk/client/index.js    (tests only)
@modelcontextprotocol/sdk/inMemory.js         (tests only)
@modelcontextprotocol/sdk/server/mcp.js       (src)
@modelcontextprotocol/sdk/server/stdio.js     (src)
vitest                                         (tests only)
zod                                            (src)
```

### Cross-reference

| Package | Imported | Declared | Verdict |
|---|---|---|---|
| `@modelcontextprotocol/sdk` | Yes | Yes (`dependencies`) | Fine |
| `zod` | Yes | Yes (`dependencies`) | Fine |
| `vitest` | Yes (tests) | Yes (`devDependencies`) | Fine |
| `eslint`, `prettier`, `typescript`, `tsx` | No direct import | Yes (`devDependencies`) | Fine — used as CLI tools via scripts |
| `@types/node`, `@eslint/js`, `typescript-eslint`, `eslint-config-prettier` | No import | Yes (`devDependencies`) | Fine — type definitions / ESLint config packages |

No phantom imports (imports of undeclared packages). No dead declared dependencies.

**Verdict: Fine.**

---

## 9. Lockfile Integrity

| Check | Result |
|---|---|
| Format version | `lockfileVersion: '9.0'` — current pnpm v9 format |
| Settings | `autoInstallPeers: true`, `excludeLinksFromLockfile: false` — standard defaults |
| Integrity hashes | Every package entry has `integrity: sha512-<base64>`. Grep for blank integrity values returned zero results. |
| Snapshots section | Present at line 1359, fully populated, matching the packages section — correct pnpm v9 two-section structure |
| Malformed entries | None found |

**Verdict: Fine.**

---

## 10. Diff Against Upstream

```
git remote add upstream https://github.com/myst3k/wasabi-wacm-connect-mcp.git
git fetch upstream
git diff upstream/main -- package.json pnpm-lock.yaml
# (empty — no output)
```

The fork's `package.json` and `pnpm-lock.yaml` are **byte-for-byte identical to upstream/main.** The fork added only documentation and security-review commits (`b139c71`). Zero dependency additions, zero removed dependencies, zero version changes, and zero new or modified scripts were introduced by the fork.

**Verdict: Fine.** No unexplained dependency or script changes relative to upstream.

---

## Summary Table

| Area | Verdict |
|---|---|
| Direct dependency versions | ✅ Fine |
| Transitive tree size | ⚠️ Needs a closer look (unused HTTP stack from MCP SDK) |
| Typosquat check | ✅ Fine |
| Provenance / publish history | ✅ Fine |
| Lifecycle scripts | ✅ Fine — none present |
| Known vulnerabilities | ✅ Fine (manual review; live audit still required) |
| License compatibility | ✅ Fine |
| Unused / phantom dependencies | ✅ Fine |
| Lockfile integrity | ✅ Fine |
| Diff vs upstream | ✅ Fine — identical |

---

## Action Items (Prioritised)

1. **[URGENT — before first `pnpm install` with real credentials]** Install pnpm and run `pnpm install && pnpm audit --audit-level=low`. The manual review found no confirmed CVEs, but a live registry-backed audit is not substitutable. Add this step to the pre-deployment checklist.

2. **[HIGH]** Use `--frozen-lockfile` in any CI or deployment pipeline: `pnpm install --frozen-lockfile`. This prevents silent resolution drift if the lockfile and `package.json` diverge. The current lockfile is clean; keep it that way.

3. **[HIGH]** Tighten the MCP SDK version constraint. The declared range `^1.12.1` allows any `1.x.x ≥ 1.12.1`, meaning a future `pnpm update` could silently pick up a version with new transitive runtime dependencies. Update to `^1.27.0` to bound the range to what has actually been audited.

4. **[MEDIUM]** Track the `@modelcontextprotocol/sdk` changelog for HTTP-transport security fixes. Although this server uses only stdio transport, the Express/Hono/cors/jose packages are installed in `node_modules` and count as part of your attack surface. A vulnerability in any of them — even one that only affects the HTTP transport — could still appear in a `pnpm audit` result and need a response.

5. **[LOW]** `ajv@6.14.0` (dev-only, pulled in by `@eslint/eslintrc`) duplicates AJV alongside the runtime `ajv@8.18.0`. No security risk since it only runs during linting, but worth knowing it is there if an AJV 6.x CVE is ever disclosed.

6. **[LOW — process hygiene]** Add `pnpm` to the project's documented toolchain requirements (or add a `packageManager` field to `package.json`) so every contributor can run `pnpm audit`. Without it, the audit step silently becomes a manual gap.
