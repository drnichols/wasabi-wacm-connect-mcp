# Security Review — Credential Handling

**Date:** 2026-06-30  
**Reviewer:** Claude Sonnet 4.6 (automated audit, commissioned by drnichols)  
**Scope:** Credential entry, storage, logging, network egress, dry-run redaction, error handling, third-party dependencies, and diff against upstream  
**Commit audited:** `913bc2c` (HEAD = upstream/main — fork is an exact mirror)

---

## Methodology

The following were examined for each check area:

- All TypeScript source files under `src/`
- Test files under `tests/`
- `package.json` and `pnpm-lock.yaml` (dependency versions)
- `README.md` security claims
- `git diff upstream/main HEAD` (empty — fork is identical to upstream)
- Full-text grep for: `console.*`, `authHeader`, `Authorization`, `WACM_USERNAME`, `WACM_API_KEY`, `password`, `secret`, `token`, `fetch`, `URL`, `telemetry`, `analytics`, `writeFile`, `fs\.`, `process\.env\s*=`

---

## 1. Entry Points

### Findings

| File | Lines | Code | Verdict |
|---|---|---|---|
| `src/index.ts` | 77–78 | `process.env.WACM_USERNAME` / `process.env.WACM_API_KEY` | ✅ Fine |
| `src/index.ts` | 81–85 | `args[i] === '--username'` / `'--api-key'` CLI parsing | ⚠️ Needs a closer look |

CLI args (`--username`, `--api-key`) are visible in `ps` output to other users on the same host. The README acknowledges this at line 329, but the code emits no warning at startup when CLI mode is used rather than env vars. This creates a gap between documentation and runtime behaviour.

**Credential flow:**
```
parseArgs() → createServer(username, apiKey) → new WacmClient(username, apiKey)
  → this.authHeader = 'Basic ' + Buffer.from(`${username}:${apiKey}`).toString('base64')
```
The raw `username` and `apiKey` strings are not retained after the `WacmClient` constructor returns.

---

## 2. Storage

**Files checked:** all `src/**/*.ts`  
**Patterns searched:** `fs.`, `writeFile`, `appendFile`, `createWriteStream`, `localStorage`, `sessionStorage`, `process.env =`

### Findings

No writes to disk, database, cache, or environment. `this.authHeader` is held as a private field on the `WacmClient` instance in process memory only.

**Verdict: ✅ Fine.** Matches README claim: *"Credentials are stored in memory only — never written to disk or logs."*

---

## 3. Logging

**Files checked:** all `src/**/*.ts`  
**Patterns searched:** `console.log`, `console.error`, `console.warn`, `console.info`, `console.debug`, `winston`, `pino`, `bunyan`

### All console calls in the codebase

| File | Line | Content | Verdict |
|---|---|---|---|
| `src/index.ts` | 55 | `` `Warning: unknown WACM_WRITE_LEVEL "${level}"` `` | ✅ Fine — logs config value, not a credential |
| `src/index.ts` | 67 | `` `Warning: unknown write operation "${op}"` `` | ✅ Fine — logs operation name, not a credential |
| `src/index.ts` | 89–92 | `'Missing credentials. Set WACM_USERNAME and WACM_API_KEY...'` | ✅ Fine — fires only when credentials are absent; no values logged |
| `src/index.ts` | 108 | `'Fatal error:', error` | ⚠️ Low risk — see §6 |

No third-party logging libraries are used. No debug-mode verbose request logging exists.

---

## 4. Network Egress

**Files checked:** all `src/**/*.ts`  
**Patterns searched:** `fetch`, `URL`, `http`, `https`, hardcoded IPs, telemetry/analytics keywords

### Findings

Single hardcoded base URL:

```ts
// src/client/wacm-client.ts:4
const BASE_URL = 'https://api.wacm.wasabisys.com/api';
```

All outbound calls go through `buildUrl()` which prepends `BASE_URL` to caller-supplied path literals (e.g. `'/v1/sub-accounts'`). No user-controlled URL construction. No secondary hosts, telemetry endpoints, analytics SDKs, update checkers, or phone-home calls anywhere in the codebase.

**Verdict: ✅ Fine.** Only `api.wacm.wasabisys.com` receives traffic bearing credentials.

---

## 5. Dry-Run / Preview Paths

**Function:** `buildRequestPreview` — `src/client/wacm-client.ts:108–127`

### How redaction works

```ts
// Line 114 — fresh literal, NOT derived from this.authHeader
const headers: Record<string, string> = { Authorization: 'Basic [REDACTED]' };
```

- Redacted string is constructed from a hard-coded literal; `this.authHeader` is never accessed.
- Method is synchronous and returns directly — no async race, no try/catch that could log the real header on error.
- Method does **not** call `fetch`; confirmed by test at `tests/client/wacm-client.test.ts:163`.

**Verdict: ✅ Fine.** WACM API credentials are correctly redacted in all preview paths.

### Adjacent issue — user passwords in preview body

When `create_sub_account` or `create_member` is called with `dryRun: true`, the `params` object (which includes the `password` field) is passed directly to `buildRequestPreview` as the `body` argument and returned unmodified in `preview.body`.

```ts
// src/tools/sub-accounts-write.ts:39–40
const preview = client.buildRequestPreview('POST', '/v1/sub-accounts', params);
return { content: [{ type: 'text', text: JSON.stringify(preview, null, 2) }] };
// params contains: { password: "<plaintext>", wasabiAccountEmail: "...", ... }
```

The same applies to `create_member` at `src/tools/members-write.ts:41`.

This is technically correct preview behaviour (showing the full request body), but it means plaintext sub-account and member **passwords** are returned to the MCP client and potentially processed by the LLM. The README's dry-run security note only mentions WACM API credential redaction; it does not address this.

**Verdict: ⚠️ Needs a closer look.** Consider redacting `password` fields from preview bodies, or documenting the behaviour explicitly in the README security section.

---

## 6. Error Handling

**File:** `src/client/wacm-client.ts`

### WacmApiError construction

```ts
// Lines 6–14
export class WacmApiError extends Error {
  constructor(public statusCode: number, public apiMessage: string, public apiCode?: string) {
    super(`WACM API error ${statusCode}: ${apiMessage}`);
  }
}
```

`apiMessage` is extracted from the **response body** (lines 68–73), not the outgoing request. The `fetchInit` object (which contains `{ Authorization: this.authHeader }`) is a local variable and is not attached to the error.

### Fatal error handler

```ts
// src/index.ts:108
console.error('Fatal error:', error);
```

If the MCP SDK or Node.js `fetch` were to throw an error with the request config attached (as some HTTP libraries do via `error.config` or `error.cause`), the auth header could appear on stderr. Node.js native fetch (used here, Node ≥24) does not embed request headers in its error objects. The MCP SDK's `StdioServerTransport` (the transport in use) does not perform HTTP calls; Hono is bundled but not active in stdio mode.

**Verdict: ✅ Fine in practice, ⚠️ low risk unverifiable without installed deps.** The risk is inherent to any generic `console.error(..., error)` pattern. Could be tightened by catching and logging only `error.message`.

---

## 7. Third-Party Dependencies

**Dependencies that credentials touch:**

| Package | Locked Version | Role | Notes |
|---|---|---|---|
| Node.js native `fetch` | Node 24+ | HTTP transport | Credentials sent here as `Authorization` header. Built-in; no third-party HTTP library. |
| `@modelcontextprotocol/sdk` | 1.27.1 | MCP server framework | Receives `username`/`apiKey` as constructor args; does not handle auth internally. Active transport is stdio, not HTTP. |
| `zod` | 3.25.76 | Schema validation | No contact with credentials. |

**Transitive dependencies of `@modelcontextprotocol/sdk` that are bundled but not active in this deployment:**

- `@hono/node-server` 1.19.9 — HTTP transport (not used; stdio transport selected)
- `express` / `router` — Bundled within SDK; not in the request path

All packages are well-known and actively maintained. No typosquats, abandoned packages, or packages whose name does not match their stated purpose were found.

---

## 8. Diff Against Upstream

**Upstream remote:** `https://github.com/myst3k/wasabi-wacm-connect-mcp.git`  
**Fork remote:** `https://github.com/drnichols/wasabi-wacm-connect-mcp.git`

```
$ git rev-parse upstream/main
913bc2c2e03ecbb7ac2eee13bbd47216c58ab72c

$ git rev-parse HEAD
913bc2c2e03ecbb7ac2eee13bbd47216c58ab72c
```

The fork and upstream share the exact same HEAD commit. `git diff upstream/main HEAD` produces no output. FETCH_HEAD confirms upstream was fetched and matches.

**Verdict: ✅ No divergence.** No injected changes of any kind — credential handling, network calls, logging, or otherwise.

---

## Summary Table

| # | Area | Finding | Severity |
|---|---|---|---|
| 1 | Entry Points | CLI `--api-key` arg visible in `ps`; no runtime warning when CLI mode used | Low |
| 2 | Storage | Credentials held in memory only — no disk writes | ✅ Clear |
| 3 | Logging | No credential values logged; generic `'Fatal error:', error` pattern is low risk | Low |
| 4 | Network Egress | Single legitimate host; no telemetry or secondary endpoints | ✅ Clear |
| 5 | Dry-Run (WACM creds) | `Basic [REDACTED]` correctly applied; no leak path | ✅ Clear |
| 5b | Dry-Run (user passwords) | `password` field passed unredacted in preview body for `create_sub_account` and `create_member` | **Medium** |
| 6 | Error Handling | `WacmApiError` does not embed request config; fatal handler is generic but low risk in practice | Low |
| 7 | Third-Party Deps | All packages legitimate and current; Hono/express transitive but not in active path | ✅ Clear |
| 8 | Upstream Diff | Fork is an exact mirror of upstream — no injected changes | ✅ Clear |

---

## Recommended Actions

### Medium priority

- **Redact `password` from dry-run preview bodies** in `create_sub_account` (`src/tools/sub-accounts-write.ts:39`) and `create_member` (`src/tools/members-write.ts:41`). Either strip the field before passing `params` to `buildRequestPreview`, or extend `buildRequestPreview` to accept a list of body fields to redact.

### Low priority

- **Emit a startup warning** in `parseArgs()` when `--username`/`--api-key` CLI flags are used instead of env vars, pointing to the `ps` visibility risk.
- **Narrow the fatal error handler** at `src/index.ts:108` to log `error.message` only rather than the full error object, eliminating any theoretical risk of a future library change surfacing request internals.
- **Document password-in-preview behaviour** in the README security section if redaction is not implemented, so operators can make an informed decision.
