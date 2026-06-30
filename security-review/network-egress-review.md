# Security Review — Network Egress

**Date:** 2026-06-30  
**Reviewer:** Claude Sonnet 4.6 (automated audit, commissioned by drnichols)  
**Scope:** All outbound network connections — destinations, construction, startup behaviour, dependency phone-home, response forwarding, host configurability, and diff against upstream  
**Commit audited:** `b139c71` (security-review branch; source/config identical to upstream `913bc2c`)

---

## Methodology

The following were examined for each check area:

- All TypeScript source files under `src/`
- Test files under `tests/`
- `package.json` and `pnpm-lock.yaml` (dependency versions and lifecycle scripts)
- `git diff upstream/main HEAD -- '*.ts' '*.js' '*.json'` (empty for all source/config files)
- Full-text grep for: `fetch`, `http`, `https`, `WebSocket`, `XMLHttpRequest`, `EventSource`, `dns`, `net.`, `socket`, `URL`, `import(`, `setTimeout`, `setInterval`, `requiresBuild`, `postinstall`, `preinstall`

---

## 1. Enumeration of All Outbound Call Mechanisms

**One fetch call site exists in the entire codebase:**

| File | Lines | Mechanism | Destination |
|---|---|---|---|
| `src/client/wacm-client.ts` | 58, 63 | Native `fetch()` (Node 24+ built-in) | `api.wacm.wasabisys.com` — see §2 |

```ts
// wacm-client.ts:58 — primary call
let response = await fetch(url, fetchInit);

// wacm-client.ts:63 — 429-retry, same url/fetchInit object
response = await fetch(url, fetchInit);
```

No other network primitives appear anywhere: no `http`/`https` module import, no `WebSocket`, no `XMLHttpRequest`, no `EventSource`, no `dns` lookup, no `net.Socket`, no dynamic `import()` of a remote URL, no subprocess spawning network tools, no postinstall scripts.

---

## 2. Classification of Every Distinct Destination

### URL construction

```ts
// src/client/wacm-client.ts:4
const BASE_URL = 'https://api.wacm.wasabisys.com/api';

// src/client/wacm-client.ts:26–35
private buildUrl(path: string, params?: Record<string, unknown>): string {
  const url = new URL(`${BASE_URL}${path}`);
  if (params) {
    for (const [key, value] of Object.entries(params)) {
      if (value !== undefined && value !== null) {
        url.searchParams.set(key, String(value));
      }
    }
  }
  return url.toString();
}
```

`BASE_URL` is a **compile-time string literal**. Every `path` argument passed to `buildUrl` is a string literal at each call site (e.g. `'/v1/sub-accounts'`, `'/v1/control-accounts/${id}'`). Query parameters are appended to the URL after the host is fixed, so they cannot redirect traffic.

### Destination inventory

| Host | Port | Protocol | Source | Classification |
|---|---|---|---|---|
| `api.wacm.wasabisys.com` | 443 | HTTPS | `src/client/wacm-client.ts:4,58,63` | **Expected — the documented Wasabi WACM API** |

**That is the complete inventory. One host. No others.**

No telemetry endpoints, analytics services, update checkers, crash reporters, CDN calls, license validators, or "ping" endpoints exist anywhere in the codebase.

---

## 3. Constructed / Dynamic URLs

**Fine.** The URL is assembled as `BASE_URL + path_literal + optional_query_params`. Representative call sites:

```ts
client.get('/v1/sub-accounts')
client.post('/v1/members', body)
client.delete(`/v1/sub-accounts/${id}`)
client.get<Country[]>('/v1/accounts/countries')
```

The `id` interpolation in path strings comes from validated MCP tool arguments (checked via `zod` schemas) and is appended into the path segment — it cannot change the host. There is no base URL read from an environment variable, remote config file, or user input. No string concatenation or template literal can produce a destination other than `api.wacm.wasabisys.com`.

---

## 4. Startup / Idle Behaviour

**No network calls fire at startup or on an idle timer.**

- `WacmClient` constructor (invoked once at startup via `createServer()`) only sets `this.authHeader` and instantiates a `RateLimiter`. No network.
- `RateLimiter` (`src/client/rate-limiter.ts`) is a token-bucket using `Date.now()` and `setTimeout()` for internal backpressure only. No network.
- The 429-retry `setTimeout(resolve, 1000)` at `wacm-client.ts:61` is reachable only after a `fetch()` returns a 429 response, which requires a prior tool invocation.
- No `setInterval`, no constructor-level health checks, no `process.nextTick` network calls.

**Nothing contacts the network before a tool is explicitly invoked by the MCP client.**

---

## 5. Dependency Network Behaviour

### Runtime dependencies

| Package | Version | Postinstall script | Notes |
|---|---|---|---|
| `@modelcontextprotocol/sdk` | 1.27.1 | None | Pure JS/TS MCP framework |
| `zod` | 3.25.76 | None | Pure JS schema validation |

`requiresBuild` is absent from every entry in `pnpm-lock.yaml`. No dependency executes a postinstall script, fetches a binary, or performs any network call at install time.

### MCP SDK transitive dependencies — bundled but not in the active path

The SDK ships with support for multiple MCP transports (stdio, SSE, Streamable HTTP). This application uses `StdioServerTransport` exclusively (`src/index.ts:103`). The following packages are resolved in the lockfile but **never enter the active code path at runtime**:

| Package | Version | Purpose | Active? |
|---|---|---|---|
| `hono` | 4.12.3 | HTTP web framework | No |
| `@hono/node-server` | 1.19.9 | HTTP transport for MCP | No |
| `express` | 5.2.1 | HTTP server | No |
| `express-rate-limit` | 8.2.1 | Rate limiting for HTTP transport | No |
| `cors` | 2.8.6 | CORS middleware | No |
| `eventsource` | 3.0.7 | SSE client | No |
| `eventsource-parser` | 3.0.6 | SSE parser | No |
| `jose` | 6.1.3 | JWT/OAuth for HTTP transport | No |
| `pkce-challenge` | 5.0.1 | PKCE for OAuth flow | No |
| `cross-spawn` | 7.0.6 | Subprocess spawner | No |
| `ajv` / `ajv-formats` | 8.18.0 / 3.0.1 | JSON schema validation | No |

All are well-known packages from reputable maintainers. None introduce independent phone-home behaviour. They are inert dead code in this stdio-transport deployment.

### Dev dependencies

All dev deps (`eslint`, `prettier`, `tsx`, `typescript`, `vitest`, `rollup`, `esbuild` and their platform-specific native binaries) are standard build/lint tooling. They do not run in production and are not reachable in the runtime call graph.

---

## 6. Response Handling

API responses flow:

```
fetch(url) → response.json() → envelope.data → MCP tool handler → MCP client (stdio)
```

At no point is the response body forwarded, mirrored, or posted to a second URL. There is no logging middleware, webhook relay, or analytics pipeline. Response content never reaches any destination other than the MCP client that invoked the tool.

---

## 7. Configurability of the Target Host

```ts
// src/client/wacm-client.ts:4
const BASE_URL = 'https://api.wacm.wasabisys.com/api';
```

- **Hardcoded.** No environment variable, config file, CLI flag, or remote-fetched config can override `BASE_URL`.
- No allowlist validation is needed because there is only one value and it is a compile-time constant.
- Redirecting traffic requires modifying source code and rebuilding — an action requiring write access to the repository and an explicit deploy.

**Verdict: Fine.** The target host is not overridable at runtime through any documented or undocumented mechanism.

---

## 8. Diff Against Upstream

**Upstream:** `https://github.com/myst3k/wasabi-wacm-connect-mcp.git`

```
upstream/main HEAD: 913bc2c
fork/main HEAD:     913bc2c  ← identical to upstream
fork/security-review HEAD: b139c71
```

`git diff upstream/main -- '*.ts' '*.js' '*.json'` produces **no output**. The only divergence between this fork and upstream is the addition of documentation files under `security-review/` — no source code, no `package.json`, no `pnpm-lock.yaml` was modified.

There are no injected changes to any URL, hostname, fetch call, base-URL configuration, or dependency.

---

## Summary

| Area | Finding | Verdict |
|---|---|---|
| Outbound call mechanisms | One `fetch()` site; no other network primitives | ✅ Fine |
| Destinations | Single host: `api.wacm.wasabisys.com`; no telemetry, analytics, or secondary endpoints | ✅ Fine |
| URL construction | Hardcoded `BASE_URL`; path args are string literals; no user-controlled host segment | ✅ Fine |
| Startup / idle behaviour | No pre-invocation network calls; no timers that fire without a tool call | ✅ Fine |
| Dependency phone-home | No postinstall scripts; no dep with independent network behaviour | ✅ Fine |
| Response forwarding | Responses returned directly to MCP client; no mirroring or relay | ✅ Fine |
| Host configurability | `BASE_URL` is a compile-time constant; not overridable at runtime | ✅ Fine |
| Upstream diff | All source and config files are byte-for-byte identical to upstream | ✅ Fine |

**No network egress issues found.** The server contacts exactly one host (`api.wacm.wasabisys.com`) and only when a tool is explicitly invoked. Nothing phones home.
