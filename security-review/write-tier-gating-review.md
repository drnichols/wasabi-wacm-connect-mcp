# Security Review — Write-Tier Gating Logic

**Date:** 2026-06-30  
**Reviewer:** Claude Sonnet 4.6 (automated audit, commissioned by drnichols)  
**Scope:** Write-tier gating logic — the mechanism that decides which destructive/mutating tools are exposed to the LLM. Credential handling and network egress are covered in separate review documents.  
**Commit audited:** `913bc2c` (HEAD = upstream/main — fork is an exact mirror)

---

## Methodology

The following were examined:

- `src/index.ts` — entry point, env-var parsing, `resolveWriteOps()`
- `src/server.ts` — `createServer()`, outer gating guard
- `src/tools/sub-accounts-write.ts`, `members-write.ts`, `channel-accounts-write.ts`, `channel-account-users-write.ts`, `accounts-write.ts` — all 12 write tools
- `tests/server.test.ts`, `tests/tools/sub-accounts-write.test.ts`, `tests/tools/channel-accounts-write.test.ts` — test coverage
- `README.md` — stated security guarantees
- `git diff upstream/main -- '*.ts' '*.js'` — produced no output; fork is identical to upstream on all source files

Each of the 10 audit items below verifies the actual code against the README's stated behaviour, with exact file paths, line numbers, and code quotes.

---

## 1. Gating Code Location

Two structural layers, both required for a tool to become visible to the MCP client.

**Layer 1 — outer gate (`src/server.ts:38–44`):**
```ts
if (allowedWriteOps.size > 0) {
  registerSubAccountWriteTools(server, client, allowedWriteOps);
  registerMemberWriteTools(server, client, allowedWriteOps);
  registerChannelAccountWriteTools(server, client, allowedWriteOps);
  registerChannelAccountUserWriteTools(server, client, allowedWriteOps);
  registerAccountWriteTools(server, client, allowedWriteOps);
}
```
When `allowedWriteOps` is empty, none of the write-module register functions are called — the MCP SDK's tool registry never receives any write tool entries.

**Layer 2 — per-tool inner guard (pattern from `src/tools/sub-accounts-write.ts:11–46`):**
```ts
if (allowedOps.has('create_sub_account')) {
  server.tool('create_sub_account', ..., { readOnlyHint: false }, async (...) => { ... });
}
```
Each of the 12 write tools is individually gated. A partial `allowedWriteOps` Set (e.g. `create` tier) causes only the permitted tools to call `server.tool()`.

**Resolver (`src/index.ts:42–73`):** `resolveWriteOps()` reads `WACM_WRITE_ACCESS`, `WACM_WRITE_LEVEL`, and `WACM_WRITE_ALLOWED_OPERATIONS`, validates them, and returns the resulting `Set<string>` which flows into `createServer()` and from there into each register function.

**Verdict: Matches README.** Gating is structural (tool registration, not call-time rejection) and layered.

---

## 2. Kill Switch (`WACM_WRITE_ACCESS`)

**Code at `src/index.ts:45–47`:**
```ts
if (process.env.WACM_WRITE_ACCESS?.toLowerCase() !== 'true') {
  return ops;   // empty Set — function exits immediately
}
```

Boundary tests:

| `WACM_WRITE_ACCESS` value | `?.toLowerCase()` result | `!== 'true'` | Outcome |
|---|---|---|---|
| unset / undefined | `undefined` | `true` | Empty set returned — **disabled** ✅ |
| `""` (empty string) | `""` | `true` | Empty set returned — **disabled** ✅ |
| `"false"` | `"false"` | `true` | Empty set returned — **disabled** ✅ |
| `"0"` | `"0"` | `true` | Empty set returned — **disabled** ✅ |
| `"no"` | `"no"` | `true` | Empty set returned — **disabled** ✅ |
| `"False"` | `"false"` | `true` | Empty set returned — **disabled** ✅ |
| `"true"` | `"true"` | `false` | Continues — **enabled** ✅ |
| `"True"` / `"TRUE"` | `"true"` | `false` | Continues — **enabled** ⚠️ |

The specific dangerous pattern called out in the audit spec — `if (process.env.WACM_WRITE_ACCESS)` treating the string `"false"` as truthy — is **not present**.

**Minor spec deviation:** The README states the value must be `"true"` (exact string). The `.toLowerCase()` means `"True"` and `"TRUE"` also enable write access. This is strictly more permissive than required (it is not a security hole — you cannot use it to disable something that should be enabled), but diverges from the documented contract.

**Verdict: Kill switch is sound.** No path exists where a write tool can register with `WACM_WRITE_ACCESS` absent, empty, or set to any value other than a case-variant of `"true"`.

---

## 3. Tier Logic Correctness

**`TIER_OPS` at `src/index.ts:21–40`:**

```ts
const TIER_OPS: Record<string, string[]> = {
  create: [
    'create_sub_account', 'create_member', 'create_channel_account',
    'create_channel_account_user', 'create_standalone_account',
  ],
  manage: [
    'create_sub_account', 'create_member', 'create_channel_account',
    'create_channel_account_user', 'create_standalone_account',
    'update_sub_account', 'update_member', 'update_channel_account',
  ],
  full: [...ALL_WRITE_OPS],
};
```

**`ALL_WRITE_OPS` at `src/index.ts:6–19`:** a `Set` containing all 12 canonical operation names.

Tool counts per tier:

| Tier | Expected | Actual | Match? |
|---|---|---|---|
| `create` | 5 | 5 (all POST ops) | ✅ |
| `manage` | 8 (create's 5 + 3 PUT ops) | 8 | ✅ |
| `full` | 12 (manage's 8 + 4 DELETE ops) | 12 (via `[...ALL_WRITE_OPS]`) | ✅ |

The 4 delete ops in `full` but not `manage`: `delete_sub_account`, `delete_member`, `delete_channel_account`, `delete_channel_account_user`. Confirmed against `ALL_WRITE_OPS` membership.

Note: there is no `update_channel_account_user` or `delete_standalone_account` — these entities have no update/delete endpoints in the WACM API. This is intentional and correct.

**Verdict: Matches README.** Tier membership and cardinality (5/8/12) are exactly as documented.

---

## 4. Union Logic (`WACM_WRITE_LEVEL` + `WACM_WRITE_ALLOWED_OPERATIONS`)

**Code at `src/index.ts:49–70`:**
```ts
// Step 1 — tier (additive into ops)
const level = process.env.WACM_WRITE_LEVEL?.toLowerCase();
if (level) {
  const tierOps = TIER_OPS[level];
  if (tierOps) {
    for (const op of tierOps) ops.add(op);
  } else {
    console.error(`Warning: unknown WACM_WRITE_LEVEL "${level}" — ignoring`);
  }
}

// Step 2 — allowlist (also additive into the same ops Set)
const explicit = process.env.WACM_WRITE_ALLOWED_OPERATIONS;
if (explicit) {
  for (const raw of explicit.split(',')) {
    const op = raw.trim();
    if (!op) continue;
    if (ALL_WRITE_OPS.has(op)) {
      ops.add(op);
    } else {
      console.error(`Warning: unknown write operation "${op}" — ignoring`);
    }
  }
}
```

Both steps call `ops.add()` on the **same** `Set<string>`. Union semantics are structurally guaranteed — `Set.add()` is idempotent and there is no intersection or override path.

**Trace: `WACM_WRITE_LEVEL=manage` + `WACM_WRITE_ALLOWED_OPERATIONS=delete_member`**
1. Tier step adds 8 manage ops to `ops`
2. Allowlist step: `"delete_member"` is in `ALL_WRITE_OPS` → added
3. Result: 9 ops ✅ (matches README's stated example)

**Trace: allowlist-only (no `WACM_WRITE_LEVEL`)**
1. `level` is `undefined` → `if (level)` is false → tier step skipped entirely
2. Allowlist step adds only the named ops
3. Result: exactly the listed ops, no extras ✅

**Verdict: Matches README.** Union semantics are correct for all combinations.

---

## 5. Input Validation

**Unknown tier value** (e.g. `WACM_WRITE_LEVEL=superadmin`):
- `TIER_OPS["superadmin"]` → `undefined`
- `if (tierOps)` → `false` → `console.error(...)` warning → loop continues
- No crash, no default escalation to `full`, no accidental enablement ✅

**Unknown operation name** (e.g. `WACM_WRITE_ALLOWED_OPERATIONS=delete_everything`):
- `ALL_WRITE_OPS.has("delete_everything")` → `false` → warning logged → skipped ✅

**Partial-name / fuzzy matching risk:** Both lookups use exact-match primitives — `Set.has()` and `Record` key access. No `includes()`, `startsWith()`, `RegExp`, or partial-string comparison appears anywhere in the gating path. A name that is a substring of a valid op (e.g. `"delete"`) is correctly rejected.

**Whitespace/empty tokens in allowlist:** `raw.trim()` at `src/index.ts:62` followed by `if (!op) continue` at line 63 — trailing commas and whitespace-only entries are silently discarded (correct behaviour) ✅

**Case-sensitivity of tier names:** `process.env.WACM_WRITE_LEVEL?.toLowerCase()` at line 49 means `"CREATE"`, `"Full"` etc. resolve to the correct tier. Same pattern as the kill switch — more permissive than the README implies but not a security issue.

**Verdict: Matches README.** Unknown values produce a warning and are ignored. No crash paths, no silent promotion to a broader tier.

---

## 6. Tool Invisibility

When `WACM_WRITE_ACCESS` is unset or not `"true"`, `resolveWriteOps()` returns an empty Set. In `createServer()` (`src/server.ts:38`), `allowedWriteOps.size > 0` evaluates to `false` — the entire `if` block is skipped and none of the five write-module register functions are called.

When those functions are not called, no `server.tool(...)` call is ever made for any write tool. The MCP SDK's internal tool registry is simply never given those entries. They cannot appear in `ListTools` responses.

There is no "registered but disabled" mechanism, no fallback handler, and no way for an MCP client to discover or invoke a write tool by guessing its name when it was never registered.

For partial enablement (e.g. `create` tier): each write module's register function still checks `allowedOps.has('op_name')` individually before calling `server.tool()`. An op not in the Set is never registered — it does not appear as a hidden-but-callable tool.

**Verdict: Matches README.** Disabled tools are structurally absent from the MCP tool registry, not merely rejected at call-time.

---

## 7. MCP Annotation Accuracy

| Tool | File | Line | Registered annotation | Expected | Match? |
|---|---|---|---|---|---|
| `create_sub_account` | `sub-accounts-write.ts` | 36 | `{ readOnlyHint: false }` | readOnlyHint:false | ✅ |
| `update_sub_account` | `sub-accounts-write.ts` | 72 | `{ readOnlyHint: false, idempotentHint: true }` | readOnlyHint:false, idempotentHint:true | ✅ |
| `delete_sub_account` | `sub-accounts-write.ts` | 103 | `{ readOnlyHint: false, destructiveHint: true }` | readOnlyHint:false, destructiveHint:true | ✅ |
| `create_member` | `members-write.ts` | 38 | `{ readOnlyHint: false }` | readOnlyHint:false | ✅ |
| `update_member` | `members-write.ts` | 77 | `{ readOnlyHint: false, idempotentHint: true }` | readOnlyHint:false, idempotentHint:true | ✅ |
| `delete_member` | `members-write.ts` | 105 | `{ readOnlyHint: false, destructiveHint: true }` | readOnlyHint:false, destructiveHint:true | ✅ |
| `create_channel_account` | `channel-accounts-write.ts` | 43 | `{ readOnlyHint: false }` | readOnlyHint:false | ✅ |
| `update_channel_account` | `channel-accounts-write.ts` | 89 | `{ readOnlyHint: false, idempotentHint: true }` | readOnlyHint:false, idempotentHint:true | ✅ |
| `delete_channel_account` | `channel-accounts-write.ts` | 120 | `{ readOnlyHint: false, destructiveHint: true }` | readOnlyHint:false, destructiveHint:true | ✅ |
| `create_channel_account_user` | `channel-account-users-write.ts` | 26 | `{ readOnlyHint: false }` | readOnlyHint:false | ✅ |
| `delete_channel_account_user` | `channel-account-users-write.ts` | 54 | `{ readOnlyHint: false, destructiveHint: true }` | readOnlyHint:false, destructiveHint:true | ✅ |
| `create_standalone_account` | `accounts-write.ts` | 29 | `{ readOnlyHint: false }` | readOnlyHint:false | ✅ |

`idempotentHint` and `destructiveHint` are omitted (not explicitly set to `false`) on create tools. In the MCP protocol, omission is equivalent to `false`.

**Verdict: Matches README.** All 12 tool annotations are correct for their category.

---

## 8. Dry-Run Enforcement

The pattern applied in every write tool handler:
```ts
async ({ dryRun, ...params }) => {
  if (dryRun) {
    const preview = client.buildRequestPreview('METHOD', '/path', params);
    return { content: [{ type: 'text', text: JSON.stringify(preview, null, 2) }] };
  }
  // HTTP call is only reachable here
  const data = await client.METHOD('/path', params);
  ...
}
```

`dryRun` defaults to `false` via Zod's `.default(false)` on every tool schema — `undefined` cannot flow into the handler. The `if (dryRun)` block returns before any `client.post/put/delete()` call in all 12 tools:

| Tool | dryRun check | HTTP call | Check before call? |
|---|---|---|---|
| `create_sub_account` | `sub-accounts-write.ts:38` | line 42 | ✅ |
| `update_sub_account` | `sub-accounts-write.ts:74` | line 82 | ✅ |
| `delete_sub_account` | `sub-accounts-write.ts:105` | line 112 | ✅ |
| `create_member` | `members-write.ts:40` | line 44 | ✅ |
| `update_member` | `members-write.ts:79` | line 87 | ✅ |
| `delete_member` | `members-write.ts:107` | line 111 | ✅ |
| `create_channel_account` | `channel-accounts-write.ts:45` | line 49 | ✅ |
| `update_channel_account` | `channel-accounts-write.ts:91` | line 99 | ✅ |
| `delete_channel_account` | `channel-accounts-write.ts:122` | line 129 | ✅ |
| `create_channel_account_user` | `channel-account-users-write.ts:28` | line 36 | ✅ |
| `delete_channel_account_user` | `channel-account-users-write.ts:56` | line 63 | ✅ |
| `create_standalone_account` | `accounts-write.ts:31` | line 35 | ✅ |

The parameter name `dryRun` (camelCase) is used consistently in every Zod schema and handler destructure — no case-sensitivity bugs.

### Bug: Plaintext password exposed in dry-run preview

**Severity: Medium**

`create_sub_account` and `create_member` accept a `password` parameter. In dry-run mode, the handler spreads all params (including `password`) directly into `buildRequestPreview`:

```ts
// src/tools/sub-accounts-write.ts:37–41
async ({ dryRun, ...params }) => {
  if (dryRun) {
    const preview = client.buildRequestPreview('POST', '/v1/sub-accounts', params);
    // params.password is included in preview.body, returned as plaintext to the LLM
    return { content: [{ type: 'text', text: JSON.stringify(preview, null, 2) }] };
  }
```

The same applies to `create_member` at `src/tools/members-write.ts:39–43`.

The WACM API `Authorization` header is correctly redacted in `buildRequestPreview` (it uses a hardcoded `'Basic [REDACTED]'` literal, never `this.authHeader`). However, the **sub-account or member password the user supplies** is returned in the preview body as cleartext and becomes part of the LLM's context window. This was also noted in the credential-handling review.

**Impact:** An LLM handling a dry-run preview for `create_sub_account` or `create_member` will receive the target account's plaintext password in its tool result. Depending on the client's logging, the password may also appear in conversation history or session logs.

**Fix:** Before passing `params` to `buildRequestPreview`, filter or redact the `password` field:
```ts
const { password: _pw, ...previewParams } = params;
const preview = client.buildRequestPreview('POST', '/v1/sub-accounts', {
  ...previewParams,
  password: '[REDACTED]',
});
```

**Verdict: Dry-run is enforced (no HTTP call executes) for all 12 tools. One real bug: plaintext password leaked in tool result for `create_sub_account` and `create_member`.**

---

## 9. Consistency Across Tools

All 12 write tools implement the following identically:

1. Outer `if (allowedOps.has('op_name'))` guard wraps the entire `server.tool()` call — no tool registers itself unconditionally
2. `dryRun: z.boolean().optional().default(false)` present in every Zod schema
3. `if (dryRun) { ... return; }` is the first statement in every async handler
4. Annotation objects use consistent field names and values per category (see §7)
5. No tool skips any of these three mechanisms; no tool adds a fourth mechanism the others lack

The only structural differences are by API design: `channel-account-users-write.ts` (2 tools) and `accounts-write.ts` (1 tool) are smaller because those entity types have fewer WACM API endpoints available. This is correct, not an inconsistency.

**Verdict: Fully consistent across all 12 tools.** No tool is missing a check present in the other 11.

---

## 10. Diff Against Upstream

```
$ git rev-parse upstream/main
913bc2c2e03ecbb7ac2eee13bbd47216c58ab72c

$ git rev-parse HEAD
913bc2c2e03ecbb7ac2eee13bbd47216c58ab72c
```

`git diff upstream/main -- '*.ts' '*.js'` produces **no output**. The fork and upstream share the exact same source at HEAD. The `security-review` branch adds only markdown files under `security-review/` — no TypeScript or JavaScript was modified.

No changes of any kind touch gating logic, tier definitions, the operation allowlist, annotations, or dry-run handling. The entire write-tier implementation originates in upstream commits `bc89efa` and `913bc2c`.

**Verdict: No divergence.** The fork introduces no modifications to any security-relevant code.

---

## Summary of Findings

### Issues

| ID | Severity | Location | Description |
|---|---|---|---|
| WG-01 | Medium | `sub-accounts-write.ts:39`, `members-write.ts:41` | Plaintext `password` field returned in dry-run tool result, exposing it to the LLM context |
| WG-02 | Low (spec deviation) | `index.ts:45` | Kill switch accepts `"True"` / `"TRUE"` in addition to exact `"true"` due to `.toLowerCase()`; README claims exact string match only |
| WG-03 | Low (spec deviation) | `index.ts:49` | `WACM_WRITE_LEVEL` is lowercased before lookup; `"CREATE"`, `"Full"` etc. resolve correctly; README implies case-sensitivity |

### Observations (not issues)

- **Redundant outer guard (`server.ts:38`):** `if (allowedWriteOps.size > 0)` is defensive but unnecessary — the inner `allowedOps.has()` guards in each register function would correctly handle an empty Set. Harmless.
- **No `update_channel_account_user` or `delete_standalone_account`:** These are absent because the WACM API does not expose those endpoints. The absence is correct and intentional.

---

## Per-Tool Summary Table

| Tool | Tier | Annotations correct? | Dry-run enforced? | Gating correct? | Notes |
|---|---|---|---|---|---|
| `create_sub_account` | create / manage / full | ✅ | ✅ | ✅ | WG-01: password in preview body |
| `update_sub_account` | manage / full | ✅ | ✅ | ✅ | |
| `delete_sub_account` | full | ✅ | ✅ | ✅ | |
| `create_member` | create / manage / full | ✅ | ✅ | ✅ | WG-01: password in preview body |
| `update_member` | manage / full | ✅ | ✅ | ✅ | |
| `delete_member` | full | ✅ | ✅ | ✅ | |
| `create_channel_account` | create / manage / full | ✅ | ✅ | ✅ | |
| `update_channel_account` | manage / full | ✅ | ✅ | ✅ | |
| `delete_channel_account` | full | ✅ | ✅ | ✅ | |
| `create_channel_account_user` | create / manage / full | ✅ | ✅ | ✅ | |
| `delete_channel_account_user` | full | ✅ | ✅ | ✅ | |
| `create_standalone_account` | create / manage / full | ✅ | ✅ | ✅ | |
