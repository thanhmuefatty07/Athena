# Athena Omega Authentication, Host Policy & Webhook Signing

All HTTP routes on `athenad` are **fail-closed by default** behind two mandatory middleware layers:

1. **Exact `Host` and `Origin` allowlist (`--allowed-host`)** — defends against DNS rebinding and cross-origin browser requests (`403 Forbidden`).
2. **Transport credential authentication** — binds every request to a verified `AuthenticatedTenant` (`401 Unauthorized`). Handlers never trust unverified `tenant_id` claims in JSON bodies.

---

## 1. Host & Origin Allowlist

- Every request MUST send an exact `Host: <host>:<port>` matching the bound loopback address or an explicit `--allowed-host <host>:<port>` entry.
- If a browser sends an `Origin` header, it MUST exactly match the allowlisted origin. Non-browser clients (SDKs, CLI, Tauri desktop IPC, server-to-server proxies) should omit `Origin`.
- Enabling `--public-discovery` **never** disables the `Host`/`Origin` allowlist.

---

## 2. Authentication Methods

Configure the gateway HMAC secret (`>= 16` bytes) via exactly one of `--auth-secret-env`, `--auth-secret-file`, or `--auth-secret-stdin`. Optionally configure a static Bearer token (`>= 16` non-whitespace ASCII bytes) via `--bearer-token-env`.

### Method 1a — Timestamped HMAC-SHA256 Bearer Token (Recommended)

Format:

```text
Authorization: Bearer <tenant_id>.<issued_at_unix_s>.<hmac_sha256_hex>
```

- `tenant_id`: `1..=64` ASCII characters matching `[A-Za-z0-9._:-]`.
- `issued_at_unix_s`: Unix timestamp in seconds (UTC).
- `hmac_sha256_hex`: lowercase 64-char hex digest of `HMAC-SHA256(secret, "<tenant_id>.<issued_at_unix_s>")`.
- Replay & skew bounds: tokens issued more than `30s` in the future or older than `max_token_age_secs` (default `300s`) are rejected with `401`.
- Compared in constant time over SHA-256 digests (`subtle::ConstantTimeEq`).

### Method 1b — Static Bearer Token (`--bearer-token-env`)

```text
Authorization: Bearer <static_token>
```

- Accepted identically across `/v2/*`, `/utcp/*`, `/mcp`, and discovery routes.
- Duplicate `Authorization` headers or conflicting unsigned `X-Athena-Tenant` headers are rejected fail-closed.

### Method 2 — Signed Tenant Headers

```text
X-Athena-Tenant: <tenant_id>
X-Athena-Signature: <hmac_sha256_hex>
```

- `hmac_sha256_hex`: lowercase 64-char hex digest of `HMAC-SHA256(secret, "x-athena-tenant:<tenant_id>")`.
- Supported identically on `/v2/*`, `/utcp/*`, and `/mcp` (including full MCP tool discovery).

---

## 3. Opt-In Public Discovery (`--public-discovery`)

By default, `/openapi.json`, `/llms.txt`, `/auth.md`, `/.well-known/utcp.json`, and `/.well-known/agent-skills/index.json` require authentication.

Passing `--public-discovery` (or `ATHENA_PUBLIC_DISCOVERY=1`) allows unauthenticated `GET` requests strictly to those 5 read-only discovery paths while **continuing to enforce**:

- Exact `Host` / `Origin` allowlist checks (`403` on mismatch).
- Authentication on all other routes (`POST /utcp/call`, `/v2/*`, `/mcp`, `/mcp/diagnostics`, `/healthz`).

Reverse-proxy scheme discovery:

- `--public-scheme <http|https>`: explicitly sets the scheme reported in `/openapi.json` and `/.well-known/utcp.json`.
- `--trust-forwarded-proto`: allows `X-Forwarded-Proto: https|http` only when explicitly opted in behind a trusted TLS terminator.

---

## 4. MCP Protocol & Tool Profile (`--mcp-tools`)

- Endpoint: `POST /mcp` (`MCP-Protocol-Version: 2026-07-28` or `2025-11-25`).
- Under `2025-11-25`, post-initialize calls (`tools/list`, `tools/call`) MUST include `Mcp-Session-Id`.
- `--mcp-tools=core` (default): exposes exactly 4 compact tools (`athena_extract`, `athena_fetch`, `athena_health`, `athena_scrape`, `<= 650` `o200k_base` tokens).
- `--mcp-tools=full`: additionally exposes `athena_map`, `athena_crawl`, and `athena_search`.

---

## 5. Async Crawl Webhook Signature Verification

Async `/v2/crawl` webhooks are delivered over strict SSRF-pinned HTTPS/HTTP with zero redirects and signed when `webhook.secret` (`>= 16` bytes) is provided:

```text
X-Athena-Event: crawl.completed
X-Athena-Signature: t=<unix_s>,v1=<hmac_sha256_hex>
```

Verification algorithm (implemented in `sdk/python` and `sdk/typescript`):

1. Parse `t=<unix_s>` and `v1=<64-hex-chars>` from `X-Athena-Signature`.
2. Enforce replay window: `abs(now_unix_s - t) <= max_skew_secs` (recommended `300s`).
3. Compute `expected = hex(HMAC-SHA256(secret, f"{t}.".encode() + raw_body_bytes))`.
4. Compare `expected` and `v1.lower()` using constant-time equality (`hmac.compare_digest` / `crypto.timingSafeEqual`).
