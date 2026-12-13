# `athena-js`

Official thin zero-dependency TypeScript & Node 20+ client SDK for the Athena Omega HTTP gateway (`athenad`).

- **Zero external runtime dependencies** (uses native `fetch` and `node:crypto`).
- Supports timestamped HMAC-SHA256 Bearer tokens, static Bearer tokens, and `X-Athena-Tenant` / `X-Athena-Signature` headers.
- Covers all `/v2/*` endpoints, discovery endpoints (`/openapi.json`, `/llms.txt`, `/auth.md`, `/.well-known/utcp.json`), live AG-UI SSE `AsyncGenerator` (`streamAgUi`), and constant-time `verifyWebhookSignature`.
