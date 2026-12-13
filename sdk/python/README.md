# `athena-py` (`athena_sdk`)

Official thin zero-dependency Python 3.10+ client SDK for the Athena Omega HTTP gateway (`athenad`).

- **Zero external runtime dependencies** (Python standard library only).
- Supports timestamped HMAC-SHA256 Bearer tokens, static Bearer tokens, and `X-Athena-Tenant` / `X-Athena-Signature` headers.
- Covers `health`, `scrape`, `extract` (HTML, URLs, binary bytes/base64, JSON Schema), `map`, `crawl`, `crawl_async`, `get_crawl_job`, `cancel_crawl_job`, `search`, `openapi`, `llms_txt`, `auth_md`, `utcp_manual`, and constant-time `verify_webhook_signature`.
