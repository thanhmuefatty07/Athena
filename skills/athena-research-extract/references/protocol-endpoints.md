# Athena Gateway, MCP & UTCP Endpoint Reference

## HTTP Loopback & REST `/v2` Routes

- `GET /v2/health` — Daemon/gateway health and queue/worker status
- `POST /v2/scrape` — Single-URL fetch + projection (`formats`: `markdown`, `toon`, `aae-jsonl`, `links`; `sandbox: true`)
- `POST /v2/extract` — Multi-URL (`<= 16`) or raw HTML extraction + WASI-P2 `sandboxToon` / `sandboxMetrics`
- `POST /v2/crawl` — Bounded domain crawl (`limit <= 50`, `maxDepth <= 4`)
- `POST /v2/map` — Link discovery map
- `POST /v2/search` — Ranked search projection
- `GET /.well-known/utcp.json` / `POST /utcp/call` — UTCP v1.0 manual & invocation

## Dual MCP Negotiation

- **Primary (`2026-07-28`):** Stateless core, `_meta["io.modelcontextprotocol/protocolVersion"]`, `Mcp-Method` HTTP routing header, `server/discover`, deterministic `tools/list(cursor)` (`athena_fetch`, `athena_extract`).
- **Fallback (`2025-11-25`):** Stateful `initialize` -> `notifications/initialized` -> `Mcp-Session-Id` (128-bit CSPRNG).
