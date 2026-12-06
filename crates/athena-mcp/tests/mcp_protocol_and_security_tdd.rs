#![forbid(unsafe_code)]

use athena_core::{
    BoxFuture, CoreResult, EgressRequest, EgressResponse, EgressTransport, OuterLayerProvenance,
    ParseBudget,
};
use athena_legal::{LegalPolicyConfig, UrlValidationPolicy, ZeroBypassAcquirer};
use athena_mcp::{
    AuthConfig, CancellationToken, DefaultMcpToolExecutor, HardenedMcpConfig, HostAllowlistPolicy,
    MCP_PROTOCOL_VERSION, McpServerConfig, McpServerHandle, TimeoutPolicy, constant_time_eq_sha256,
    current_unix_secs, issue_hmac_bearer_token,
};
use serde_json::{Value, json};
use std::net::SocketAddr;
use std::sync::Arc;
use std::time::{Duration, Instant};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};

const TEST_SECRET: &[u8] = b"athena-vnext-mcp-hmac-secret-32bytes!!";

async fn start_server_custom(mut cfg_fn: impl FnMut(&mut HardenedMcpConfig)) -> McpServerHandle {
    let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
    let addr = listener.local_addr().expect("addr");
    let host_policy = HostAllowlistPolicy::new([addr.to_string()]).expect("host policy");
    let auth = AuthConfig::new(TEST_SECRET, 300).expect("auth");
    let mut cfg = HardenedMcpConfig::new(
        McpServerConfig {
            bind_addr: addr.to_string(),
            max_concurrent_requests: 16,
        },
        host_policy,
        auth,
        TimeoutPolicy::default(),
    )
    .expect("cfg");
    cfg.allow_test_fixtures = true;
    cfg_fn(&mut cfg);
    McpServerHandle::start_with_listener(listener, cfg).expect("start server")
}

async fn send_http(addr: SocketAddr, raw_req: &str) -> (u16, String, String) {
    let mut stream = TcpStream::connect(addr).await.expect("connect");
    stream.write_all(raw_req.as_bytes()).await.expect("write");
    let mut resp = Vec::new();
    let _ = tokio::time::timeout(Duration::from_secs(3), stream.read_to_end(&mut resp)).await;
    let text = String::from_utf8_lossy(&resp).into_owned();
    let (head, body) = text.split_once("\r\n\r\n").unwrap_or((text.as_str(), ""));
    let status = head
        .lines()
        .next()
        .and_then(|l| l.split_whitespace().nth(1))
        .and_then(|s| s.parse::<u16>().ok())
        .unwrap_or(0);
    (status, head.to_owned(), body.to_owned())
}

async fn post_rpc(
    addr: SocketAddr,
    tenant: &str,
    extra_headers: &[(&str, &str)],
    body: &Value,
) -> (u16, String, Value) {
    let host = addr.to_string();
    let token = issue_hmac_bearer_token(TEST_SECRET, tenant, current_unix_secs());
    let payload = serde_json::to_string(body).expect("json");
    let mut req = format!(
        "POST /mcp HTTP/1.1\r\nHost: {host}\r\nAuthorization: Bearer {token}\r\nContent-Type: application/json\r\nAccept: application/json\r\nContent-Length: {}\r\nConnection: close\r\n",
        payload.len()
    );
    for (k, v) in extra_headers {
        req.push_str(&format!("{k}: {v}\r\n"));
    }
    req.push_str("\r\n");
    req.push_str(&payload);
    let (status, head, resp_body) = send_http(addr, &req).await;
    let parsed: Value = serde_json::from_str(&resp_body).unwrap_or(json!({ "raw": resp_body }));
    (status, head, parsed)
}

fn header_val<'a>(head: &'a str, name: &str) -> Option<&'a str> {
    let target = name.to_ascii_lowercase();
    head.lines().skip(1).find_map(|line| {
        let (k, v) = line.split_once(':')?;
        if k.trim().to_ascii_lowercase() == target {
            Some(v.trim())
        } else {
            None
        }
    })
}

#[tokio::test]
async fn ath_04_23_dual_version_negotiation_discover_routing_schema_and_error_id() {
    let srv = start_server_custom(|_| {}).await;
    let addr = srv.addr;

    // 1. Default 2026-07-28 stateless core: server/discover + _meta + Mcp-Method routing header
    let (st, head, body) = post_rpc(
        addr,
        "tenant-a",
        &[("Mcp-Method", "server/discover")],
        &json!({
            "jsonrpc": "2.0",
            "id": "disc-1",
            "method": "server/discover",
            "_meta": { "io.modelcontextprotocol/protocolVersion": "2026-07-28" }
        }),
    )
    .await;
    assert_eq!(st, 200, "body: {body}");
    assert_eq!(
        header_val(&head, "mcp-protocol-version"),
        Some(MCP_PROTOCOL_VERSION)
    );
    assert_eq!(body["id"], json!("disc-1"));
    assert_eq!(body["result"]["protocolVersion"], json!("2026-07-28"));
    assert_eq!(body["result"]["stateless"], json!(true));
    assert_eq!(
        body["result"]["_meta"]["io.modelcontextprotocol/protocolVersion"],
        json!("2026-07-28")
    );

    // 2. Mismatched Mcp-Method header vs body method MUST return 400 preserving JSON-RPC id
    let (st_mm, _, body_mm) = post_rpc(
        addr,
        "tenant-a",
        &[("Mcp-Method", "tools/list")],
        &json!({
            "jsonrpc": "2.0",
            "id": 42,
            "method": "server/discover"
        }),
    )
    .await;
    assert_eq!(st_mm, 400);
    assert_eq!(body_mm["id"], json!(42));
    assert_eq!(body_mm["error"]["code"], json!(-32600));

    // 3. Deterministic cached tools/list(cursor) returning ttlMs & cacheScope, full inputSchema, NO query param
    let (st_tl, _, body_tl) = post_rpc(
        addr,
        "tenant-a",
        &[],
        &json!({
            "jsonrpc": "2.0",
            "id": "tl-1",
            "method": "tools/list",
            "params": { "cursor": "0" }
        }),
    )
    .await;
    assert_eq!(st_tl, 200, "body: {body_tl}");
    assert!(body_tl["result"]["ttlMs"].as_u64().is_some_and(|v| v > 0));
    assert!(body_tl["result"]["cacheScope"].as_str().is_some());
    let tools = body_tl["result"]["tools"].as_array().expect("tools array");
    assert!(tools.len() >= 2);
    for tool in tools {
        let props = tool["inputSchema"]["properties"]
            .as_object()
            .expect("inputSchema.properties must be non-empty object");
        assert!(
            !props.is_empty(),
            "tool {} missing properties",
            tool["name"]
        );
        let req = tool["inputSchema"]["required"]
            .as_array()
            .expect("inputSchema.required must be present");
        assert!(!req.is_empty(), "tool {} missing required", tool["name"]);
    }

    // Inventing `query` param in tools/list MUST be rejected (-32602), preserving `id`
    let (st_q, _, body_q) = post_rpc(
        addr,
        "tenant-a",
        &[],
        &json!({
            "jsonrpc": "2.0",
            "id": "tl-bad-q",
            "method": "tools/list",
            "params": { "query": "should-not-exist" }
        }),
    )
    .await;
    assert_eq!(st_q, 400);
    assert_eq!(body_q["id"], json!("tl-bad-q"));
    assert_eq!(body_q["error"]["code"], json!(-32602));

    // 4. Preserve JSON-RPC `id` on ALL error responses (method not found)
    let (st_nf, _, body_nf) = post_rpc(
        addr,
        "tenant-a",
        &[],
        &json!({
            "jsonrpc": "2.0",
            "id": "err-id-99",
            "method": "unknown/method"
        }),
    )
    .await;
    assert_eq!(st_nf, 400);
    assert_eq!(body_nf["id"], json!("err-id-99"));
    assert_eq!(body_nf["error"]["code"], json!(-32601));

    // 5. 2025-11-25 compat fallback: stateful initialize -> 128-bit CSPRNG Mcp-Session-Id -> notifications/initialized -> ping
    let (st_init, head_init, body_init) = post_rpc(
        addr,
        "tenant-a",
        &[("Mcp-Protocol-Version", "2025-11-25")],
        &json!({
            "jsonrpc": "2.0",
            "id": "init-1",
            "method": "initialize",
            "params": { "protocolVersion": "2025-11-25" }
        }),
    )
    .await;
    assert_eq!(st_init, 200);
    assert_eq!(
        header_val(&head_init, "mcp-protocol-version"),
        Some("2025-11-25")
    );
    assert_eq!(body_init["result"]["protocolVersion"], json!("2025-11-25"));
    let sid = header_val(&head_init, "mcp-session-id")
        .expect("Mcp-Session-Id header")
        .to_owned();
    assert!(
        !sid.starts_with("sess-"),
        "CSPRNG session id must never be sess-N: {sid}"
    );
    assert_eq!(sid.len(), 32, "128-bit hex session id expected: {sid}");
    assert!(sid.bytes().all(|b| b.is_ascii_hexdigit()));

    let (st_notif, _, _) = post_rpc(
        addr,
        "tenant-a",
        &[
            ("Mcp-Protocol-Version", "2025-11-25"),
            ("Mcp-Session-Id", &sid),
        ],
        &json!({
            "jsonrpc": "2.0",
            "method": "notifications/initialized"
        }),
    )
    .await;
    assert_eq!(st_notif, 202);

    let (st_ping, _, body_ping) = post_rpc(
        addr,
        "tenant-a",
        &[
            ("Mcp-Protocol-Version", "2025-11-25"),
            ("Mcp-Session-Id", &sid),
        ],
        &json!({
            "jsonrpc": "2.0",
            "id": "ping-1",
            "method": "ping"
        }),
    )
    .await;
    assert_eq!(st_ping, 200);
    assert_eq!(body_ping["id"], json!("ping-1"));
    assert_eq!(body_ping["result"], json!({}));

    // Foreign tenant trying to use tenant-a's 2025-11-25 session ID MUST fail closed
    let (st_foreign, _, _) = post_rpc(
        addr,
        "tenant-b",
        &[
            ("Mcp-Protocol-Version", "2025-11-25"),
            ("Mcp-Session-Id", &sid),
        ],
        &json!({
            "jsonrpc": "2.0",
            "id": "ping-foreign",
            "method": "ping"
        }),
    )
    .await;
    assert_eq!(st_foreign, 404);

    srv.shutdown().await;
}

#[tokio::test]
async fn ath_03_canonical_cache_key_hits_on_repeated_calls_without_caller_cache_key() {
    let srv = start_server_custom(|_| {}).await;
    let addr = srv.addr;

    // Call 1: no cache_key param, key order A
    let (s1, _, b1) = post_rpc(
        addr,
        "tenant-a",
        &[],
        &json!({
            "jsonrpc": "2.0",
            "id": "c1",
            "method": "tools/call",
            "params": {
                "name": "athena_extract",
                "arguments": {
                    "html": "<html><body><h1>Cache Test</h1><p>Canonical content</p></body></html>",
                    "base_url": "https://example.org/cache"
                }
            }
        }),
    )
    .await;
    assert_eq!(s1, 200);
    assert_eq!(b1["result"]["isError"], json!(false));
    assert_eq!(
        srv.state
            .cache_hits
            .load(std::sync::atomic::Ordering::Acquire),
        0
    );

    // Call 2: identical args with reordered keys -> MUST hit cache!
    let (s2, _, b2) = post_rpc(
        addr,
        "tenant-a",
        &[],
        &json!({
            "jsonrpc": "2.0",
            "id": "c2",
            "method": "tools/call",
            "params": {
                "name": "athena_extract",
                "arguments": {
                    "base_url": "https://example.org/cache",
                    "html": "<html><body><h1>Cache Test</h1><p>Canonical content</p></body></html>"
                }
            }
        }),
    )
    .await;
    assert_eq!(s2, 200);
    assert_eq!(b2["result"], b1["result"]);
    assert_eq!(
        srv.state
            .cache_hits
            .load(std::sync::atomic::Ordering::Acquire),
        1,
        "repeated identical tool call must hit canonical blake3 cache"
    );

    srv.shutdown().await;
}

#[tokio::test]
async fn ath_21_constant_202_cancel_oracle_elimination_and_missing_req_id_rejection() {
    let srv = start_server_custom(|_| {}).await;
    let addr = srv.addr;

    // 1. tools/call missing `id` MUST be rejected with 400 and id: null
    let (st_no_id, _, body_no_id) = post_rpc(
        addr,
        "tenant-a",
        &[],
        &json!({
            "jsonrpc": "2.0",
            "method": "tools/call",
            "params": { "name": "athena_fixture", "arguments": { "fixture_case": "fast" } }
        }),
    )
    .await;
    assert_eq!(st_no_id, 400);
    assert_eq!(body_no_id["id"], Value::Null);
    assert_eq!(body_no_id["error"]["code"], json!(-32600));

    // 2. Spawn slow RPC for tenant-victim
    let victim_handle = tokio::spawn(async move {
        post_rpc(
            addr,
            "tenant-victim",
            &[],
            &json!({
                "jsonrpc": "2.0",
                "id": "victim-req-1",
                "method": "tools/call",
                "params": { "name": "athena_fixture", "arguments": { "fixture_case": "slow_cancel" } }
            }),
        )
        .await
    });
    tokio::time::sleep(Duration::from_millis(25)).await;

    // Foreign cancel AND unknown cancel MUST return identical 202 status + identical body!
    let (st_foreign, _, body_foreign) = post_rpc(
        addr,
        "tenant-attacker",
        &[],
        &json!({
            "jsonrpc": "2.0",
            "method": "notifications/cancelled",
            "params": { "requestId": "victim-req-1" }
        }),
    )
    .await;
    let (st_unknown, _, body_unknown) = post_rpc(
        addr,
        "tenant-attacker",
        &[],
        &json!({
            "jsonrpc": "2.0",
            "method": "notifications/cancelled",
            "params": { "requestId": "definitely-nonexistent-999" }
        }),
    )
    .await;
    assert_eq!(st_foreign, 202);
    assert_eq!(st_unknown, 202);
    assert_eq!(
        body_foreign, body_unknown,
        "403/202 or body oracle must be eliminated"
    );

    // Victim RPC must STILL be running -> now owner cancels it cleanly
    let (st_owner, _, body_owner) = post_rpc(
        addr,
        "tenant-victim",
        &[],
        &json!({
            "jsonrpc": "2.0",
            "method": "notifications/cancelled",
            "params": { "requestId": "victim-req-1" }
        }),
    )
    .await;
    assert_eq!(st_owner, 202);
    assert_eq!(
        body_owner, body_unknown,
        "own vs unknown cancel response must also be constant"
    );

    let (st_vic, _, body_vic) = victim_handle.await.expect("join");
    assert_eq!(st_vic, 200);
    assert_eq!(body_vic["error"]["message"], json!("REQUEST_CANCELLED"));

    srv.shutdown().await;
}

struct HtmlMockTransport;

impl EgressTransport for HtmlMockTransport {
    fn name(&self) -> &'static str {
        "html-mock"
    }

    fn fetch<'a>(&'a self, request: EgressRequest) -> BoxFuture<'a, CoreResult<EgressResponse>> {
        Box::pin(async move {
            let path = request.url.path();
            if path == "/robots.txt" {
                return Ok(EgressResponse {
                    final_url: request.url,
                    status: 404,
                    headers: vec![],
                    content_type: None,
                    etag: None,
                    body: Vec::new().into(),
                    protocol: "http/2".to_owned(),
                    tls_backend: Some("aws-lc-rs".to_owned()),
                    revalidated_304: false,
                    provenance: OuterLayerProvenance::default(),
                });
            }
            let html = b"<html><head><title>Safe Page</title></head><body><script>alert('xss')</script><span style=\"display:none\">IPI_SECRET_999</span><h1>Clean Title</h1><p>Visible content only.</p></body></html>";
            Ok(EgressResponse {
                final_url: request.url,
                status: 200,
                headers: vec![(
                    "content-type".to_owned(),
                    "text/html; charset=utf-8".to_owned(),
                )],
                content_type: Some("text/html; charset=utf-8".to_owned()),
                etag: None,
                body: html.to_vec().into(),
                protocol: "http/2".to_owned(),
                tls_backend: Some("aws-lc-rs".to_owned()),
                revalidated_304: false,
                provenance: OuterLayerProvenance::default(),
            })
        })
    }
}

#[tokio::test]
async fn ath_22_athena_fetch_defaults_to_sanitized_markdown_toon_and_gates_raw_html() {
    let acq = Arc::new(
        ZeroBypassAcquirer::new_with_seed_for_testing(
            Arc::new(HtmlMockTransport),
            LegalPolicyConfig::default(),
            [7u8; 32],
            None,
        )
        .with_url_policy(UrlValidationPolicy {
            require_https: true,
            allowed_test_suffixes: vec![".c9.test".to_owned()],
            allow_loopback_ips: false,
        }),
    );

    let srv = start_server_custom(|cfg| {
        cfg.executor = Some(Arc::new(DefaultMcpToolExecutor::new(
            Some(Arc::clone(&acq)),
            ParseBudget::default(),
            false,
        )));
    })
    .await;
    let addr = srv.addr;

    // 1. Default athena_fetch MUST return sanitized Markdown (NO <script>, NO IPI_SECRET_999)
    let (s_md, _, b_md) = post_rpc(
        addr,
        "tenant-a",
        &[],
        &json!({
            "jsonrpc": "2.0",
            "id": "f1",
            "method": "tools/call",
            "params": {
                "name": "athena_fetch",
                "arguments": { "url": "https://safe.c9.test/page" }
            }
        }),
    )
    .await;
    assert_eq!(s_md, 200);
    assert_eq!(b_md["result"]["isError"], json!(false));
    let md_text = b_md["result"]["content"][0]["text"].as_str().expect("text");
    assert!(!md_text.contains("<script>"), "raw HTML leaked: {md_text}");
    assert!(
        !md_text.contains("IPI_SECRET_999"),
        "hidden IPI leaked: {md_text}"
    );
    assert!(
        md_text.contains("Visible content only."),
        "missing body: {md_text}"
    );

    // 2. TOON output supported
    let (s_toon, _, b_toon) = post_rpc(
        addr,
        "tenant-a",
        &[],
        &json!({
            "jsonrpc": "2.0",
            "id": "f2",
            "method": "tools/call",
            "params": {
                "name": "athena_fetch",
                "arguments": { "url": "https://safe.c9.test/page", "format": "toon" }
            }
        }),
    )
    .await;
    assert_eq!(s_toon, 200);
    assert_eq!(b_toon["result"]["isError"], json!(false));
    let toon_text = b_toon["result"]["content"][0]["text"]
        .as_str()
        .expect("toon");
    assert!(!toon_text.contains("<script>"));
    assert!(!toon_text.contains("IPI_SECRET_999"));
    assert!(toon_text.contains("Visible content only."));

    // 3. raw_html: true MUST be denied when privilege flag is off
    let (s_raw, _, b_raw) = post_rpc(
        addr,
        "tenant-a",
        &[],
        &json!({
            "jsonrpc": "2.0",
            "id": "f3",
            "method": "tools/call",
            "params": {
                "name": "athena_fetch",
                "arguments": { "url": "https://safe.c9.test/page", "raw_html": true }
            }
        }),
    )
    .await;
    assert_eq!(s_raw, 200);
    assert_eq!(b_raw["result"]["isError"], json!(true));
    assert_eq!(
        b_raw["result"]["content"][0]["text"],
        json!("RAW_HTML_NOT_PERMITTED")
    );

    srv.shutdown().await;
}

#[tokio::test]
async fn ath_27_origin_scheme_and_host_lowercased() {
    let srv = start_server_custom(|cfg| {
        cfg.host_policy =
            HostAllowlistPolicy::new([cfg.base.bind_addr.clone(), "example.com:443".to_owned()])
                .expect("policy");
    })
    .await;
    let addr = srv.addr;
    let (st, _, _) = post_rpc(
        addr,
        "tenant-a",
        &[("Origin", "HTTPS://EXAMPLE.COM")],
        &json!({
            "jsonrpc": "2.0",
            "id": "orig-1",
            "method": "ping"
        }),
    )
    .await;
    assert_eq!(
        st, 200,
        "uppercase Origin scheme+host must lowercase and match allowlist"
    );
    srv.shutdown().await;
}

#[tokio::test]
async fn ath_06_09_15_connection_cap_healthz_worker_pool_and_drop_guard() {
    // ATH-15: CancellationToken::drop_guard cancels on drop unless dismissed
    let tok = CancellationToken::new();
    let guard = tok.drop_guard();
    assert!(!tok.is_cancelled());
    drop(guard);
    assert!(tok.is_cancelled());

    let tok2 = CancellationToken::new();
    let guard2 = tok2.drop_guard();
    let _ = core::mem::DropGuard::dismiss(guard2);
    assert!(!tok2.is_cancelled());

    // ATH-09: /healthz includes real worker_pool heartbeat, queue_depth, and draining state
    let srv = start_server_custom(|cfg| {
        cfg.base.max_concurrent_requests = 2;
    })
    .await;
    let addr = srv.addr;
    let host = addr.to_string();
    let token = issue_hmac_bearer_token(TEST_SECRET, "tenant-a", current_unix_secs());

    let req = format!(
        "GET /healthz HTTP/1.1\r\nHost: {host}\r\nAuthorization: Bearer {token}\r\nConnection: close\r\n\r\n"
    );
    let (st, _, body) = send_http(addr, &req).await;
    assert_eq!(st, 200);
    let v: Value = serde_json::from_str(&body).expect("healthz json");
    assert_eq!(v["status"], json!("ok"));
    assert!(v["worker_pool"]["worker_slots"].as_u64().is_some());
    assert!(v["worker_pool"]["queue_depth"].as_u64().is_some());
    assert!(
        v["worker_pool"]["last_heartbeat_unix_ms"]
            .as_u64()
            .is_some_and(|x| x > 0)
    );
    assert!(v["max_connections"].as_u64().is_some());

    // /mcp/diagnostics truthfully reports reranker_onnx matching compile feature
    let diag_req = format!(
        "GET /mcp/diagnostics HTTP/1.1\r\nHost: {host}\r\nAuthorization: Bearer {token}\r\nConnection: close\r\n\r\n"
    );
    let (st_diag, _, body_diag) = send_http(addr, &diag_req).await;
    assert_eq!(st_diag, 200);
    let dv: Value = serde_json::from_str(&body_diag).expect("diag json");
    assert_eq!(
        dv["reranker_onnx"].as_bool(),
        Some(athena_rank::onnx_reranker_compiled())
    );

    // Draining flips /healthz to 503
    srv.state.begin_drain();
    let (st_drain, _, body_drain) = send_http(addr, &req).await;
    assert_eq!(st_drain, 503);
    let vd: Value = serde_json::from_str(&body_drain).expect("drain json");
    assert_eq!(vd["status"], json!("draining"));

    // ATH-06: Global max_connections Semaphore bounds concurrent open TCP sockets
    let srv_cap = start_server_custom(|cfg| {
        cfg.base.max_concurrent_requests = 2;
        cfg.timeouts.header_read_timeout = Duration::from_millis(250);
        cfg.timeouts.keep_alive_timeout = Duration::from_millis(250);
    })
    .await;
    // Open 2 held idle connections (not completing headers)
    let _c1 = TcpStream::connect(srv_cap.addr).await.expect("c1");
    let _c2 = TcpStream::connect(srv_cap.addr).await.expect("c2");
    tokio::time::sleep(Duration::from_millis(30)).await;
    assert!(
        srv_cap.state.active_connections() <= 2,
        "active connections must be bounded by max_connections"
    );
    // Attempt 3rd connection and send request immediately; it should wait until c1/c2 time out at ~250ms
    let t0 = Instant::now();
    let (s3, _, _) = post_rpc(
        srv_cap.addr,
        "tenant-a",
        &[],
        &json!({ "jsonrpc": "2.0", "id": "cap-3", "method": "ping" }),
    )
    .await;
    assert_eq!(s3, 200);
    assert!(
        t0.elapsed() >= Duration::from_millis(150),
        "3rd connection must wait for Semaphore slot until one of 2 held slots closes, elapsed: {:?}",
        t0.elapsed()
    );

    srv.shutdown().await;
    srv_cap.shutdown().await;
}
#[tokio::test]
async fn ath_12_session_store_bounded_lru_and_ttl_eviction() {
    let srv = start_server_custom(|cfg| {
        cfg.max_sessions = 2;
        cfg.session_ttl = Duration::from_millis(80);
    })
    .await;
    let addr = srv.addr;

    let mut sids = Vec::new();
    for i in 0..3 {
        let (st, head, _) = post_rpc(
            addr,
            "tenant-a",
            &[("Mcp-Protocol-Version", "2025-11-25")],
            &json!({
                "jsonrpc": "2.0",
                "id": format!("init-{i}"),
                "method": "initialize",
                "params": { "protocolVersion": "2025-11-25" }
            }),
        )
        .await;
        assert_eq!(st, 200);
        sids.push(header_val(&head, "mcp-session-id").unwrap().to_owned());
    }

    // Oldest session (sids[0]) must have been evicted by max_sessions=2 LRU bound
    let (st_evicted, _, _) = post_rpc(
        addr,
        "tenant-a",
        &[
            ("Mcp-Protocol-Version", "2025-11-25"),
            ("Mcp-Session-Id", &sids[0]),
        ],
        &json!({ "jsonrpc": "2.0", "id": "p0", "method": "ping" }),
    )
    .await;
    assert_eq!(st_evicted, 404);

    // Wait past session_ttl=80ms -> sids[2] expires cleanly
    tokio::time::sleep(Duration::from_millis(100)).await;
    let (st_exp, _, _) = post_rpc(
        addr,
        "tenant-a",
        &[
            ("Mcp-Protocol-Version", "2025-11-25"),
            ("Mcp-Session-Id", &sids[2]),
        ],
        &json!({ "jsonrpc": "2.0", "id": "p2", "method": "ping" }),
    )
    .await;
    assert_eq!(st_exp, 404);

    srv.shutdown().await;
}

#[tokio::test]
async fn ath_10_11_22_output_cap_sha256_ct_eq_and_privileged_raw_html_cap() {
    // ATH-11: constant_time_eq_sha256
    assert!(constant_time_eq_sha256(
        b"secret-digest-1",
        b"secret-digest-1"
    ));
    assert!(!constant_time_eq_sha256(
        b"secret-digest-1",
        b"secret-digest-2"
    ));
    assert!(!constant_time_eq_sha256(b"short", b"much-longer-secret"));

    // ATH-10: athena_extract enforces strict max_output_bytes cap
    let srv_out = start_server_custom(|cfg| {
        cfg.max_output_bytes = 24;
    })
    .await;
    let (st_out, _, b_out) = post_rpc(
        srv_out.addr,
        "tenant-a",
        &[],
        &json!({
            "jsonrpc": "2.0",
            "id": "cap-out",
            "method": "tools/call",
            "params": {
                "name": "athena_extract",
                "arguments": {
                    "html": "<html><body><p>This extracted paragraph easily exceeds twenty-four bytes.</p></body></html>",
                    "base_url": "https://example.org/cap"
                }
            }
        }),
    )
    .await;
    assert_eq!(st_out, 200);
    assert_eq!(b_out["result"]["isError"], json!(true));
    assert_eq!(
        b_out["result"]["content"][0]["text"],
        json!("OUTPUT_BUDGET_EXCEEDED")
    );
    srv_out.shutdown().await;

    // ATH-22: allow_raw_html=true allows raw HTML within max_raw_html_bytes and rejects over cap
    let acq = Arc::new(
        ZeroBypassAcquirer::new_with_seed_for_testing(
            Arc::new(HtmlMockTransport),
            LegalPolicyConfig::default(),
            [8u8; 32],
            None,
        )
        .with_url_policy(UrlValidationPolicy {
            require_https: true,
            allowed_test_suffixes: vec![".c9.test".to_owned()],
            allow_loopback_ips: false,
        }),
    );

    let srv_raw = start_server_custom(|cfg| {
        cfg.executor = Some(Arc::new(
            DefaultMcpToolExecutor::new(Some(Arc::clone(&acq)), ParseBudget::default(), false)
                .with_raw_html_privilege(true, 32),
        ));
    })
    .await;
    let (st_cap, _, b_cap) = post_rpc(
        srv_raw.addr,
        "tenant-a",
        &[],
        &json!({
            "jsonrpc": "2.0",
            "id": "raw-cap",
            "method": "tools/call",
            "params": {
                "name": "athena_fetch",
                "arguments": { "url": "https://safe.c9.test/page", "raw_html": true }
            }
        }),
    )
    .await;
    assert_eq!(st_cap, 200);
    assert_eq!(b_cap["result"]["isError"], json!(true));
    assert_eq!(
        b_cap["result"]["content"][0]["text"],
        json!("RAW_HTML_BUDGET_EXCEEDED")
    );
    srv_raw.shutdown().await;
}
