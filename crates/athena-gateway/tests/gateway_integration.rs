#![forbid(unsafe_code)]

use athena_core::{
    BoxFuture, CoreResult, OuterLayerProvenance, SearchHit, SearchProvider, SearchRequest,
    SearchResponse,
};
use athena_gateway::{
    FixturePageFetcher, GatewayEngine, GatewayHttpConfig, GatewayHttpHandle, UdsClient, UdsConfig,
    UdsServerHandle, generate_a2ui_surface, validate_a2ui_messages, verify_socket_security,
};
use athena_mcp::{
    AuthConfig, HostAllowlistPolicy, MCP_PROTOCOL_VERSION, MCP_PROTOCOL_VERSION_COMPAT,
    TimeoutPolicy, current_unix_secs, issue_hmac_bearer_token,
};
use serde_json::{Value, json};
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::path::PathBuf;
use std::sync::Arc;
use std::time::{Duration, Instant};
use tempfile::TempDir;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};

const TEST_SECRET: &[u8] = b"athena-gateway-test-hmac-secret-32b!!";
const STATIC_BEARER: &str = "athena-static-bearer-token-32bytes!!";

fn short_temp_dir(label: &str) -> (TempDir, PathBuf) {
    // Keep Unix sun_path < 104 bytes on macOS by anchoring in /tmp when env temp_dir is long.
    let base = if std::env::temp_dir().as_os_str().len() > 32 {
        PathBuf::from("/tmp")
    } else {
        std::env::temp_dir()
    };
    let td = tempfile::Builder::new()
        .prefix(&format!("agw-{label}-"))
        .tempdir_in(base)
        .expect("create short tempdir");
    let sock = td.path().join("athenad.sock");
    (td, sock)
}

fn make_fixture_engine() -> (Arc<FixturePageFetcher>, Arc<GatewayEngine>) {
    let fetcher = Arc::new(FixturePageFetcher::new());
    fetcher.insert_html(
        "https://docs.example.org/guide",
        r#"<html><head><title>Athena Guide</title></head><body><main><h1>Overview</h1><p>Athena gateway provides fast local UDS and multi-protocol HTTP access.</p><a href="https://docs.example.org/api">API Docs</a></main></body></html>"#,
    );
    fetcher.insert_html(
        "https://docs.example.org/api",
        r#"<html><head><title>Athena API</title></head><body><main><h2>Endpoints</h2><p>Supports markdown, toon, and aae-jsonl formats.</p></main></body></html>"#,
    );
    fetcher.disallow_prefix("https://docs.example.org/private");
    fetcher.set_dns(
        "rebind.example.org",
        vec![SocketAddr::new(
            IpAddr::V4(Ipv4Addr::new(169, 254, 169, 254)),
            80,
        )],
    );
    let engine = Arc::new(GatewayEngine::new(Arc::clone(&fetcher) as _));
    (fetcher, engine)
}

async fn start_test_http_gateway(engine: Arc<GatewayEngine>) -> GatewayHttpHandle {
    let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
    let addr = listener.local_addr().expect("addr");
    let host_policy = HostAllowlistPolicy::new([addr.to_string()]).expect("host policy");
    let auth = AuthConfig::new(TEST_SECRET, 300).expect("auth");
    let mut cfg = GatewayHttpConfig::new(
        addr.to_string(),
        host_policy,
        auth,
        TimeoutPolicy::default(),
    )
    .expect("cfg");
    cfg.static_bearer_token = Some(STATIC_BEARER.to_owned());
    cfg.allow_test_fixtures = true;
    GatewayHttpHandle::start_with_listener(listener, cfg, engine).expect("start http gateway")
}

async fn send_raw_http(addr: SocketAddr, raw_req: &str) -> (u16, String, String) {
    let mut stream = TcpStream::connect(addr).await.expect("connect");
    stream.write_all(raw_req.as_bytes()).await.expect("write");
    let mut resp = Vec::new();
    let _ = tokio::time::timeout(Duration::from_secs(5), stream.read_to_end(&mut resp)).await;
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

async fn http_json(
    addr: SocketAddr,
    method: &str,
    path: &str,
    bearer: &str,
    extra_headers: &[(&str, &str)],
    body: Option<&Value>,
) -> (u16, String, Value) {
    let host = addr.to_string();
    let payload = body
        .map(|b| serde_json::to_string(b).expect("json"))
        .unwrap_or_default();
    let mut req = format!(
        "{method} {path} HTTP/1.1\r\nHost: {host}\r\nAuthorization: Bearer {bearer}\r\nAccept: application/json\r\nConnection: close\r\n"
    );
    if !payload.is_empty() {
        req.push_str(&format!(
            "Content-Type: application/json\r\nContent-Length: {}\r\n",
            payload.len()
        ));
    }
    for (k, v) in extra_headers {
        req.push_str(&format!("{k}: {v}\r\n"));
    }
    req.push_str("\r\n");
    req.push_str(&payload);

    let (status, head, resp_body) = send_raw_http(addr, &req).await;
    let parsed: Value = serde_json::from_str(&resp_body).unwrap_or(json!({ "raw": resp_body }));
    (status, head, parsed)
}

#[tokio::test]
async fn uds_0600_permissions_500x_roundtrip_p50_and_graceful_shutdown() {
    let (_td, sock) = short_temp_dir("uds-bench");
    let (_fetcher, engine) = make_fixture_engine();
    let cfg = UdsConfig::new(sock.clone());
    let pid_path = cfg.pid_file.clone().expect("pid file");

    let mut srv = UdsServerHandle::start(cfg, engine)
        .await
        .expect("start uds");
    assert_eq!(srv.socket_mode, 0o600);
    let verified_mode = verify_socket_security(&sock).expect("verify 0600");
    assert_eq!(verified_mode, 0o600);
    assert!(pid_path.exists(), "PID file must exist while running");

    let mut client = UdsClient::connect(&sock).await.expect("connect uds");

    // Warm up connection & cache once before 500x roundtrip measurement.
    let warm_ping = client.ping().await.expect("warm ping");
    assert!(warm_ping.ok);
    let html = "<html><head><title>Fast</title></head><body><p>Hello UDS</p></body></html>";
    let warm_ext = client
        .call(
            "extract",
            json!({
                "html": html,
                "base_url": "https://example.org/fast",
                "format": "markdown"
            }),
        )
        .await
        .expect("warm extract");
    assert!(warm_ext.ok);

    // 500x ping roundtrip
    let mut ping_us = Vec::with_capacity(500);
    for _ in 0..500 {
        let t0 = Instant::now();
        let resp = client.ping().await.expect("ping");
        let dt = t0.elapsed().as_nanos() as f64 / 1_000.0;
        assert!(resp.ok);
        ping_us.push(dt);
    }
    ping_us.sort_by(|a, b| a.total_cmp(b));
    let ping_p50 = ping_us[ping_us.len() / 2];

    // 500x extract roundtrip
    let mut ext_us = Vec::with_capacity(500);
    for _ in 0..500 {
        let t0 = Instant::now();
        let resp = client
            .call(
                "extract",
                json!({
                    "html": html,
                    "base_url": "https://example.org/fast",
                    "format": "markdown"
                }),
            )
            .await
            .expect("extract");
        let dt = t0.elapsed().as_nanos() as f64 / 1_000.0;
        assert!(resp.ok);
        ext_us.push(dt);
    }
    ext_us.sort_by(|a, b| a.total_cmp(b));
    let ext_p50 = ext_us[ext_us.len() / 2];

    eprintln!("UDS_500X_BENCH ping_p50_us={ping_p50:.2} extract_p50_us={ext_p50:.2} mode=0600");
    #[cfg(not(debug_assertions))]
    {
        assert!(
            ping_p50 <= 50.0,
            "UDS ping p50 {ping_p50:.2} us exceeded 50 us gate"
        );
        assert!(
            ext_p50 <= 50.0,
            "UDS extract p50 {ext_p50:.2} us exceeded 50 us gate"
        );
    }
    #[cfg(debug_assertions)]
    {
        assert!(
            ping_p50 <= 500.0 && ext_p50 <= 500.0,
            "UDS debug p50 sanity gate failed: ping={ping_p50:.2} extract={ext_p50:.2}"
        );
    }

    // Verify info, health, scrape, and shutdown RPCs
    let info = client.info().await.expect("info");
    assert!(info.ok);
    let health = client.health().await.expect("health");
    assert_eq!(
        health.result.as_ref().and_then(|r| r["status"].as_str()),
        Some("ok")
    );
    let scrape = client
        .call(
            "scrape",
            json!({ "url": "https://docs.example.org/guide", "formats": ["markdown", "toon"] }),
        )
        .await
        .expect("scrape");
    assert!(scrape.ok);
    assert!(
        scrape.result.as_ref().unwrap()["toon"]
            .as_str()
            .unwrap()
            .contains("chunks[")
    );

    // SSRF via UDS scrape must be blocked
    let ssrf_uds = client
        .call(
            "scrape",
            json!({ "url": "http://169.254.169.254/latest/meta-data" }),
        )
        .await
        .expect("ssrf call");
    assert!(!ssrf_uds.ok);
    assert_eq!(
        ssrf_uds.error.as_ref().map(|e| e.code.as_str()),
        Some("SSRF_DENIED")
    );

    let shut = client.shutdown().await.expect("shutdown");
    assert!(shut.ok);
    tokio::time::timeout(Duration::from_secs(5), srv.wait())
        .await
        .expect("UDS server hung waiting for shutdown");
    assert!(!sock.exists(), "socket file must be removed after shutdown");
    assert!(
        !pid_path.exists(),
        "PID file must be removed after shutdown"
    );
}

#[tokio::test]
async fn uds_idle_timeout_cleans_up_socket_and_pid() {
    let (_td, sock) = short_temp_dir("uds-idle");
    let (_fetcher, engine) = make_fixture_engine();
    let mut cfg = UdsConfig::new(sock.clone());
    cfg.idle_timeout = Some(Duration::from_millis(120));
    let pid_path = cfg.pid_file.clone().expect("pid");

    let mut srv = UdsServerHandle::start(cfg, engine).await.expect("start");
    assert!(sock.exists());
    tokio::time::timeout(Duration::from_secs(3), srv.wait())
        .await
        .expect("idle shutdown must trigger");
    assert!(!sock.exists(), "idle shutdown must remove socket");
    assert!(!pid_path.exists(), "idle shutdown must remove PID file");
}

#[tokio::test]
async fn dual_mcp_utcp_v2_rest_and_ssrf_blocking() {
    let (_fetcher, engine) = make_fixture_engine();
    let gw = start_test_http_gateway(engine).await;
    let addr = gw.addr;
    let hmac_tok = issue_hmac_bearer_token(TEST_SECRET, "tenant-gw", current_unix_secs());

    // 1. Auth + Origin security gates
    let (st_unauth, _, _) = http_json(addr, "GET", "/v2/health", "invalid-token", &[], None).await;
    assert_eq!(st_unauth, 401);
    let (st_bad_origin, _, _) = http_json(
        addr,
        "GET",
        "/v2/health",
        &hmac_tok,
        &[("Origin", "https://evil.attacker.invalid")],
        None,
    )
    .await;
    assert_eq!(st_bad_origin, 403);

    // Static bearer token (constant-time subtle::ConstantTimeEq) works on gateway routes
    let (st_static, _, v2_health) =
        http_json(addr, "GET", "/v2/health", STATIC_BEARER, &[], None).await;
    assert_eq!(st_static, 200);
    assert_eq!(v2_health["status"], json!("ok"));

    // 2. Dual MCP (2026-07-28 + 2025-11-25) with athena_extract, athena_scrape, athena_health
    let (st_list, hdr_list, body_list) = http_json(
        addr,
        "POST",
        "/mcp",
        &hmac_tok,
        &[],
        Some(&json!({ "jsonrpc": "2.0", "id": 1, "method": "tools/list" })),
    )
    .await;
    assert_eq!(st_list, 200);
    assert!(hdr_list.contains(MCP_PROTOCOL_VERSION));
    let tool_names: Vec<&str> = body_list["result"]["tools"]
        .as_array()
        .expect("tools array")
        .iter()
        .filter_map(|t| t["name"].as_str())
        .collect();
    assert!(tool_names.contains(&"athena_extract"));
    assert!(tool_names.contains(&"athena_scrape"));
    assert!(tool_names.contains(&"athena_health"));

    let (st_call_health, _, body_call_health) = http_json(
        addr,
        "POST",
        "/mcp",
        &hmac_tok,
        &[],
        Some(&json!({
            "jsonrpc": "2.0",
            "id": 2,
            "method": "tools/call",
            "params": { "name": "athena_health", "arguments": {} }
        })),
    )
    .await;
    assert_eq!(st_call_health, 200);
    assert_eq!(body_call_health["result"]["isError"], json!(false));

    // Compat 2025-11-25 stateful initialize + session
    let (st_init, hdr_init, _) = http_json(
        addr,
        "POST",
        "/mcp",
        &hmac_tok,
        &[("Mcp-Protocol-Version", MCP_PROTOCOL_VERSION_COMPAT)],
        Some(&json!({
            "jsonrpc": "2.0",
            "id": 3,
            "method": "initialize",
            "params": { "protocolVersion": MCP_PROTOCOL_VERSION_COMPAT }
        })),
    )
    .await;
    assert_eq!(st_init, 200);
    let sid = hdr_init
        .lines()
        .find_map(|l| {
            let (k, v) = l.split_once(':')?;
            if k.trim().eq_ignore_ascii_case("mcp-session-id") {
                Some(v.trim().to_owned())
            } else {
                None
            }
        })
        .expect("mcp-session-id header");

    let (st_scrape_mcp, _, body_scrape_mcp) = http_json(
        addr,
        "POST",
        "/mcp",
        &hmac_tok,
        &[
            ("Mcp-Protocol-Version", MCP_PROTOCOL_VERSION_COMPAT),
            ("Mcp-Session-Id", &sid),
        ],
        Some(&json!({
            "jsonrpc": "2.0",
            "id": 4,
            "method": "tools/call",
            "params": {
                "name": "athena_scrape",
                "arguments": { "url": "https://docs.example.org/guide", "format": "toon" }
            }
        })),
    )
    .await;
    assert_eq!(st_scrape_mcp, 200);
    assert!(
        body_scrape_mcp["result"]["content"][0]["text"]
            .as_str()
            .unwrap()
            .contains("Athena gateway provides fast local UDS")
    );

    // 3. UTCP Discovery & Execution
    let (st_utcp_doc, _, utcp_doc) =
        http_json(addr, "GET", "/.well-known/utcp.json", &hmac_tok, &[], None).await;
    assert_eq!(st_utcp_doc, 200);
    assert_eq!(utcp_doc["utcp_version"], json!("1.0"));
    assert_eq!(utcp_doc["providers"].as_array().map(Vec::len), Some(3));

    let (st_utcp_call, _, utcp_res) = http_json(
        addr,
        "POST",
        "/utcp/call",
        &hmac_tok,
        &[],
        Some(&json!({
            "tool_name": "athena_scrape",
            "arguments": { "url": "https://docs.example.org/guide", "formats": ["markdown", "toon"] }
        })),
    )
    .await;
    assert_eq!(st_utcp_call, 200);
    assert_eq!(utcp_res["ok"], json!(true));
    assert!(utcp_res["result"]["toon"].as_str().is_some());

    // 4. Firecrawl /v2/scrape, /v2/extract, /v2/crawl, /v2/map, /v2/design/*
    let (st_scrape, _, scrape_json) = http_json(
        addr,
        "POST",
        "/v2/scrape",
        &hmac_tok,
        &[],
        Some(&json!({
            "url": "https://docs.example.org/guide",
            "formats": ["markdown", "toon", "aae-jsonl"]
        })),
    )
    .await;
    assert_eq!(st_scrape, 200);
    assert_eq!(scrape_json["success"], json!(true));
    assert!(
        scrape_json["data"]["markdown"]
            .as_str()
            .unwrap()
            .contains("Athena Guide")
    );
    assert!(
        scrape_json["data"]["toon"]
            .as_str()
            .unwrap()
            .contains("chunks[")
    );
    assert!(
        scrape_json["data"]["aaeJsonl"]
            .as_str()
            .unwrap()
            .contains("\"aae/1\"")
    );

    // Robots-disallowed URL rejected with 403
    let (st_robots, _, _) = http_json(
        addr,
        "POST",
        "/v2/scrape",
        &hmac_tok,
        &[],
        Some(&json!({ "url": "https://docs.example.org/private/secret" })),
    )
    .await;
    assert_eq!(st_robots, 403);

    // SSRF blocking (AWS IMDS 169.254.169.254, Azure WireServer 168.63.129.16, DNS rebinding)
    for bad_url in [
        "http://169.254.169.254/latest/meta-data",
        "http://168.63.129.16/machine?comp=goalstate",
        "http://[::ffff:169.254.169.254]/",
        "https://metadata.google.internal/computeMetadata/v1/",
        "https://rebind.example.org/steal",
    ] {
        let (st_ssrf, _, err_body) = http_json(
            addr,
            "POST",
            "/v2/scrape",
            &hmac_tok,
            &[],
            Some(&json!({ "url": bad_url })),
        )
        .await;
        assert_eq!(st_ssrf, 403, "SSRF must block {bad_url}: {err_body}");
        assert_eq!(err_body["error"]["code"], json!("SSRF_DENIED"));

        let (st_ext_ssrf, _, _) = http_json(
            addr,
            "POST",
            "/v2/extract",
            &hmac_tok,
            &[],
            Some(&json!({ "urls": [bad_url] })),
        )
        .await;
        assert_eq!(st_ext_ssrf, 403, "/v2/extract must block {bad_url}");
    }

    // /v2/extract, /v2/crawl, /v2/map, /v2/design/*
    let (st_ext, _, ext_json) = http_json(
        addr,
        "POST",
        "/v2/extract",
        &hmac_tok,
        &[],
        Some(&json!({
            "urls": ["https://docs.example.org/guide"],
            "formats": ["markdown", "toon"]
        })),
    )
    .await;
    assert_eq!(st_ext, 200);
    assert_eq!(
        ext_json["data"]["results"].as_array().map(Vec::len),
        Some(1)
    );

    let (st_crawl, _, crawl_json) = http_json(
        addr,
        "POST",
        "/v2/crawl",
        &hmac_tok,
        &[],
        Some(&json!({ "url": "https://docs.example.org/guide", "limit": 5, "maxDepth": 2 })),
    )
    .await;
    assert_eq!(st_crawl, 200);
    assert_eq!(crawl_json["completed"], json!(2));

    let (st_map, _, map_json) = http_json(
        addr,
        "POST",
        "/v2/map",
        &hmac_tok,
        &[],
        Some(&json!({ "url": "https://docs.example.org/guide" })),
    )
    .await;
    assert_eq!(st_map, 200);
    assert!(
        map_json["links"]
            .as_array()
            .unwrap()
            .iter()
            .any(|u| u == "https://docs.example.org/api")
    );

    let (st_design, _, design_json) =
        http_json(addr, "GET", "/v2/design/tokens", &hmac_tok, &[], None).await;
    assert_eq!(st_design, 200);
    assert_eq!(design_json["phase"], json!("phase2"));
    assert_eq!(design_json["status"], json!("ok"));

    gw.shutdown().await;
}

struct MockSearchProvider;

impl SearchProvider for MockSearchProvider {
    fn name(&self) -> &'static str {
        "mock-search"
    }

    fn search<'a>(&'a self, request: SearchRequest) -> BoxFuture<'a, CoreResult<SearchResponse>> {
        Box::pin(async move {
            Ok(SearchResponse {
                query: request.query,
                hits: vec![SearchHit {
                    rank: 1,
                    url: url::Url::parse("https://docs.example.org/guide").expect("url"),
                    title: "Athena Guide".to_owned(),
                    snippet: Some("Fast local UDS".to_owned()),
                    published_at_unix_ms: None,
                    score: Some(0.99),
                }],
                total_estimated: Some(1),
                provenance: OuterLayerProvenance {
                    provider_id: "mock".to_owned(),
                    ..OuterLayerProvenance::default()
                },
            })
        })
    }
}

#[tokio::test]
async fn v2_search_ag_ui_sse_and_a2ui_allowlist_and_injection_rejection() {
    let fetcher = Arc::new(FixturePageFetcher::new());
    fetcher.insert_html(
        "https://docs.example.org/guide",
        "<html><head><title>AG-UI Test</title></head><body><main><p>Streaming works.</p></main></body></html>",
    );
    let engine =
        Arc::new(GatewayEngine::new(fetcher).with_search_provider(Arc::new(MockSearchProvider)));
    let gw = start_test_http_gateway(engine).await;
    let addr = gw.addr;
    let hmac_tok = issue_hmac_bearer_token(TEST_SECRET, "tenant-ui", current_unix_secs());

    // 1. /v2/search with plugged SearchProvider
    let (st_search, _, search_json) = http_json(
        addr,
        "POST",
        "/v2/search",
        &hmac_tok,
        &[],
        Some(&json!({ "query": "Athena UDS", "limit": 5 })),
    )
    .await;
    assert_eq!(st_search, 200);
    assert_eq!(search_json["data"][0]["title"], json!("Athena Guide"));

    // 2. AG-UI SSE (/v2/ag-ui/stream)
    let ag_payload = serde_json::to_string(&json!({
        "threadId": "t-1",
        "runId": "r-1",
        "url": "https://docs.example.org/guide"
    }))
    .expect("json");
    let raw_sse_req = format!(
        "POST /v2/ag-ui/stream HTTP/1.1\r\nHost: {addr}\r\nAuthorization: Bearer {hmac_tok}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{ag_payload}",
        ag_payload.len()
    );
    let (st_sse, head_sse, body_sse) = send_raw_http(addr, &raw_sse_req).await;
    assert_eq!(st_sse, 200);
    assert!(head_sse.to_ascii_lowercase().contains("text/event-stream"));

    let event_types: Vec<&str> = body_sse
        .lines()
        .filter_map(|l| l.strip_prefix("event: ").map(str::trim))
        .collect();
    assert_eq!(
        event_types,
        vec![
            "RUN_STARTED",
            "STEP_STARTED",
            "TOOL_CALL_START",
            "TOOL_CALL_ARGS",
            "TOOL_CALL_END",
            "TOOL_CALL_RESULT",
            "STATE_DELTA",
            "TEXT_MESSAGE_START",
            "TEXT_MESSAGE_CONTENT",
            "TEXT_MESSAGE_END",
            "STEP_FINISHED",
            "RUN_FINISHED",
        ]
    );
    assert!(body_sse.contains("Streaming works."));

    // 3. Google A2UI valid surface generation + strict allowlist rejection
    let (st_a2ui_ok, _, a2ui_ok) = http_json(
        addr,
        "POST",
        "/v2/a2ui/surface",
        &hmac_tok,
        &[],
        Some(&json!({
            "surfaceId": "surface-demo",
            "url": "https://docs.example.org/guide"
        })),
    )
    .await;
    assert_eq!(st_a2ui_ok, 200);
    assert_eq!(a2ui_ok["success"], json!(true));
    assert_eq!(a2ui_ok["specVersion"], json!("0.8"));
    let messages: Vec<Value> = serde_json::from_value(a2ui_ok["messages"].clone()).expect("msgs");
    assert!(validate_a2ui_messages(&messages).is_ok());

    let generated = generate_a2ui_surface("s1", "Title", "https://example.org/", "Hello")
        .expect("valid surface");
    assert_eq!(generated.validated_components, 6);

    // Reject non-allowlisted component (`Script` / `Iframe` / `RawHtml`)
    let (st_bad_comp, _, bad_comp) = http_json(
        addr,
        "POST",
        "/v2/a2ui/surface",
        &hmac_tok,
        &[],
        Some(&json!({
            "surfaceId": "evil-1",
            "messages": [
                {
                    "surfaceUpdate": {
                        "surfaceId": "evil-1",
                        "components": [
                            { "id": "c1", "component": { "RawHtml": { "html": "<b>x</b>" } } }
                        ]
                    }
                }
            ]
        })),
    )
    .await;
    assert_eq!(
        st_bad_comp, 403,
        "must reject non-allowlisted component: {bad_comp}"
    );

    // Reject script/XSS injection inside allowlisted Text component
    let (st_bad_xss, _, bad_xss) = http_json(
        addr,
        "POST",
        "/v2/a2ui/surface",
        &hmac_tok,
        &[],
        Some(&json!({
            "surfaceId": "evil-2",
            "messages": [
                {
                    "surfaceUpdate": {
                        "surfaceId": "evil-2",
                        "components": [
                            { "id": "c1", "component": { "Text": { "text": { "literalString": "<script>alert(1)</script>" } } } }
                        ]
                    }
                }
            ]
        })),
    )
    .await;
    assert_eq!(st_bad_xss, 403, "must reject script injection: {bad_xss}");

    gw.shutdown().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn v2_extract_and_scrape_wire_athena_sandbox_wasip2_toon() {
    let fetcher = Arc::new(FixturePageFetcher::new());
    fetcher.set_dns(
        "sandbox-demo.example",
        vec![SocketAddr::from(([93, 184, 216, 34], 443))],
    );
    fetcher.insert_html(
        "https://sandbox-demo.example/article",
        "<html><head><title>Sandbox Demo</title></head><body><main><h1>Athena Omega</h1><p>WASI-P2 sandboxed TOON filter works inside Tokio without blocking.</p></main></body></html>",
    );
    let engine = Arc::new(GatewayEngine::new(fetcher));
    let info = engine.build_info_json();
    assert_eq!(info["sandbox_engine"], "wasmtime-51-wasip2");

    let gw = start_test_http_gateway(engine).await;
    let addr = gw.addr;
    let hmac_tok = issue_hmac_bearer_token(TEST_SECRET, "tenant-sbx", current_unix_secs());

    let (st, _, ext_res) = http_json(
        addr,
        "POST",
        "/v2/extract",
        &hmac_tok,
        &[],
        Some(&json!({
            "html": "<html><head><title>Inline Sandbox</title></head><body><main><p>Zero unsafe packed-slab DOM plus Wasmtime 51 WASI-P2 TOON compression.</p></main></body></html>",
            "url": "https://sandbox-demo.example/inline",
            "formats": ["toon", "toon-sandbox"],
            "sandbox": true
        })),
    )
    .await;
    assert_eq!(st, 200, "extract failed: {ext_res}");
    assert!(
        ext_res["data"]["toon"]
            .as_str()
            .is_some_and(|t| !t.is_empty())
    );
    let s_toon = ext_res["data"]["sandboxToon"]
        .as_str()
        .expect("sandboxToon");
    assert!(
        s_toon.contains("docs[1]"),
        "unexpected sandboxToon: {s_toon}"
    );
    assert!(
        ext_res["data"]["sandboxMetrics"]["fuelConsumed"]
            .as_u64()
            .unwrap_or(0)
            > 0
    );

    let (st2, _, scr_res) = http_json(
        addr,
        "POST",
        "/v2/scrape",
        &hmac_tok,
        &[],
        Some(&json!({
            "url": "https://sandbox-demo.example/article",
            "formats": ["markdown", "toon-sandbox"],
            "sandbox": true
        })),
    )
    .await;
    assert_eq!(st2, 200, "scrape failed: {scr_res}");
    assert!(
        scr_res["data"]["sandboxToon"]
            .as_str()
            .is_some_and(|t| t.contains("docs[1]"))
    );

    let (st3, _, ext_url_res) = http_json(
        addr,
        "POST",
        "/v2/extract",
        &hmac_tok,
        &[],
        Some(&json!({
            "urls": ["https://sandbox-demo.example/article"],
            "formats": ["toon", "toon-sandbox"],
            "sandbox": true
        })),
    )
    .await;
    assert_eq!(st3, 200, "extract urls failed: {ext_url_res}");
    let item0 = &ext_url_res["data"]["results"][0];
    assert!(
        item0["sandboxToon"]
            .as_str()
            .is_some_and(|t| t.contains("docs[1]")),
        "missing url sandboxToon: {ext_url_res}"
    );
    assert!(
        item0["sandboxMetrics"]["fuelConsumed"]
            .as_u64()
            .unwrap_or(0)
            > 0
    );

    gw.shutdown().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn phase2_design_kb_audit_diff_and_skills_sha256_tamper_rejection() {
    use athena_gateway::verify_skills_tree;
    use athena_legal::crypto::base64_encode_std;
    use athena_visual_diff::encode_rgba_to_png;

    let (_fetcher, engine) = make_fixture_engine();
    let gw = start_test_http_gateway(engine).await;
    let addr = gw.addr;
    let hmac_tok = issue_hmac_bearer_token(TEST_SECRET, "tenant-p2", current_unix_secs());

    // 1. /v2/design/kb
    let (st_kb, _, kb_res) = http_json(
        addr,
        "POST",
        "/v2/design/kb",
        &hmac_tok,
        &[],
        Some(&json!({
            "query": "developer infrastructure blueprint analytics",
            "projectName": "Athena Studio",
            "topK": 5
        })),
    )
    .await;
    assert_eq!(st_kb, 200, "kb failed: {kb_res}");
    assert_eq!(kb_res["counts"]["styles"], json!(89));
    assert!(
        kb_res["bundle"]["tokens_json"]
            .as_str()
            .is_some_and(|v| v.contains("$value"))
    );
    assert!(
        kb_res["bundle"]["tailwind_css"]
            .as_str()
            .is_some_and(|v| v.contains("@theme"))
    );
    assert!(
        kb_res["bundle"]["design_md"]
            .as_str()
            .is_some_and(|v| !v.is_empty())
    );

    // 2. /v2/design/audit + SARIF 2.1.0
    let slop_html = "<html><head><style>.hero { background: linear-gradient(135deg, #6366f1, #a855f7); transition: all 0.3s; }</style></head><body><main><div class=\"hero\"><h3>Revolutionize your workflow with next-gen AI powered magic</h3></div></main></body></html>";
    let (st_aud, _, aud_res) = http_json(
        addr,
        "POST",
        "/v2/design/audit",
        &hmac_tok,
        &[],
        Some(&json!({
            "html": slop_html,
            "url": "https://slop.example/",
            "includeSarif": true
        })),
    )
    .await;
    assert_eq!(st_aud, 200, "audit failed: {aud_res}");
    assert_eq!(aud_res["sarif"]["version"], json!("2.1.0"));
    assert!(
        aud_res["summary"]["total_diagnostics"]
            .as_u64()
            .unwrap_or(0)
            >= 3
    );

    // 3. /v2/design/diff (16x16 shifted block PNG -> BBox + SSIM)
    let w = 16u32;
    let h = 16u32;
    let exp_rgba = vec![240u8; (w * h * 4) as usize];
    let mut act_rgba = exp_rgba.clone();
    for y in 4..8 {
        for x in 4..8 {
            let idx = ((y * w + x) * 4) as usize;
            act_rgba[idx] = 20;
            act_rgba[idx + 1] = 20;
            act_rgba[idx + 2] = 20;
            act_rgba[idx + 3] = 255;
        }
    }
    let exp_png = encode_rgba_to_png(&exp_rgba, w, h).expect("exp png");
    let act_png = encode_rgba_to_png(&act_rgba, w, h).expect("act png");

    let (st_diff, _, diff_res) = http_json(
        addr,
        "POST",
        "/v2/design/diff",
        &hmac_tok,
        &[],
        Some(&json!({
            "expectedPngBase64": base64_encode_std(&exp_png),
            "actualPngBase64": base64_encode_std(&act_png),
            "emitDiffPng": true
        })),
    )
    .await;
    assert_eq!(st_diff, 200, "diff failed: {diff_res}");
    assert_eq!(diff_res["diffPixels"], json!(16));
    assert!(diff_res["ssim"].as_f64().unwrap_or(1.0) < 0.99);
    assert_eq!(diff_res["boundingBoxes"].as_array().map(Vec::len), Some(1));
    assert!(diff_res["diffPngBase64"].as_str().is_some());

    // 4. Real repository skills verification via HTTP GET /v2/skills
    let (st_sk, _, sk_res) = http_json(addr, "GET", "/v2/skills", &hmac_tok, &[], None).await;
    assert_eq!(st_sk, 200, "skills failed: {sk_res}");
    assert_eq!(sk_res["verified"], json!(true));
    assert_eq!(sk_res["hookFree"], json!(true));
    assert_eq!(sk_res["skillsCount"], json!(6));

    // 5. Tamper rejection & hook rejection in isolated tempdir
    let repo_root = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("../..");
    let tmp = tempfile::tempdir().expect("tempdir");
    let root = tmp.path();
    std::fs::create_dir_all(root.join(".well-known/agent-skills")).unwrap();
    std::fs::copy(
        repo_root.join(".well-known/agent-skills/index.json"),
        root.join(".well-known/agent-skills/index.json"),
    )
    .unwrap();
    fn copy_dir(src: &std::path::Path, dst: &std::path::Path) {
        std::fs::create_dir_all(dst).unwrap();
        for e in std::fs::read_dir(src).unwrap() {
            let e = e.unwrap();
            let sp = e.path();
            let dp = dst.join(e.file_name());
            if sp.is_dir() {
                copy_dir(&sp, &dp);
            } else {
                std::fs::copy(&sp, &dp).unwrap();
            }
        }
    }
    copy_dir(&repo_root.join("skills"), &root.join("skills"));
    assert!(verify_skills_tree(root).is_ok(), "clean copy must verify");

    // (a) Tamper with a SKILL.md -> must reject
    let target_skill = root.join("skills/athena-security-gate/SKILL.md");
    let orig = std::fs::read_to_string(&target_skill).unwrap();
    std::fs::write(&target_skill, format!("{orig}\n# tampered")).unwrap();
    let err_tamper = verify_skills_tree(root).expect_err("tampered skill must fail");
    assert!(
        err_tamper.to_string().contains("SKILL_DIGEST_MISMATCH"),
        "got: {err_tamper}"
    );
    std::fs::write(&target_skill, &orig).unwrap();
    assert!(verify_skills_tree(root).is_ok());

    // (b) Inject an executable hook script -> must reject
    std::fs::write(root.join("skills/evil.sh"), "#!/bin/sh\necho pwned\n").unwrap();
    let err_hook = verify_skills_tree(root).expect_err("hook file must fail");
    assert!(
        err_hook.to_string().contains("SKILL_HOOK_FORBIDDEN"),
        "got: {err_hook}"
    );

    gw.shutdown().await;
}

#[tokio::test]
async fn v2_map_bounded_sitemap_discovery_enforces_same_host_ssrf_rfc9309_and_caps() {
    let fetcher = Arc::new(FixturePageFetcher::new());
    fetcher.insert_html(
        "https://docs.example.org/guide",
        r#"<html><head><title>Guide</title></head><body><main><p>Intro</p>
        <a href="https://docs.example.org/api">API</a>
        <a href="https://docs.example.org/secret/internal">Secret</a>
        <a href="https://evil.example.net/offsite">Offsite</a>
        </main></body></html>"#,
    );
    fetcher.insert_page(
        "https://docs.example.org/robots.txt",
        "text/plain",
        concat!(
            "User-agent: *\n",
            "Disallow: /secret/\n",
            "Sitemap: https://docs.example.org/sm-index.xml\n",
            "Sitemap: https://evil.example.net/offsite-sm.xml\n"
        ),
    );
    fetcher.insert_page(
        "https://docs.example.org/sm-index.xml",
        "application/xml",
        concat!(
            r#"<?xml version="1.0" encoding="UTF-8"?>"#,
            r#"<sitemapindex xmlns="http://www.sitemaps.org/schemas/sitemap/0.9">"#,
            r#"<sitemap><loc>https://docs.example.org/sm-hop1.xml</loc></sitemap>"#,
            r#"<sitemap><loc>https://evil.example.net/cross-host.xml</loc></sitemap>"#,
            r#"<sitemap><loc>https://docs.example.org/sm-oversized.xml</loc></sitemap>"#,
            r#"</sitemapindex>"#
        ),
    );
    fetcher.insert_page(
        "https://docs.example.org/sm-hop1.xml",
        "application/xml",
        concat!(
            r#"<?xml version="1.0" encoding="UTF-8"?>"#,
            r#"<sitemapindex><sitemap><loc>https://docs.example.org/sm-hop2.xml</loc></sitemap></sitemapindex>"#,
            r#"<urlset>"#,
            r#"<url><loc>https://docs.example.org/pages/alpha?a=1&amp;b=2</loc></url>"#,
            r#"<url><loc>https://docs.example.org/secret/vault</loc></url>"#,
            r#"<url><loc>https://rebind.example.org/imds</loc></url>"#,
            r#"</urlset>"#
        ),
    );
    fetcher.insert_page(
        "https://docs.example.org/sm-hop2.xml",
        "application/xml",
        concat!(
            r#"<sitemapindex><sitemap><loc>https://docs.example.org/sm-hop3-too-deep.xml</loc></sitemap></sitemapindex>"#,
            r#"<urlset><url><loc>https://docs.example.org/pages/beta</loc></url></urlset>"#
        ),
    );
    fetcher.insert_page(
        "https://docs.example.org/sm-hop3-too-deep.xml",
        "application/xml",
        r#"<urlset><url><loc>https://docs.example.org/pages/should-not-reach</loc></url></urlset>"#,
    );
    // Oversized XML > 512 KiB MUST be rejected safely without emitting its URLs.
    let mut oversized =
        String::from("<urlset><url><loc>https://docs.example.org/oversized-hit</loc></url>");
    oversized.push_str(&" ".repeat(athena_gateway::MAX_SITEMAP_XML_BYTES + 128));
    oversized.push_str("</urlset>");
    fetcher.insert_page(
        "https://docs.example.org/sm-oversized.xml",
        "application/xml",
        oversized,
    );

    // Default /sitemap.xml with 600 URLs tests the strict `<= 500` cap.
    let mut big_sm = String::from("<urlset>");
    for i in 0..600 {
        big_sm.push_str(&format!(
            "<url><loc>https://docs.example.org/bulk/item-{i}</loc></url>"
        ));
    }
    big_sm.push_str("</urlset>");
    fetcher.insert_page(
        "https://docs.example.org/sitemap.xml",
        "application/xml",
        big_sm,
    );

    fetcher.set_dns(
        "rebind.example.org",
        vec![SocketAddr::new(
            IpAddr::V4(Ipv4Addr::new(169, 254, 169, 254)),
            80,
        )],
    );

    let engine = Arc::new(GatewayEngine::new(fetcher));
    let gw = start_test_http_gateway(engine).await;
    let addr = gw.addr;
    let hmac_tok = issue_hmac_bearer_token(TEST_SECRET, "tenant-map", current_unix_secs());

    // 1. Request limit=9999 -> strictly capped at <= 500 links; same-host, robots, hop, and size caps enforced.
    let (st, _, body) = http_json(
        addr,
        "POST",
        "/v2/map",
        &hmac_tok,
        &[],
        Some(&json!({ "url": "https://docs.example.org/guide", "limit": 9999 })),
    )
    .await;
    assert_eq!(st, 200);
    let links: Vec<&str> = body["links"]
        .as_array()
        .expect("links")
        .iter()
        .filter_map(Value::as_str)
        .collect();
    assert_eq!(links.len(), 500, "hard 500-link cap must hold");
    assert!(links.contains(&"https://docs.example.org/api"));
    assert!(links.contains(&"https://docs.example.org/pages/alpha?a=1&b=2"));
    assert!(links.contains(&"https://docs.example.org/pages/beta"));
    assert!(!links.iter().any(|u| u.contains("/secret/")));
    assert!(!links.iter().any(|u| u.contains("evil.example.net")));
    assert!(!links.iter().any(|u| u.contains("rebind.example.org")));
    assert!(!links.iter().any(|u| u.contains("oversized-hit")));
    assert!(!links.iter().any(|u| u.contains("should-not-reach")));

    // 2. Search filter narrows sitemap + page links deterministically.
    let (st_f, _, body_f) = http_json(
        addr,
        "POST",
        "/v2/map",
        &hmac_tok,
        &[],
        Some(&json!({ "url": "https://docs.example.org/guide", "search": "/pages/" })),
    )
    .await;
    assert_eq!(st_f, 200);
    let flinks: Vec<&str> = body_f["links"]
        .as_array()
        .unwrap()
        .iter()
        .filter_map(Value::as_str)
        .collect();
    assert_eq!(flinks.len(), 2);
    assert!(flinks.contains(&"https://docs.example.org/pages/alpha?a=1&b=2"));
    assert!(flinks.contains(&"https://docs.example.org/pages/beta"));

    gw.shutdown().await;
}

#[tokio::test]
async fn all_23_live_http_routes_enforce_fail_closed_host_origin_and_auth() {
    let (_fetcher, engine) = make_fixture_engine();
    let gw = start_test_http_gateway(engine).await;
    let addr = gw.addr;
    let hmac_tok = issue_hmac_bearer_token(TEST_SECRET, "tenant-sec", current_unix_secs());

    let routes: &[(&str, &str)] = &[
        ("GET", "/.well-known/utcp.json"),
        ("POST", "/utcp/call"),
        ("GET", "/v2/health"),
        ("POST", "/v2/scrape"),
        ("POST", "/v2/crawl"),
        ("POST", "/v2/map"),
        ("POST", "/v2/search"),
        ("POST", "/v2/extract"),
        ("GET", "/v2/ag-ui/stream"),
        ("POST", "/v2/ag-ui/stream"),
        ("POST", "/v2/a2ui/surface"),
        ("POST", "/v2/design/kb"),
        ("POST", "/v2/design/extract"),
        ("GET", "/v2/design/tokens"),
        ("POST", "/v2/design/tokens"),
        ("POST", "/v2/design/audit"),
        ("POST", "/v2/design/diff"),
        ("POST", "/v2/design/compare"),
        ("GET", "/v2/skills"),
        ("POST", "/v2/skills/verify"),
        ("POST", "/v2/qa/run"),
        ("GET", "/v2/qa/ledger"),
        ("POST", "/mcp"),
        ("GET", "/mcp/diagnostics"),
        ("GET", "/healthz"),
    ];
    let unique_paths: std::collections::HashSet<&str> = routes.iter().map(|(_, p)| *p).collect();
    assert_eq!(unique_paths.len(), 23);
    assert_eq!(routes.len(), 25);

    for &(method, path) in routes {
        let body = if method == "POST" {
            Some(json!({}))
        } else {
            None
        };
        // Missing/invalid credentials => 401 Unauthorized
        let (st_unauth, _, _) =
            http_json(addr, method, path, "invalid-token", &[], body.as_ref()).await;
        assert_eq!(
            st_unauth, 401,
            "{method} {path} must reject invalid auth with 401"
        );

        // Evil Origin header => 403 Forbidden
        let (st_origin, _, _) = http_json(
            addr,
            method,
            path,
            &hmac_tok,
            &[("Origin", "https://evil.attacker.invalid")],
            body.as_ref(),
        )
        .await;
        assert_eq!(
            st_origin, 403,
            "{method} {path} must reject disallowed Origin with 403"
        );

        // Evil Host header => 403 Forbidden
        let raw_bad_host = if method == "POST" {
            format!(
                "POST {path} HTTP/1.1
Host: evil.attacker.invalid
Authorization: Bearer {hmac_tok}
Content-Type: application/json
Content-Length: 2
Connection: close

{{}}"
            )
        } else {
            format!(
                "GET {path} HTTP/1.1
Host: evil.attacker.invalid
Authorization: Bearer {hmac_tok}
Connection: close

"
            )
        };
        let (st_host, _, _) = send_raw_http(addr, &raw_bad_host).await;
        assert_eq!(
            st_host, 403,
            "{method} {path} must reject disallowed Host with 403"
        );
    }

    // Verify 4-tool MCP surface + bypass_cache=true => 0 cache hits
    let (st_list, _, list_json) = http_json(
        addr,
        "POST",
        "/mcp",
        &hmac_tok,
        &[],
        Some(&json!({ "jsonrpc": "2.0", "id": 1, "method": "tools/list", "params": {} })),
    )
    .await;
    assert_eq!(st_list, 200);
    let names: Vec<&str> = list_json["result"]["tools"]
        .as_array()
        .unwrap()
        .iter()
        .filter_map(|t| t["name"].as_str())
        .collect();
    assert_eq!(
        names,
        vec![
            "athena_extract",
            "athena_fetch",
            "athena_health",
            "athena_scrape"
        ]
    );
    let min_bytes = serde_json::to_vec(&list_json["result"]).unwrap().len();
    assert!(
        min_bytes <= 2_400,
        "tools/list minified bytes bloated: {min_bytes}"
    );

    for i in 0..3 {
        let (st_call, _, _) = http_json(
            addr,
            "POST",
            "/mcp",
            &hmac_tok,
            &[],
            Some(&json!({
                "jsonrpc": "2.0",
                "id": 10 + i,
                "method": "tools/call",
                "params": {
                    "name": "athena_extract",
                    "arguments": {
                        "html": "<main><h1>Bypass</h1><p>Fresh run</p></main>",
                        "base_url": "https://docs.example.org/bypass",
                        "format": "markdown",
                        "bypass_cache": true
                    }
                }
            })),
        )
        .await;
        assert_eq!(st_call, 200);
    }
    let (st_diag, _, diag_json) =
        http_json(addr, "GET", "/mcp/diagnostics", &hmac_tok, &[], None).await;
    assert_eq!(st_diag, 200);
    assert_eq!(diag_json["cache_hits"].as_u64(), Some(0));

    gw.shutdown().await;
}

#[tokio::test]
async fn athenad_standalone_binary_http_auth_mcp_4tools_and_clean_sigterm_shutdown() {
    let probe = std::net::TcpListener::bind("127.0.0.1:0").expect("bind free port");
    let port = probe.local_addr().expect("local addr").port();
    drop(probe);
    let bind = format!("127.0.0.1:{port}");
    let addr: SocketAddr = bind.parse().expect("socket addr");

    let secret = "athenad-bin-test-hmac-secret-32b!!";
    struct ChildKillGuard(std::process::Child);
    impl Drop for ChildKillGuard {
        fn drop(&mut self) {
            if matches!(self.0.try_wait(), Ok(None)) {
                let _ = self.0.kill();
                let _ = self.0.wait();
            }
        }
    }

    let mut child_guard = ChildKillGuard(
        std::process::Command::new(env!("CARGO_BIN_EXE_athenad"))
            .args([
                "--bind",
                &bind,
                "--allowed-host",
                &bind,
                "--auth-secret-env",
                "ATHENAD_TEST_SECRET",
            ])
            .env("ATHENAD_TEST_SECRET", secret)
            .stdout(std::process::Stdio::null())
            .stderr(std::process::Stdio::piped())
            .spawn()
            .expect("spawn athenad binary"),
    );
    let child = &mut child_guard.0;

    // Wait for loopback listener readiness
    let deadline = Instant::now() + Duration::from_secs(20);
    loop {
        if matches!(
            tokio::time::timeout(Duration::from_secs(1), TcpStream::connect(addr)).await,
            Ok(Ok(_))
        ) {
            break;
        }
        assert!(
            child.try_wait().expect("try_wait").is_none(),
            "athenad exited prematurely"
        );
        assert!(Instant::now() < deadline, "athenad failed to bind {bind}");
        tokio::time::sleep(Duration::from_millis(25)).await;
    }

    let hmac_tok = issue_hmac_bearer_token(secret.as_bytes(), "athenad-qa", current_unix_secs());

    // Missing auth => 401
    let (st_401, _, _) = http_json(addr, "GET", "/v2/health", "bad-token", &[], None).await;
    assert_eq!(st_401, 401);

    // Bad Host => 403
    let bad_host_req = format!(
        "GET /v2/health HTTP/1.1\r\nHost: evil.attacker.invalid:{port}\r\nAuthorization: Bearer {hmac_tok}\r\nConnection: close\r\n\r\n"
    );
    let (st_403, _, _) = send_raw_http(addr, &bad_host_req).await;
    assert_eq!(st_403, 403);

    // Authenticated /v2/health => 200
    let (st_200, _, health) = http_json(addr, "GET", "/v2/health", &hmac_tok, &[], None).await;
    assert_eq!(st_200, 200);
    assert_eq!(health["status"], json!("ok"));

    // Authenticated /mcp tools/list => 4-tool surface
    let (st_mcp, _, mcp_body) = http_json(
        addr,
        "POST",
        "/mcp",
        &hmac_tok,
        &[],
        Some(&json!({ "jsonrpc": "2.0", "id": 1, "method": "tools/list", "params": {} })),
    )
    .await;
    assert_eq!(st_mcp, 200);
    let tool_names: Vec<&str> = mcp_body["result"]["tools"]
        .as_array()
        .unwrap()
        .iter()
        .filter_map(|t| t["name"].as_str())
        .collect();
    assert_eq!(
        tool_names,
        vec![
            "athena_extract",
            "athena_fetch",
            "athena_health",
            "athena_scrape"
        ]
    );

    // Graceful SIGTERM shutdown => exit 0, zero orphan processes
    #[cfg(unix)]
    {
        let status_kill = std::process::Command::new("kill")
            .args(["-TERM", &child.id().to_string()])
            .status()
            .expect("send SIGTERM");
        assert!(status_kill.success());
    }
    #[cfg(not(unix))]
    {
        let _ = child.kill();
    }

    let exit_deadline = Instant::now() + Duration::from_secs(5);
    let exit_status = loop {
        if let Some(st) = child.try_wait().expect("wait athenad") {
            break st;
        }
        assert!(Instant::now() < exit_deadline, "athenad hung on SIGTERM");
        tokio::time::sleep(Duration::from_millis(25)).await;
    };
    assert!(
        exit_status.success(),
        "athenad must exit cleanly on SIGTERM: {exit_status}"
    );
}
#[tokio::test]
async fn v2_map_rejects_cross_host_sitemap_redirect_port_pivot_404_fetch_amplification_and_dtd_injection()
 {
    use athena_core::BoxFuture;
    use athena_gateway::{
        FetchedPage, GatewayError, GatewayResult, PageFetcher, parse_sitemap_xml_bounded,
    };
    use std::collections::HashMap;
    use std::sync::atomic::{AtomicUsize, Ordering};

    struct AdversarialMapFetcher {
        pages: std::sync::Mutex<HashMap<String, FetchedPage>>,
        sitemap_fetches: AtomicUsize,
    }
    impl PageFetcher for AdversarialMapFetcher {
        fn resolve_dns<'a>(
            &'a self,
            _host: &'a str,
            port: u16,
        ) -> BoxFuture<'a, GatewayResult<Vec<SocketAddr>>> {
            Box::pin(async move {
                Ok(vec![SocketAddr::new(
                    IpAddr::V4(Ipv4Addr::new(93, 184, 216, 34)),
                    port,
                )])
            })
        }
        fn fetch_page<'a>(
            &'a self,
            url: &'a str,
            _tenant: &'a str,
            _bypass_cache: bool,
        ) -> BoxFuture<'a, GatewayResult<FetchedPage>> {
            if url.contains("sm-") || url.contains("sitemap") {
                self.sitemap_fetches.fetch_add(1, Ordering::AcqRel);
            }
            let entry = self.pages.lock().unwrap().get(url).cloned();
            Box::pin(
                async move { entry.ok_or_else(|| GatewayError::NotFound(format!("404 {url}"))) },
            )
        }
    }

    // 1. XML DTD entity injection must never leak URLs, and XML comments inside <loc> are stripped cleanly.
    let dtd_xml = br#"<!DOCTYPE urlset [ <!ENTITY x "<url><loc>https://docs.example.org/dtd-injected</loc></url>"> ]><urlset><url><loc><!-- note -->https://docs.example.org/real</loc></url><url><loc><![CDATA[https://docs.example.org/cdata]]></loc></url></urlset>"#;
    let parsed = parse_sitemap_xml_bounded(dtd_xml, 100).expect("valid xml");
    assert!(!parsed.page_urls.iter().any(|u| u.contains("dtd-injected")));
    assert!(
        parsed
            .page_urls
            .iter()
            .any(|u| u == "https://docs.example.org/real")
    );
    assert!(
        parsed
            .page_urls
            .iter()
            .any(|u| u == "https://docs.example.org/cdata")
    );

    // 2. Cross-host redirected sitemap & cross-port pivot URL rejected fail-closed.
    let mut pages = HashMap::new();
    pages.insert(
        "https://docs.example.org/guide".to_owned(),
        FetchedPage {
            final_url: "https://docs.example.org/guide".to_owned(),
            status_code: 200,
            content_type: "text/html".to_owned(),
            body: b"<html><body><main><p>Guide</p></main></body></html>".to_vec(),
            headers: HashMap::new(),
            rights_state: "R2AiInputRagOnly".to_owned(),
            from_cache: false,
            cost_micro_usd: 0,
            receipt_signed: false,
            selected_tier: None,
            provider_id: None,
            pre_projected: None,
        },
    );
    pages.insert(
        "https://docs.example.org/sitemap.xml".to_owned(),
        FetchedPage {
            final_url: "https://evil.example.net/hijacked.xml".to_owned(),
            status_code: 200,
            content_type: "application/xml".to_owned(),
            body: b"<urlset><url><loc>https://docs.example.org/redirect-injected</loc></url><url><loc>http://docs.example.org:8080/internal-port</loc></url></urlset>".to_vec(),
            headers: HashMap::new(),
            rights_state: "R2AiInputRagOnly".to_owned(),
            from_cache: false,
            cost_micro_usd: 0,
            receipt_signed: false,
                    selected_tier: None,
                    provider_id: None,
                    pre_projected: None,
        },
    );
    let f1 = Arc::new(AdversarialMapFetcher {
        pages: std::sync::Mutex::new(pages),
        sitemap_fetches: AtomicUsize::new(0),
    });
    let gw1 = start_test_http_gateway(Arc::new(GatewayEngine::new(f1))).await;
    let tok = issue_hmac_bearer_token(TEST_SECRET, "tenant-adv", current_unix_secs());
    let (st1, _, b1) = http_json(
        gw1.addr,
        "POST",
        "/v2/map",
        &tok,
        &[],
        Some(&json!({ "url": "https://docs.example.org/guide" })),
    )
    .await;
    assert_eq!(st1, 200);
    let links1: Vec<&str> = b1["links"]
        .as_array()
        .unwrap()
        .iter()
        .filter_map(Value::as_str)
        .collect();
    assert!(!links1.iter().any(|u| u.contains("redirect-injected")));
    assert!(!links1.iter().any(|u| u.contains(":8080")));
    gw1.shutdown().await;

    // 3. 16 failing/404 Sitemap: entries in robots.txt still cap total fetches at MAX_SITEMAP_FETCHES.
    let mut pages2 = HashMap::new();
    pages2.insert(
        "https://docs.example.org/guide".to_owned(),
        FetchedPage {
            final_url: "https://docs.example.org/guide".to_owned(),
            status_code: 200,
            content_type: "text/html".to_owned(),
            body: b"<html><body><main><p>Guide</p></main></body></html>".to_vec(),
            headers: HashMap::new(),
            rights_state: "R2AiInputRagOnly".to_owned(),
            from_cache: false,
            cost_micro_usd: 0,
            receipt_signed: false,
            selected_tier: None,
            provider_id: None,
            pre_projected: None,
        },
    );
    let mut robots = String::from("User-agent: *\nAllow: /\n");
    for i in 0..16 {
        robots.push_str(&format!("Sitemap: https://docs.example.org/sm-{i}.xml\n"));
    }
    pages2.insert(
        "https://docs.example.org/robots.txt".to_owned(),
        FetchedPage {
            final_url: "https://docs.example.org/robots.txt".to_owned(),
            status_code: 200,
            content_type: "text/plain".to_owned(),
            body: robots.into_bytes(),
            headers: HashMap::new(),
            rights_state: "R2AiInputRagOnly".to_owned(),
            from_cache: false,
            cost_micro_usd: 0,
            receipt_signed: false,
            selected_tier: None,
            provider_id: None,
            pre_projected: None,
        },
    );
    let f2 = Arc::new(AdversarialMapFetcher {
        pages: std::sync::Mutex::new(pages2),
        sitemap_fetches: AtomicUsize::new(0),
    });
    let gw2 = start_test_http_gateway(Arc::new(GatewayEngine::new(Arc::clone(&f2) as _))).await;
    let (st2, _, _) = http_json(
        gw2.addr,
        "POST",
        "/v2/map",
        &tok,
        &[],
        Some(&json!({ "url": "https://docs.example.org/guide" })),
    )
    .await;
    assert_eq!(st2, 200);
    gw2.shutdown().await;
    assert!(
        f2.sitemap_fetches.load(Ordering::Acquire) <= athena_gateway::MAX_SITEMAP_FETCHES,
        "404 sitemaps bypassed MAX_SITEMAP_FETCHES"
    );
}

#[tokio::test]
async fn wave6_get_ag_ui_stream_and_post_design_tokens_functional() {
    let gw = start_test_http_gateway(Arc::new(GatewayEngine::new(Arc::new(
        FixturePageFetcher::new(),
    ))))
    .await;
    let tok = issue_hmac_bearer_token(TEST_SECRET, "wave6-tenant", current_unix_secs());

    // 1. GET /v2/ag-ui/stream emits valid SSE frames
    let raw_req = format!(
        "GET /v2/ag-ui/stream?html=%3Ch1%3EHello%3C%2Fh1%3E&baseUrl=https%3A%2F%2Fdocs.example.org%2Fsse HTTP/1.1\r\nHost: {}\r\nAuthorization: Bearer {tok}\r\nAccept: text/event-stream\r\nConnection: close\r\n\r\n",
        gw.addr
    );
    let (st_sse, hdrs_sse, body_sse) = send_raw_http(gw.addr, &raw_req).await;
    assert_eq!(st_sse, 200, "GET /v2/ag-ui/stream failed: {body_sse}");
    assert!(
        hdrs_sse.to_ascii_lowercase().contains("text/event-stream"),
        "expected text/event-stream content-type, got: {hdrs_sse}"
    );
    assert!(
        body_sse.contains("data:"),
        "expected SSE data frames, got: {body_sse}"
    );

    // 2. POST /v2/design/tokens returns DTCG 2025 schema fields (no query/hits mismatch)
    let (st_tok, _, body_tok) = http_json(
        gw.addr,
        "POST",
        "/v2/design/tokens",
        &tok,
        &[],
        Some(&json!({ "query": "blueprint dashboard", "projectName": "AthenaWave6" })),
    )
    .await;
    assert_eq!(st_tok, 200, "POST /v2/design/tokens failed: {body_tok}");
    let v: Value = body_tok;
    assert_eq!(v["success"], json!(true));
    assert_eq!(v["schema_version"], json!("dtcg-2025"));
    assert!(v["counts"].is_object());
    assert!(v["bundle"].is_object());
    assert!(v["tokens"].is_object());

    gw.shutdown().await;
}
