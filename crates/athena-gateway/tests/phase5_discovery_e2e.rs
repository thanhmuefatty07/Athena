#![forbid(unsafe_code)]

use athena_core::{
    BoxFuture, CoreResult, OuterLayerProvenance, SearchHit, SearchProvider, SearchRequest,
    SearchResponse,
};
use athena_gateway::{
    FixturePageFetcher, GatewayEngine, GatewayHttpConfig, GatewayHttpHandle, McpToolsProfile,
    PUBLIC_DISCOVERY_PATHS,
};
use athena_mcp::{
    AuthConfig, HostAllowlistPolicy, TimeoutPolicy, current_unix_secs, issue_hmac_bearer_token,
};
use serde_json::{Value, json};
use std::net::SocketAddr;
use std::path::PathBuf;
use std::sync::Arc;
use std::time::{Duration, Instant};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};

const TEST_SECRET: &[u8] = b"athena-phase5-discovery-hmac-secret!!";

struct MockSearchProvider;

impl SearchProvider for MockSearchProvider {
    fn name(&self) -> &'static str {
        "mock-phase5-search"
    }

    fn search<'a>(&'a self, req: SearchRequest) -> BoxFuture<'a, CoreResult<SearchResponse>> {
        Box::pin(async move {
            Ok(SearchResponse {
                query: req.query.clone(),
                hits: vec![SearchHit {
                    rank: 1,
                    url: url::Url::parse("https://docs.example.org/guide").unwrap(),
                    title: format!("Result for {}", req.query),
                    snippet: Some(
                        "Deterministic mock hit for UTCP and MCP full profile.".to_owned(),
                    ),
                    published_at_unix_ms: None,
                    score: Some(0.99),
                }],
                total_estimated: Some(1),
                provenance: OuterLayerProvenance {
                    provider_id: "mock-phase5-search".to_owned(),
                    request_id: None,
                    observed_at_unix_ms: current_unix_secs() * 1_000,
                    latency_ms: 1,
                    egress_region: None,
                    cost_micro_usd: Some(15),
                    notes: Vec::new(),
                },
            })
        })
    }
}

fn repo_root() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../..")
}

fn fixture_engine_with_search() -> Arc<GatewayEngine> {
    let fetcher = Arc::new(FixturePageFetcher::new());
    fetcher.insert_html(
        "https://docs.example.org/robots.txt",
        "User-agent: *\nAllow: /\n",
    );
    fetcher.insert_html(
        "https://docs.example.org/guide",
        r#"<!doctype html><html lang="en"><head><title>Athena Guide</title></head><body><main><h1>Athena Guide</h1><p>Welcome to the guide.</p><a href="https://docs.example.org/api">API Docs</a></main></body></html>"#,
    );
    fetcher.insert_html(
        "https://docs.example.org/api",
        r#"<!doctype html><html lang="en"><head><title>API Docs</title></head><body><main><h1>API Docs</h1><p>Endpoint reference.</p></main></body></html>"#,
    );
    Arc::new(GatewayEngine::new(fetcher).with_search_provider(Arc::new(MockSearchProvider)))
}

async fn send_raw(addr: SocketAddr, raw_req: &str) -> (u16, String, String) {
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

async fn http_req(
    addr: SocketAddr,
    method: &str,
    path: &str,
    token: Option<&str>,
    extra_headers: &[(&str, &str)],
    body: Option<&Value>,
) -> (u16, String, String) {
    let payload = body
        .map(|b| serde_json::to_string(b).expect("json"))
        .unwrap_or_default();
    let mut req = format!("{method} {path} HTTP/1.1\r\nHost: {addr}\r\nConnection: close\r\n");
    if let Some(tok) = token {
        req.push_str(&format!("Authorization: Bearer {tok}\r\n"));
    }
    for (k, v) in extra_headers {
        req.push_str(&format!("{k}: {v}\r\n"));
    }
    if !payload.is_empty() {
        req.push_str(&format!(
            "Content-Type: application/json\r\nContent-Length: {}\r\n",
            payload.len()
        ));
    }
    req.push_str("\r\n");
    req.push_str(&payload);
    send_raw(addr, &req).await
}

async fn start_gateway(
    public_discovery: bool,
    public_scheme: Option<&str>,
    trust_forwarded_proto: bool,
    mcp_tools_profile: McpToolsProfile,
) -> GatewayHttpHandle {
    let engine = fixture_engine_with_search();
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
    cfg.skills_root = Some(repo_root());
    cfg.public_discovery = public_discovery;
    cfg.public_scheme = public_scheme.map(str::to_owned);
    cfg.trust_forwarded_proto = trust_forwarded_proto;
    cfg.mcp_tools_profile = mcp_tools_profile;
    GatewayHttpHandle::start_with_listener(listener, cfg, engine).expect("start")
}

#[tokio::test]
async fn discovery_routes_fail_closed_by_default_and_respect_public_discovery_host_policy() {
    // 1. Default mode (public_discovery = false): all 5 discovery routes require auth
    let gw_priv = start_gateway(false, None, false, McpToolsProfile::Core).await;
    let tok = issue_hmac_bearer_token(TEST_SECRET, "phase5-priv", current_unix_secs());

    for path in PUBLIC_DISCOVERY_PATHS {
        let (st_unauth, _, _) = http_req(gw_priv.addr, "GET", path, None, &[], None).await;
        assert_eq!(st_unauth, 401, "default {path} must require auth");

        let (st_auth, _, body) = http_req(gw_priv.addr, "GET", path, Some(&tok), &[], None).await;
        assert_eq!(st_auth, 200, "authenticated {path} failed: {body}");
        assert!(!body.trim().is_empty());
    }

    // Untrusted X-Forwarded-Proto MUST be ignored by default
    let (st_utcp, _, body_utcp) = http_req(
        gw_priv.addr,
        "GET",
        "/.well-known/utcp.json",
        Some(&tok),
        &[("X-Forwarded-Proto", "https")],
        None,
    )
    .await;
    assert_eq!(st_utcp, 200);
    let utcp: Value = serde_json::from_str(&body_utcp).expect("utcp json");
    assert!(
        utcp["providers"][0]["url"]
            .as_str()
            .unwrap()
            .starts_with("http://"),
        "untrusted X-Forwarded-Proto must not upgrade scheme"
    );
    gw_priv.shutdown().await;

    // 2. Opt-in public_discovery = true: unauthenticated GET allowed on 5 discovery paths ONLY,
    //    while Host/Origin allowlist and auth on non-discovery routes stay strictly fail-closed!
    let gw_pub = start_gateway(true, None, true, McpToolsProfile::Core).await;
    for path in PUBLIC_DISCOVERY_PATHS {
        let (st_ok, _, body) = http_req(gw_pub.addr, "GET", path, None, &[], None).await;
        assert_eq!(st_ok, 200, "public_discovery GET {path} failed: {body}");

        // Evil Host header STILL rejected with 403
        let evil_host_req = format!(
            "GET {path} HTTP/1.1\r\nHost: evil.attacker.invalid:8787\r\nConnection: close\r\n\r\n"
        );
        let (st_host, _, _) = send_raw(gw_pub.addr, &evil_host_req).await;
        assert_eq!(st_host, 403, "public_discovery {path} must reject bad Host");

        // Evil Origin header STILL rejected with 403
        let (st_origin, _, _) = http_req(
            gw_pub.addr,
            "GET",
            path,
            None,
            &[("Origin", "https://evil.attacker.invalid")],
            None,
        )
        .await;
        assert_eq!(
            st_origin, 403,
            "public_discovery {path} must reject bad Origin"
        );
    }

    // Non-discovery routes MUST still require auth even when public_discovery = true
    for (method, path, body) in [
        ("GET", "/v2/health", None),
        ("GET", "/v2/skills", None),
        (
            "POST",
            "/utcp/call",
            Some(json!({ "tool_name": "athena_health", "arguments": {} })),
        ),
        (
            "POST",
            "/mcp",
            Some(json!({ "jsonrpc": "2.0", "id": 1, "method": "tools/list", "params": {} })),
        ),
    ] {
        let (st, _, _) = http_req(gw_pub.addr, method, path, None, &[], body.as_ref()).await;
        assert_eq!(st, 401, "non-discovery {method} {path} must remain 401");
    }

    // Trusted X-Forwarded-Proto=https upgrades both /openapi.json and /.well-known/utcp.json
    let (st_oa, _, oa_body) = http_req(
        gw_pub.addr,
        "GET",
        "/openapi.json",
        None,
        &[("X-Forwarded-Proto", "https")],
        None,
    )
    .await;
    assert_eq!(st_oa, 200);
    let oa_json: Value = serde_json::from_str(&oa_body).expect("openapi json");
    assert_eq!(oa_json["openapi"], json!("3.1.0"));
    assert!(
        oa_json["servers"][0]["url"]
            .as_str()
            .unwrap()
            .starts_with("https://")
    );

    let (st_utcp2, _, utcp_body2) = http_req(
        gw_pub.addr,
        "GET",
        "/.well-known/utcp.json",
        None,
        &[("X-Forwarded-Proto", "https")],
        None,
    )
    .await;
    assert_eq!(st_utcp2, 200);
    let utcp2: Value = serde_json::from_str(&utcp_body2).expect("utcp json");
    assert!(
        utcp2["providers"][0]["url"]
            .as_str()
            .unwrap()
            .starts_with("https://")
    );

    // Verified agent-skills index served cleanly
    let (st_sk, _, sk_body) = http_req(
        gw_pub.addr,
        "GET",
        "/.well-known/agent-skills/index.json",
        None,
        &[],
        None,
    )
    .await;
    assert_eq!(st_sk, 200);
    let sk_json: Value = serde_json::from_str(&sk_body).expect("skills json");
    assert!(
        sk_json["skills"]
            .as_array()
            .map(|a| a.len() >= 6)
            .unwrap_or(false)
    );

    gw_pub.shutdown().await;
}

#[tokio::test]
async fn utcp_exposes_and_executes_map_crawl_search_and_respects_public_scheme() {
    let gw = start_gateway(false, Some("https"), false, McpToolsProfile::Core).await;
    let tok = issue_hmac_bearer_token(TEST_SECRET, "phase5-utcp", current_unix_secs());

    let (st_man, _, body_man) = http_req(
        gw.addr,
        "GET",
        "/.well-known/utcp.json",
        Some(&tok),
        &[],
        None,
    )
    .await;
    assert_eq!(st_man, 200);
    let man: Value = serde_json::from_str(&body_man).expect("utcp manual");
    assert_eq!(
        man["providers"][0]["url"],
        json!(format!("https://{}/utcp/call", gw.addr))
    );
    let tool_names: Vec<&str> = man["tools"]
        .as_array()
        .unwrap()
        .iter()
        .filter_map(|t| t["name"].as_str())
        .collect();
    for expected in [
        "athena_extract",
        "athena_scrape",
        "athena_map",
        "athena_crawl",
        "athena_search",
        "athena_health",
    ] {
        assert!(
            tool_names.contains(&expected),
            "UTCP manual missing {expected}"
        );
    }

    // Execute athena_map via UTCP
    let (st_map, _, body_map) = http_req(
        gw.addr,
        "POST",
        "/utcp/call",
        Some(&tok),
        &[],
        Some(&json!({
            "tool_name": "athena_map",
            "arguments": { "url": "https://docs.example.org/guide", "include_sitemap": false }
        })),
    )
    .await;
    assert_eq!(st_map, 200, "utcp athena_map failed: {body_map}");
    let map_json: Value = serde_json::from_str(&body_map).expect("map json");
    assert_eq!(map_json["ok"], json!(true));
    assert!(
        map_json["result"]["links"]
            .as_array()
            .unwrap()
            .iter()
            .any(|u| u.as_str() == Some("https://docs.example.org/api"))
    );

    // Execute athena_crawl via UTCP
    let (st_crawl, _, body_crawl) = http_req(
        gw.addr,
        "POST",
        "/utcp/call",
        Some(&tok),
        &[],
        Some(&json!({
            "tool_name": "athena_crawl",
            "arguments": { "url": "https://docs.example.org/guide", "limit": 2, "max_depth": 1 }
        })),
    )
    .await;
    assert_eq!(st_crawl, 200, "utcp athena_crawl failed: {body_crawl}");
    let crawl_json: Value = serde_json::from_str(&body_crawl).expect("crawl json");
    assert_eq!(crawl_json["result"]["completed"], json!(2));

    // Execute athena_search via UTCP
    let (st_search, _, body_search) = http_req(
        gw.addr,
        "POST",
        "/utcp/call",
        Some(&tok),
        &[],
        Some(&json!({
            "tool_name": "athena_search",
            "arguments": { "query": "athena guide", "limit": 5 }
        })),
    )
    .await;
    assert_eq!(st_search, 200, "utcp athena_search failed: {body_search}");
    let search_json: Value = serde_json::from_str(&body_search).expect("search json");
    assert_eq!(
        search_json["result"]["provider"],
        json!("mock-phase5-search")
    );
    assert_eq!(
        search_json["result"]["data"][0]["url"],
        json!("https://docs.example.org/guide")
    );

    gw.shutdown().await;
}

#[tokio::test]
async fn mcp_tools_profile_core_stays_4_tools_and_full_enables_map_crawl_search() {
    // 1. Core (default): 4 tools only, extended tools rejected
    let gw_core = start_gateway(false, None, false, McpToolsProfile::Core).await;
    let tok = issue_hmac_bearer_token(TEST_SECRET, "phase5-mcp", current_unix_secs());

    let (st_c, _, body_c) = http_req(
        gw_core.addr,
        "POST",
        "/mcp",
        Some(&tok),
        &[],
        Some(&json!({ "jsonrpc": "2.0", "id": 1, "method": "tools/list", "params": {} })),
    )
    .await;
    assert_eq!(st_c, 200);
    let core_json: Value = serde_json::from_str(&body_c).expect("core tools/list");
    let core_names: Vec<&str> = core_json["result"]["tools"]
        .as_array()
        .unwrap()
        .iter()
        .filter_map(|t| t["name"].as_str())
        .collect();
    assert_eq!(
        core_names,
        vec![
            "athena_extract",
            "athena_fetch",
            "athena_health",
            "athena_scrape"
        ]
    );

    let (st_denied, _, body_denied) = http_req(
        gw_core.addr,
        "POST",
        "/mcp",
        Some(&tok),
        &[],
        Some(&json!({
            "jsonrpc": "2.0",
            "id": 2,
            "method": "tools/call",
            "params": { "name": "athena_search", "arguments": { "query": "test" } }
        })),
    )
    .await;
    assert!(
        st_denied == 404
            || body_denied.contains("UNKNOWN_TOOL")
            || body_denied.contains("\"isError\":true"),
        "core profile must not execute athena_search: status={st_denied} body={body_denied}"
    );
    gw_core.shutdown().await;

    // 2. Full profile: 7 tools listed AND executable
    let gw_full = start_gateway(false, None, false, McpToolsProfile::Full).await;
    let (st_f, _, body_f) = http_req(
        gw_full.addr,
        "POST",
        "/mcp",
        Some(&tok),
        &[],
        Some(&json!({ "jsonrpc": "2.0", "id": 1, "method": "tools/list", "params": {} })),
    )
    .await;
    assert_eq!(st_f, 200);
    let full_json: Value = serde_json::from_str(&body_f).expect("full tools/list");
    let full_names: Vec<&str> = full_json["result"]["tools"]
        .as_array()
        .unwrap()
        .iter()
        .filter_map(|t| t["name"].as_str())
        .collect();
    assert_eq!(
        full_names,
        vec![
            "athena_crawl",
            "athena_extract",
            "athena_fetch",
            "athena_health",
            "athena_map",
            "athena_scrape",
            "athena_search"
        ]
    );

    for (id, tool, args) in [
        (
            10,
            "athena_map",
            json!({ "url": "https://docs.example.org/guide", "include_sitemap": false }),
        ),
        (
            11,
            "athena_crawl",
            json!({ "url": "https://docs.example.org/guide", "limit": 2, "max_depth": 1 }),
        ),
        (12, "athena_search", json!({ "query": "guide", "limit": 3 })),
    ] {
        let (st_call, _, body_call) = http_req(
            gw_full.addr,
            "POST",
            "/mcp",
            Some(&tok),
            &[],
            Some(&json!({
                "jsonrpc": "2.0",
                "id": id,
                "method": "tools/call",
                "params": { "name": tool, "arguments": args }
            })),
        )
        .await;
        assert_eq!(st_call, 200, "full MCP tool {tool} failed: {body_call}");
        let v: Value = serde_json::from_str(&body_call).expect("tool call json");
        assert_eq!(
            v["result"]["isError"],
            json!(false),
            "{tool} returned error: {v}"
        );
    }

    gw_full.shutdown().await;
}

#[tokio::test]
async fn athenad_cli_supports_public_discovery_public_scheme_and_mcp_tools_full() {
    let probe = std::net::TcpListener::bind("127.0.0.1:0").expect("free port");
    let port = probe.local_addr().unwrap().port();
    drop(probe);
    let bind = format!("127.0.0.1:{port}");
    let addr: SocketAddr = bind.parse().unwrap();
    let secret = "athenad-phase5-cli-secret-32bytes!!";

    struct Guard(std::process::Child);
    impl Drop for Guard {
        fn drop(&mut self) {
            if matches!(self.0.try_wait(), Ok(None)) {
                let _ = self.0.kill();
                let _ = self.0.wait();
            }
        }
    }

    let mut guard = Guard(
        std::process::Command::new(env!("CARGO_BIN_EXE_athenad"))
            .args([
                "--bind",
                &bind,
                "--allowed-host",
                &bind,
                "--auth-secret-env",
                "ATHENA_PHASE5_CLI_SECRET",
                "--public-discovery",
                "--public-scheme",
                "https",
                "--mcp-tools",
                "full",
            ])
            .env("ATHENA_PHASE5_CLI_SECRET", secret)
            .stdout(std::process::Stdio::null())
            .stderr(std::process::Stdio::null())
            .spawn()
            .expect("spawn athenad"),
    );

    let deadline = Instant::now() + Duration::from_secs(15);
    while !matches!(
        tokio::time::timeout(Duration::from_secs(1), TcpStream::connect(addr)).await,
        Ok(Ok(_))
    ) {
        assert!(
            guard.0.try_wait().unwrap().is_none(),
            "athenad exited early"
        );
        assert!(Instant::now() < deadline, "athenad bind timeout");
        tokio::time::sleep(Duration::from_millis(25)).await;
    }

    let (st_oa, _, oa_body) = http_req(addr, "GET", "/openapi.json", None, &[], None).await;
    assert_eq!(st_oa, 200);
    let oa: Value = serde_json::from_str(&oa_body).expect("openapi json");
    assert_eq!(oa["servers"][0]["url"], json!(format!("https://{bind}")));

    let tok = issue_hmac_bearer_token(secret.as_bytes(), "cli-full", current_unix_secs());
    let (st_mcp, _, mcp_body) = http_req(
        addr,
        "POST",
        "/mcp",
        Some(&tok),
        &[],
        Some(&json!({ "jsonrpc": "2.0", "id": 1, "method": "tools/list", "params": {} })),
    )
    .await;
    assert_eq!(st_mcp, 200);
    let mcp: Value = serde_json::from_str(&mcp_body).expect("mcp json");
    assert_eq!(mcp["result"]["tools"].as_array().map(Vec::len), Some(7));

    #[cfg(unix)]
    {
        let _ = std::process::Command::new("kill")
            .args(["-TERM", &guard.0.id().to_string()])
            .status();
        let exit_deadline = Instant::now() + Duration::from_secs(5);
        let status = loop {
            if let Some(st) = guard.0.try_wait().expect("try_wait") {
                break st;
            }
            if Instant::now() >= exit_deadline {
                let _ = guard.0.kill();
                let _ = guard.0.wait();
                panic!("athenad hung on SIGTERM after 5s");
            }
            tokio::time::sleep(Duration::from_millis(25)).await;
        };
        assert!(
            status.success(),
            "expected clean SIGTERM exit, got {status}"
        );
    }
}

fn assert_matches_openapi_schema(spec: &Value, schema_name: &str, payload: &Value) {
    let schema = &spec["components"]["schemas"][schema_name];
    assert!(schema.is_object(), "OpenAPI missing schema `{schema_name}`");
    let obj = payload
        .as_object()
        .unwrap_or_else(|| panic!("payload for `{schema_name}` must be JSON object: {payload}"));
    let props = schema["properties"]
        .as_object()
        .unwrap_or_else(|| panic!("schema `{schema_name}` missing properties"));
    if let Some(req) = schema.get("required").and_then(Value::as_array) {
        for field in req {
            let name = field.as_str().expect("required field str");
            assert!(
                obj.contains_key(name),
                "live `{schema_name}` response missing OpenAPI-required field `{name}`: {payload}"
            );
        }
    }
    for key in obj.keys() {
        assert!(
            props.contains_key(key),
            "live `{schema_name}` response contains undeclared field `{key}` not in OpenAPI schema: {payload}"
        );
    }
}

#[tokio::test]
async fn live_responses_satisfy_openapi_schemas_and_cli_core_overrides_env_full() {
    let gw = start_gateway(false, None, false, McpToolsProfile::Core).await;
    let tok = issue_hmac_bearer_token(TEST_SECRET, "openapi-contract", current_unix_secs());

    let (st_oa, _, oa_body) =
        http_req(gw.addr, "GET", "/openapi.json", Some(&tok), &[], None).await;
    assert_eq!(st_oa, 200);
    let spec: Value = serde_json::from_str(&oa_body).expect("openapi json");

    // 1. GET /v2/health
    let (st, _, body) = http_req(gw.addr, "GET", "/v2/health", Some(&tok), &[], None).await;
    assert_eq!(st, 200);
    assert_matches_openapi_schema(
        &spec,
        "HealthResponse",
        &serde_json::from_str(&body).unwrap(),
    );

    // 2. POST /v2/design/extract
    let (st, _, body) = http_req(
        gw.addr,
        "POST",
        "/v2/design/extract",
        Some(&tok),
        &[],
        Some(&json!({ "html": r#"<!doctype html><html lang="en"><head><title>T</title><style>body{color:#111;background:#fff;}</style></head><body><h1>Hi</h1></body></html>"# })),
    )
    .await;
    assert_eq!(st, 200, "design/extract failed: {body}");
    assert_matches_openapi_schema(
        &spec,
        "DesignExtractResponse",
        &serde_json::from_str(&body).unwrap(),
    );

    // 3. POST /v2/design/diff & POST /v2/design/compare using real 32x32 PNG icon from repo
    let png_bytes = std::fs::read(repo_root().join("apps/athena-studio/src-tauri/icons/32x32.png"))
        .expect("read 32x32.png");
    let png_b64 = athena_legal::crypto::base64_encode_std(&png_bytes);
    let (st, _, body) = http_req(
        gw.addr,
        "POST",
        "/v2/design/diff",
        Some(&tok),
        &[],
        Some(&json!({ "expectedPngBase64": png_b64, "actualPngBase64": png_b64 })),
    )
    .await;
    assert_eq!(st, 200, "design/diff failed: {body}");
    assert_matches_openapi_schema(
        &spec,
        "DesignDiffResponse",
        &serde_json::from_str(&body).unwrap(),
    );

    let (st, _, body) = http_req(
        gw.addr,
        "POST",
        "/v2/design/compare",
        Some(&tok),
        &[],
        Some(&json!({ "expectedPngBase64": png_b64, "actualPngBase64": png_b64 })),
    )
    .await;
    assert_eq!(st, 200, "design/compare failed: {body}");
    assert_matches_openapi_schema(
        &spec,
        "DesignCompareResponse",
        &serde_json::from_str(&body).unwrap(),
    );

    // 4. POST /v2/a2ui/surface
    let (st, _, body) = http_req(
        gw.addr,
        "POST",
        "/v2/a2ui/surface",
        Some(&tok),
        &[],
        Some(&json!({ "title": "Contract", "body": "Verified" })),
    )
    .await;
    assert_eq!(st, 200, "a2ui/surface failed: {body}");
    assert_matches_openapi_schema(
        &spec,
        "A2uiSurfaceResponse",
        &serde_json::from_str(&body).unwrap(),
    );

    // 5. POST /v2/qa/run & GET /v2/qa/ledger
    let (st, _, body) = http_req(
        gw.addr,
        "POST",
        "/v2/qa/run",
        Some(&tok),
        &[],
        Some(&json!({ "mode": "static", "html": r#"<!doctype html><html lang="en"><head><title>T</title></head><body><main><h1>Ok</h1></main></body></html>"# })),
    )
    .await;
    assert_eq!(st, 200, "qa/run failed: {body}");
    assert_matches_openapi_schema(
        &spec,
        "QaRunResponse",
        &serde_json::from_str(&body).unwrap(),
    );

    let (st, _, body) = http_req(gw.addr, "GET", "/v2/qa/ledger", Some(&tok), &[], None).await;
    assert_eq!(st, 200, "qa/ledger failed: {body}");
    assert_matches_openapi_schema(
        &spec,
        "QaLedgerResponse",
        &serde_json::from_str(&body).unwrap(),
    );

    // 6. POST /v2/crawl (async) -> GET /v2/crawl/{id} -> DELETE /v2/crawl/{id}
    let (st, _, body) = http_req(
        gw.addr,
        "POST",
        "/v2/crawl",
        Some(&tok),
        &[],
        Some(&json!({ "url": "https://docs.example.org/guide", "async": true, "limit": 2 })),
    )
    .await;
    assert_eq!(st, 202, "async crawl failed: {body}");
    let accepted: Value = serde_json::from_str(&body).unwrap();
    assert_matches_openapi_schema(&spec, "CrawlAsyncAcceptedResponse", &accepted);
    let job_id = accepted["id"].as_str().expect("job id");

    let (st, _, body) = http_req(
        gw.addr,
        "GET",
        &format!("/v2/crawl/{job_id}"),
        Some(&tok),
        &[],
        None,
    )
    .await;
    assert_eq!(st, 200, "crawl status failed: {body}");
    assert_matches_openapi_schema(
        &spec,
        "CrawlJobStatusResponse",
        &serde_json::from_str(&body).unwrap(),
    );

    let (st, _, body) = http_req(
        gw.addr,
        "DELETE",
        &format!("/v2/crawl/{job_id}"),
        Some(&tok),
        &[],
        None,
    )
    .await;
    assert_eq!(st, 200, "crawl cancel failed: {body}");
    assert_matches_openapi_schema(
        &spec,
        "CrawlJobCancelResponse",
        &serde_json::from_str(&body).unwrap(),
    );

    gw.shutdown().await;

    // 7. Verify explicit CLI `--mcp-tools=core` overrides env `ATHENA_MCP_TOOLS=full`
    let probe = std::net::TcpListener::bind("127.0.0.1:0").expect("free port");
    let port = probe.local_addr().unwrap().port();
    drop(probe);
    let bind = format!("127.0.0.1:{port}");
    let addr: SocketAddr = bind.parse().unwrap();
    let secret = "athenad-phase5-override-secret-32b!";

    struct Guard(std::process::Child);
    impl Drop for Guard {
        fn drop(&mut self) {
            if matches!(self.0.try_wait(), Ok(None)) {
                let _ = self.0.kill();
                let _ = self.0.wait();
            }
        }
    }

    let mut guard = Guard(
        std::process::Command::new(env!("CARGO_BIN_EXE_athenad"))
            .args([
                "--bind",
                &bind,
                "--allowed-host",
                &bind,
                "--auth-secret-env",
                "ATHENA_PHASE5_OVERRIDE_SECRET",
                "--mcp-tools",
                "core",
            ])
            .env("ATHENA_PHASE5_OVERRIDE_SECRET", secret)
            .env("ATHENA_MCP_TOOLS", "full")
            .stdout(std::process::Stdio::null())
            .stderr(std::process::Stdio::null())
            .spawn()
            .expect("spawn athenad"),
    );

    let deadline = Instant::now() + Duration::from_secs(15);
    while !matches!(
        tokio::time::timeout(Duration::from_secs(1), TcpStream::connect(addr)).await,
        Ok(Ok(_))
    ) {
        assert!(
            guard.0.try_wait().unwrap().is_none(),
            "athenad exited early"
        );
        assert!(Instant::now() < deadline, "athenad bind timeout");
        tokio::time::sleep(Duration::from_millis(25)).await;
    }

    let tok_cli = issue_hmac_bearer_token(secret.as_bytes(), "cli-core", current_unix_secs());
    let (st_mcp, _, mcp_body) = http_req(
        addr,
        "POST",
        "/mcp",
        Some(&tok_cli),
        &[],
        Some(&json!({ "jsonrpc": "2.0", "id": 1, "method": "tools/list", "params": {} })),
    )
    .await;
    assert_eq!(st_mcp, 200);
    let mcp: Value = serde_json::from_str(&mcp_body).expect("mcp json");
    assert_eq!(
        mcp["result"]["tools"].as_array().map(Vec::len),
        Some(4),
        "explicit --mcp-tools=core MUST override ATHENA_MCP_TOOLS=full: {mcp}"
    );

    #[cfg(unix)]
    {
        let _ = std::process::Command::new("kill")
            .args(["-TERM", &guard.0.id().to_string()])
            .status();
        let exit_deadline = Instant::now() + Duration::from_secs(5);
        let status = loop {
            if let Some(st) = guard.0.try_wait().expect("try_wait") {
                break st;
            }
            if Instant::now() >= exit_deadline {
                let _ = guard.0.kill();
                let _ = guard.0.wait();
                panic!("athenad hung on SIGTERM after 5s");
            }
            tokio::time::sleep(Duration::from_millis(25)).await;
        };
        assert!(
            status.success(),
            "expected clean SIGTERM exit, got {status}"
        );
    }
}
