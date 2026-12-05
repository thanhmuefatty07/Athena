#![forbid(unsafe_code)]

use athena_mcp::{
    AuthConfig, CacheInsertOutcome, CancellationToken, HardenedMcpConfig, HostAllowlistPolicy,
    MCP_PROTOCOL_VERSION, McpServerConfig, McpServerHandle, ResponseCache, TimeoutPolicy,
    canonicalize_host_port, current_unix_secs, enforce_transport_tenant, issue_hmac_bearer_token,
    sign_tenant_header,
};
use serde_json::{Value, json};
use std::net::SocketAddr;
use std::sync::Arc;
use std::time::{Duration, Instant};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};

const TEST_SECRET: &[u8] = b"athena-vnext-mcp-hmac-secret-32bytes!!";

async fn start_test_server(
    timeouts: TimeoutPolicy,
    watchdog_ms: u64,
    explicit_hosts: Option<Vec<String>>,
) -> McpServerHandle {
    let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
    let addr = listener.local_addr().expect("addr");
    let allowed = explicit_hosts.unwrap_or_else(|| vec![addr.to_string()]);
    let host_policy = HostAllowlistPolicy::new(allowed).expect("host policy");
    let auth = AuthConfig::new(TEST_SECRET, 300).expect("auth");
    let mut cfg = HardenedMcpConfig::new(
        McpServerConfig {
            bind_addr: addr.to_string(),
            max_concurrent_requests: 32,
        },
        host_policy,
        auth,
        timeouts,
    )
    .expect("cfg");
    cfg.watchdog_budget = Duration::from_millis(watchdog_ms);
    cfg.allow_test_fixtures = true;
    McpServerHandle::start_with_listener(listener, cfg).expect("start server")
}

async fn send_raw_http(addr: SocketAddr, raw_req: &str) -> (u16, String, String) {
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

async fn post_mcp_bearer(
    addr: SocketAddr,
    host_hdr: &str,
    tenant_id: &str,
    session_id: Option<&str>,
    body: &Value,
) -> (u16, Value) {
    let token = issue_hmac_bearer_token(TEST_SECRET, tenant_id, current_unix_secs());
    let payload = serde_json::to_string(body).expect("json");
    let mut req = format!(
        "POST /mcp HTTP/1.1\r\nHost: {host_hdr}\r\nAuthorization: Bearer {token}\r\nContent-Type: application/json\r\nAccept: application/json, text/event-stream\r\nContent-Length: {}\r\nConnection: close\r\n",
        payload.len()
    );
    if let Some(sid) = session_id {
        req.push_str(&format!("Mcp-Session-Id: {sid}\r\n"));
    }
    req.push_str("\r\n");
    req.push_str(&payload);

    let (status, _, resp_body) = send_raw_http(addr, &req).await;
    let parsed: Value = serde_json::from_str(&resp_body).unwrap_or(json!({ "raw": resp_body }));
    (status, parsed)
}

#[test]
fn unit_f_mcp_01_02_03_and_f_service_01_invariants() {
    // F-MCP-01 canonicalization & zero port wildcard / zero implicit loopback widening
    assert_eq!(
        canonicalize_host_port("[0:0:0:0:0:0:0:1]:8080").expect("v6"),
        "[::1]:8080"
    );
    assert!(canonicalize_host_port("127.0.0.1").is_err());
    assert!(canonicalize_host_port("[::1%eth0]:8080").is_err());
    assert!(HostAllowlistPolicy::new(["127.0.0.1:8080"]).is_ok());

    // F-MCP-02 tenant enforcement helper
    assert_eq!(
        enforce_transport_tenant("tenant-attacker", Some("tenant-victim")),
        Err("TENANT_OVERRIDE_MISMATCH")
    );
    assert_eq!(
        enforce_transport_tenant("tenant-a", Some("tenant-a")),
        Ok("tenant-a")
    );
    assert_eq!(enforce_transport_tenant("tenant-a", None), Ok("tenant-a"));

    // F-MCP-03 zero timeout config rejected fail-closed
    let bad_t = TimeoutPolicy {
        header_read_timeout: Duration::ZERO,
        ..TimeoutPolicy::default()
    };
    assert!(bad_t.validate().is_err());
    let bad_b = TimeoutPolicy {
        backend_execution_timeout: Duration::ZERO,
        ..TimeoutPolicy::default()
    };
    assert!(bad_b.validate().is_err());

    // F-SERVICE-01: 2xx-only cache + mutex-synchronized atomic capacity under concurrency
    let cache = Arc::new(ResponseCache::new(8, 256));
    assert_eq!(
        cache.insert("tenant-a", "k500", 500, json!({"err": true}), 32),
        CacheInsertOutcome::RejectedNon2xx
    );
    assert_eq!(
        cache.insert("tenant-a", "k404", 404, json!({"err": true}), 32),
        CacheInsertOutcome::RejectedNon2xx
    );
    assert_eq!(
        cache.insert("tenant-a", "k200", 200, json!({"ok": true}), 64),
        CacheInsertOutcome::Inserted
    );
    // Strict tenant isolation
    assert!(cache.get("tenant-a", "k200").is_some());
    assert!(cache.get("tenant-b", "k200").is_none());

    let mut handles = Vec::new();
    for t in 0..4usize {
        let c = Arc::clone(&cache);
        handles.push(std::thread::spawn(move || {
            for i in 0..200usize {
                let _ = c.insert(
                    &format!("tenant-{t}"),
                    &format!("key-{i}"),
                    200,
                    json!({"v": i}),
                    48,
                );
                let snap = c.snapshot();
                assert!(snap.retained_bytes_atomic <= snap.max_bytes);
                assert_eq!(snap.retained_bytes_atomic, snap.exact_sum_bytes);
            }
        }));
    }
    for h in handles {
        h.join().expect("thread join");
    }
    let final_snap = cache.snapshot();
    assert!(final_snap.retained_bytes_atomic <= final_snap.max_bytes);
    assert_eq!(final_snap.retained_bytes_atomic, final_snap.exact_sum_bytes);
}

#[tokio::test]
async fn live_f_mcp_01_exact_host_port_allowlist_and_zero_loopback_widening() {
    let srv = start_test_server(TimeoutPolicy::default(), 50, None).await;
    let addr = srv.addr;
    let exact_host = addr.to_string();
    let token = issue_hmac_bearer_token(TEST_SECRET, "tenant-a", current_unix_secs());

    // 1. Exact Host:port allowed
    let (st_ok, body_ok) = post_mcp_bearer(
        addr,
        &exact_host,
        "tenant-a",
        None,
        &json!({"jsonrpc":"2.0","id":1,"method":"initialize"}),
    )
    .await;
    assert_eq!(st_ok, 200);
    assert_eq!(
        body_ok
            .pointer("/result/protocolVersion")
            .and_then(Value::as_str),
        Some(MCP_PROTOCOL_VERSION)
    );

    // 2. Wrong port on same IP => 403
    let wrong_port = format!("127.0.0.1:{}", addr.port().wrapping_add(1).max(1));
    let (st_port, _) = post_mcp_bearer(
        addr,
        &wrong_port,
        "tenant-a",
        None,
        &json!({"jsonrpc":"2.0","id":2,"method":"initialize"}),
    )
    .await;
    assert_eq!(st_port, 403);

    // 3. Implicit loopback widening (`localhost:<port>`) when only `127.0.0.1:<port>` allowed => 403!
    let localhost_same_port = format!("localhost:{}", addr.port());
    let (st_loop, _) = post_mcp_bearer(
        addr,
        &localhost_same_port,
        "tenant-a",
        None,
        &json!({"jsonrpc":"2.0","id":3,"method":"initialize"}),
    )
    .await;
    assert_eq!(st_loop, 403);

    // 4. DNS rebinding host => 403
    let (st_rebind, _) = post_mcp_bearer(
        addr,
        &format!("evil-rebind.attacker.invalid:{}", addr.port()),
        "tenant-a",
        None,
        &json!({"jsonrpc":"2.0","id":4,"method":"initialize"}),
    )
    .await;
    assert_eq!(st_rebind, 403);

    // 5. Duplicate Host header => 403
    let dup_host_req = format!(
        "GET /mcp/diagnostics HTTP/1.1\r\nHost: {exact_host}\r\nHost: attacker.invalid:80\r\nAuthorization: Bearer {token}\r\nConnection: close\r\n\r\n"
    );
    let (st_dup, _, _) = send_raw_http(addr, &dup_host_req).await;
    assert_eq!(st_dup, 403);

    // 6. Forged Origin header => 403
    let bad_origin_req = format!(
        "GET /mcp/diagnostics HTTP/1.1\r\nHost: {exact_host}\r\nOrigin: https://attacker.invalid\r\nAuthorization: Bearer {token}\r\nConnection: close\r\n\r\n"
    );
    let (st_orig, _, _) = send_raw_http(addr, &bad_origin_req).await;
    assert_eq!(st_orig, 403);

    srv.shutdown().await;
}

#[tokio::test]
async fn live_f_mcp_02_authenticated_tenant_binding_and_sub_ms_cancel() {
    let srv = start_test_server(TimeoutPolicy::default(), 50, None).await;
    let addr = srv.addr;
    let host = addr.to_string();

    // 1. Missing credentials => 401
    let unauth_req =
        format!("GET /mcp/diagnostics HTTP/1.1\r\nHost: {host}\r\nConnection: close\r\n\r\n");
    assert_eq!(send_raw_http(addr, &unauth_req).await.0, 401);

    // 2. Unsigned X-Athena-Tenant header => 401
    let unsigned_req = format!(
        "GET /mcp/diagnostics HTTP/1.1\r\nHost: {host}\r\nX-Athena-Tenant: tenant-owner\r\nConnection: close\r\n\r\n"
    );
    assert_eq!(send_raw_http(addr, &unsigned_req).await.0, 401);

    // 3. Signed X-Athena-Tenant + X-Athena-Signature => 200
    let sig = sign_tenant_header(TEST_SECRET, "tenant-owner");
    let signed_req = format!(
        "GET /mcp/diagnostics HTTP/1.1\r\nHost: {host}\r\nX-Athena-Tenant: tenant-owner\r\nX-Athena-Signature: {sig}\r\nConnection: close\r\n\r\n"
    );
    let (st_hdr_ok, _, body_diag) = send_raw_http(addr, &signed_req).await;
    assert_eq!(st_hdr_ok, 200);
    assert!(body_diag.contains("\"tenant-owner\""));

    // 4. Conflicting JSON body `arguments.tenant_id` override => 403!
    let (st_override, body_override) = post_mcp_bearer(
        addr,
        &host,
        "tenant-attacker",
        Some("sess-spoof"),
        &json!({
            "jsonrpc": "2.0",
            "id": "spoof-1",
            "method": "tools/call",
            "params": {
                "name": "athena_fixture",
                "arguments": {
                    "fixture_case": "fast",
                    "tenant_id": "tenant-victim"
                }
            }
        }),
    )
    .await;
    assert_eq!(st_override, 403);
    assert_eq!(
        body_override
            .pointer("/error/message")
            .and_then(Value::as_str),
        Some("TENANT_OVERRIDE_MISMATCH")
    );

    // 5. Cross-tenant `notifications/cancelled` => 403 (BOTH honest attacker & spoofed body tenant_id!),
    //    followed by authorized owner cancel in < 1 ms local propagation!
    let sid = "sess-cancel-proof";
    let host_cl = host.clone();
    let slow_handle = tokio::spawn(async move {
        post_mcp_bearer(
            addr,
            &host_cl,
            "tenant-owner",
            Some(sid),
            &json!({
                "jsonrpc": "2.0",
                "id": "slow-rpc-1",
                "method": "tools/call",
                "params": {
                    "name": "athena_fixture",
                    "arguments": { "fixture_case": "slow_cancel" }
                }
            }),
        )
        .await
    });

    tokio::time::sleep(Duration::from_millis(20)).await;

    // 5a. Attacker authenticated as `tenant-attacker` tries cross-tenant cancel (no body tenant_id) => 403!
    let (st_cross1, body_cross1) = post_mcp_bearer(
        addr,
        &host,
        "tenant-attacker",
        Some(sid),
        &json!({
            "jsonrpc": "2.0",
            "method": "notifications/cancelled",
            "params": { "requestId": "slow-rpc-1" }
        }),
    )
    .await;
    assert_eq!(st_cross1, 403);
    assert_eq!(
        body_cross1
            .pointer("/error/message")
            .and_then(Value::as_str),
        Some("CROSS_TENANT_CANCEL_FORBIDDEN")
    );

    // 5b. Attacker authenticated as `tenant-attacker` spoofs JSON body `params.tenant_id = "tenant-owner"` => 403!
    let (st_cross2, body_cross2) = post_mcp_bearer(
        addr,
        &host,
        "tenant-attacker",
        Some(sid),
        &json!({
            "jsonrpc": "2.0",
            "method": "notifications/cancelled",
            "params": { "requestId": "slow-rpc-1", "tenant_id": "tenant-owner" }
        }),
    )
    .await;
    assert_eq!(st_cross2, 403);
    assert_eq!(
        body_cross2
            .pointer("/error/message")
            .and_then(Value::as_str),
        Some("TENANT_OVERRIDE_MISMATCH")
    );

    // 5c. Local CancellationToken direct propagation benchmark (< 1 ms)
    let local_tok = CancellationToken::new();
    let local_child = local_tok.child_token();
    let t_local = Instant::now();
    local_tok.cancel();
    local_child.cancelled().await;
    assert!(
        t_local.elapsed() < Duration::from_millis(1),
        "local cancel took {:?}",
        t_local.elapsed()
    );

    // 5d. Legitimate owner cancels over live HTTP => 202 and slow RPC returns REQUEST_CANCELLED promptly!
    let t_cancel = Instant::now();
    let (st_owner_cancel, _) = post_mcp_bearer(
        addr,
        &host,
        "tenant-owner",
        Some(sid),
        &json!({
            "jsonrpc": "2.0",
            "method": "notifications/cancelled",
            "params": { "requestId": "slow-rpc-1" }
        }),
    )
    .await;
    assert_eq!(st_owner_cancel, 202);

    let (st_rpc, rpc_body) = slow_handle.await.expect("slow join");
    let cancel_elapsed = t_cancel.elapsed();
    assert_eq!(st_rpc, 200);
    assert_eq!(
        rpc_body.pointer("/error/message").and_then(Value::as_str),
        Some("REQUEST_CANCELLED")
    );
    assert!(
        cancel_elapsed < Duration::from_millis(50),
        "HTTP cancel propagation exceeded 50ms: {cancel_elapsed:?}"
    );
    assert_eq!(
        srv.state
            .cross_tenant_cancel_rejections
            .load(std::sync::atomic::Ordering::Acquire),
        1
    );

    srv.shutdown().await;
}

#[tokio::test]
async fn live_f_mcp_03_slowloris_body_timeout_keepalive_and_413_cap() {
    let timeouts = TimeoutPolicy {
        header_read_timeout: Duration::from_millis(120),
        body_read_timeout: Duration::from_millis(120),
        keep_alive_timeout: Duration::from_millis(150),
        backend_execution_timeout: Duration::from_millis(180),
        max_request_body_bytes: 512,
    };
    let srv = start_test_server(timeouts, 50, None).await;
    let addr = srv.addr;
    let host = addr.to_string();
    let token = issue_hmac_bearer_token(TEST_SECRET, "tenant-a", current_unix_secs());

    // 1. Slowloris partial headers (never sends `\r\n\r\n`) => closed within header_read_timeout!
    let mut slow_hdr = TcpStream::connect(addr).await.expect("connect");
    slow_hdr
        .write_all(format!("GET /mcp/diagnostics HTTP/1.1\r\nHost: {host}\r\n").as_bytes())
        .await
        .expect("write partial");
    let mut sink = [0u8; 64];
    let t0 = Instant::now();
    let read_res = tokio::time::timeout(Duration::from_millis(1_000), slow_hdr.read(&mut sink))
        .await
        .expect("slowloris connection must close before 1s");
    assert!(matches!(read_res, Ok(0) | Err(_)));
    assert!(t0.elapsed() < Duration::from_millis(600));

    // 2. Slow-POST body stall (headers complete, body stalls mid-stream) => HTTP 408 Request Timeout!
    let mut slow_body = TcpStream::connect(addr).await.expect("connect");
    let req_hdrs = format!(
        "POST /mcp HTTP/1.1\r\nHost: {host}\r\nAuthorization: Bearer {token}\r\nContent-Type: application/json\r\nContent-Length: 256\r\nConnection: close\r\n\r\n{{\"jsonrpc\":"
    );
    slow_body
        .write_all(req_hdrs.as_bytes())
        .await
        .expect("write");
    let mut resp_buf = Vec::new();
    let _ = tokio::time::timeout(
        Duration::from_millis(1_000),
        slow_body.read_to_end(&mut resp_buf),
    )
    .await
    .expect("slow body must receive 408");
    let resp_str = String::from_utf8_lossy(&resp_buf);
    assert!(
        resp_str.starts_with("HTTP/1.1 408"),
        "expected HTTP 408 on slow body, got: {resp_str}"
    );

    // 3. Oversize request body (> 512 bytes) => HTTP 413 Payload Too Large!
    let big_payload = format!(
        r#"{{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{{"name":"athena_extract","arguments":{{"html":"{}"}}}}}}"#,
        "A".repeat(700)
    );
    let big_req = format!(
        "POST /mcp HTTP/1.1\r\nHost: {host}\r\nAuthorization: Bearer {token}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{big_payload}",
        big_payload.len()
    );
    let (st_413, _, _) = send_raw_http(addr, &big_req).await;
    assert_eq!(st_413, 413);

    // 4. Keep-alive idle timeout closes idle socket cleanly!
    let mut ka = TcpStream::connect(addr).await.expect("connect");
    let ka_req = format!(
        "GET /healthz HTTP/1.1\r\nHost: {host}\r\nAuthorization: Bearer {token}\r\nConnection: keep-alive\r\n\r\n"
    );
    ka.write_all(ka_req.as_bytes()).await.expect("write ka");
    let mut first_resp = [0u8; 512];
    let n = tokio::time::timeout(Duration::from_millis(500), ka.read(&mut first_resp))
        .await
        .expect("read healthz")
        .expect("read ok");
    assert!(n > 0);
    // Now stay idle past keep_alive_timeout (150ms) => server must close socket!
    let mut ka_eof = [0u8; 64];
    let ka_close = tokio::time::timeout(Duration::from_millis(1_000), ka.read(&mut ka_eof))
        .await
        .expect("keep-alive must time out");
    assert!(matches!(ka_close, Ok(0) | Err(_)));

    // 5. Backend execution deadline (180 ms) terminates uncancelled slow_cancel => HTTP 504!
    let (st_504, body_504) = post_mcp_bearer(
        addr,
        &host,
        "tenant-a",
        None,
        &json!({
            "jsonrpc": "2.0",
            "id": "timeout-1",
            "method": "tools/call",
            "params": {
                "name": "athena_fixture",
                "arguments": { "fixture_case": "slow_cancel" }
            }
        }),
    )
    .await;
    assert_eq!(st_504, 504);
    assert_eq!(
        body_504.pointer("/error/message").and_then(Value::as_str),
        Some("BACKEND_EXECUTION_TIMEOUT")
    );

    srv.shutdown().await;
}

#[tokio::test]
async fn live_suite_c8_50ms_poison_pill_watchdog_and_f_service_01_2xx_cache() {
    let srv = start_test_server(TimeoutPolicy::default(), 50, None).await;
    let addr = srv.addr;
    let host = addr.to_string();

    // F-SERVICE-01 live HTTP proof: upstream 500 is NEVER cached, while 200 IS cached!
    let (st_500, _) = post_mcp_bearer(
        addr,
        &host,
        "tenant-a",
        None,
        &json!({
            "jsonrpc": "2.0",
            "id": "c-500",
            "method": "tools/call",
            "params": {
                "name": "athena_fixture",
                "arguments": { "fixture_case": "upstream_500", "cache_key": "shared-k" }
            }
        }),
    )
    .await;
    assert_eq!(st_500, 200);
    assert_eq!(srv.state.cache.snapshot().entries, 0);

    let (st_200, _) = post_mcp_bearer(
        addr,
        &host,
        "tenant-a",
        None,
        &json!({
            "jsonrpc": "2.0",
            "id": "c-200",
            "method": "tools/call",
            "params": {
                "name": "athena_fixture",
                "arguments": { "fixture_case": "fast", "cache_key": "good-k" }
            }
        }),
    )
    .await;
    assert_eq!(st_200, 200);
    assert_eq!(srv.state.cache.snapshot().entries, 1);

    // Suite C8 live HTTP proof: 4 concurrent poison pills quarantined at ~50 ms while 16
    // concurrent benign requests succeed cleanly without starvation!
    let mut poison_tasks = Vec::new();
    for i in 0..4usize {
        let h = host.clone();
        poison_tasks.push(tokio::spawn(async move {
            let t0 = Instant::now();
            let (st, val) = post_mcp_bearer(
                addr,
                &h,
                "tenant-poison",
                None,
                &json!({
                    "jsonrpc": "2.0",
                    "id": format!("poison-{i}"),
                    "method": "tools/call",
                    "params": {
                        "name": "athena_fixture",
                        "arguments": { "fixture_case": "poison_pill" }
                    }
                }),
            )
            .await;
            (st, val, t0.elapsed())
        }));
    }

    let mut benign_tasks = Vec::new();
    for i in 0..16usize {
        let h = host.clone();
        benign_tasks.push(tokio::spawn(async move {
            let t0 = Instant::now();
            let (st, val) = post_mcp_bearer(
                addr,
                &h,
                "tenant-benign",
                None,
                &json!({
                    "jsonrpc": "2.0",
                    "id": format!("benign-{i}"),
                    "method": "tools/call",
                    "params": {
                        "name": "athena_extract",
                        "arguments": {
                            "html": "<html><body><h1>Healthy</h1><p>Fast prose</p></body></html>",
                            "base_url": "https://docs.example/"
                        }
                    }
                }),
            )
            .await;
            (st, val, t0.elapsed())
        }));
    }

    let mut quarantined = 0usize;
    for t in poison_tasks {
        let (st, val, elapsed) = t.await.expect("poison join");
        assert_eq!(st, 200);
        assert_eq!(
            val.pointer("/error/message").and_then(Value::as_str),
            Some("WATCHDOG_QUARANTINED")
        );
        assert!(
            elapsed < Duration::from_millis(250),
            "poison pill quarantine took too long: {elapsed:?}"
        );
        quarantined += 1;
    }
    assert_eq!(quarantined, 4);

    let mut benign_ok = 0usize;
    for t in benign_tasks {
        let (st, val, elapsed) = t.await.expect("benign join");
        assert_eq!(st, 200);
        assert!(val.get("error").is_none(), "benign request failed: {val}");
        assert!(
            elapsed < Duration::from_millis(150),
            "benign request starved by poison pills: {elapsed:?}"
        );
        benign_ok += 1;
    }
    assert_eq!(benign_ok, 16);
    assert_eq!(srv.state.watchdog.metrics().quarantined, 4);

    srv.shutdown().await;
}
