#![forbid(unsafe_code)]

use athena_mcp::cache::ResponseCache;
use athena_mcp::{
    AuthConfig, current_unix_secs, issue_hmac_bearer_token, sign_tenant_header,
    verify_transport_credentials,
};
use axum::http::{HeaderMap, HeaderValue};
use serde_json::json;

#[test]
fn omega_mcp_001_tenant_revocation_and_legacy_sig_compat() {
    let secret = b"wave5b-mcp-secret-32-bytes-long!!";
    let auth = AuthConfig::new(secret, 300).expect("auth");
    let now = current_unix_secs();

    // Legacy X-Athena-Signature continues working for unrevoked tenant-b.
    let mut hdr_b = HeaderMap::new();
    hdr_b.insert("x-athena-tenant", HeaderValue::from_static("tenant-b"));
    hdr_b.insert(
        "x-athena-signature",
        HeaderValue::from_str(&sign_tenant_header(secret, "tenant-b")).expect("sig"),
    );
    assert_eq!(
        verify_transport_credentials(&hdr_b, &auth, now)
            .expect("unrevoked legacy sig ok")
            .as_str(),
        "tenant-b"
    );

    // Bearer token for tenant-a works before revocation, fails immediately after revocation.
    let tok_a = issue_hmac_bearer_token(secret, "tenant-a", now);
    let mut hdr_a = HeaderMap::new();
    hdr_a.insert(
        "authorization",
        HeaderValue::from_str(&format!("Bearer {tok_a}")).expect("auth hdr"),
    );
    assert_eq!(
        verify_transport_credentials(&hdr_a, &auth, now)
            .expect("pre-revoke ok")
            .as_str(),
        "tenant-a"
    );

    let cache = ResponseCache::new(16, 4096);
    cache.insert("tenant-a", "k1", 200, json!({"secret": "a"}), 64);
    cache.insert("tenant-b", "k1", 200, json!({"ok": "b"}), 64);

    auth.revoke_tenant("tenant-a", now);
    assert!(
        verify_transport_credentials(&hdr_a, &auth, now).is_err(),
        "revoked bearer must fail"
    );
    assert_eq!(cache.invalidate_tenant("tenant-a"), 1);
    assert!(
        cache.get("tenant-a", "k1").is_none(),
        "revoked tenant warm cache must miss"
    );
    assert!(
        cache.get("tenant-b", "k1").is_some(),
        "other tenant cache must stay intact"
    );
    assert_eq!(
        verify_transport_credentials(&hdr_b, &auth, now)
            .expect("tenant-b still ok")
            .as_str(),
        "tenant-b"
    );
}

#[tokio::test]
async fn rev3_http_delete_mcp_session_vs_tenant_revocation() {
    use athena_mcp::server::{HardenedMcpConfig, McpRuntimeState, build_router};
    use athena_mcp::{HostAllowlistPolicy, McpServerConfig, TimeoutPolicy};
    use std::sync::Arc;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::TcpListener;

    let secret = b"wave5b-mcp-delete-secret-32bytes!";
    let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
    let addr = listener.local_addr().expect("addr");
    let host_policy = HostAllowlistPolicy::new([addr.to_string()]).expect("host");
    let auth = AuthConfig::new(secret, 300).expect("auth");
    let cfg = HardenedMcpConfig::new(
        McpServerConfig::default(),
        host_policy,
        auth,
        TimeoutPolicy::default(),
    )
    .expect("cfg");
    let state = McpRuntimeState::from_config(cfg).expect("state");
    let app = build_router(Arc::clone(&state));
    let srv = tokio::spawn(async move {
        let _ = axum::serve(listener, app).await;
    });

    async fn raw_req(addr: std::net::SocketAddr, req: String) -> (u16, String) {
        let mut s = tokio::net::TcpStream::connect(addr).await.expect("connect");
        s.write_all(req.as_bytes()).await.expect("write");
        let mut buf = Vec::new();
        let _ = s.read_to_end(&mut buf).await;
        let text = String::from_utf8_lossy(&buf).to_string();
        let status: u16 = text
            .lines()
            .next()
            .and_then(|l| l.split_whitespace().nth(1))
            .and_then(|c| c.parse().ok())
            .unwrap_or(0);
        let body = text.split_once("\r\n\r\n").map(|(_, b)| b.to_owned()).unwrap_or_default();
        (status, body)
    }

    let now = current_unix_secs();
    let tok_a = issue_hmac_bearer_token(secret, "tenant-a", now);
    let init_body = json!({
        "jsonrpc": "2.0",
        "id": 1,
        "method": "initialize",
        "params": { "protocolVersion": "2025-11-25", "capabilities": {}, "clientInfo": { "name": "t", "version": "1" } }
    })
    .to_string();

    // 1. Initialize two sessions for tenant-a
    let post_init = |tok: &str| {
        format!(
            "POST /mcp HTTP/1.1\r\nHost: {addr}\r\nAuthorization: Bearer {tok}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{init_body}",
            init_body.len()
        )
    };
    let mut s1 = tokio::net::TcpStream::connect(addr).await.expect("c1");
    s1.write_all(post_init(&tok_a).as_bytes()).await.unwrap();
    let mut b1 = Vec::new();
    let _ = s1.read_to_end(&mut b1).await;
    let r1 = String::from_utf8_lossy(&b1);
    let sid1 = r1
        .lines()
        .find(|l| l.to_ascii_lowercase().starts_with("mcp-session-id:"))
        .and_then(|l| l.split_once(':'))
        .map(|(_, v)| v.trim().to_owned())
        .expect("sid1");

    // 2. DELETE /mcp with Mcp-Session-Id terminates only that session, does NOT revoke bearer.
    let del_one = format!(
        "DELETE /mcp HTTP/1.1\r\nHost: {addr}\r\nAuthorization: Bearer {tok_a}\r\nMcp-Session-Id: {sid1}\r\nConnection: close\r\n\r\n"
    );
    let (st_one, body_one) = raw_req(addr, del_one).await;
    assert_eq!(st_one, 200, "session DELETE status: {body_one}");
    let v_one: serde_json::Value = serde_json::from_str(&body_one).expect("json one");
    assert_eq!(v_one["revoked"], false);
    assert_eq!(v_one["terminated"], true);
    let (st_after_one, _) = raw_req(addr, post_init(&tok_a)).await;
    assert_eq!(st_after_one, 200, "bearer must remain valid after single-session DELETE");

    // 3. DELETE /mcp WITHOUT Mcp-Session-Id revokes tenant bearer immediately (next POST -> 401).
    let del_all = format!(
        "DELETE /mcp HTTP/1.1\r\nHost: {addr}\r\nAuthorization: Bearer {tok_a}\r\nConnection: close\r\n\r\n"
    );
    let (st_all, body_all) = raw_req(addr, del_all).await;
    assert_eq!(st_all, 200, "tenant DELETE status: {body_all}");
    let v_all: serde_json::Value = serde_json::from_str(&body_all).expect("json all");
    assert_eq!(v_all["revoked"], true);
    assert_eq!(v_all["tenant_revoked"], true);

    let (st_after_all, body_after_all) = raw_req(addr, post_init(&tok_a)).await;
    assert_eq!(
        st_after_all, 401,
        "revoked bearer must return 401 immediately, got {st_after_all}: {body_after_all}"
    );
    srv.abort();
}
