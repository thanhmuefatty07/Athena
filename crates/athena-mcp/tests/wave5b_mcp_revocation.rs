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
