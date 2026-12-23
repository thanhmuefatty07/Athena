#![forbid(unsafe_code)]

use athena_net::cache::{
    CacheConfig, CachedSource, InsertOutcome, LookupResult, PreparedRank, RevalidationOutcome,
    SourceKey, TrackedSourceCache,
};
use athena_net::ip_policy::{SsrfPolicy, validate_redirect_target};
use std::sync::{Arc, Barrier};
use std::thread;
use url::Url;

#[test]
fn omega_net_001_toctou_stale_prepared_rank_cannot_poison_replaced_entry() {
    let cache = Arc::new(TrackedSourceCache::new(CacheConfig::default()));
    let key = SourceKey::new(
        "https://example.org/doc",
        "tenant-a",
        "default",
        false,
        false,
    );
    assert_eq!(
        cache.insert(
            key.clone(),
            CachedSource::with_exact_base_bytes(Some("\"v1\"".to_owned()), 10, 256),
            10,
        ),
        InsertOutcome::Inserted
    );

    let entered_build = Arc::new(Barrier::new(2));
    let replaced_v2 = Arc::new(Barrier::new(2));

    let c1 = Arc::clone(&cache);
    let k1 = key.clone();
    let b1 = Arc::clone(&entered_build);
    let b2 = Arc::clone(&replaced_v2);
    let t1 = thread::spawn(move || {
        c1.get_or_init_prepared_rank(&k1, 11, |_src| {
            b1.wait();
            b2.wait();
            // Stale PreparedRank built from v1 (chunk_count = 1, 111 bytes payload marker).
            PreparedRank::with_retained_bytes(1, 111)
        })
    });

    entered_build.wait();
    // Replace v1 with v2 while Thread 1 is outside the lock building v1's PreparedRank.
    assert_eq!(
        cache.insert(
            key.clone(),
            CachedSource::with_exact_base_bytes(Some("\"v2\"".to_owned()), 20, 512),
            20,
        ),
        InsertOutcome::Updated
    );
    replaced_v2.wait();
    let _outcome = t1.join().expect("t1 join");

    // Verify v2 does NOT carry v1's stale PreparedRank (chunk_count = 1 / 111 bytes).
    if let LookupResult::FreshHit(src) = cache.lookup(&key, 21) {
        assert_eq!(src.etag.as_deref(), Some("\"v2\""));
        assert!(
            src.prepared_rank.is_none(),
            "stale v1 PreparedRank poisoned v2 entry: {:?}",
            src.prepared_rank
        );
        assert_eq!(
            src.prepared_rank_bytes, 0,
            "stale prepared_rank_bytes attached to v2"
        );
    } else {
        panic!("expected FreshHit on v2");
    }
}

#[test]
fn omega_net_002_and_007_304_unstoreable_and_lookup_vary_fail_closed() {
    let cache = TrackedSourceCache::new(CacheConfig::default());
    let key = SourceKey::new(
        "https://example.org/vary",
        "tenant-a",
        "default",
        false,
        false,
    );
    let mut src = CachedSource::with_exact_base_bytes(Some("\"v1\"".to_owned()), 10, 256);
    src.vary = Some("Accept-Language".to_owned());
    src.request_vary_headers = vec![("accept-language".to_owned(), "en-US".to_owned())];
    assert_eq!(cache.insert(key.clone(), src, 10), InsertOutcome::Inserted);

    // OMEGA-NET-007: lookup() without request headers MUST fail closed on Vary entries.
    assert!(
        matches!(cache.lookup(&key, 11), LookupResult::Miss),
        "lookup() without req_headers must miss on Vary-tagged entries"
    );

    // OMEGA-NET-002: 304 returning Cache-Control: private="Authorization" or no-store MUST evict.
    let outcome = cache.record_revalidated_304_with_headers(
        &key,
        Some("\"v1\""),
        &[(
            "cache-control".to_owned(),
            "private=\"Authorization\"".to_owned(),
        )],
        12,
    );
    assert!(
        !matches!(outcome, RevalidationOutcome::Refreshed { .. }),
        "304 with private=\"...\" must invalidate entry, got {outcome:?}"
    );
    assert!(matches!(
        cache.lookup_rfc9111(
            &key,
            &[("accept-language".to_owned(), "en-US".to_owned())],
            13
        ),
        LookupResult::Miss
    ));
}

#[test]
fn omega_net_003_redirect_obscure_ip_rejected_before_join() {
    let mut policy = SsrfPolicy::strict();
    policy.allow_ip_literals = true;
    let cur = Url::parse("https://example.com/start").expect("url");
    let res = validate_redirect_target(&cur, "//134744072/", &policy);
    assert!(
        res.is_err(),
        "obscure decimal IP redirect must be rejected before Url::join: {res:?}"
    );
}

#[test]
fn omega_mcp_001_source_cache_invalidate_tenant_clears_only_target_tenant() {
    let cache = TrackedSourceCache::new(CacheConfig::default());
    let ka = SourceKey::new("https://example.org/a", "tenant-a", "default", false, false);
    let kb = SourceKey::new("https://example.org/a", "tenant-b", "default", false, false);
    cache.insert(
        ka.clone(),
        CachedSource::with_exact_base_bytes(Some("\"a\"".to_owned()), 1, 128),
        1,
    );
    cache.insert(
        kb.clone(),
        CachedSource::with_exact_base_bytes(Some("\"b\"".to_owned()), 1, 128),
        1,
    );
    assert_eq!(cache.invalidate_tenant("tenant-a"), 1);
    assert!(matches!(cache.lookup(&ka, 2), LookupResult::Miss));
    assert!(matches!(cache.lookup(&kb, 2), LookupResult::FreshHit(_)));
    let snap = cache.accounting_snapshot();
    assert_eq!(snap.entries, 1);
    assert_eq!(snap.retained_bytes, snap.exact_sum_bytes);
}

#[test]
fn rev3_redirect_backslash_and_scheme_relative_obscure_ip_rejected() {
    let mut policy = SsrfPolicy::strict();
    policy.allow_ip_literals = true;
    let cur_https = Url::parse("https://example.com/start").expect("url");
    for loc in [
        "/\\134744072/",
        "\\\\134744072/",
        "http:134744072/",
        "https:\\\\134744072/",
        "https:/\\0177.0.0.1/",
        "https:/0x7f000001/",
    ] {
        let res = validate_redirect_target(&cur_https, loc, &policy);
        assert!(
            res.is_err(),
            "obscure redirect {loc:?} must be rejected: {res:?}"
        );
    }
}

#[tokio::test]
async fn rev3_cross_origin_redirect_strips_signature_headers() {
    use athena_core::traits::EgressRequest;
    use athena_net::NetConfig;
    use athena_net::http::HardenedHttpTransport;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::TcpListener;

    // Server 2 captures headers received after cross-origin redirect.
    let srv2 = TcpListener::bind("127.0.0.1:0").await.expect("bind srv2");
    let addr2 = srv2.local_addr().expect("addr2");
    let captured = std::sync::Arc::new(tokio::sync::Mutex::new(String::new()));
    let cap_clone = std::sync::Arc::clone(&captured);
    let t2 = tokio::spawn(async move {
        if let Ok((mut s, _)) = srv2.accept().await {
            let mut buf = vec![0u8; 4096];
            let n = s.read(&mut buf).await.unwrap_or(0);
            *cap_clone.lock().await = String::from_utf8_lossy(&buf[..n]).to_ascii_lowercase();
            let _ = s
                .write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nok")
                .await;
        }
    });

    // Server 1 issues 302 cross-origin redirect to Server 2 (different port = different origin).
    let srv1 = TcpListener::bind("127.0.0.1:0").await.expect("bind srv1");
    let addr1 = srv1.local_addr().expect("addr1");
    let loc = format!("http://127.0.0.1:{}/target", addr2.port());
    let t1 = tokio::spawn(async move {
        if let Ok((mut s, _)) = srv1.accept().await {
            let mut buf = vec![0u8; 4096];
            let _ = s.read(&mut buf).await;
            let resp = format!(
                "HTTP/1.1 302 Found\r\nLocation: {loc}\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"
            );
            let _ = s.write_all(resp.as_bytes()).await;
        }
    });

    let mut policy = SsrfPolicy::loopback_for_tests(false);
    policy.https_only = false;
    let cfg = NetConfig::default();
    let transport = HardenedHttpTransport::new(cfg, policy);
    let req = EgressRequest {
        url: Url::parse(&format!("http://127.0.0.1:{}/start", addr1.port())).expect("url"),
        method: "GET".to_owned(),
        headers: vec![
            ("signature".to_owned(), "sig1=:AAAA:".to_owned()),
            (
                "signature-input".to_owned(),
                "sig1=(\"@authority\")".to_owned(),
            ),
            (
                "signature-agent".to_owned(),
                "\"https://agent.example\"".to_owned(),
            ),
            ("x-safe-header".to_owned(), "keep-me".to_owned()),
        ],
        conditional_etag: None,
        conditional_last_modified: None,
        accept_markdown: false,
        timeout_ms: 5000,
        max_body_bytes: 1024,
        tenant_partition: "rev3-test".to_owned(),
    };
    let resp = transport
        .fetch_http_with_redirects(req, 3)
        .await
        .expect("redirect fetch ok");
    assert_eq!(resp.status, 200);
    let _ = tokio::join!(t1, t2);
    let hdrs = captured.lock().await;
    assert!(!hdrs.contains("\nsignature:"), "signature leaked: {hdrs}");
    assert!(
        !hdrs.contains("\nsignature-input:"),
        "signature-input leaked: {hdrs}"
    );
    assert!(
        !hdrs.contains("\nsignature-agent:"),
        "signature-agent leaked: {hdrs}"
    );
    assert!(
        hdrs.contains("x-safe-header: keep-me"),
        "benign header lost: {hdrs}"
    );
}
