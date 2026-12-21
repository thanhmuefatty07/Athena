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
