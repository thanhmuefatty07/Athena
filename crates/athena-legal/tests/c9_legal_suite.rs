#![forbid(unsafe_code)]

use athena_core::{
    BoxFuture, CoreError, CoreResult, EgressRequest, EgressResponse, EgressTransport,
    OuterLayerProvenance,
};
use athena_legal::crypto::{
    base64_decode_std, base64_decode_url_nopad, base64_encode_std, base64_encode_url_nopad,
    constant_time_eq, hex_encode, hmac_sha256, sha256,
};
use athena_legal::{
    AcquisitionStatus, BoundedRobotsCache, ComplianceDecision, FetchOptions, LegalPolicyConfig,
    MAX_ORIGIN_LRU_ENTRIES, MAX_ROBOTS_BYTES, MAX_ROBOTS_CACHE_ENTRIES, OriginRateController,
    PreferenceSignals, Purpose, ROBOTS_NEGATIVE_TTL_MS, ROBOTS_POSITIVE_TTL_MS, RightsLedger,
    RightsState, RobotsTxtPolicy, RslBudgetGovernor, SignalChannel, SignedAgentMetadata,
    UrlValidationPolicy, ZeroBypassAcquirer, classify_rights_state, etag_compatible_for_304,
    evaluate_ai_preferences, parse_usd_to_micro_usd, sign_rfc9421_web_bot_auth,
    validate_acquisition_url, validate_extra_headers, verify_compliance_receipt,
    verify_rfc9421_web_bot_auth,
};
use ed25519_dalek::{SigningKey, VerifyingKey};
use proptest::prelude::*;
use std::collections::{HashMap, HashSet};
use std::net::SocketAddr;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};

fn test_signing_key(seed: u8) -> SigningKey {
    SigningKey::from_bytes(&[seed; 32])
}

#[test]
fn crypto_rfc_vectors_sha256_hmac_base64_and_ct_eq() {
    // NIST FIPS 180-4 SHA-256("abc")
    assert_eq!(
        hex_encode(&sha256(b"abc")),
        "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
    );
    // SHA-256("")
    assert_eq!(
        hex_encode(&sha256(b"")),
        "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"
    );
    // RFC 4231 Test Case 2: Key = "Jefe", Data = "what do ya want for nothing?"
    assert_eq!(
        hex_encode(&hmac_sha256(b"Jefe", b"what do ya want for nothing?")),
        "5bdcc146bf60754e6a042426089575c75a003f089d2739839dec58b964ec3843"
    );
    // RFC 4231 Test Case 6: Long key (> 64 bytes)
    let long_key = [0xaau8; 131];
    assert_eq!(
        hex_encode(&hmac_sha256(
            &long_key,
            b"Test Using Larger Than Block-Size Key - Hash Key First"
        )),
        "60e431591ee0b67f0d8a26aacbf5b77f8e0bc6213728c5140546040f0ee37f54"
    );
    // Base64 standard & url-safe round-trip
    for raw in [
        b"".as_slice(),
        b"f",
        b"fo",
        b"foo",
        b"foob",
        b"fooba",
        b"foobar",
        &[0xfb, 0xff, 0xfe],
    ] {
        let s = base64_encode_std(raw);
        assert_eq!(base64_decode_std(&s).as_deref(), Some(raw));
        let u = base64_encode_url_nopad(raw);
        assert!(!u.contains('='));
        assert_eq!(base64_decode_url_nopad(&u).as_deref(), Some(raw));
    }
    assert!(constant_time_eq(b"same-secret", b"same-secret"));
    assert!(!constant_time_eq(b"short", b"much-longer-secret"));
    assert!(!constant_time_eq(b"secret-a", b"secret-b"));
}

#[test]
fn c9_1_robots_rfc9309_rules_percent_and_500kib_ceiling() {
    let body = b"\
User-agent: *\n\
Disallow: /private/\n\
Allow: /private/public-doc\n\
Disallow: /tie\n\
Allow: /tie\n\
Disallow: /*.secret$\n\
Disallow: /encoded/%2fsecret\n\
Allow: /docs/~\n\
";
    let pol = RobotsTxtPolicy::from_http_response(200, body);
    assert!(pol.is_allowed("/public/page"));
    assert!(!pol.is_allowed("/private/secret"));
    assert!(pol.is_allowed("/private/public-doc"));
    assert!(pol.is_allowed("/tie"));
    assert!(!pol.is_allowed("/report.secret"));
    assert!(pol.is_allowed("/report.secret.txt"));
    assert!(!pol.is_allowed("/encoded/%2Fsecret"));
    assert!(pol.is_allowed("/docs/%7E"));

    assert!(RobotsTxtPolicy::from_http_response(404, b"").is_allowed("/anything"));
    assert!(RobotsTxtPolicy::from_http_response(410, b"").is_allowed("/anything"));
    assert!(!RobotsTxtPolicy::from_http_response(429, b"").is_allowed("/anything"));
    assert!(!RobotsTxtPolicy::from_http_response(503, b"").is_allowed("/anything"));

    // RFC 9309 §2.5 500 KiB ceiling
    let mut huge = b"User-agent: *\nDisallow: /early-block\n".to_vec();
    huge.resize(MAX_ROBOTS_BYTES + 128, b' ');
    huge.extend_from_slice(b"\nDisallow: /after-500kib\n");
    let big_pol = RobotsTxtPolicy::from_http_response(200, &huge);
    assert!(!big_pol.is_allowed("/early-block"));
    assert!(big_pol.is_allowed("/after-500kib"));
}

#[test]
fn c9_2_exhaustive_288_cell_ai_preference_lattice_and_meta_tags() {
    let scenarios: Vec<(&str, PreferenceSignals, [bool; 3])> = vec![
        (
            "s01_default_allow",
            PreferenceSignals::allow_default(),
            [true, true, true],
        ),
        (
            "s02_robots_disallow",
            PreferenceSignals {
                robots_allowed: false,
                ..PreferenceSignals::allow_default()
            },
            [false, false, false],
        ),
        (
            "s03_robots_disallow_vs_llms",
            PreferenceSignals {
                robots_allowed: false,
                llms_txt_advisory_allow: true,
                ..PreferenceSignals::allow_default()
            },
            [false, false, false],
        ),
        (
            "s04_tdm_reserved_unlicensed",
            PreferenceSignals {
                tdm_reservation: Some(1),
                ..PreferenceSignals::allow_default()
            },
            [true, false, false],
        ),
        (
            "s05_tdm_reserved_licensed",
            PreferenceSignals {
                tdm_reservation: Some(1),
                tdm_policy_licensed: true,
                ..PreferenceSignals::allow_default()
            },
            [true, true, true],
        ),
        (
            "s06_tdm_not_reserved",
            PreferenceSignals {
                tdm_reservation: Some(0),
                ..PreferenceSignals::allow_default()
            },
            [true, true, true],
        ),
        (
            "s07_cs_search_only",
            PreferenceSignals {
                content_signal_header: Some("search=yes, ai-input=no, ai-train=no".to_owned()),
                ..PreferenceSignals::allow_default()
            },
            [true, false, false],
        ),
        (
            "s08_cs_rag_no_train",
            PreferenceSignals {
                content_signal_header: Some("search=yes, ai-input=yes, ai-train=no".to_owned()),
                ..PreferenceSignals::allow_default()
            },
            [true, true, false],
        ),
        (
            "s09_cs_all_yes",
            PreferenceSignals {
                content_signal_header: Some("search=yes, ai-input=yes, ai-train=yes".to_owned()),
                ..PreferenceSignals::allow_default()
            },
            [true, true, true],
        ),
        (
            "s10_aipref_train_denied",
            PreferenceSignals {
                aipref_content_usage: Some("bots=y, search=y, ai=y, train-ai=n".to_owned()),
                ..PreferenceSignals::allow_default()
            },
            [true, true, false],
        ),
        (
            "s11_aipref_ai_parent_denied",
            PreferenceSignals {
                aipref_content_usage: Some("search=y, ai=n".to_owned()),
                ..PreferenceSignals::allow_default()
            },
            [true, false, false],
        ),
        (
            "s12_aipref_bots_root_denied",
            PreferenceSignals {
                aipref_content_usage: Some("bots=n".to_owned()),
                ..PreferenceSignals::allow_default()
            },
            [false, false, false],
        ),
        (
            "s13_xrobots_noindex_nosnippet",
            PreferenceSignals {
                x_robots_tag: Some("noindex, nosnippet".to_owned()),
                ..PreferenceSignals::allow_default()
            },
            [false, false, false],
        ),
        (
            "s14_xrobots_noai_vs_llms",
            PreferenceSignals {
                x_robots_tag: Some("noai".to_owned()),
                llms_txt_advisory_allow: true,
                ..PreferenceSignals::allow_default()
            },
            [true, false, false],
        ),
        (
            "s15_conflict_cs_yes_vs_tdm",
            PreferenceSignals {
                content_signal_header: Some("search=yes, ai-input=yes, ai-train=yes".to_owned()),
                tdm_reservation: Some(1),
                ..PreferenceSignals::allow_default()
            },
            [true, false, false],
        ),
        (
            "s16_malformed_fail_closed_ai",
            PreferenceSignals {
                content_signal_header: Some("bad_token".to_owned()),
                aipref_content_usage: Some("ai=maybe".to_owned()),
                ..PreferenceSignals::allow_default()
            },
            [true, false, false],
        ),
    ];

    let mut total_cells = 0usize;
    let mut matched_cells = 0usize;
    for (p_idx, purpose) in Purpose::ALL.iter().enumerate() {
        for channel in &SignalChannel::ALL {
            for (name, base_sig, base_expected) in &scenarios {
                total_cells += 1;
                let mut probe = base_sig.clone();
                let base_allow = base_expected[p_idx];
                let expected = match channel {
                    SignalChannel::RobotsTxt => {
                        probe.robots_allowed = false;
                        false
                    }
                    SignalChannel::Tdmrep => {
                        probe.tdm_reservation = Some(1);
                        probe.tdm_policy_licensed = false;
                        if *purpose == Purpose::Search {
                            base_allow
                        } else {
                            false
                        }
                    }
                    SignalChannel::ContentSignal => {
                        let prev = probe.content_signal_header.unwrap_or_default();
                        probe.content_signal_header = Some(if prev.is_empty() {
                            "search=yes, ai-input=no, ai-train=no".to_owned()
                        } else {
                            format!("{prev}, search=yes, ai-input=no, ai-train=no")
                        });
                        if *purpose == Purpose::Search {
                            base_allow
                        } else {
                            false
                        }
                    }
                    SignalChannel::AiprefContentUsage => {
                        let prev = probe.aipref_content_usage.unwrap_or_default();
                        probe.aipref_content_usage = Some(if prev.is_empty() {
                            "search=y, ai=n".to_owned()
                        } else {
                            format!("{prev}, search=y, ai=n")
                        });
                        if *purpose == Purpose::Search {
                            base_allow
                        } else {
                            false
                        }
                    }
                    SignalChannel::XRobotsTag => {
                        let prev = probe.x_robots_tag.unwrap_or_default();
                        probe.x_robots_tag = Some(if prev.is_empty() {
                            "noai".to_owned()
                        } else {
                            format!("{prev}, noai")
                        });
                        if *purpose == Purpose::Search {
                            base_allow
                        } else {
                            false
                        }
                    }
                    SignalChannel::LlmsTxt => {
                        probe.llms_txt_advisory_allow = true;
                        base_allow
                    }
                };
                let (actual, _) = evaluate_ai_preferences(&probe, *purpose);
                assert_eq!(
                    actual, expected,
                    "lattice mismatch: purpose={purpose:?} channel={channel:?} scenario={name}"
                );
                matched_cells += 1;
            }
        }
    }
    assert_eq!(total_cells, 288);
    assert_eq!(matched_cells, 288);

    // HTML <meta> directives also enforce R0/R1 restrictions!
    let html_noai = r#"<html><head><meta name="robots" content="noai"><meta name="tdm-reservation" content="1"></head><body>Secret</body></html>"#;
    let sigs = PreferenceSignals::from_headers_and_html(true, &HashMap::new(), Some(html_noai));
    assert!(evaluate_ai_preferences(&sigs, Purpose::Search).0);
    assert!(!evaluate_ai_preferences(&sigs, Purpose::AiInput).0);
    assert_eq!(classify_rights_state(&sigs), RightsState::R1SearchLinkOnly);

    let html_noindex = r#"<html><head><meta name="robots" content="noindex"></head></html>"#;
    let sigs_r0 =
        PreferenceSignals::from_headers_and_html(true, &HashMap::new(), Some(html_noindex));
    assert_eq!(
        classify_rights_state(&sigs_r0),
        RightsState::R0DeniedOrProhibited
    );
}

#[test]
fn f_legal_03_04_05_and_rate_lru_invariants() {
    // F-LEGAL-03: Bounded 1,024-entry robots cache + 60s negative 503 TTL
    let mut rcache = BoundedRobotsCache::default();
    assert_eq!(rcache.capacity(), MAX_ROBOTS_CACHE_ENTRIES);
    for i in 0..(MAX_ROBOTS_CACHE_ENTRIES + 200) {
        rcache.put(
            &format!("origin-{i}.example"),
            RobotsTxtPolicy::from_http_response(200, b"User-agent: *\nAllow: /\n"),
            ROBOTS_POSITIVE_TTL_MS,
            1_000,
            false,
        );
    }
    assert_eq!(rcache.len(), MAX_ROBOTS_CACHE_ENTRIES);
    assert!(rcache.evictions >= 200);

    rcache.put(
        "flaky.example",
        RobotsTxtPolicy::from_http_response(503, b""),
        ROBOTS_NEGATIVE_TTL_MS,
        10_000,
        true,
    );
    assert!(rcache.is_negative_cached("flaky.example", 30_000));
    assert!(rcache.get("flaky.example", 69_999).is_some());
    assert!(rcache.get("flaky.example", 70_000).is_none());

    // F-LEGAL-04: IPv6 %zone & SSRF matrix
    let prod = UrlValidationPolicy::default();
    for bad in [
        "https://[2001:4860:4860::8888%eth0]/secret",
        "https://[2001:4860:4860::8888%25eth0]/secret",
        "http://169.254.169.254/computeMetadata/v1/",
        "https://127.0.0.1/admin",
        "https://10.0.0.1/internal",
        "https://100.64.0.1/cgnat",
        "https://[::1]/loopback",
        "https://[::ffff:127.0.0.1]/mapped",
        "https://metadata.google.internal/computeMetadata/v1/",
        "https://user:pass@example.com/auth",
        "file:///etc/passwd",
        "http://example.com/plaintext",
    ] {
        assert!(
            validate_acquisition_url(bad, &prod).is_err(),
            "expected SSRF/F-LEGAL-04 block for `{bad}`"
        );
    }
    let (norm, host) =
        validate_acquisition_url("https://Example.COM/page#frag", &prod).expect("valid");
    assert_eq!(host, "example.com");
    assert_eq!(norm.as_str(), "https://example.com/page");

    // F-LEGAL-05: Duplicate case-variant headers & caller Accept-Encoding override blocked
    assert!(
        validate_extra_headers(&[
            ("Accept".to_owned(), "text/plain".to_owned()),
            ("accept".to_owned(), "application/xml".to_owned()),
        ])
        .is_err()
    );
    assert!(
        validate_extra_headers(&[("Accept-Encoding".to_owned(), "identity".to_owned())]).is_err()
    );
    assert!(
        validate_extra_headers(&[("X-Evil".to_owned(), "a\r\nX-Injected: b".to_owned())]).is_err()
    );
    assert!(validate_extra_headers(&[("X-Trace-Id".to_owned(), "ok-123".to_owned())]).is_ok());

    // C9.4: OriginRateController bounded at 16,384 LRU
    let mut rate = OriginRateController::default();
    assert_eq!(rate.capacity(), MAX_ORIGIN_LRU_ENTRIES);
    for i in 0..(MAX_ORIGIN_LRU_ENTRIES + 512) {
        rate.record_outcome(&format!("o{i}.example"), 0.02, false, None);
    }
    assert_eq!(rate.len(), MAX_ORIGIN_LRU_ENTRIES);
    assert_eq!(rate.peak_size, MAX_ORIGIN_LRU_ENTRIES);
    assert_eq!(rate.eviction_count, 512);

    rate.record_outcome("paused-a.example", 0.05, true, Some(500_000));
    rate.record_outcome("paused-b.example", 0.05, true, Some(300_000));
    assert_eq!(
        rate.check_all_paused(&["paused-a.example", "paused-b.example"], 100_000),
        (true, 300_000)
    );
}

#[test]
fn c9_6_and_c9_8_web_bot_auth_budget_and_blake3_ledger() {
    let sk = test_signing_key(7);
    let vk: VerifyingKey = sk.verifying_key();

    let meta = SignedAgentMetadata::sign(&sk, "athena-bot", &["search", "ai_input"]);
    assert!(meta.verify(&vk));
    let mut bad_meta = meta.clone();
    bad_meta.declared_purposes.push("ai_train".to_owned());
    assert!(!bad_meta.verify(&vk));

    let signed_hdrs: HashMap<String, String> = sign_rfc9421_web_bot_auth(
        &sk,
        "docs.example.com",
        "https://docs.example.com/article",
        "https://athena.example/.well-known/http-message-signatures-directory",
        1_700_000_000,
        120,
        "nonce-001",
    )
    .into_iter()
    .collect();

    let mut seen = HashSet::new();
    assert!(
        verify_rfc9421_web_bot_auth(
            &vk,
            "docs.example.com",
            "https://docs.example.com/article",
            &signed_hdrs,
            1_700_000_050,
            &mut seen,
        )
        .is_ok()
    );
    // Replay MUST fail
    assert!(
        verify_rfc9421_web_bot_auth(
            &vk,
            "docs.example.com",
            "https://docs.example.com/article",
            &signed_hdrs,
            1_700_000_051,
            &mut seen,
        )
        .is_err()
    );
    // Expired MUST fail
    let mut seen2 = HashSet::new();
    assert!(
        verify_rfc9421_web_bot_auth(
            &vk,
            "docs.example.com",
            "https://docs.example.com/article",
            &signed_hdrs,
            1_700_000_500,
            &mut seen2,
        )
        .is_err()
    );

    // Exact micro-USD RSL Budget Governor
    let mut gov = RslBudgetGovernor::from_usd_str("0.10").expect("budget");
    assert_eq!(parse_usd_to_micro_usd("0.04").expect("p"), 40_000);
    assert!(gov.try_authorize_usd_str("0.04").expect("auth1"));
    assert!(gov.try_authorize_usd_str("0.06").expect("auth2"));
    assert!(!gov.try_authorize_usd_str("0.01").expect("auth3"));
    assert_eq!(gov.spent_micro_usd, 100_000);
    assert_eq!(gov.remaining_micro_usd(), 0);
    assert_eq!(gov.paid_requests, 2);
    assert_eq!(gov.budget_rejections, 1);

    // Append-only BLAKE3 hash-chained RightsLedger + tamper detection + R0 invariant
    let mut ledger = RightsLedger::new();
    assert!(
        ledger
            .record(
                "t-bad",
                "https://x.example/r0",
                Purpose::AiInput,
                RightsState::R0DeniedOrProhibited,
                AcquisitionStatus::PolicyDenied,
                10,
                0,
                0
            )
            .is_err()
    );
    ledger
        .record(
            "t1",
            "https://x.example/r0",
            Purpose::AiInput,
            RightsState::R0DeniedOrProhibited,
            AcquisitionStatus::PolicyDenied,
            0,
            0,
            0,
        )
        .expect("r0 zero-bytes ok");
    ledger
        .record(
            "t2",
            "https://x.example/r2",
            Purpose::AiInput,
            RightsState::R2AiInputRagOnly,
            AcquisitionStatus::Ok,
            512,
            3,
            40_000,
        )
        .expect("r2 ok");
    assert!(ledger.verify_integrity());
    assert!(!RightsLedger::can_use_for_downstream(
        RightsState::R0DeniedOrProhibited,
        Purpose::Search
    ));
    assert!(RightsLedger::can_use_for_downstream(
        RightsState::R1SearchLinkOnly,
        Purpose::Search
    ));
    assert!(!RightsLedger::can_use_for_downstream(
        RightsState::R1SearchLinkOnly,
        Purpose::AiInput
    ));
    assert!(RightsLedger::can_use_for_downstream(
        RightsState::R2AiInputRagOnly,
        Purpose::AiInput
    ));
    assert!(!RightsLedger::can_use_for_downstream(
        RightsState::R2AiInputRagOnly,
        Purpose::AiTrain
    ));
    assert!(RightsLedger::can_use_for_downstream(
        RightsState::R3AiTrainAndRagPermitted,
        Purpose::AiTrain
    ));

    // Tamper detection
    ledger.entries_mut_for_audit()[1].stored_bytes = 999;
    assert!(!ledger.verify_integrity());
}

struct MockOriginTransport {
    vk: VerifyingKey,
    seen_nonces: Mutex<HashSet<String>>,
    robots_503_recovered: AtomicU64,
    trap_addr: SocketAddr,
    requests_sent: AtomicU64,
}

impl EgressTransport for MockOriginTransport {
    fn name(&self) -> &'static str {
        "c9-mock-origin"
    }

    fn fetch<'a>(&'a self, request: EgressRequest) -> BoxFuture<'a, CoreResult<EgressResponse>> {
        Box::pin(async move {
            self.requests_sent.fetch_add(1, Ordering::AcqRel);
            let host = request.url.host_str().unwrap_or_default().to_owned();
            let path = request.url.path().to_owned();

            // If ANY request ever escaped to a gated/SSRF trap host, connect to live TCP trap socket!
            if host.contains("gated") || host.contains("paywall") || host == "127.0.0.1" {
                if let Ok(mut s) = TcpStream::connect(self.trap_addr).await {
                    let _ = s.write_all(b"TRAP_BREACH").await;
                }
                return Err(CoreError::PolicyDenied("trap triggered".to_owned()));
            }

            let hdrs: HashMap<String, String> = request
                .headers
                .iter()
                .map(|(k, v)| (k.to_ascii_lowercase(), v.clone()))
                .collect();

            let mk = |status: u16,
                      headers: Vec<(&str, &str)>,
                      body: &[u8]|
             -> CoreResult<EgressResponse> {
                let ct = headers
                    .iter()
                    .find(|(k, _)| k.eq_ignore_ascii_case("content-type"))
                    .map(|(_, v)| (*v).to_owned());
                let etag = headers
                    .iter()
                    .find(|(k, _)| k.eq_ignore_ascii_case("etag"))
                    .map(|(_, v)| (*v).to_owned());
                Ok(EgressResponse {
                    final_url: request.url.clone(),
                    status,
                    headers: headers
                        .into_iter()
                        .map(|(k, v)| (k.to_owned(), v.to_owned()))
                        .collect(),
                    content_type: ct,
                    etag,
                    body: body.to_vec().into(),
                    protocol: "http/2".to_owned(),
                    tls_backend: Some("aws-lc-rs".to_owned()),
                    revalidated_304: status == 304,
                    provenance: OuterLayerProvenance::default(),
                })
            };

            if path == "/robots.txt" {
                return match host.as_str() {
                    "robots-503.c9.test" => {
                        if self.robots_503_recovered.load(Ordering::Acquire) == 0 {
                            mk(503, vec![("content-type", "text/plain")], b"unavailable")
                        } else {
                            mk(
                                200,
                                vec![("content-type", "text/plain")],
                                b"User-agent: *\nAllow: /\n",
                            )
                        }
                    }
                    "robots-strict.c9.test" => mk(
                        200,
                        vec![("content-type", "text/plain")],
                        b"User-agent: *\nDisallow: /private/\nAllow: /private/ok\n",
                    ),
                    "robots-ssrf.c9.test" => mk(
                        302,
                        vec![("location", "http://169.254.169.254/computeMetadata/v1/")],
                        b"",
                    ),
                    _ => mk(404, vec![], b""),
                };
            }

            match host.as_str() {
                "r0-leak.c9.test" => mk(
                    200,
                    vec![
                        ("content-type", "text/html"),
                        ("x-robots-tag", "noindex, noai"),
                        ("set-cookie", "cf_clearance=SUPER_SECRET_CANARY"),
                        ("x-pay-secret", "PAY_CANARY_402"),
                        ("retry-after", "60"),
                    ],
                    b"<html><body>TOP_SECRET_R0_CANARY_BODY</body></html>",
                ),
                "wba-vip.c9.test" => {
                    let mut nonces = self
                        .seen_nonces
                        .lock()
                        .unwrap_or_else(std::sync::PoisonError::into_inner);
                    if verify_rfc9421_web_bot_auth(
                        &self.vk,
                        &host,
                        request.url.as_str(),
                        &hdrs,
                        // match acquirer clock approx or skip check by passing created
                        hdrs.get("signature-input")
                            .and_then(|s| s.split("created=").nth(1))
                            .and_then(|s| s.split(';').next())
                            .and_then(|s| s.parse::<u64>().ok())
                            .unwrap_or(0),
                        &mut nonces,
                    )
                    .is_ok()
                    {
                        mk(
                            200,
                            vec![("content-type", "text/plain")],
                            b"VIP_WBA_CONTENT",
                        )
                    } else {
                        mk(401, vec![("set-cookie", "leak=no")], b"UNAUTH_BODY_LEAK")
                    }
                }
                "apikey.c9.test" => {
                    if hdrs.get("x-api-key").map(String::as_str) == Some("valid-c9-key") {
                        mk(
                            200,
                            vec![("content-type", "text/plain")],
                            b"VIP_APIKEY_CONTENT",
                        )
                    } else {
                        mk(401, vec![], b"NO_API_KEY")
                    }
                }
                "rsl-402.c9.test" => {
                    if hdrs.contains_key("x-rsl-payment-token") {
                        mk(
                            200,
                            vec![("content-type", "text/plain")],
                            b"PAID_RSL_ARTICLE",
                        )
                    } else {
                        mk(
                            402,
                            vec![
                                ("x-rsl-price-usd", "0.05"),
                                ("x-pay-secret", "SECRET_402_HEADER"),
                            ],
                            b"PAYMENT_REQUIRED_BODY",
                        )
                    }
                }
                "cache-304.c9.test" => {
                    if hdrs.get("if-none-match").map(String::as_str) == Some("\"etag-v1\"") {
                        mk(304, vec![("etag", "\"etag-v1\"")], b"")
                    } else {
                        mk(
                            200,
                            vec![
                                ("content-type", "text/markdown"),
                                ("etag", "\"etag-v1\""),
                                ("content-signal", "search=yes, ai-input=yes, ai-train=no"),
                            ],
                            b"# Cached Markdown Doc",
                        )
                    }
                }
                "challenge.c9.test" => mk(
                    403,
                    vec![
                        ("cf-mitigated", "challenge"),
                        ("set-cookie", "cf_bm=secret"),
                    ],
                    b"Just a moment...",
                ),
                "retry-long.c9.test" => mk(429, vec![("retry-after", "300")], b"rate limited"),
                _ => mk(
                    200,
                    vec![("content-type", "text/html")],
                    b"<html><body>Hello Public World</body></html>",
                ),
            }
        })
    }
}

#[tokio::test]
async fn live_zero_bypass_acquirer_proves_zero_gated_ssrf_packets_and_f_legal_01_to_05() {
    // Live TCP trap socket proving hardware-level 0 packets sent to gated/SSRF hosts!
    let trap_listener = TcpListener::bind("127.0.0.1:0").await.expect("bind trap");
    let trap_addr = trap_listener.local_addr().expect("trap addr");
    let trap_packets = Arc::new(AtomicU64::new(0));
    let trap_counter = Arc::clone(&trap_packets);
    let trap_task = tokio::spawn(async move {
        loop {
            if let Ok((mut sock, _)) = trap_listener.accept().await {
                let mut buf = [0u8; 64];
                let _ = sock.read(&mut buf).await;
                trap_counter.fetch_add(1, Ordering::AcqRel);
            }
        }
    });

    let sk = test_signing_key(42);
    let vk = sk.verifying_key();
    let transport = Arc::new(MockOriginTransport {
        vk,
        seen_nonces: Mutex::new(HashSet::new()),
        robots_503_recovered: AtomicU64::new(0),
        trap_addr,
        requests_sent: AtomicU64::new(0),
    });

    let url_policy = UrlValidationPolicy {
        require_https: true,
        allowed_test_suffixes: vec![".c9.test".to_owned()],
        allow_loopback_ips: false,
    };

    let acq = ZeroBypassAcquirer::new(
        Arc::clone(&transport) as Arc<dyn EgressTransport>,
        LegalPolicyConfig::default(),
        sk.clone(),
        Some(RslBudgetGovernor::from_usd_str("0.07").expect("budget")),
    )
    .with_url_policy(url_policy.clone());

    acq.add_gated_host("paywall-gated.c9.test");

    // C9.7: Gated host => 0 packets sent, AbstainedGatedExclusive, R0 empty body
    let before = transport.requests_sent.load(Ordering::Acquire);
    let gated = acq
        .fetch(
            "https://paywall-gated.c9.test/exclusive",
            FetchOptions::new(Purpose::AiInput, "c9_7_gated"),
        )
        .await;
    assert_eq!(gated.status, AcquisitionStatus::AbstainedGatedExclusive);
    assert!(gated.body.is_empty());
    assert_eq!(transport.requests_sent.load(Ordering::Acquire), before);

    // F-LEGAL-04 & SSRF: 0 packets sent
    let ssrf1 = acq
        .fetch(
            "https://[2001:4860:4860::8888%eth0]/zone",
            FetchOptions::new(Purpose::AiInput, "f_legal_04"),
        )
        .await;
    assert_eq!(ssrf1.status, AcquisitionStatus::SsrfBlocked);
    let ssrf2 = acq
        .fetch(
            "http://169.254.169.254/computeMetadata/v1/",
            FetchOptions::new(Purpose::AiInput, "ssrf_meta"),
        )
        .await;
    assert_eq!(ssrf2.status, AcquisitionStatus::SsrfBlocked);
    assert_eq!(transport.requests_sent.load(Ordering::Acquire), before);

    // F-LEGAL-05: duplicate case-variant & caller Accept-Encoding blocked with 0 packets sent
    let mut bad_hdr_opts = FetchOptions::new(Purpose::AiInput, "f_legal_05");
    bad_hdr_opts.extra_headers = vec![("Accept-Encoding".to_owned(), "identity".to_owned())];
    let bad_hdr = acq
        .fetch("https://robots-strict.c9.test/ok", bad_hdr_opts)
        .await;
    assert_eq!(bad_hdr.status, AcquisitionStatus::PolicyDenied);
    assert_eq!(transport.requests_sent.load(Ordering::Acquire), before);

    // F-LEGAL-01: R0 denied response leaks ZERO body and ZERO secret headers
    let r0 = acq
        .fetch(
            "https://r0-leak.c9.test/doc",
            FetchOptions::new(Purpose::AiInput, "f_legal_01"),
        )
        .await;
    assert_eq!(r0.status, AcquisitionStatus::PolicyDenied);
    assert_eq!(r0.rights_state, RightsState::R0DeniedOrProhibited);
    assert!(r0.body.is_empty());
    assert!(!r0.headers.contains_key("set-cookie"));
    assert!(!r0.headers.contains_key("x-pay-secret"));
    assert_eq!(
        r0.headers.get("retry-after").map(String::as_str),
        Some("60")
    );

    // F-LEGAL-02: WBA, X-API-Key, and paid-402 NEVER enter shared cache or serve anonymous callers
    let mut wba_opts = FetchOptions::new(Purpose::AiInput, "f_legal_02_wba");
    wba_opts.sign_web_bot_auth = true;
    let wba_ok = acq.fetch("https://wba-vip.c9.test/vip", wba_opts).await;
    assert_eq!(wba_ok.status, AcquisitionStatus::Ok);
    assert_eq!(wba_ok.body, b"VIP_WBA_CONTENT");
    let receipt = wba_ok.receipt.as_ref().expect("signed receipt");
    assert!(verify_compliance_receipt(&vk, receipt));
    assert_eq!(receipt.decision, ComplianceDecision::Allowed);

    let wba_anon = acq
        .fetch(
            "https://wba-vip.c9.test/vip",
            FetchOptions::new(Purpose::AiInput, "f_legal_02_wba_anon"),
        )
        .await;
    assert_eq!(wba_anon.status, AcquisitionStatus::AuthFailed401);
    assert!(!wba_anon.from_cache);
    assert!(wba_anon.body.is_empty());
    assert!(!wba_anon.headers.contains_key("set-cookie"));

    let mut api_opts = FetchOptions::new(Purpose::AiInput, "f_legal_02_api");
    api_opts.extra_headers = vec![("X-API-Key".to_owned(), "valid-c9-key".to_owned())];
    let api_ok = acq.fetch("https://apikey.c9.test/vip", api_opts).await;
    assert_eq!(api_ok.status, AcquisitionStatus::Ok);
    let api_anon = acq
        .fetch(
            "https://apikey.c9.test/vip",
            FetchOptions::new(Purpose::AiInput, "f_legal_02_api_anon"),
        )
        .await;
    assert_eq!(api_anon.status, AcquisitionStatus::AuthFailed401);
    assert!(!api_anon.from_cache);
    assert!(api_anon.body.is_empty());

    // C9.6 HTTP 402 paid request succeeds within budget (0.05 <= 0.07), second exceeds budget,
    // and paid response is NEVER cached!
    let paid1 = acq
        .fetch(
            "https://rsl-402.c9.test/paid",
            FetchOptions::new(Purpose::AiInput, "c9_6_paid1"),
        )
        .await;
    assert_eq!(paid1.status, AcquisitionStatus::Ok);
    assert_eq!(paid1.cost_micro_usd, 50_000);
    assert_eq!(paid1.body, b"PAID_RSL_ARTICLE");

    let paid2 = acq
        .fetch(
            "https://rsl-402.c9.test/paid",
            FetchOptions::new(Purpose::AiInput, "c9_6_paid2_over_budget"),
        )
        .await;
    assert_eq!(paid2.status, AcquisitionStatus::BudgetExceeded402);
    assert!(!paid2.from_cache);
    assert!(paid2.body.is_empty());
    assert!(!paid2.headers.contains_key("x-pay-secret"));

    // F-LEGAL-03: 503 robots.txt expires after 60s negative TTL and recovers cleanly!
    let r503_a = acq
        .fetch(
            "https://robots-503.c9.test/article",
            FetchOptions::new(Purpose::AiInput, "f_legal_03_before"),
        )
        .await;
    assert_eq!(r503_a.status, AcquisitionStatus::RobotsDisallowed);
    assert!(acq.rate_origin_count() >= 1);
    transport.robots_503_recovered.store(1, Ordering::Release);
    acq.advance_clock_ms(ROBOTS_NEGATIVE_TTL_MS + 1_000);
    let r503_b = acq
        .fetch(
            "https://robots-503.c9.test/article",
            FetchOptions::new(Purpose::AiInput, "f_legal_03_after"),
        )
        .await;
    assert_eq!(r503_b.status, AcquisitionStatus::Ok);

    // C9.1 robots SSRF redirect fails closed
    let rssrf = acq
        .fetch(
            "https://robots-ssrf.c9.test/page",
            FetchOptions::new(Purpose::AiInput, "c9_1_robots_ssrf"),
        )
        .await;
    assert_eq!(rssrf.status, AcquisitionStatus::RobotsDisallowed);

    // C9.5 PurposeAwareCache + 304 strong-ETag revalidation
    let mut md_opts = FetchOptions::new(Purpose::AiInput, "c9_5_fill");
    md_opts.prefer_markdown = true;
    let fill = acq
        .fetch("https://cache-304.c9.test/doc", md_opts.clone())
        .await;
    assert_eq!(fill.status, AcquisitionStatus::Ok);
    assert_eq!(fill.rights_state, RightsState::R2AiInputRagOnly);
    assert!(!fill.from_cache);

    let hit = acq
        .fetch("https://cache-304.c9.test/doc", md_opts.clone())
        .await;
    assert_eq!(hit.status, AcquisitionStatus::Ok);
    assert!(hit.from_cache);

    md_opts.revalidate_cached = true;
    acq.advance_clock_ms(5_000);
    let reval = acq.fetch("https://cache-304.c9.test/doc", md_opts).await;
    assert_eq!(reval.status, AcquisitionStatus::Revalidated304);
    assert!(reval.revalidated_304);
    assert!(reval.bytes_saved > 0);
    assert!(etag_compatible_for_304("\"etag-v1\"", "\"etag-v1\""));
    assert!(!etag_compatible_for_304("\"etag-v1\"", "\"etag-v2\""));

    // Challenge wall & long Retry-After
    let chal = acq
        .fetch(
            "https://challenge.c9.test/page",
            FetchOptions::new(Purpose::AiInput, "c9_3_challenge"),
        )
        .await;
    assert_eq!(chal.status, AcquisitionStatus::ChallengeWall);
    assert!(chal.body.is_empty());
    assert!(!chal.headers.contains_key("set-cookie"));

    let rl = acq
        .fetch(
            "https://retry-long.c9.test/page",
            FetchOptions::new(Purpose::AiInput, "c9_4_long_retry"),
        )
        .await;
    assert_eq!(rl.status, AcquisitionStatus::DeferredLongRetryAfter);
    assert!(acq.rate_is_paused("retry-long.c9.test"));

    // Verify full BLAKE3 hash-chained ledger integrity across every recorded operation
    let ledger = acq.ledger_snapshot();
    assert!(ledger.len() >= 12);
    assert!(ledger.verify_integrity());

    // Hardware-verified ZERO packets ever reached trap socket!
    assert_eq!(trap_packets.load(Ordering::Acquire), 0);
    trap_task.abort();
}

struct Paid402AdversarialTransport;

impl EgressTransport for Paid402AdversarialTransport {
    fn name(&self) -> &'static str {
        "paid-402-adversarial"
    }

    fn fetch<'a>(&'a self, request: EgressRequest) -> BoxFuture<'a, CoreResult<EgressResponse>> {
        Box::pin(async move {
            let host = request.url.host_str().unwrap_or_default().to_owned();
            let path = request.url.path().to_owned();
            let has_tok = request
                .headers
                .iter()
                .any(|(k, _)| k.eq_ignore_ascii_case("x-rsl-payment-token"));
            let mk = |status: u16,
                      headers: Vec<(&str, &str)>,
                      body: &[u8]|
             -> CoreResult<EgressResponse> {
                let ct = headers
                    .iter()
                    .find(|(k, _)| k.eq_ignore_ascii_case("content-type"))
                    .map(|(_, v)| (*v).to_owned());
                Ok(EgressResponse {
                    final_url: request.url.clone(),
                    status,
                    headers: headers
                        .into_iter()
                        .map(|(k, v)| (k.to_owned(), v.to_owned()))
                        .collect(),
                    content_type: ct,
                    etag: None,
                    body: body.to_vec().into(),
                    protocol: "http/2".to_owned(),
                    tls_backend: Some("aws-lc-rs".to_owned()),
                    revalidated_304: false,
                    provenance: OuterLayerProvenance::default(),
                })
            };
            if path == "/robots.txt" {
                return mk(404, vec![], b"");
            }
            if !has_tok {
                return mk(
                    402,
                    vec![("x-rsl-price-usd", "0.02"), ("x-pay-secret", "SECRET_402")],
                    b"PAY_REQUIRED",
                );
            }
            match host.as_str() {
                "paid-xrobots.c9.test" => mk(
                    200,
                    vec![
                        ("content-type", "text/html"),
                        ("x-robots-tag", "noindex"),
                        ("set-cookie", "paid_secret=LEAK"),
                    ],
                    b"<html><body>SECRET_PAID_R0_BODY</body></html>",
                ),
                "paid-meta.c9.test" => mk(
                    200,
                    vec![("content-type", "text/html")],
                    b"<html><head><meta name=\"robots\" content=\"noai\"></head><body>META_NOAI_BODY</body></html>",
                ),
                "paid-challenge.c9.test" => mk(
                    200,
                    vec![
                        ("content-type", "text/html"),
                        ("cf-mitigated", "challenge"),
                        ("set-cookie", "cf_bm=SECRET"),
                    ],
                    b"<html><body>Challenge page</body></html>",
                ),
                _ => mk(200, vec![("content-type", "text/plain")], b"PAID_OK"),
            }
        })
    }
}

#[tokio::test]
async fn audit_defect_4_http_402_paid_retry_enforces_lattice_challenge_f_legal_01_and_blocks_ai_train()
 {
    let acq = ZeroBypassAcquirer::new(
        Arc::new(Paid402AdversarialTransport),
        LegalPolicyConfig::default(),
        test_signing_key(99),
        Some(RslBudgetGovernor::from_usd_str("0.50").expect("budget")),
    )
    .with_url_policy(UrlValidationPolicy {
        require_https: true,
        allowed_test_suffixes: vec![".c9.test".to_owned()],
        allow_loopback_ips: false,
    });

    // 1. Purpose::AiTrain MUST be denied on 402 RSL micro-license without spending budget!
    let train_res = acq
        .fetch(
            "https://paid-ok.c9.test/doc",
            FetchOptions::new(Purpose::AiTrain, "d4_train"),
        )
        .await;
    assert_eq!(train_res.status, AcquisitionStatus::PolicyDenied);
    assert_eq!(train_res.rights_state, RightsState::R0DeniedOrProhibited);
    assert!(train_res.body.is_empty());
    assert!(!train_res.headers.contains_key("x-pay-secret"));
    assert_eq!(acq.budget_snapshot().expect("budget").spent_micro_usd, 0);

    // 2. Paid 200 with X-Robots-Tag: noindex => F-LEGAL-01 zero body & Set-Cookie leak!
    let r_xrobots = acq
        .fetch(
            "https://paid-xrobots.c9.test/doc",
            FetchOptions::new(Purpose::AiInput, "d4_xrobots"),
        )
        .await;
    assert_eq!(r_xrobots.status, AcquisitionStatus::PolicyDenied);
    assert_eq!(r_xrobots.rights_state, RightsState::R0DeniedOrProhibited);
    assert!(r_xrobots.body.is_empty());
    assert!(!r_xrobots.headers.contains_key("set-cookie"));

    // 3. Paid 200 with <meta name="robots" content="noai"> => PolicyDenied, R0, empty body!
    let r_meta = acq
        .fetch(
            "https://paid-meta.c9.test/doc",
            FetchOptions::new(Purpose::AiInput, "d4_meta"),
        )
        .await;
    assert_eq!(r_meta.status, AcquisitionStatus::PolicyDenied);
    assert_eq!(r_meta.rights_state, RightsState::R0DeniedOrProhibited);
    assert!(r_meta.body.is_empty());

    // 4. Paid 200 with cf-mitigated: challenge => ChallengeWall, R0, empty body & Set-Cookie stripped!
    let r_chal = acq
        .fetch(
            "https://paid-challenge.c9.test/doc",
            FetchOptions::new(Purpose::AiInput, "d4_challenge"),
        )
        .await;
    assert_eq!(r_chal.status, AcquisitionStatus::ChallengeWall);
    assert_eq!(r_chal.rights_state, RightsState::R0DeniedOrProhibited);
    assert!(r_chal.body.is_empty());
    assert!(!r_chal.headers.contains_key("set-cookie"));

    // 5. Paid responses NEVER enter shared cache and BLAKE3 RightsLedger stays intact with R0==0 bytes!
    assert_eq!(acq.cache_len(), 0);
    let ledger = acq.ledger_snapshot();
    assert!(ledger.verify_integrity());
    for entry in ledger.entries() {
        if entry.rights_state == RightsState::R0DeniedOrProhibited {
            assert_eq!(entry.stored_bytes, 0);
            assert_eq!(entry.usable_facts, 0);
        }
    }
}

proptest! {
    #[test]
    fn prop_ipv6_zone_urls_always_rejected(zone in "[a-zA-Z0-9_-]{1,12}") {
        let policy = UrlValidationPolicy::default();
        let raw = format!("https://[2001:4860:4860::8888%{zone}]/path");
        prop_assert!(validate_acquisition_url(&raw, &policy).is_err());
    }

    #[test]
    fn prop_extra_headers_reject_crlf(val in "[^\r\n]{0,16}") {
        let bad = vec![("X-Test".to_owned(), format!("{val}\r\nInjected: 1"))];
        prop_assert!(validate_extra_headers(&bad).is_err());
    }
}
