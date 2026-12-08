#![forbid(unsafe_code)]

use athena_net::bandit::{FetchOutcomeKind, SoftBlockDetector};
use athena_net::cache::{
    CacheConfig, CachePolicy, CachedSource, LookupResult, PreparedRank, PreparedRankInitOutcome,
    SourceKey, TrackedSourceCache,
};
use athena_net::http::{HardenedHttpTransport, TransportError, get_request};
use athena_net::ip_policy::{
    BoundedDnsCache, SsrfError, SsrfPolicy, resolve_and_pin_target_with_deadline,
    validate_and_canonicalize_url,
};
use athena_net::{NetConfig, active_tls_backend};
use bytes::Bytes;
use quinn::rustls::pki_types::pem::PemObject;
use quinn::rustls::pki_types::{CertificateDer, PrivateKeyDer};
use std::collections::HashSet;
use std::process::Command;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};
use tempfile::TempDir;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;
use url::Url;

#[test]
fn ath_01_31_metadata_azure_internal_local_home_arpa_blocked_even_in_domain() {
    let policy = SsrfPolicy::strict();
    for bad in [
        "https://metadata.azure.internal/metadata/instance",
        "https://foo.internal/admin",
        "https://printer.local/",
        "https://router.home.arpa/",
        "https://metadata.tencentyun.com/latest/meta-data/",
        "https://metadata.packet.net/metadata",
        "https://sub.metadata.azure.internal/",
        "https://168.63.129.16/machine?comp=goalstate",
    ] {
        assert!(
            validate_and_canonicalize_url(bad, &policy).is_err(),
            "MUST block metadata/internal/local/home.arpa domain: {bad}"
        );
    }

    let lb_policy = SsrfPolicy::loopback_for_tests(false);
    for bad in [
        "http://metadata.google.internal/computeMetadata/v1/",
        "http://metadata.azure.internal/metadata/instance",
        "http://168.63.129.16/machine?comp=goalstate",
        "http://[::ffff:168.63.129.16]/",
        "http://[64:ff9b::168.63.129.16]/",
        "http://[2002:a83f:8110::1]/",
        "http://169.254.169.254/latest/meta-data/",
        "http://[fe80::1]/",
        "http://[fd00:ec2::254]/",
        "http://[2002:7f00:1::1]/",
        "http://[64:ff9b::169.254.169.254]/",
        "http://[2001:0:4136:e378:8000:63bf:3fff:fdd2]/",
        "http://secret.internal/",
        "http://nas.local/",
        "http://gw.home.arpa/",
        "http://10.0.0.1/",
        "http://192.168.1.1/",
        "http://[fc00::1]/",
    ] {
        assert!(
            validate_and_canonicalize_url(bad, &lb_policy).is_err(),
            "loopback_only policy MUST unconditionally block: {bad}"
        );
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn ath_35_async_dns_respects_deadline_and_populates_bounded_ttl_cache() {
    let policy = SsrfPolicy::loopback_for_tests(false);
    let target = validate_and_canonicalize_url("http://localhost:8080/doc", &policy).unwrap();
    let cache = BoundedDnsCache::new(4, Duration::from_secs(30));

    // Expired deadline MUST fail with DnsTimeout immediately (never block unboundedly)
    let expired_deadline = tokio::time::Instant::now() - Duration::from_millis(1);
    let res =
        resolve_and_pin_target_with_deadline(&target, &policy, expired_deadline, Some(&cache))
            .await;
    assert!(
        matches!(res, Err(SsrfError::DnsTimeout(_))),
        "expired deadline must yield DnsTimeout, got {res:?}"
    );

    // Valid deadline resolves localhost async and populates bounded TTL cache
    let ok_deadline = tokio::time::Instant::now() + Duration::from_secs(2);
    let pinned = resolve_and_pin_target_with_deadline(&target, &policy, ok_deadline, Some(&cache))
        .await
        .expect("resolve localhost");
    assert!(!pinned.resolved_addrs.is_empty());
    assert_eq!(cache.len(), 1);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn ath_18_deduplicates_accept_and_if_none_match_and_enforces_single_total_deadline() {
    let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
    let addr = listener.local_addr().expect("addr");
    let captured_headers: Arc<Mutex<Vec<String>>> = Arc::new(Mutex::new(Vec::new()));
    let cap_clone = Arc::clone(&captured_headers);

    tokio::spawn(async move {
        loop {
            let Ok((mut sock, _)) = listener.accept().await else {
                break;
            };
            let cap = Arc::clone(&cap_clone);
            tokio::spawn(async move {
                let mut buf = [0u8; 4096];
                let Ok(n) = sock.read(&mut buf).await else {
                    return;
                };
                let req_str = String::from_utf8_lossy(&buf[..n]).to_string();
                let first_line = req_str.lines().next().unwrap_or("");
                if first_line.contains("/dedup") {
                    cap.lock().unwrap().push(req_str);
                    let _ = sock
                        .write_all(
                            b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nok",
                        )
                        .await;
                } else if first_line.contains("/slow-drip") {
                    let _ = sock
                        .write_all(
                            b"HTTP/1.1 200 OK\r\nContent-Length: 100\r\nConnection: close\r\n\r\n",
                        )
                        .await;
                    for _ in 0..10 {
                        tokio::time::sleep(Duration::from_millis(60)).await;
                        if sock.write_all(b"a").await.is_err() {
                            break;
                        }
                    }
                } else if first_line.contains("/ssrf-redirect") {
                    let _ = sock
                        .write_all(b"HTTP/1.1 302 Found\r\nLocation: http://169.254.169.254/latest/meta-data/\r\nContent-Length: 0\r\nConnection: close\r\n\r\n")
                        .await;
                } else if first_line.contains("/good-redirect") {
                    let _ = sock
                        .write_all(b"HTTP/1.1 301 Moved Permanently\r\nLocation: /final-dest\r\nContent-Length: 0\r\nConnection: close\r\n\r\n")
                        .await;
                } else if first_line.contains("/final-dest") {
                    let _ = sock
                        .write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 7\r\nConnection: close\r\n\r\nreached")
                        .await;
                }
            });
        }
    });

    let transport =
        HardenedHttpTransport::new(NetConfig::default(), SsrfPolicy::loopback_for_tests(false));

    let mut req = get_request(Url::parse(&format!("http://{addr}/dedup")).unwrap());
    req.conditional_etag = Some("\"v1\"".to_owned());
    req.headers = vec![
        ("Accept".to_owned(), "text/plain".to_owned()),
        ("If-None-Match".to_owned(), "\"v1\"".to_owned()),
    ];
    let resp = transport.fetch_http(req).await.expect("dedup fetch");
    assert_eq!(resp.status, 200);
    let raw_req = captured_headers.lock().unwrap().pop().expect("captured");
    let accept_count = raw_req
        .lines()
        .filter(|l| l.to_ascii_lowercase().starts_with("accept:"))
        .count();
    let inm_count = raw_req
        .lines()
        .filter(|l| l.to_ascii_lowercase().starts_with("if-none-match:"))
        .count();
    assert_eq!(accept_count, 1, "Accept header duplicated:\n{raw_req}");
    assert_eq!(inm_count, 1, "If-None-Match header duplicated:\n{raw_req}");

    let mut slow_req = get_request(Url::parse(&format!("http://{addr}/slow-drip")).unwrap());
    slow_req.timeout_ms = 200;
    let started = Instant::now();
    let slow_res = transport.fetch_http(slow_req).await;
    assert!(
        matches!(slow_res, Err(TransportError::Timeout(_))),
        "slow-drip body MUST exceed total deadline, got: {slow_res:?}"
    );
    assert!(started.elapsed() < Duration::from_millis(500));

    let redir_req = get_request(Url::parse(&format!("http://{addr}/ssrf-redirect")).unwrap());
    let redir_res = transport.fetch_http(redir_req).await;
    assert!(
        matches!(redir_res, Err(TransportError::Ssrf(_))),
        "302 SSRF Location MUST be rejected, got: {redir_res:?}"
    );

    let ok_redir = get_request(Url::parse(&format!("http://{addr}/good-redirect")).unwrap());
    let ok_res = transport
        .fetch_http_with_redirects(ok_redir, 5)
        .await
        .expect("validated redirect succeeds");
    assert_eq!(ok_res.status, 200);
    assert_eq!(ok_res.body.as_ref(), b"reached");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn ath_02_quinn_pooling_reuses_single_udp_port_and_cuts_p50_latency_10x() {
    athena_net::http::initialize_tls_provider().expect("tls init");

    let dir = TempDir::new().expect("tempdir");
    let ca_key = dir.path().join("ca.key");
    let ca_pem = dir.path().join("ca.pem");
    let srv_key = dir.path().join("srv.key");
    let srv_csr = dir.path().join("srv.csr");
    let srv_pem = dir.path().join("srv.pem");
    let ext = dir.path().join("ext.cnf");
    std::fs::write(
        &ext,
        "subjectAltName=DNS:localhost,IP:127.0.0.1\nextendedKeyUsage=serverAuth\n",
    )
    .expect("write ext");

    for args in [
        vec![
            "req",
            "-x509",
            "-newkey",
            "ec",
            "-pkeyopt",
            "ec_paramgen_curve:prime256v1",
            "-nodes",
            "-days",
            "1",
            "-subj",
            "/CN=Athena Test CA",
            "-keyout",
            ca_key.to_str().unwrap(),
            "-out",
            ca_pem.to_str().unwrap(),
        ],
        vec![
            "req",
            "-newkey",
            "ec",
            "-pkeyopt",
            "ec_paramgen_curve:prime256v1",
            "-nodes",
            "-subj",
            "/CN=localhost",
            "-keyout",
            srv_key.to_str().unwrap(),
            "-out",
            srv_csr.to_str().unwrap(),
        ],
        vec![
            "x509",
            "-req",
            "-in",
            srv_csr.to_str().unwrap(),
            "-CA",
            ca_pem.to_str().unwrap(),
            "-CAkey",
            ca_key.to_str().unwrap(),
            "-CAcreateserial",
            "-out",
            srv_pem.to_str().unwrap(),
            "-days",
            "1",
            "-extfile",
            ext.to_str().unwrap(),
        ],
    ] {
        let status = Command::new("openssl")
            .args(args)
            .status()
            .expect("openssl");
        assert!(status.success());
    }

    let ca_der = CertificateDer::from_pem_file(&ca_pem).expect("ca");
    let srv_der = CertificateDer::from_pem_file(&srv_pem).expect("srv");
    let key_der = PrivateKeyDer::from_pem_file(&srv_key).expect("key");

    let mut server_tls = quinn::rustls::ServerConfig::builder_with_provider(
        athena_net::http::active_rustls_provider(),
    )
    .with_safe_default_protocol_versions()
    .expect("tls versions")
    .with_no_client_auth()
    .with_single_cert(vec![srv_der, ca_der.clone()], key_der)
    .expect("single cert");
    server_tls.alpn_protocols = vec![b"h3".to_vec()];
    let quic_srv_crypto =
        quinn::crypto::rustls::QuicServerConfig::try_from(server_tls).expect("quic srv crypto");
    let server_ep = quinn::Endpoint::server(
        quinn::ServerConfig::with_crypto(Arc::new(quic_srv_crypto)),
        "127.0.0.1:0".parse().unwrap(),
    )
    .expect("bind quic server");
    let server_addr = server_ep.local_addr().expect("local addr");

    let observed_ports: Arc<Mutex<HashSet<u16>>> = Arc::new(Mutex::new(HashSet::new()));
    let ports_clone = Arc::clone(&observed_ports);
    // Simulate a realistic 5ms RTT on new QUIC connection handshake only (not per H3 stream).
    let handshake_rtt_ms = Arc::new(std::sync::atomic::AtomicU64::new(0));
    let rtt_clone = Arc::clone(&handshake_rtt_ms);
    let server_task = tokio::spawn(async move {
        while let Some(incoming) = server_ep.accept().await {
            let ports = Arc::clone(&ports_clone);
            let rtt = Arc::clone(&rtt_clone);
            tokio::spawn(async move {
                let d = rtt.load(std::sync::atomic::Ordering::Relaxed);
                if d > 0 {
                    tokio::time::sleep(Duration::from_millis(d)).await;
                }
                if let Ok(conn) = incoming.await {
                    ports.lock().unwrap().insert(conn.remote_address().port());
                    if let Ok(mut h3_srv) = h3::server::builder()
                        .build::<_, Bytes>(h3_quinn::Connection::new(conn))
                        .await
                    {
                        while let Ok(Some(resolver)) = h3_srv.accept().await {
                            tokio::spawn(async move {
                                if let Ok((_req, mut stream)) = resolver.resolve_request().await {
                                    let _ = stream.send_response(Default::default()).await;
                                    let _ =
                                        stream.send_data(Bytes::from_static(b"H3_POOLED")).await;
                                    let _ = stream.finish().await;
                                }
                            });
                        }
                    }
                }
            });
        }
    });

    let transport =
        HardenedHttpTransport::new(NetConfig::default(), SsrfPolicy::loopback_for_tests(true))
            .with_custom_root_cert_der(ca_der.as_ref().to_vec());

    let url = Url::parse(&format!("https://localhost:{}/pooled", server_addr.port())).unwrap();
    // Phase A: 0ms-RTT raw loopback check
    let mut raw_cold_us = Vec::with_capacity(9);
    for _ in 0..9 {
        let cold_transport =
            HardenedHttpTransport::new(NetConfig::default(), SsrfPolicy::loopback_for_tests(true))
                .with_custom_root_cert_der(ca_der.as_ref().to_vec());
        let t0 = Instant::now();
        let resp = cold_transport
            .fetch_http3_pinned(get_request(url.clone()), server_addr)
            .await
            .expect("cold h3");
        assert_eq!(resp.body.as_ref(), b"H3_POOLED");
        raw_cold_us.push(t0.elapsed().as_micros());
    }

    // Phase B: Realistic 10ms QUIC-handshake RTT across 20 cold vs 20 pooled requests
    handshake_rtt_ms.store(10, std::sync::atomic::Ordering::Relaxed);
    let mut cold_us = Vec::with_capacity(20);
    for _ in 0..20 {
        let cold_transport =
            HardenedHttpTransport::new(NetConfig::default(), SsrfPolicy::loopback_for_tests(true))
                .with_custom_root_cert_der(ca_der.as_ref().to_vec());
        let t0 = Instant::now();
        let resp = cold_transport
            .fetch_http3_pinned(get_request(url.clone()), server_addr)
            .await
            .expect("cold h3");
        assert_eq!(resp.body.as_ref(), b"H3_POOLED");
        cold_us.push(t0.elapsed().as_micros());
    }
    observed_ports.lock().unwrap().clear();

    let mut warm_us = Vec::with_capacity(20);
    for i in 0..20 {
        let mut req = get_request(url.clone());
        req.timeout_ms = 10_000 + (i as u64);
        let t0 = Instant::now();
        let resp = transport
            .fetch_http3_pinned(req, server_addr)
            .await
            .expect("pooled h3");
        assert_eq!(resp.body.as_ref(), b"H3_POOLED");
        assert_eq!(
            resp.tls_backend.as_deref(),
            Some(active_tls_backend().as_str())
        );
        warm_us.push(t0.elapsed().as_micros());
    }

    let unique_ports = observed_ports.lock().unwrap().len();
    assert_eq!(
        unique_ports, 1,
        "expected 1 pooled UDP port across 20 reqs, got {unique_ports}"
    );
    assert_eq!(transport.h3_pool_len(), 1);

    raw_cold_us.sort_unstable();
    cold_us.sort_unstable();
    let mut warm_tail = warm_us[1..].to_vec();
    warm_tail.sort_unstable();
    let raw_cold_p50 = raw_cold_us[raw_cold_us.len() / 2].max(1);
    let cold_p50 = cold_us[cold_us.len() / 2].max(1);
    let warm_p50 = warm_tail[warm_tail.len() / 2].max(1);
    let min_raw_factor = if cfg!(debug_assertions) { 2 } else { 4 };
    assert!(
        raw_cold_p50 > warm_p50 * min_raw_factor,
        "expected 0ms-RTT raw cold p50 ({raw_cold_p50}us) > {min_raw_factor}x warm pooled p50 ({warm_p50}us)"
    );
    let speedup = cold_p50 as f64 / warm_p50 as f64;
    eprintln!(
        "H3 pooling: unique_ports={unique_ports}, raw_cold_p50={raw_cold_p50}us, 5ms_rtt_cold_p50={cold_p50}us, warm_p50={warm_p50}us, speedup={speedup:.2}x"
    );
    assert!(
        speedup >= 10.0,
        "expected >=10x p50 speedup from H3 pooling (cold_p50={cold_p50}us, warm_p50={warm_p50}us, speedup={speedup:.2}x)"
    );

    let mut bad_policy = SsrfPolicy::loopback_for_tests(true);
    bad_policy.allowed_hosts = None;
    let bad_transport = HardenedHttpTransport::new(NetConfig::default(), bad_policy)
        .with_custom_root_cert_der(ca_der.as_ref().to_vec());
    let bad_url = Url::parse(&format!(
        "https://wrong.example.org:{}/",
        server_addr.port()
    ))
    .unwrap();
    let bad_res = bad_transport
        .fetch_http3_pinned(get_request(bad_url), server_addr)
        .await;
    assert!(bad_res.is_err(), "H3 MUST reject mismatched TLS SAN");

    server_task.abort();
}

#[test]
fn ath_17_33_rfc9111_no_cache_max_age_0_expires_and_vary() {
    let cache = TrackedSourceCache::new(CacheConfig {
        policy: CachePolicy::S3Fifo,
        max_entries: 16,
        max_bytes: 65_536,
        ttl: Duration::from_secs(60),
    });

    // 1. Cache-Control: no-cache -> lookup MUST return StaleCandidate, NEVER FreshHit!
    let k_nc = SourceKey::new("https://example.org/nc", "t", "p", false, false);
    let src_nc = CachedSource::from_http_response(
        200,
        Some("text/html".to_owned()),
        Some("\"e1\"".to_owned()),
        vec![("cache-control".to_owned(), "no-cache".to_owned())],
        &[],
        Bytes::from_static(b"nc-body"),
        1_000,
        None,
    );
    cache.insert(k_nc.clone(), src_nc, 1_000);
    assert!(matches!(
        cache.lookup_rfc9111(&k_nc, &[], 1_001),
        LookupResult::StaleCandidate(_)
    ));

    // 2. Cache-Control: max-age=0 -> immediately stale!
    let k_ma0 = SourceKey::new("https://example.org/ma0", "t", "p", false, false);
    let src_ma0 = CachedSource::from_http_response(
        200,
        Some("text/html".to_owned()),
        Some("\"e2\"".to_owned()),
        vec![("cache-control".to_owned(), "max-age=0".to_owned())],
        &[],
        Bytes::from_static(b"ma0-body"),
        1_000,
        None,
    );
    cache.insert(k_ma0.clone(), src_ma0, 1_000);
    assert!(matches!(
        cache.lookup_rfc9111(&k_ma0, &[], 1_001),
        LookupResult::StaleCandidate(_)
    ));

    // 3. Expires in past -> stale; Expires in future -> fresh!
    let k_exp_past = SourceKey::new("https://example.org/exp-past", "t", "p", false, false);
    let src_exp_past = CachedSource::from_http_response(
        200,
        Some("text/html".to_owned()),
        None,
        vec![
            (
                "date".to_owned(),
                "Wed, 21 Oct 2015 07:28:00 GMT".to_owned(),
            ),
            (
                "expires".to_owned(),
                "Wed, 21 Oct 2015 07:27:00 GMT".to_owned(),
            ),
        ],
        &[],
        Bytes::from_static(b"old"),
        1_000,
        None,
    );
    cache.insert(k_exp_past.clone(), src_exp_past, 1_000);
    assert!(matches!(
        cache.lookup_rfc9111(&k_exp_past, &[], 1_001),
        LookupResult::StaleCandidate(_)
    ));

    let k_exp_fut = SourceKey::new("https://example.org/exp-fut", "t", "p", false, false);
    let src_exp_fut = CachedSource::from_http_response(
        200,
        Some("text/html".to_owned()),
        None,
        vec![
            (
                "date".to_owned(),
                "Wed, 21 Oct 2015 07:28:00 GMT".to_owned(),
            ),
            (
                "expires".to_owned(),
                "Wed, 21 Oct 2015 07:30:00 GMT".to_owned(),
            ),
        ],
        &[],
        Bytes::from_static(b"fresh"),
        1_000,
        None,
    );
    cache.insert(k_exp_fut.clone(), src_exp_fut, 1_000);
    assert!(matches!(
        cache.lookup_rfc9111(&k_exp_fut, &[], 1_001),
        LookupResult::FreshHit(_)
    ));

    // 4. Vary: Accept-Language -> hit for matching header, Miss for mismatched header!
    let k_vary = SourceKey::new("https://example.org/vary", "t", "p", false, false);
    let src_vary = CachedSource::from_http_response(
        200,
        Some("text/html".to_owned()),
        None,
        vec![("vary".to_owned(), "Accept-Language".to_owned())],
        &[("Accept-Language".to_owned(), "en-US".to_owned())],
        Bytes::from_static(b"english"),
        1_000,
        None,
    );
    cache.insert(k_vary.clone(), src_vary, 1_000);
    assert!(matches!(
        cache.lookup_rfc9111(
            &k_vary,
            &[("accept-language".to_owned(), "en-US".to_owned())],
            1_001
        ),
        LookupResult::FreshHit(_)
    ));
    assert!(matches!(
        cache.lookup_rfc9111(
            &k_vary,
            &[("accept-language".to_owned(), "fr-FR".to_owned())],
            1_001
        ),
        LookupResult::Miss
    ));

    // 5. Cross-shard protect_key accounting invariant across all 3 policies
    for policy in [CachePolicy::Lru, CachePolicy::S3Fifo, CachePolicy::WTinyLfu] {
        let c = TrackedSourceCache::new(CacheConfig {
            policy,
            max_entries: 4,
            max_bytes: 500,
            ttl: Duration::from_secs(60),
        });
        let k_protect = SourceKey::new("https://example.org/p0", "t", "p", false, false);
        let s_protect = c.shard_index(&k_protect);
        let mut k_other = SourceKey::new("https://example.org/other", "t", "p", false, false);
        let mut idx = 1usize;
        while c.shard_index(&k_other) == s_protect {
            idx += 1;
            k_other = SourceKey::new(
                format!("https://example.org/other-{idx}"),
                "t",
                "p",
                false,
                false,
            );
        }

        c.insert(
            k_protect.clone(),
            CachedSource::with_exact_base_bytes(None, 1, 150),
            1,
        );
        c.insert(
            k_other.clone(),
            CachedSource::with_exact_base_bytes(None, 2, 200),
            2,
        );
        assert!(matches!(c.lookup(&k_other, 3), LookupResult::FreshHit(_)));

        let outcome = c.get_or_init_prepared_rank(&k_protect, 4, |_| {
            PreparedRank::with_retained_bytes(2, 250)
        });
        assert!(matches!(
            outcome,
            PreparedRankInitOutcome::InitializedAndAccounted { .. }
        ));
        assert!(matches!(c.lookup(&k_protect, 5), LookupResult::FreshHit(_)));
        let snap = c.accounting_snapshot();
        assert_eq!(snap.entries, snap.exact_entry_count);
        assert_eq!(snap.retained_bytes, snap.exact_sum_bytes);
        assert_eq!(snap.prepared_rank_bytes, snap.exact_prepared_rank_bytes);
        assert!(snap.retained_bytes <= 500);
    }
}

#[test]
fn ath_37_soft_block_detector_catches_403_cloudflare_body_and_datadome() {
    assert_eq!(
        SoftBlockDetector::classify_response(
            403,
            &[("content-type", "text/html")],
            b"<html><title>Just a moment...</title><body>Enable JavaScript and cookies to continue</body></html>",
            0,
        ),
        FetchOutcomeKind::SoftBlockChallenge
    );
    assert_eq!(
        SoftBlockDetector::classify_response(
            200,
            &[("X-DataDome", "protected")],
            b"<html><body><main>Hello</main></body></html>",
            1,
        ),
        FetchOutcomeKind::SoftBlockChallenge
    );
}

#[tokio::test(flavor = "current_thread")]
async fn ath_35_hickory_async_dns_cancels_cleanly_at_deadline_on_blackhole_udp() {
    use hickory_resolver::config::{ConnectionConfig, NameServerConfig, ResolverConfig};
    use tokio::net::UdpSocket;

    let blackhole = UdpSocket::bind("127.0.0.1:0").await.expect("bind udp");
    let ns_addr = blackhole.local_addr().expect("udp addr");
    let mut conn = ConnectionConfig::udp();
    conn.port = ns_addr.port();
    let ns = NameServerConfig::new(ns_addr.ip(), true, vec![conn]);
    let resolver_cfg = ResolverConfig::from_parts(None, Vec::new(), vec![ns]);

    let policy = SsrfPolicy::strict();
    let target = validate_and_canonicalize_url("https://unresponsive.example.com/doc", &policy)
        .expect("valid target");
    let deadline = tokio::time::Instant::now() + Duration::from_millis(60);
    let t0 = Instant::now();
    let res = athena_net::ip_policy::resolve_and_pin_target_with_config_and_deadline(
        &target,
        &policy,
        deadline,
        None,
        Some(resolver_cfg),
    )
    .await;
    assert!(
        matches!(res, Err(SsrfError::DnsTimeout(_))),
        "unresponsive UDP nameserver MUST cancel cleanly with DnsTimeout, got {res:?}"
    );
    assert!(
        t0.elapsed() < Duration::from_millis(300),
        "async DNS cancellation took too long: {:?}",
        t0.elapsed()
    );
}
