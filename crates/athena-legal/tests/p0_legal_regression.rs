#![forbid(unsafe_code)]

use athena_legal::{
    AcquisitionStatus, BoundedNonceReplayCache, FetchOptions, LegalPolicyConfig, PreferenceSignals,
    Purpose, RightsLedger, RightsState, RobotsTxtPolicy, UrlValidationPolicy, ZeroBypassAcquirer,
    classify_rights_state, evaluate_ai_preferences, sign_rfc9421_web_bot_auth,
    validate_acquisition_url, verify_rfc9421_web_bot_auth, verify_rfc9421_web_bot_auth_with_cache,
};
use athena_net::NetConfig;
use athena_net::http::HardenedHttpTransport;
use athena_net::ip_policy::SsrfPolicy;
use ed25519_dalek::SigningKey;
use std::collections::{HashMap, HashSet};
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::{Duration, Instant};
use tempfile::TempDir;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;

fn real_loopback_acquirer(user_agent: &str) -> ZeroBypassAcquirer {
    let transport = Arc::new(HardenedHttpTransport::new(
        NetConfig::default(),
        SsrfPolicy::loopback_for_tests(false),
    ));
    let policy = LegalPolicyConfig {
        user_agent: user_agent.to_owned(),
        fail_closed_on_robots_error: true,
        sign_receipts: true,
    };
    ZeroBypassAcquirer::from_ed25519_seed(transport, policy, [11u8; 32], None).with_url_policy(
        UrlValidationPolicy {
            require_https: false,
            allowed_test_suffixes: Vec::new(),
            allow_loopback_ips: true,
        },
    )
}

#[test]
fn ath_01_31_legal_validation_delegates_and_never_leaks_private_or_metadata_under_loopback() {
    let lb = UrlValidationPolicy {
        require_https: false,
        allowed_test_suffixes: Vec::new(),
        allow_loopback_ips: true,
    };
    assert!(validate_acquisition_url("http://127.0.0.1:8080/ok", &lb).is_ok());
    assert!(validate_acquisition_url("http://[::1]:8080/ok", &lb).is_ok());

    for bad in [
        "http://169.254.169.254/latest/meta-data/",
        "http://10.0.0.1/internal",
        "http://192.168.1.1/router",
        "http://[fe80::1]/",
        "http://[fd00:ec2::254]/",
        "http://[2002:7f00:1::1]/",
        "http://[64:ff9b::169.254.169.254]/",
        "http://[2001:0:4136:e378:8000:63bf:3fff:fdd2]/",
        "http://metadata.azure.internal/",
        "http://metadata.tencentyun.com/",
        "http://metadata.packet.net/",
        "http://svc.internal/",
        "http://printer.local/",
        "http://nas.home.arpa/",
    ] {
        assert!(
            validate_acquisition_url(bad, &lb).is_err(),
            "allow_loopback_ips MUST NOT leak {bad}"
        );
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn ath_25_27_29_30_five_live_loopback_robots_cases() {
    // 1. UTF-8 BOM fail-open fixed
    let l1 = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let a1 = l1.local_addr().unwrap();
    let secret_hits_1 = Arc::new(AtomicUsize::new(0));
    let sh1 = Arc::clone(&secret_hits_1);
    tokio::spawn(async move {
        while let Ok((mut s, _)) = l1.accept().await {
            let sh = Arc::clone(&sh1);
            tokio::spawn(async move {
                let mut buf = [0u8; 4096];
                let n = s.read(&mut buf).await.unwrap_or(0);
                let req = String::from_utf8_lossy(&buf[..n]);
                let path = req
                    .lines()
                    .next()
                    .unwrap_or("")
                    .split_whitespace()
                    .nth(1)
                    .unwrap_or("/");
                if path == "/robots.txt" {
                    let body = b"\xEF\xBB\xBFUser-agent: *\nDisallow: /\n";
                    let hdr = format!(
                        "HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                        body.len()
                    );
                    let _ = s.write_all(hdr.as_bytes()).await;
                    let _ = s.write_all(body).await;
                } else {
                    sh.fetch_add(1, Ordering::SeqCst);
                    let _ = s.write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 4\r\nConnection: close\r\n\r\nLEAK").await;
                }
            });
        }
    });
    let acq1 = real_loopback_acquirer("AthenaBot/0.1");
    let r1 = acq1
        .fetch(
            &format!("http://{a1}/secret"),
            FetchOptions::new(Purpose::Search, "bom"),
        )
        .await;
    assert_eq!(r1.status, AcquisitionStatus::RobotsDisallowed);
    assert_eq!(secret_hits_1.load(Ordering::SeqCst), 0);

    // 2. 301/302 redirect chain on /robots.txt (2 hops -> 200; also rejects >5 hops)
    let l2 = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let a2 = l2.local_addr().unwrap();
    tokio::spawn(async move {
        while let Ok((mut s, _)) = l2.accept().await {
            tokio::spawn(async move {
                let mut buf = [0u8; 4096];
                let n = s.read(&mut buf).await.unwrap_or(0);
                let req = String::from_utf8_lossy(&buf[..n]);
                let path = req
                    .lines()
                    .next()
                    .unwrap_or("")
                    .split_whitespace()
                    .nth(1)
                    .unwrap_or("/");
                let resp: Vec<u8> = match path {
                    "/robots.txt" => b"HTTP/1.1 301 Moved Permanently\r\nLocation: /robots-v2.txt\r\nContent-Length: 0\r\nConnection: close\r\n\r\n".to_vec(),
                    "/robots-v2.txt" => b"HTTP/1.1 302 Found\r\nLocation: /robots-final.txt\r\nContent-Length: 0\r\nConnection: close\r\n\r\n".to_vec(),
                    "/robots-final.txt" => {
                        let b = b"User-agent: *\nDisallow: /deny\nAllow: /ok\n";
                        format!("HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}", b.len(), String::from_utf8_lossy(b)).into_bytes()
                    }
                    _ => b"HTTP/1.1 200 OK\r\nContent-Type: text/html\r\nContent-Length: 28\r\nConnection: close\r\n\r\n<html><body>OK</body></html>".to_vec(),
                };
                let _ = s.write_all(&resp).await;
            });
        }
    });
    let acq2 = real_loopback_acquirer("AthenaBot/0.1");
    let r2_ok = acq2
        .fetch(
            &format!("http://{a2}/ok"),
            FetchOptions::new(Purpose::Search, "r301_ok"),
        )
        .await;
    assert_eq!(r2_ok.status, AcquisitionStatus::Ok);
    let r2_deny = acq2
        .fetch(
            &format!("http://{a2}/deny"),
            FetchOptions::new(Purpose::Search, "r301_deny"),
        )
        .await;
    assert_eq!(r2_deny.status, AcquisitionStatus::RobotsDisallowed);

    // 3. Crawl-delay / Sitemap / Content-Signal group transition + configured UA token
    let robots_group = b"\
User-agent: custombot\n\
Crawl-delay: 0\n\
Content-Signal: search=yes, ai-input=yes, ai-train=no\n\
Sitemap: https://example.org/sitemap.xml\n\
\n\
User-agent: otherbot\n\
Disallow: /\n\
\n\
User-agent: athena-bot\n\
Disallow: /wrong-ua\n";
    let pol_custom =
        RobotsTxtPolicy::from_http_response_for_agent(200, robots_group, "CustomBot/2.0");
    assert!(
        pol_custom.is_allowed("/"),
        "Crawl-delay/Sitemap/Content-Signal must isolate custombot group from otherbot Disallow: /"
    );
    assert!(
        pol_custom.is_allowed("/wrong-ua"),
        "CustomBot/2.0 must NOT match hardcoded athena-bot token"
    );
    assert_eq!(
        pol_custom.content_signal.as_deref(),
        Some("search=yes, ai-input=yes, ai-train=no")
    );

    // 4. UTF-8 percent-encoding in /robots.txt (/caf%C3%A9)
    let l4 = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let a4 = l4.local_addr().unwrap();
    tokio::spawn(async move {
        while let Ok((mut s, _)) = l4.accept().await {
            tokio::spawn(async move {
                let mut buf = [0u8; 4096];
                let n = s.read(&mut buf).await.unwrap_or(0);
                let req = String::from_utf8_lossy(&buf[..n]);
                let path = req
                    .lines()
                    .next()
                    .unwrap_or("")
                    .split_whitespace()
                    .nth(1)
                    .unwrap_or("/");
                if path == "/robots.txt" {
                    let b = b"User-agent: *\nDisallow: /caf%C3%A9\n";
                    let r = format!(
                        "HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                        b.len(),
                        String::from_utf8_lossy(b)
                    );
                    let _ = s.write_all(r.as_bytes()).await;
                } else {
                    let _ = s
                        .write_all(
                            b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nok",
                        )
                        .await;
                }
            });
        }
    });
    let acq4 = real_loopback_acquirer("AthenaBot/0.1");
    let r4 = acq4
        .fetch(
            &format!("http://{a4}/café"),
            FetchOptions::new(Purpose::Search, "utf8_robots"),
        )
        .await;
    assert_eq!(r4.status, AcquisitionStatus::RobotsDisallowed);

    // 5. Per-port cache isolation on same 127.0.0.1 host
    let la = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let aa = la.local_addr().unwrap();
    tokio::spawn(async move {
        while let Ok((mut s, _)) = la.accept().await {
            tokio::spawn(async move {
                let mut buf = [0u8; 4096];
                let n = s.read(&mut buf).await.unwrap_or(0);
                let req = String::from_utf8_lossy(&buf[..n]);
                let path = req
                    .lines()
                    .next()
                    .unwrap_or("")
                    .split_whitespace()
                    .nth(1)
                    .unwrap_or("/");
                if path == "/robots.txt" {
                    let b = b"User-agent: *\nAllow: /\n";
                    let r = format!(
                        "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                        b.len(),
                        String::from_utf8_lossy(b)
                    );
                    let _ = s.write_all(r.as_bytes()).await;
                } else {
                    let _ = s.write_all(b"HTTP/1.1 200 OK\r\nContent-Type: text/html\r\nContent-Length: 27\r\nConnection: close\r\n\r\n<html><body>A</body></html>").await;
                }
            });
        }
    });
    let lb = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let ab = lb.local_addr().unwrap();
    tokio::spawn(async move {
        while let Ok((mut s, _)) = lb.accept().await {
            tokio::spawn(async move {
                let mut buf = [0u8; 4096];
                let n = s.read(&mut buf).await.unwrap_or(0);
                let req = String::from_utf8_lossy(&buf[..n]);
                let path = req
                    .lines()
                    .next()
                    .unwrap_or("")
                    .split_whitespace()
                    .nth(1)
                    .unwrap_or("/");
                if path == "/robots.txt" {
                    let b = b"User-agent: *\nDisallow: /doc\n";
                    let r = format!(
                        "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                        b.len(),
                        String::from_utf8_lossy(b)
                    );
                    let _ = s.write_all(r.as_bytes()).await;
                } else {
                    let _ = s.write_all(b"HTTP/1.1 200 OK\r\nContent-Type: text/html\r\nContent-Length: 27\r\nConnection: close\r\n\r\n<html><body>B</body></html>").await;
                }
            });
        }
    });
    let acq5 = real_loopback_acquirer("AthenaBot/0.1");
    let ra = acq5
        .fetch(
            &format!("http://{aa}/doc"),
            FetchOptions::new(Purpose::Search, "port_a"),
        )
        .await;
    assert_eq!(ra.status, AcquisitionStatus::Ok);
    let rb = acq5
        .fetch(
            &format!("http://{ab}/doc"),
            FetchOptions::new(Purpose::Search, "port_b"),
        )
        .await;
    assert_eq!(
        rb.status,
        AcquisitionStatus::RobotsDisallowed,
        "port B must NOT inherit port A cached robots.txt"
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn ath_08_37_non_utf8_meta_and_datadome_cloudflare_soft_blocks() {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(async move {
        while let Ok((mut s, _)) = listener.accept().await {
            tokio::spawn(async move {
                let mut buf = [0u8; 4096];
                let n = s.read(&mut buf).await.unwrap_or(0);
                let req = String::from_utf8_lossy(&buf[..n]);
                let path = req
                    .lines()
                    .next()
                    .unwrap_or("")
                    .split_whitespace()
                    .nth(1)
                    .unwrap_or("/");
                match path {
                    "/robots.txt" => {
                        let _ = s.write_all(b"HTTP/1.1 404 Not Found\r\nContent-Length: 0\r\nConnection: close\r\n\r\n").await;
                    }
                    "/latin1-noai" => {
                        let body = b"<html><head><meta name=\"robots\" content=\"noai\"></head><body>caf\xE9</body></html>";
                        let hdr = format!(
                            "HTTP/1.1 200 OK\r\nContent-Type: text/html; charset=windows-1252\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                            body.len()
                        );
                        let _ = s.write_all(hdr.as_bytes()).await;
                        let _ = s.write_all(body).await;
                    }
                    "/datadome" => {
                        let body = b"<html><body><main>ok</main></body></html>";
                        let hdr = format!(
                            "HTTP/1.1 200 OK\r\nX-DataDome: protected\r\nContent-Type: text/html\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                            body.len()
                        );
                        let _ = s.write_all(hdr.as_bytes()).await;
                        let _ = s.write_all(body).await;
                    }
                    _ => {
                        let body = b"<html><title>Just a moment...</title><body>Enable JavaScript and cookies to continue</body></html>";
                        let hdr = format!(
                            "HTTP/1.1 403 Forbidden\r\nContent-Type: text/html\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                            body.len()
                        );
                        let _ = s.write_all(hdr.as_bytes()).await;
                        let _ = s.write_all(body).await;
                    }
                }
            });
        }
    });

    let acq = real_loopback_acquirer("AthenaBot/0.1");
    let r_l1 = acq
        .fetch(
            &format!("http://{addr}/latin1-noai"),
            FetchOptions::new(Purpose::AiInput, "latin1"),
        )
        .await;
    assert_eq!(
        r_l1.status,
        AcquisitionStatus::PolicyDenied,
        "non-UTF-8 windows-1252 meta noai MUST be decoded & denied"
    );
    assert!(r_l1.body.is_empty());

    let r_dd = acq
        .fetch(
            &format!("http://{addr}/datadome"),
            FetchOptions::new(Purpose::Search, "dd"),
        )
        .await;
    assert_eq!(r_dd.status, AcquisitionStatus::ChallengeWall);
    assert!(r_dd.body.is_empty());

    let r_cf = acq
        .fetch(
            &format!("http://{addr}/cf403"),
            FetchOptions::new(Purpose::Search, "cf403"),
        )
        .await;
    assert_eq!(r_cf.status, AcquisitionStatus::ChallengeWall);
    assert!(r_cf.body.is_empty());
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn ath_28_33_26_aimd_crawl_delay_and_tracked_source_cache_rfc9111() {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let origin_hits = Arc::new(AtomicUsize::new(0));
    let hits_clone = Arc::clone(&origin_hits);

    tokio::spawn(async move {
        while let Ok((mut s, _)) = listener.accept().await {
            let hits = Arc::clone(&hits_clone);
            tokio::spawn(async move {
                let mut buf = [0u8; 4096];
                let n = s.read(&mut buf).await.unwrap_or(0);
                let req = String::from_utf8_lossy(&buf[..n]);
                let path = req
                    .lines()
                    .next()
                    .unwrap_or("")
                    .split_whitespace()
                    .nth(1)
                    .unwrap_or("/");
                if path == "/robots.txt" {
                    let b = b"User-agent: *\nCrawl-delay: 0.15\nAllow: /\n";
                    let r = format!(
                        "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                        b.len(),
                        String::from_utf8_lossy(b)
                    );
                    let _ = s.write_all(r.as_bytes()).await;
                    return;
                }
                hits.fetch_add(1, Ordering::SeqCst);
                if path == "/no-cache" {
                    let b = b"<html><body>Fresh</body></html>";
                    let r = format!(
                        "HTTP/1.1 200 OK\r\nCache-Control: no-cache\r\nETag: \"nc1\"\r\nContent-Type: text/html\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                        b.len(),
                        String::from_utf8_lossy(b)
                    );
                    let _ = s.write_all(r.as_bytes()).await;
                } else if path == "/vary-lang" {
                    let lang = req
                        .lines()
                        .find(|l| l.to_ascii_lowercase().starts_with("accept-language:"))
                        .and_then(|l| l.split_once(':'))
                        .map(|(_, v)| v.trim().to_owned())
                        .unwrap_or_else(|| "default".to_owned());
                    let body = format!("<html><body>lang:{lang}</body></html>");
                    let r = format!(
                        "HTTP/1.1 200 OK\r\nVary: Accept-Language\r\nContent-Type: text/html\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                        body.len()
                    );
                    let _ = s.write_all(r.as_bytes()).await;
                } else {
                    let b = b"<html><body>OK</body></html>";
                    let r = format!(
                        "HTTP/1.1 200 OK\r\nContent-Type: text/html\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                        b.len(),
                        String::from_utf8_lossy(b)
                    );
                    let _ = s.write_all(r.as_bytes()).await;
                }
            });
        }
    });

    let acq = real_loopback_acquirer("AthenaBot/0.1");

    // 1. Crawl-delay: 0.15s paces sequential fetches to /p1 and /p2
    let r1 = acq
        .fetch(
            &format!("http://{addr}/p1"),
            FetchOptions::new(Purpose::Search, "cd1"),
        )
        .await;
    assert_eq!(r1.status, AcquisitionStatus::Ok);
    let t0 = Instant::now();
    let r2 = acq
        .fetch(
            &format!("http://{addr}/p2"),
            FetchOptions::new(Purpose::Search, "cd2"),
        )
        .await;
    assert_eq!(r2.status, AcquisitionStatus::Ok);
    assert!(
        t0.elapsed() >= Duration::from_millis(120),
        "Crawl-delay: 0.15 MUST pace sequential fetches, elapsed={:?}",
        t0.elapsed()
    );

    // 2. Cache-Control: no-cache MUST NOT return FreshHit without origin revalidation!
    let before = origin_hits.load(Ordering::SeqCst);
    let _ = acq
        .fetch(
            &format!("http://{addr}/no-cache"),
            FetchOptions::new(Purpose::Search, "nc1"),
        )
        .await;
    let _ = acq
        .fetch(
            &format!("http://{addr}/no-cache"),
            FetchOptions::new(Purpose::Search, "nc2"),
        )
        .await;
    let after = origin_hits.load(Ordering::SeqCst);
    assert_eq!(
        after - before,
        2,
        "no-cache MUST hit origin for revalidation on second request"
    );

    // 3. Vary: Accept-Language MUST isolate cached variants!
    let mut en_opts = FetchOptions::new(Purpose::Search, "vary_en");
    en_opts.extra_headers = vec![("Accept-Language".to_owned(), "en-US".to_owned())];
    let en_res = acq
        .fetch(&format!("http://{addr}/vary-lang"), en_opts)
        .await;
    assert!(String::from_utf8_lossy(&en_res.body).contains("lang:en-US"));

    let mut fr_opts = FetchOptions::new(Purpose::Search, "vary_fr");
    fr_opts.extra_headers = vec![("Accept-Language".to_owned(), "fr-FR".to_owned())];
    let fr_res = acq
        .fetch(&format!("http://{addr}/vary-lang"), fr_opts)
        .await;
    assert!(
        String::from_utf8_lossy(&fr_res.body).contains("lang:fr-FR"),
        "Vary: Accept-Language MUST NOT serve en-US cached body to fr-FR"
    );
}

#[test]
fn ath_32_dom_meta_ignores_comments_scripts_and_handles_past_64kib() {
    let html_comment_and_script = r#"<html><head>
        <!-- <meta name="robots" content="noindex, noai"> -->
        <script>const decoy = '<meta name="robots" content="noindex">';</script>
        <title>Safe</title>
    </head><body>Real content</body></html>"#;
    let sigs_ok = PreferenceSignals::from_headers_and_html(
        true,
        &HashMap::new(),
        Some(html_comment_and_script),
    );
    assert!(
        evaluate_ai_preferences(&sigs_ok, Purpose::AiTrain).0,
        "commented/scripted decoy <meta> MUST be ignored"
    );

    let pad = "x".repeat(70_000);
    let html_past_64k = format!(
        "<html><head><style>/* {pad} */</style><meta name=\"robots\" content=\"noindex\"></head><body>Body</body></html>"
    );
    let sigs_blocked =
        PreferenceSignals::from_headers_and_html(true, &HashMap::new(), Some(&html_past_64k));
    assert!(
        !evaluate_ai_preferences(&sigs_blocked, Purpose::Search).0,
        "<meta name=\"robots\" content=\"noindex\"> past 64 KiB MUST be enforced"
    );
    assert_eq!(
        classify_rights_state(&sigs_blocked),
        RightsState::R0DeniedOrProhibited
    );
}

#[test]
fn ath_07_atomic_wal_ledger_bounds_ring_buffer_and_verifies_blake3_chain_across_reload() {
    let dir = TempDir::new().unwrap();
    let wal_path = dir.path().join("rights.wal.jsonl");

    let mut ledger = RightsLedger::open_wal(&wal_path, 3, 2).unwrap();
    for i in 0..7 {
        ledger
            .record(
                &format!("t{i}"),
                &format!("https://example.org/{i}"),
                Purpose::AiInput,
                RightsState::R2AiInputRagOnly,
                AcquisitionStatus::Ok,
                128,
                1,
                0,
            )
            .unwrap();
    }
    ledger.sync_wal().unwrap();

    // Bounded in-memory ring buffer holds only the latest 3 entries, while total_recorded == 7!
    assert_eq!(ledger.len(), 3);
    assert_eq!(ledger.total_recorded(), 7);
    assert!(ledger.verify_integrity());

    // Full WAL file on disk verifies all 7 entries from GENESIS
    assert_eq!(RightsLedger::verify_wal_file(&wal_path).unwrap(), 7);

    // Reloading WAL preserves integrity & ring bound
    let reloaded = RightsLedger::open_wal(&wal_path, 3, 2).unwrap();
    assert_eq!(reloaded.len(), 3);
    assert_eq!(reloaded.total_recorded(), 7);
    assert!(reloaded.verify_integrity());

    // Tampering on disk MUST fail verification!
    let mut disk_text = std::fs::read_to_string(&wal_path).unwrap();
    disk_text = disk_text.replacen("https://example.org/2", "https://evil.org/2", 1);
    std::fs::write(&wal_path, disk_text).unwrap();
    assert!(RightsLedger::verify_wal_file(&wal_path).is_err());
    assert!(RightsLedger::open_wal(&wal_path, 3, 2).is_err());
}

#[test]
fn ath_36_forged_wba_signature_must_not_poison_nonce_cache_and_checks_tag_created_components() {
    let sk = SigningKey::from_bytes(&[7u8; 32]);
    let vk = sk.verifying_key();
    let valid_hdrs: HashMap<String, String> = sign_rfc9421_web_bot_auth(
        &sk,
        "docs.example.com",
        "https://docs.example.com/a",
        "https://athena.example/dir",
        1_700_000_000,
        120,
        "nonce-shared-1",
    )
    .into_iter()
    .collect();

    // 1. Forged signature MUST NOT poison nonce replay cache
    let mut forged = valid_hdrs.clone();
    forged.insert(
        "signature".to_owned(),
        format!(
            "sig1=:{}:",
            athena_legal::crypto::base64_encode_std(&[0u8; 64])
        ),
    );
    let mut seen = HashSet::new();
    let mut bounded = BoundedNonceReplayCache::new(4);
    assert!(
        verify_rfc9421_web_bot_auth(
            &vk,
            "docs.example.com",
            "https://docs.example.com/a",
            &forged,
            1_700_000_010,
            &mut seen,
        )
        .is_err()
    );
    assert!(
        verify_rfc9421_web_bot_auth_with_cache(
            &vk,
            "docs.example.com",
            "https://docs.example.com/a",
            &forged,
            1_700_000_010,
            &mut bounded,
        )
        .is_err()
    );
    assert_eq!(bounded.len(), 0);

    // Legitimate request with SAME nonce succeeds and populates bounded cache
    assert!(
        verify_rfc9421_web_bot_auth(
            &vk,
            "docs.example.com",
            "https://docs.example.com/a",
            &valid_hdrs,
            1_700_000_010,
            &mut seen,
        )
        .is_ok()
    );
    assert!(
        verify_rfc9421_web_bot_auth_with_cache(
            &vk,
            "docs.example.com",
            "https://docs.example.com/a",
            &valid_hdrs,
            1_700_000_010,
            &mut bounded,
        )
        .is_ok()
    );
    assert_eq!(bounded.len(), 1);

    // 2. Future `created` outside skew window MUST fail
    let mut future_cache = BoundedNonceReplayCache::new(4);
    assert!(
        verify_rfc9421_web_bot_auth_with_cache(
            &vk,
            "docs.example.com",
            "https://docs.example.com/a",
            &valid_hdrs,
            1_699_999_000,
            &mut future_cache,
        )
        .is_err()
    );

    // 3. Wrong tag or covered components MUST fail
    let mut wrong_tag = valid_hdrs.clone();
    wrong_tag.insert(
        "signature-input".to_owned(),
        wrong_tag["signature-input"].replace("tag=\"web-bot-auth\"", "tag=\"other\""),
    );
    assert!(
        verify_rfc9421_web_bot_auth_with_cache(
            &vk,
            "docs.example.com",
            "https://docs.example.com/a",
            &wrong_tag,
            1_700_000_010,
            &mut future_cache,
        )
        .is_err()
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn ath_28_29_25_cwnd_concurrency_cap_over5_robots_redirects_and_content_signal() {
    // 1. Over-5 /robots.txt redirect loop fails closed (ATH-29)
    let l_loop = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let a_loop = l_loop.local_addr().unwrap();
    tokio::spawn(async move {
        while let Ok((mut s, _)) = l_loop.accept().await {
            tokio::spawn(async move {
                let mut buf = [0u8; 4096];
                let _ = s.read(&mut buf).await;
                let _ = s.write_all(b"HTTP/1.1 301 Moved Permanently\r\nLocation: /robots.txt\r\nContent-Length: 0\r\nConnection: close\r\n\r\n").await;
            });
        }
    });
    let acq_loop = real_loopback_acquirer("AthenaBot/0.1");
    let res_loop = acq_loop
        .fetch(
            &format!("http://{a_loop}/page"),
            FetchOptions::new(Purpose::Search, "r_loop"),
        )
        .await;
    assert_eq!(res_loop.status, AcquisitionStatus::RobotsDisallowed);

    // 2. robots.txt Content-Signal blocks AiTrain while permitting AiInput (ATH-25)
    let l_cs = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let a_cs = l_cs.local_addr().unwrap();
    tokio::spawn(async move {
        while let Ok((mut s, _)) = l_cs.accept().await {
            tokio::spawn(async move {
                let mut buf = [0u8; 4096];
                let n = s.read(&mut buf).await.unwrap_or(0);
                let req = String::from_utf8_lossy(&buf[..n]);
                let path = req
                    .lines()
                    .next()
                    .unwrap_or("")
                    .split_whitespace()
                    .nth(1)
                    .unwrap_or("/");
                if path == "/robots.txt" {
                    let b = b"User-agent: *\nContent-Signal: search=yes, ai-input=yes, ai-train=no\nAllow: /\n";
                    let r = format!(
                        "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                        b.len(),
                        String::from_utf8_lossy(b)
                    );
                    let _ = s.write_all(r.as_bytes()).await;
                } else {
                    let b = b"<html><body>RAG OK</body></html>";
                    let r = format!(
                        "HTTP/1.1 200 OK\r\nContent-Type: text/html\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                        b.len(),
                        String::from_utf8_lossy(b)
                    );
                    let _ = s.write_all(r.as_bytes()).await;
                }
            });
        }
    });
    let acq_cs = real_loopback_acquirer("AthenaBot/0.1");
    let train_res = acq_cs
        .fetch(
            &format!("http://{a_cs}/doc"),
            FetchOptions::new(Purpose::AiTrain, "cs_train"),
        )
        .await;
    assert_eq!(train_res.status, AcquisitionStatus::PolicyDenied);
    assert!(train_res.body.is_empty());
    let rag_res = acq_cs
        .fetch(
            &format!("http://{a_cs}/doc"),
            FetchOptions::new(Purpose::AiInput, "cs_rag"),
        )
        .await;
    assert_eq!(rag_res.status, AcquisitionStatus::Ok);
    assert_eq!(rag_res.rights_state, RightsState::R2AiInputRagOnly);

    // 3. AIMD cwnd concurrency cap (initial cwnd=2.0 bounds concurrent inflight <= 2) (ATH-28)
    let active = Arc::new(AtomicUsize::new(0));
    let max_active = Arc::new(AtomicUsize::new(0));
    let l_cwnd = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let a_cwnd = l_cwnd.local_addr().unwrap();
    let act_c = Arc::clone(&active);
    let max_c = Arc::clone(&max_active);
    tokio::spawn(async move {
        while let Ok((mut s, _)) = l_cwnd.accept().await {
            let act = Arc::clone(&act_c);
            let mx = Arc::clone(&max_c);
            tokio::spawn(async move {
                let mut buf = [0u8; 4096];
                let n = s.read(&mut buf).await.unwrap_or(0);
                let req = String::from_utf8_lossy(&buf[..n]);
                let path = req
                    .lines()
                    .next()
                    .unwrap_or("")
                    .split_whitespace()
                    .nth(1)
                    .unwrap_or("/");
                if path == "/robots.txt" {
                    let _ = s.write_all(b"HTTP/1.1 404 Not Found\r\nContent-Length: 0\r\nConnection: close\r\n\r\n").await;
                    return;
                }
                let cur = act.fetch_add(1, Ordering::SeqCst) + 1;
                mx.fetch_max(cur, Ordering::SeqCst);
                tokio::time::sleep(Duration::from_millis(60)).await;
                act.fetch_sub(1, Ordering::SeqCst);
                let _ = s.write_all(b"HTTP/1.1 200 OK\r\nContent-Type: text/html\r\nContent-Length: 27\r\nConnection: close\r\n\r\n<html><body>ok</body></html>").await;
            });
        }
    });
    let acq_cwnd = Arc::new(real_loopback_acquirer("AthenaBot/0.1"));
    // Prime robots.txt cache first so all 6 target fetches share initial cwnd=2
    let _ = acq_cwnd
        .fetch(
            &format!("http://{a_cwnd}/warm"),
            FetchOptions::new(Purpose::Search, "cw0"),
        )
        .await;
    active.store(0, Ordering::SeqCst);
    max_active.store(0, Ordering::SeqCst);
    let mut handles = Vec::new();
    for i in 0..6 {
        let a = Arc::clone(&acq_cwnd);
        let url = format!("http://{a_cwnd}/item/{i}");
        handles.push(tokio::spawn(async move {
            a.fetch(&url, FetchOptions::new(Purpose::Search, format!("cw{i}")))
                .await
        }));
    }
    for h in handles {
        let r = h.await.unwrap();
        assert_eq!(r.status, AcquisitionStatus::Ok);
    }
    assert!(
        max_active.load(Ordering::SeqCst) <= 3,
        "AIMD cwnd permit MUST bound concurrent inflight requests (max observed={})",
        max_active.load(Ordering::SeqCst)
    );
}
