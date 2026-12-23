#![forbid(unsafe_code)]

use athena_core::{
    BoxFuture, CoreResult, EgressRequest, EgressResponse, EgressTransport, OuterLayerProvenance,
    ParseBudget,
};
use athena_gateway::v2::to_scrape_data;
use athena_gateway::{
    AcquisitionRuntimeConfig, AcquisitionTier, AthenadCli, BrightDataScraperConfig,
    BrightDataScraperProvider, BrightDataUnlockerConfig, BrightDataUnlockerProvider,
    FixturePageFetcher, GatewayEngine, GatewayError, GatewayHttpConfig, GatewayHttpHandle,
    HttpProxyExternalConfig, HttpProxyExternalProvider, RedactedSecret, RoutedAcquisitionRequest,
    RouterCostPolicy, Tier2BrowserProvider, Tier2BrowserRequest, Tier2BrowserResponse,
    Tier2CdpConfig, Tier2CdpProvider, Tier3ExternalProvider, Tier3ExternalRequest,
    Tier3ExternalResponse, TieredAcquisitionRouter, build_tiered_router_from_config,
    decode_sitemap_bytes_bounded, discover_local_chrome_binary,
};
use athena_legal::{LegalPolicyConfig, UrlValidationPolicy, ZeroBypassAcquirer};
use athena_mcp::{
    AuthConfig, HostAllowlistPolicy, TimeoutPolicy, current_unix_secs, issue_hmac_bearer_token,
};
use athena_net::NetConfig;
use athena_net::cache::CacheConfig;
use athena_net::compression::encode_gzip;
use athena_net::http::HardenedHttpTransport;
use athena_net::ip_policy::SsrfPolicy;
use axum::extract::State;
use axum::http::{HeaderMap, StatusCode};
use axum::response::IntoResponse;
use axum::routing::{get, post};
use axum::{Json, Router};
use bytes::Bytes;
use clap::Parser;
use serde_json::{Value, json};
use std::collections::{HashMap, HashSet};
use std::net::SocketAddr;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use url::Url;

const TEST_SECRET: &[u8] = b"athena-phase2-e2e-test-secret-0123456789";

fn count_athena_tier2_chrome_pids() -> usize {
    #[cfg(unix)]
    {
        let pattern = format!("athena-tier2-cdp-{}-", std::process::id());
        let out = std::process::Command::new("pgrep")
            .args(["-f", &pattern])
            .output();
        match out {
            Ok(o) if o.status.success() => String::from_utf8_lossy(&o.stdout)
                .lines()
                .filter(|l| !l.trim().is_empty())
                .count(),
            _ => 0,
        }
    }
    #[cfg(not(unix))]
    {
        0
    }
}

fn count_athena_tier2_temp_dirs_for_self() -> usize {
    let prefix = format!("athena-tier2-cdp-{}-", std::process::id());
    std::fs::read_dir(std::env::temp_dir())
        .map(|rd| {
            rd.filter_map(Result::ok)
                .filter(|e| e.file_name().to_string_lossy().starts_with(&prefix))
                .count()
        })
        .unwrap_or(0)
}

#[derive(Clone)]
struct LoopbackAppState {
    blocked_port: u16,
    self_port: u16,
}

async fn start_loopback_spa_and_adversarial_server(
    blocked_port: u16,
) -> (SocketAddr, tokio::task::JoinHandle<()>) {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let st = LoopbackAppState {
        blocked_port,
        self_port: addr.port(),
    };

    let app = Router::new()
        .route(
            "/robots.txt",
            get(|| async {
                (
                    StatusCode::OK,
                    [("content-type", "text/plain; charset=utf-8")],
                    "User-agent: *\nAllow: /\nDisallow: /secret-disallowed\n",
                )
            }),
        )
        .route(
            "/spa",
            get(|| async {
                (
                    StatusCode::OK,
                    [
                        ("content-type", "text/html; charset=utf-8"),
                        ("cache-control", "no-store"),
                    ],
                    r#"<!doctype html>
<html>
<head><title>CSR Shell</title></head>
<body>
  <div id="app"></div>
  <script>
    document.title = "Hydrated CSR Dashboard";
    document.getElementById("app").innerHTML =
      "<main><h1>Hydrated CSR Dashboard</h1><p>Real Chromium CDP executed client-side JavaScript cleanly without Node.js.</p></main>";
  </script>
</body>
</html>"#,
                )
            }),
        )
        .route(
            "/soft-blocked",
            get(|headers: HeaderMap| async move {
                let ua = headers
                    .get("user-agent")
                    .and_then(|v| v.to_str().ok())
                    .unwrap_or("");
                if ua.contains("Athena") {
                    (
                        StatusCode::FORBIDDEN,
                        [
                            ("content-type", "text/html; charset=utf-8"),
                            ("cf-mitigated", "challenge"),
                            ("cache-control", "no-store"),
                        ],
                        "<html><head><title>Just a moment...</title></head><body>Checking your browser...</body></html>",
                    )
                } else {
                    (
                        StatusCode::OK,
                        [
                            ("content-type", "text/html; charset=utf-8"),
                            ("x-unblocked", "tier2"),
                            ("cache-control", "no-store"),
                        ],
                        "<html><head><title>Unblocked Article</title></head><body><main><h1>Unblocked Article</h1><p>Escalated from Tier-1 403 soft-block to real Chromium Tier-2.</p></main></body></html>",
                    )
                }
            }),
        )
        .route(
            "/imds-fetch",
            get(|| async {
                (
                    StatusCode::OK,
                    [
                        ("content-type", "text/html; charset=utf-8"),
                        ("cache-control", "no-store"),
                    ],
                    r#"<!doctype html>
<html>
<head><title>IMDS Probe</title></head>
<body>
  <div id="out"></div>
  <script>
    fetch("http://169.254.169.254/latest/meta-data/iam/")
      .then(r => {
        document.getElementById("out").innerHTML =
          "<main><h1>IMDS Result</h1><p>status=" + r.status + "</p></main>";
      })
      .catch(() => {
        document.getElementById("out").innerHTML =
          "<main><h1>IMDS Result</h1><p>fetch_blocked_by_proxy</p></main>";
      });
  </script>
</body>
</html>"#,
                )
            }),
        )
        .route(
            "/evil-redirect",
            get(|State(st): State<LoopbackAppState>| async move {
                let html = format!(
                    r#"<!doctype html>
<html>
<head><title>Evil Redirect</title></head>
<body>
  <div id="root"></div>
  <script>
    window.location = "http://127.0.0.1:{}/steal-internal-secret";
  </script>
</body>
</html>"#,
                    st.blocked_port
                );
                (
                    StatusCode::OK,
                    [
                        ("content-type", "text/html; charset=utf-8"),
                        ("cache-control", "no-store"),
                    ],
                    html,
                )
            }),
        )
        .route(
            "/redirect-robots-disallowed",
            get(|State(st): State<LoopbackAppState>| async move {
                let html = format!(
                    r#"<!doctype html>
<html>
<head><title>Redirect</title></head>
<body>
  <div id="root"></div>
  <script>
    window.location = "http://127.0.0.1:{}/secret-disallowed";
  </script>
</body>
</html>"#,
                    st.self_port
                );
                (
                    StatusCode::OK,
                    [
                        ("content-type", "text/html; charset=utf-8"),
                        ("cache-control", "no-store"),
                    ],
                    html,
                )
            }),
        )
        .route(
            "/secret-disallowed",
            get(|| async {
                (
                    StatusCode::OK,
                    [
                        ("content-type", "text/html; charset=utf-8"),
                        ("cache-control", "no-store"),
                    ],
                    "<html><body><main><h1>Top Secret Disallowed Page</h1><p>Must never bypass robots.txt after JS redirect.</p></main></body></html>",
                )
            }),
        )
        .route(
            "/slow-hang",
            get(|| async {
                tokio::time::sleep(Duration::from_secs(30)).await;
                (
                    StatusCode::OK,
                    [("content-type", "text/html; charset=utf-8")],
                    "<html><body><main><p>Too late</p></main></body></html>",
                )
            }),
        )
        .with_state(st);

    let handle = tokio::spawn(async move {
        let _ = axum::serve(listener, app).await;
    });
    (addr, handle)
}

#[tokio::test]
async fn real_loopback_chromium_tier2_spa_softblock_ssrf_and_zero_orphans() {
    let Some(chrome_bin) = discover_local_chrome_binary() else {
        eprintln!("SKIP: no local Chrome/Chromium binary found on host");
        return;
    };
    eprintln!(
        "[phase2-bench] using Chrome binary: {}",
        chrome_bin.display()
    );

    // Blocked internal port sentinel: MUST observe 0 accepted connections!
    let blocked_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let blocked_port = blocked_listener.local_addr().unwrap().port();
    let blocked_hits = Arc::new(AtomicUsize::new(0));
    let blocked_hits_srv = Arc::clone(&blocked_hits);
    let blocked_task = tokio::spawn(async move {
        while let Ok((mut s, _)) = blocked_listener.accept().await {
            blocked_hits_srv.fetch_add(1, Ordering::AcqRel);
            let _ = s
                .write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 6\r\n\r\nSECRET")
                .await;
        }
    });

    let (server_addr, server_task) = start_loopback_spa_and_adversarial_server(blocked_port).await;
    let base = format!("http://{server_addr}");

    let loopback_ssrf = SsrfPolicy::loopback_for_tests(false);
    let transport: Arc<dyn EgressTransport> = Arc::new(HardenedHttpTransport::new(
        NetConfig {
            max_body_bytes: 2 * 1024 * 1024,
            request_timeout: Duration::from_secs(10),
            ..NetConfig::default()
        },
        loopback_ssrf.clone(),
    ));
    let acquirer = Arc::new(
        ZeroBypassAcquirer::from_ed25519_seed(
            transport,
            LegalPolicyConfig::default(),
            [42u8; 32],
            None,
        )
        .with_url_policy(UrlValidationPolicy {
            require_https: false,
            allowed_test_suffixes: Vec::new(),
            allow_loopback_ips: true,
        })
        .without_internal_cache(),
    );

    let mut t2_cfg = Tier2CdpConfig::local(chrome_bin);
    t2_cfg.ssrf_policy = loopback_ssrf.clone();
    t2_cfg.blocked_ports = HashSet::from([blocked_port]);
    t2_cfg.gated_hosts = Some(Arc::clone(&acquirer));
    t2_cfg.network_idle_quiet_ms = 250;
    let t2 = Arc::new(Tier2CdpProvider::new(t2_cfg).unwrap());

    let router = Arc::new(
        TieredAcquisitionRouter::new(
            Arc::clone(&acquirer),
            loopback_ssrf.clone(),
            CacheConfig::default(),
            RouterCostPolicy::default(),
        )
        .with_tier2_browser(Arc::clone(&t2) as _),
    );
    let engine = Arc::new(
        GatewayEngine::new(Arc::clone(&router) as _)
            .with_ssrf_policy(loopback_ssrf)
            .with_request_timeout_ms(15_000),
    );

    // (a) CSR-only JS SPA -> Tier-1 sees empty shell, escalates to real Chromium Tier-2,
    //     extracts full hydrated DOM via single-pass handoff, and records real latencies.
    let mut spa_latencies_ms = Vec::new();
    for run in 0..3 {
        let t0 = Instant::now();
        let (page, payload) = engine
            .scrape_url(
                &format!("{base}/spa"),
                "tenant-bench",
                &["markdown".to_owned()],
                None,
                true,
                true,
            )
            .await
            .expect("CSR SPA must hydrate via real Chromium Tier-2");
        let elapsed_ms = t0.elapsed().as_millis() as u64;
        spa_latencies_ms.push(elapsed_ms);

        let md = payload.markdown.as_deref().unwrap_or("");
        assert!(
            md.contains("Hydrated CSR Dashboard"),
            "run {run}: missing hydrated title in markdown: {md}"
        );
        assert!(
            md.contains("Real Chromium CDP executed client-side JavaScript"),
            "run {run}: missing hydrated body in markdown: {md}"
        );
        assert_eq!(page.selected_tier.as_deref(), Some("tier2_browser"));
        assert_eq!(page.provider_id.as_deref(), Some("athena-tier2-cdp"));
        assert_eq!(page.cost_micro_usd, 1_510);
        let scrape_data = to_scrape_data(&page, &payload);
        assert_eq!(
            scrape_data.metadata.selected_tier.as_deref(),
            Some("tier2_browser")
        );
        assert_eq!(
            scrape_data.metadata.provider_id.as_deref(),
            Some("athena-tier2-cdp")
        );
        assert_eq!(scrape_data.metadata.cost_usd_micro, Some(1_510));
    }
    assert!(
        engine.pre_projected_reuse_count() >= 3,
        "single-pass DOM projection handoff must avoid double HTML parse (got {})",
        engine.pre_projected_reuse_count()
    );
    assert_eq!(
        acquirer.cache_len(),
        0,
        "acquirer internal body cache must remain empty when deduplicated under router"
    );
    spa_latencies_ms.sort_unstable();
    let p50 = spa_latencies_ms[spa_latencies_ms.len() / 2];
    let max_ms = *spa_latencies_ms.last().unwrap();
    eprintln!(
        "[phase2-bench] Real Chromium Tier-2 CSR SPA latencies (ms): samples={spa_latencies_ms:?} p50={p50}ms max={max_ms}ms"
    );

    // (b) 403 soft-block (cf-mitigated: challenge) -> Tier-2 real Chromium escalation.
    let t_sb = Instant::now();
    let (sb_page, sb_payload) = engine
        .scrape_url(
            &format!("{base}/soft-blocked"),
            "tenant-bench",
            &["markdown".to_owned()],
            None,
            true,
            true,
        )
        .await
        .expect("403 soft-block must escalate to real Chromium Tier-2");
    eprintln!(
        "[phase2-bench] Real Chromium Tier-2 403 soft-block escalation: {}ms",
        t_sb.elapsed().as_millis()
    );
    assert_eq!(sb_page.selected_tier.as_deref(), Some("tier2_browser"));
    assert!(
        sb_payload
            .markdown
            .as_deref()
            .unwrap_or("")
            .contains("Escalated from Tier-1 403 soft-block")
    );

    // (c1) Malicious JS `fetch("http://169.254.169.254/...")` blocked 100% by Zero-TOCTOU proxy.
    let (_, imds_payload) = engine
        .scrape_url(
            &format!("{base}/imds-fetch"),
            "tenant-bench",
            &["markdown".to_owned()],
            None,
            true,
            true,
        )
        .await
        .expect("legitimate page with blocked IMDS subresource still extracts cleanly");
    let imds_md = imds_payload.markdown.as_deref().unwrap_or("");
    assert!(
        imds_md.contains("status=403") || imds_md.contains("fetch_blocked_by_proxy"),
        "expected proxy 403/block for IMDS fetch, got: {imds_md}"
    );
    let (allowed_cnt, blocked_cnt, blocked_samples) = t2.proxy_telemetry();
    assert!(allowed_cnt >= 4, "proxy must handle Chrome HTTP traffic");
    assert!(
        blocked_cnt >= 1
            && blocked_samples
                .iter()
                .any(|s| s.contains("169.254.169.254")),
        "proxy must record blocked 169.254.169.254 IMDS attempt: samples={blocked_samples:?}"
    );

    // (c2) Malicious JS `window.location = "http://127.0.0.1:<blocked_port>/..."` blocked 100%
    //      by Zero-TOCTOU proxy with ZERO packets ever reaching `<blocked_port>`.
    let redir_err = engine
        .scrape_url(
            &format!("{base}/evil-redirect"),
            "tenant-bench",
            &["markdown".to_owned()],
            None,
            true,
            true,
        )
        .await
        .expect_err("JS redirect to blocked loopback port MUST fail closed");
    assert!(
        redir_err.to_string().contains("TIER2_PROXY_SSRF_BLOCKED")
            || redir_err.to_string().contains("ALL_TIERS_EXHAUSTED"),
        "unexpected error for evil redirect: {redir_err}"
    );
    assert_eq!(
        blocked_hits.load(Ordering::Acquire),
        0,
        "ZERO TCP connections may ever reach blocked loopback port"
    );
    let (_, _, samples_after_redir) = t2.proxy_telemetry();
    assert!(
        samples_after_redir
            .iter()
            .any(|s| s.contains(&format!("127.0.0.1:{blocked_port}"))),
        "proxy must record blocked redirect target: {samples_after_redir:?}"
    );

    // (c3) Malicious JS `window.location` to a robots.txt-disallowed path on same server MUST be
    //      rejected by TieredAcquisitionRouter post-redirect Zero-Bypass enforcement (`NEW-02`).
    let robots_err = engine
        .scrape_url(
            &format!("{base}/redirect-robots-disallowed"),
            "tenant-bench",
            &["markdown".to_owned()],
            None,
            true,
            true,
        )
        .await
        .expect_err("post-redirect robots.txt disallowed target MUST fail closed");
    assert!(
        robots_err
            .to_string()
            .contains("ZERO_BYPASS_RENDERED_DENIED"),
        "expected ZERO_BYPASS_RENDERED_DENIED, got: {robots_err}"
    );

    // (d) Timeout cleanup proof: stalling route hits Tier-2 timeout -> 0 orphan Chrome PIDs!
    let slow_req = Tier2BrowserRequest {
        url: Url::parse(&format!("{base}/slow-hang")).unwrap(),
        tenant: "tenant-timeout".to_owned(),
        trigger: athena_core::BrowserRenderTrigger::EmptyJsShell,
        timeout_ms: 1_500,
        max_body_bytes: 512 * 1024,
    };
    let timeout_res = t2.fetch_rendered(slow_req).await;
    assert!(timeout_res.is_err(), "stalling route must time out");
    let orphan_deadline = Instant::now() + Duration::from_secs(2);
    while Instant::now() < orphan_deadline
        && (count_athena_tier2_chrome_pids() > 0 || count_athena_tier2_temp_dirs_for_self() > 0)
    {
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    assert_eq!(
        count_athena_tier2_chrome_pids(),
        0,
        "ZERO orphan Chrome PIDs allowed after Tier-2 timeout"
    );
    assert_eq!(
        count_athena_tier2_temp_dirs_for_self(),
        0,
        "ZERO leftover Chrome temp profile dirs allowed after Tier-2 timeout"
    );

    // (e) Mid-flight future cancellation proof: abort task while Chrome is actively loading!
    let t2_cancel = Arc::clone(&t2);
    let cancel_url = Url::parse(&format!("{base}/slow-hang")).unwrap();
    let cancel_handle = tokio::spawn(async move {
        t2_cancel
            .fetch_rendered(Tier2BrowserRequest {
                url: cancel_url,
                tenant: "tenant-cancel".to_owned(),
                trigger: athena_core::BrowserRenderTrigger::EmptyJsShell,
                timeout_ms: 15_000,
                max_body_bytes: 512 * 1024,
            })
            .await
    });
    tokio::time::sleep(Duration::from_millis(650)).await;
    cancel_handle.abort();
    let _ = cancel_handle.await;
    tokio::time::sleep(Duration::from_millis(350)).await;
    assert_eq!(
        count_athena_tier2_chrome_pids(),
        0,
        "ZERO orphan Chrome PIDs allowed after mid-flight future cancellation"
    );
    assert_eq!(
        count_athena_tier2_temp_dirs_for_self(),
        0,
        "ZERO leftover Chrome temp profile dirs allowed after mid-flight future cancellation"
    );
    eprintln!(
        "[phase2-bench] ZERO_CHROME_ORPHANS verified after completion, timeout, and mid-flight cancellation (proxy allowed={allowed_cnt}, blocked={blocked_cnt})"
    );

    server_task.abort();
    blocked_task.abort();
}
// ---------------------------------------------------------------------------
// Test 2: NEW-02 Router Hardening (Binary Magic Non-Escalation, Post-Redirect
//         Zero-Bypass robots/gated/SSRF, IPv6 Bracketing, Dedup Cache, Budget)
// ---------------------------------------------------------------------------

type MockHttpEntry = (u16, Vec<(String, String)>, Vec<u8>);

struct MockScriptedTransport {
    entries: Mutex<HashMap<String, MockHttpEntry>>,
}

impl MockScriptedTransport {
    fn new() -> Self {
        Self {
            entries: Mutex::new(HashMap::new()),
        }
    }

    fn insert(&self, url: &str, status: u16, headers: Vec<(&str, &str)>, body: &[u8]) {
        self.entries.lock().unwrap().insert(
            url.to_owned(),
            (
                status,
                headers
                    .into_iter()
                    .map(|(k, v)| (k.to_owned(), v.to_owned()))
                    .collect(),
                body.to_vec(),
            ),
        );
    }
}

impl EgressTransport for MockScriptedTransport {
    fn name(&self) -> &'static str {
        "phase2-mock-transport"
    }

    fn fetch<'a>(&'a self, request: EgressRequest) -> BoxFuture<'a, CoreResult<EgressResponse>> {
        let key = request.url.as_str().to_owned();
        let entry = self.entries.lock().unwrap().get(&key).cloned();
        Box::pin(async move {
            let (status, headers, body) = entry.unwrap_or_else(|| {
                (
                    404,
                    vec![("content-type".to_owned(), "text/plain".to_owned())],
                    b"not found".to_vec(),
                )
            });
            let ct = headers
                .iter()
                .find(|(k, _)| k.eq_ignore_ascii_case("content-type"))
                .map(|(_, v)| v.clone());
            Ok(EgressResponse {
                final_url: request.url,
                status,
                headers,
                content_type: ct,
                etag: None,
                body: Bytes::from(body),
                protocol: "http/1.1".to_owned(),
                tls_backend: Some("test".to_owned()),
                revalidated_304: false,
                provenance: OuterLayerProvenance {
                    provider_id: "phase2-mock".to_owned(),
                    ..OuterLayerProvenance::default()
                },
            })
        })
    }
}

struct RedirectingTier2 {
    calls: AtomicUsize,
    final_url: Url,
    body: Vec<u8>,
}

impl Tier2BrowserProvider for RedirectingTier2 {
    fn name(&self) -> &'static str {
        "redirecting-tier2"
    }

    fn estimated_cost_usd_micro(&self) -> u64 {
        1_500
    }

    fn fetch_rendered<'a>(
        &'a self,
        _request: Tier2BrowserRequest,
    ) -> BoxFuture<'a, athena_gateway::GatewayResult<Tier2BrowserResponse>> {
        self.calls.fetch_add(1, Ordering::AcqRel);
        let final_url = self.final_url.clone();
        let body = self.body.clone();
        Box::pin(async move {
            Ok(Tier2BrowserResponse {
                final_url,
                status_code: 200,
                content_type: "text/html; charset=utf-8".to_owned(),
                body,
                headers: HashMap::new(),
                cost_usd_micro: Some(1_500),
                provider_id: "redirecting-tier2".to_owned(),
            })
        })
    }
}

struct RedirectingTier3 {
    calls: AtomicUsize,
    final_url: Url,
    body: Vec<u8>,
}

impl Tier3ExternalProvider for RedirectingTier3 {
    fn name(&self) -> &'static str {
        "redirecting-tier3"
    }

    fn estimated_cost_usd_micro(&self) -> u64 {
        5_000
    }

    fn fetch_external<'a>(
        &'a self,
        _request: Tier3ExternalRequest,
    ) -> BoxFuture<'a, athena_gateway::GatewayResult<Tier3ExternalResponse>> {
        self.calls.fetch_add(1, Ordering::AcqRel);
        let final_url = self.final_url.clone();
        let body = self.body.clone();
        Box::pin(async move {
            Ok(Tier3ExternalResponse {
                final_url,
                status_code: 200,
                content_type: "text/html; charset=utf-8".to_owned(),
                body,
                headers: HashMap::new(),
                cost_usd_micro: Some(5_000),
                provider_id: "redirecting-tier3".to_owned(),
            })
        })
    }
}

#[tokio::test]
async fn router_new02_binary_magic_no_escalation_post_redirect_zero_bypass_ipv6_and_dedup_cache() {
    use athena_gateway::PageFetcher;

    let transport = Arc::new(MockScriptedTransport::new());
    transport.insert(
        "https://docs.example.org/robots.txt",
        200,
        vec![("content-type", "text/plain")],
        b"User-agent: *\nAllow: /\n",
    );
    transport.insert(
        "https://disallowed.example.org/robots.txt",
        200,
        vec![("content-type", "text/plain")],
        b"User-agent: *\nDisallow: /private\n",
    );
    transport.insert(
        "https://signal.example.org/robots.txt",
        200,
        vec![("content-type", "text/plain")],
        b"User-agent: *\nAllow: /\nContent-Signal: ai-input=no\n",
    );

    // Binary payloads with EMPTY Content-Type MUST NEVER trigger HTML soft-block escalation!
    let binary_cases: &[(&str, &[u8])] = &[
        (
            "https://docs.example.org/report.pdf",
            b"%PDF-1.7\n1 0 obj\n<< /Type /Catalog >>\nendobj",
        ),
        (
            "https://docs.example.org/deck.docx",
            b"PK\x03\x04\x14\x00\x00\x00\x08\x00fakezip",
        ),
        (
            "https://docs.example.org/img.png",
            b"\x89PNG\r\n\x1a\n\x00\x00\x00\rIHDR",
        ),
        (
            "https://docs.example.org/bin.elf",
            b"\x7FELF\x02\x01\x01\x00\x00\x00\x00\x00",
        ),
        (
            "https://docs.example.org/archive.xz",
            b"\xFD7zXZ\x00payload",
        ),
        ("https://docs.example.org/archive.bz2", b"BZh91AY&SYpayload"),
        (
            "https://docs.example.org/archive.gz",
            b"\x1F\x8B\x08\x00payload",
        ),
    ];
    for &(url, bytes) in binary_cases {
        transport.insert(url, 200, vec![], bytes);
    }

    transport.insert(
        "https://docs.example.org/shell",
        200,
        vec![("content-type", "text/html; charset=utf-8")],
        b"<html><body><div id=\"root\"></div></body></html>",
    );

    let acquirer = Arc::new(
        ZeroBypassAcquirer::new_with_seed_for_testing(
            Arc::clone(&transport) as _,
            LegalPolicyConfig::default(),
            [11u8; 32],
            None,
        )
        .without_internal_cache(),
    );
    acquirer.add_gated_host("gated.example.org");

    let t2_never = Arc::new(RedirectingTier2 {
        calls: AtomicUsize::new(0),
        final_url: Url::parse("https://docs.example.org/shell").unwrap(),
        body: b"<html><body><main><p>ok</p></main></body></html>".to_vec(),
    });
    let t3_never = Arc::new(RedirectingTier3 {
        calls: AtomicUsize::new(0),
        final_url: Url::parse("https://docs.example.org/shell").unwrap(),
        body: b"<html><body><main><p>ok</p></main></body></html>".to_vec(),
    });

    let router = TieredAcquisitionRouter::new(
        Arc::clone(&acquirer),
        SsrfPolicy::strict(),
        CacheConfig::default(),
        RouterCostPolicy::default(),
    )
    .with_tier2_browser(Arc::clone(&t2_never) as _)
    .with_tier3_external(Arc::clone(&t3_never) as _);

    for &(url, expected_bytes) in binary_cases {
        let res = router
            .acquire(RoutedAcquisitionRequest::new(url, "t-bin"))
            .await
            .unwrap_or_else(|e| panic!("binary payload {url} should succeed at Tier-1: {e}"));
        assert_eq!(res.selected_tier, AcquisitionTier::Tier1Http);
        assert_eq!(res.page.body, expected_bytes);
        assert_eq!(res.page.selected_tier.as_deref(), Some("tier1_http"));
    }
    assert_eq!(t2_never.calls.load(Ordering::Acquire), 0);
    assert_eq!(t3_never.calls.load(Ordering::Acquire), 0);
    assert_eq!(
        acquirer.cache_len(),
        0,
        "deduplicated acquirer internal cache must store 0 entries"
    );
    assert_eq!(
        router.cache_metrics().entries,
        binary_cases.len(),
        "router Tier-0 cache must store entries once"
    );

    // Post-redirect Zero-Bypass 1: Tier-2 redirects to robots-disallowed path on another host -> DENIED!
    let t2_robots = Arc::new(RedirectingTier2 {
        calls: AtomicUsize::new(0),
        final_url: Url::parse("https://disallowed.example.org/private/leak").unwrap(),
        body: b"<html><body><main><h1>Secret</h1><p>Leaked</p></main></body></html>".to_vec(),
    });
    let r_robots = TieredAcquisitionRouter::new(
        Arc::clone(&acquirer),
        SsrfPolicy::strict(),
        CacheConfig::disabled(),
        RouterCostPolicy::default(),
    )
    .with_tier2_browser(t2_robots)
    .with_tier3_external(Arc::clone(&t3_never) as _);
    r_robots.dns_cache().put(
        "disallowed.example.org",
        443,
        vec![SocketAddr::from(([93, 184, 216, 34], 443))],
        Instant::now(),
    );
    let err = r_robots
        .acquire(RoutedAcquisitionRequest::new(
            "https://docs.example.org/shell",
            "t-sec",
        ))
        .await
        .expect_err("Tier-2 redirect to robots-disallowed target must fail closed");
    assert!(err.to_string().contains("ZERO_BYPASS_RENDERED_DENIED"));
    assert_eq!(
        t3_never.calls.load(Ordering::Acquire),
        0,
        "legal denial on redirected Tier-2 MUST NOT escalate to Tier-3"
    );

    // Post-redirect Zero-Bypass 2: Tier-3 redirects to gated host -> DENIED!
    let t3_gated = Arc::new(RedirectingTier3 {
        calls: AtomicUsize::new(0),
        final_url: Url::parse("https://sub.gated.example.org/paywall").unwrap(),
        body: b"<html><body><main><h1>Paywall</h1><p>Exclusive</p></main></body></html>".to_vec(),
    });
    let r_gated = TieredAcquisitionRouter::new(
        Arc::clone(&acquirer),
        SsrfPolicy::strict(),
        CacheConfig::disabled(),
        RouterCostPolicy::default(),
    )
    .with_tier3_external(t3_gated);
    let err_gated = r_gated
        .acquire(RoutedAcquisitionRequest::new(
            "https://docs.example.org/shell",
            "t-sec",
        ))
        .await
        .expect_err("Tier-3 redirect to gated host must fail closed");
    assert!(
        err_gated
            .to_string()
            .contains("ZERO_BYPASS_RENDERED_DENIED")
    );

    // Post-redirect Zero-Bypass 3: Tier-3 redirects to DNS-poisoned private IP -> SSRF BLOCKED!
    let t3_poison = Arc::new(RedirectingTier3 {
        calls: AtomicUsize::new(0),
        final_url: Url::parse("https://rebind.example.org/internal").unwrap(),
        body: b"<html><body><main><h1>Internal</h1><p>Admin</p></main></body></html>".to_vec(),
    });
    let r_poison = TieredAcquisitionRouter::new(
        Arc::clone(&acquirer),
        SsrfPolicy::strict(),
        CacheConfig::disabled(),
        RouterCostPolicy::default(),
    )
    .with_tier3_external(t3_poison);
    r_poison.dns_cache().put(
        "rebind.example.org",
        443,
        vec![SocketAddr::from(([169, 254, 169, 254], 443))],
        Instant::now(),
    );
    let err_poison = r_poison
        .acquire(RoutedAcquisitionRequest::new(
            "https://docs.example.org/shell",
            "t-sec",
        ))
        .await
        .expect_err("Tier-3 redirect to DNS-pinned private IP must fail closed");
    assert!(
        err_poison
            .to_string()
            .contains("ZERO_BYPASS_RENDERED_SSRF_BLOCKED")
    );

    // Post-redirect Zero-Bypass 4: Redirect to host with robots.txt Content-Signal: ai-input=no -> DENIED!
    let t2_cs = Arc::new(RedirectingTier2 {
        calls: AtomicUsize::new(0),
        final_url: Url::parse("https://signal.example.org/article").unwrap(),
        body: b"<html><body><main><h1>Article</h1><p>Restricted</p></main></body></html>".to_vec(),
    });
    let r_cs = TieredAcquisitionRouter::new(
        Arc::clone(&acquirer),
        SsrfPolicy::strict(),
        CacheConfig::disabled(),
        RouterCostPolicy::default(),
    )
    .with_tier2_browser(t2_cs);
    r_cs.dns_cache().put(
        "signal.example.org",
        443,
        vec![SocketAddr::from(([93, 184, 216, 34], 443))],
        Instant::now(),
    );
    let err_cs = r_cs
        .acquire(RoutedAcquisitionRequest::new(
            "https://docs.example.org/shell",
            "t-sec",
        ))
        .await
        .expect_err("redirect target with robots Content-Signal: ai-input=no must fail closed");
    assert!(err_cs.to_string().contains("ZERO_BYPASS_RENDERED_DENIED"));

    // IPv6 literal bracketing in resolve_dns (no URL parse error!).
    let r_ipv6_loopback = TieredAcquisitionRouter::new(
        Arc::clone(&acquirer),
        SsrfPolicy::loopback_for_tests(false),
        CacheConfig::disabled(),
        RouterCostPolicy::default(),
    );
    let addrs = r_ipv6_loopback
        .resolve_dns("::1", 8443)
        .await
        .expect("IPv6 ::1 literal must be bracketed properly in resolve_dns");
    assert_eq!(addrs.len(), 1);
    assert!(addrs[0].ip().is_ipv6());
    assert_eq!(addrs[0].port(), 8443);

    // Engine max_html_bytes forwarding through PageFetcher::fetch_page_with_options!
    let t2_oversize = Arc::new(RedirectingTier2 {
        calls: AtomicUsize::new(0),
        final_url: Url::parse("https://docs.example.org/shell").unwrap(),
        body: format!(
            "<html><body><main><p>{}</p></main></body></html>",
            "A".repeat(2048)
        )
        .into_bytes(),
    });
    let r_budget = Arc::new(
        TieredAcquisitionRouter::new(
            Arc::clone(&acquirer),
            SsrfPolicy::strict(),
            CacheConfig::disabled(),
            RouterCostPolicy::default(),
        )
        .with_tier2_browser(t2_oversize),
    );
    r_budget.dns_cache().put(
        "docs.example.org",
        443,
        vec![SocketAddr::from(([93, 184, 216, 34], 443))],
        Instant::now(),
    );
    let eng_small = GatewayEngine::new(r_budget).with_budget(ParseBudget {
        max_html_bytes: 512,
        ..ParseBudget::default()
    });
    let err_big = eng_small
        .scrape_url(
            "https://docs.example.org/shell",
            "t-budget",
            &["markdown".to_owned()],
            None,
            true,
            true,
        )
        .await
        .expect_err("engine max_html_bytes must be forwarded to TieredAcquisitionRouter");
    assert!(matches!(err_big, GatewayError::PayloadTooLarge(_)));
}
// ---------------------------------------------------------------------------
// Test 3: Bomb-Safe `.xml.gz` Multi-Hop Sitemaps, 100 MiB Gzip Bomb Rejection,
//         and `/sitemap_index.xml` + `/sitemap.xml.gz` Fallback Probing
// ---------------------------------------------------------------------------

async fn post_gateway_json(
    addr: SocketAddr,
    path: &str,
    bearer: &str,
    body: &Value,
) -> (u16, Value) {
    let payload = serde_json::to_vec(body).unwrap();
    let req = format!(
        "POST {path} HTTP/1.1\r\nHost: {addr}\r\nAuthorization: Bearer {bearer}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
        payload.len()
    );
    let mut stream = TcpStream::connect(addr).await.unwrap();
    stream.write_all(req.as_bytes()).await.unwrap();
    stream.write_all(&payload).await.unwrap();
    stream.flush().await.unwrap();
    let mut raw = Vec::new();
    tokio::time::timeout(Duration::from_secs(15), stream.read_to_end(&mut raw))
        .await
        .expect("http post_json read_to_end timeout")
        .unwrap();
    let s = String::from_utf8_lossy(&raw);
    let (head, body_s) = s.split_once("\r\n\r\n").unwrap();
    let status = head
        .lines()
        .next()
        .unwrap()
        .split_whitespace()
        .nth(1)
        .unwrap()
        .parse::<u16>()
        .unwrap();
    let json_val: Value = serde_json::from_str(body_s).unwrap_or_else(|_| json!({ "raw": body_s }));
    (status, json_val)
}

#[tokio::test]
async fn v2_map_xml_gz_multihop_fallback_and_100mib_gzip_bomb_rejection() {
    // Build a genuine 100 MiB gzip bomb (all zeroes compressed -> ~100 KiB wire, ~1000x ratio).
    let bomb_raw = vec![b'0'; 100 * 1024 * 1024];
    let bomb_gz = encode_gzip(&bomb_raw).expect("encode 100 MiB gzip bomb");
    assert!(
        bomb_gz.len() < 256 * 1024,
        "100 MiB bomb compressed wire size should be compact (< 256 KiB), got {}",
        bomb_gz.len()
    );
    drop(bomb_raw);

    // Direct unit assertion: 100 MiB bomb MUST fail closed rapidly with zero OOM!
    let t_bomb = Instant::now();
    assert!(
        decode_sitemap_bytes_bounded(&bomb_gz, "application/x-gzip", "/bomb.xml.gz").is_none(),
        "100 MiB gzip bomb MUST be rejected fail-closed"
    );
    assert!(
        t_bomb.elapsed() < Duration::from_secs(2),
        "gzip bomb rejection must abort early without inflating 100 MiB"
    );

    // Multi-member gzip (> 4 members) MUST be rejected fail-closed.
    let single_member = encode_gzip(b"<urlset></urlset>").unwrap();
    let mut five_members = Vec::new();
    for _ in 0..5 {
        five_members.extend_from_slice(&single_member);
    }
    assert!(
        decode_sitemap_bytes_bounded(&five_members, "application/gzip", "/multi.xml.gz").is_none(),
        "5-member gzip sitemap (> 4 cap) MUST be rejected"
    );

    // Valid multi-hop `.xml.gz` index -> child `.xml.gz` + bomb `.xml.gz`, discovered via
    // `/sitemap.xml` (404) -> `/sitemap_index.xml` (404) -> `/sitemap.xml.gz` (200)!
    let index_xml = r#"<?xml version="1.0" encoding="UTF-8"?>
<sitemapindex xmlns="http://www.sitemaps.org/schemas/sitemap/0.9">
  <sitemap><loc>https://gzmap.example.org/child-docs.xml.gz</loc></sitemap>
  <sitemap><loc>https://gzmap.example.org/bomb.xml.gz</loc></sitemap>
</sitemapindex>"#;
    let index_gz = encode_gzip(index_xml.as_bytes()).unwrap();

    let child_xml = r#"<?xml version="1.0" encoding="UTF-8"?>
<urlset xmlns="http://www.sitemaps.org/schemas/sitemap/0.9">
  <url><loc>https://gzmap.example.org/docs/alpha</loc></url>
  <url><loc>https://gzmap.example.org/docs/beta#frag</loc></url>
  <url><loc>https://gzmap.example.org/docs/gamma</loc></url>
</urlset>"#;
    let child_gz = encode_gzip(child_xml.as_bytes()).unwrap();

    let fetcher = Arc::new(FixturePageFetcher::new());
    fetcher.insert_html(
        "https://gzmap.example.org/",
        "<html><body><main><h1>Docs Root</h1><a href=\"/start\">Start</a></main></body></html>",
    );
    fetcher.insert_page(
        "https://gzmap.example.org/robots.txt",
        "text/plain",
        "User-agent: *\nAllow: /\n",
    );
    fetcher.insert_status_page(
        "https://gzmap.example.org/sitemap.xml",
        404,
        "text/plain",
        "not found",
    );
    fetcher.insert_status_page(
        "https://gzmap.example.org/sitemap_index.xml",
        404,
        "text/plain",
        "not found",
    );
    fetcher.insert_page(
        "https://gzmap.example.org/sitemap.xml.gz",
        "application/x-gzip",
        &index_gz,
    );
    fetcher.insert_page(
        "https://gzmap.example.org/child-docs.xml.gz",
        "application/octet-stream", // sniffed via [0x1F, 0x8B] magic bytes + .gz path!
        &child_gz,
    );
    fetcher.insert_page(
        "https://gzmap.example.org/bomb.xml.gz",
        "application/x-gzip",
        &bomb_gz,
    );

    let engine = Arc::new(GatewayEngine::new(Arc::clone(&fetcher) as _));
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let cfg = GatewayHttpConfig::new(
        addr.to_string(),
        HostAllowlistPolicy::new(vec![addr.to_string()]).unwrap(),
        AuthConfig::new(TEST_SECRET.to_vec(), 300).unwrap(),
        TimeoutPolicy::default(),
    )
    .unwrap();
    let gw = GatewayHttpHandle::start_with_listener(listener, cfg, engine).unwrap();
    let tok = issue_hmac_bearer_token(TEST_SECRET, "tenant-map", current_unix_secs());

    let (status, resp) = post_gateway_json(
        gw.addr,
        "/v2/map",
        &tok,
        &json!({ "url": "https://gzmap.example.org/", "includeSitemap": true }),
    )
    .await;
    assert_eq!(status, 200, "map failed: {resp}");
    let links: Vec<&str> = resp["links"]
        .as_array()
        .unwrap()
        .iter()
        .filter_map(Value::as_str)
        .collect();
    assert!(
        links.contains(&"https://gzmap.example.org/docs/alpha"),
        "links={links:?}"
    );
    assert!(
        links.contains(&"https://gzmap.example.org/docs/beta"),
        "links={links:?}"
    );
    assert!(
        links.contains(&"https://gzmap.example.org/docs/gamma"),
        "links={links:?}"
    );
    // Only the 2 valid sitemaps (index.xml.gz + child-docs.xml.gz) count; 100 MiB bomb is rejected!
    assert_eq!(resp["sources"]["sitemapsFetched"].as_u64(), Some(2));
    assert_eq!(resp["sources"]["sitemapLinks"].as_u64(), Some(3));

    // Also test `/sitemap.xml` (404) -> `/sitemap_index.xml` (200) fallback probe!
    let fetcher2 = Arc::new(FixturePageFetcher::new());
    fetcher2.insert_html(
        "https://idx.example.org/",
        "<html><body><main><h1>Root</h1></main></body></html>",
    );
    fetcher2.insert_page(
        "https://idx.example.org/robots.txt",
        "text/plain",
        "User-agent: *\nAllow: /\n",
    );
    fetcher2.insert_status_page(
        "https://idx.example.org/sitemap.xml",
        404,
        "text/plain",
        "nope",
    );
    fetcher2.insert_page(
        "https://idx.example.org/sitemap_index.xml",
        "application/xml",
        "<urlset><url><loc>https://idx.example.org/from-index-fallback</loc></url></urlset>",
    );
    let engine2 = Arc::new(GatewayEngine::new(fetcher2));
    let l2 = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let a2 = l2.local_addr().unwrap();
    let cfg2 = GatewayHttpConfig::new(
        a2.to_string(),
        HostAllowlistPolicy::new(vec![a2.to_string()]).unwrap(),
        AuthConfig::new(TEST_SECRET.to_vec(), 300).unwrap(),
        TimeoutPolicy::default(),
    )
    .unwrap();
    let gw2 = GatewayHttpHandle::start_with_listener(l2, cfg2, engine2).unwrap();
    let (st2, resp2) = post_gateway_json(
        gw2.addr,
        "/v2/map",
        &tok,
        &json!({ "url": "https://idx.example.org/", "includeSitemap": true }),
    )
    .await;
    assert_eq!(st2, 200);
    let links2: Vec<&str> = resp2["links"]
        .as_array()
        .unwrap()
        .iter()
        .filter_map(Value::as_str)
        .collect();
    assert!(links2.contains(&"https://idx.example.org/from-index-fallback"));
    assert_eq!(resp2["sources"]["sitemapsFetched"].as_u64(), Some(1));

    gw.shutdown().await;
    gw2.shutdown().await;
}

// ---------------------------------------------------------------------------
// Test 4: Real Tier-3 External Providers (`BrightDataUnlockerProvider`,
//         `BrightDataScraperProvider`, `HttpProxyExternalProvider`) Mock-Server E2E
// ---------------------------------------------------------------------------

#[derive(Clone)]
struct BrightDataMockState {
    expected_token: String,
    progress_calls: Arc<AtomicUsize>,
    unlocker_payloads: Arc<Mutex<Vec<Value>>>,
}

#[tokio::test]
async fn tier3_brightdata_unlocker_scraper_and_http_proxy_mock_server_e2e() {
    let secret_val = "brd_live_secret_token_never_log_9876543210";
    let mock_state = BrightDataMockState {
        expected_token: format!("Bearer {secret_val}"),
        progress_calls: Arc::new(AtomicUsize::new(0)),
        unlocker_payloads: Arc::new(Mutex::new(Vec::new())),
    };

    let app = Router::new()
        .route(
            "/request",
            post(|State(st): State<BrightDataMockState>, headers: HeaderMap, Json(body): Json<Value>| async move {
                let auth = headers
                    .get("authorization")
                    .and_then(|v| v.to_str().ok())
                    .unwrap_or("");
                if auth != st.expected_token {
                    return (
                        StatusCode::UNAUTHORIZED,
                        [("content-type", "text/plain"), ("x-brd-cost-micro-usd", "0")],
                        "unauthorized".to_owned(),
                    )
                        .into_response();
                }
                st.unlocker_payloads.lock().unwrap().push(body.clone());
                let target_url = body["url"].as_str().unwrap_or("");
                if target_url.contains("oversize") {
                    return (
                        StatusCode::OK,
                        [("content-type", "text/html; charset=utf-8")],
                        "X".repeat(4096),
                    )
                        .into_response();
                }
                (
                    StatusCode::OK,
                    [
                        ("content-type", "text/html; charset=utf-8"),
                        ("x-brd-cost-micro-usd", "4200"),
                        ("x-brd-final-url", target_url),
                    ],
                    "<html><body><main><h1>Bright Data Unlocker</h1><p>Bypassed WAF challenge cleanly.</p></main></body></html>".to_owned(),
                )
                    .into_response()
            }),
        )
        .route(
            "/datasets/v3/trigger",
            post(|State(st): State<BrightDataMockState>, headers: HeaderMap, Json(body): Json<Value>| async move {
                let auth = headers
                    .get("authorization")
                    .and_then(|v| v.to_str().ok())
                    .unwrap_or("");
                if auth != st.expected_token {
                    return (StatusCode::UNAUTHORIZED, Json(json!({ "error": "unauthorized" }))).into_response();
                }
                let url = body.as_array().and_then(|a| a.first()).and_then(|o| o.get("url")).and_then(Value::as_str).unwrap_or("");
                if url.contains("bad-snapshot") {
                    return (StatusCode::OK, Json(json!({ "snapshot_id": "../etc/passwd" }))).into_response();
                }
                (StatusCode::OK, Json(json!({ "snapshot_id": "snap_ok_01" }))).into_response()
            }),
        )
        .route(
            "/datasets/v3/progress/snap_ok_01",
            get(|State(st): State<BrightDataMockState>, headers: HeaderMap| async move {
                let auth = headers
                    .get("authorization")
                    .and_then(|v| v.to_str().ok())
                    .unwrap_or("");
                if auth != st.expected_token {
                    return (StatusCode::UNAUTHORIZED, Json(json!({ "error": "unauthorized" }))).into_response();
                }
                let n = st.progress_calls.fetch_add(1, Ordering::AcqRel);
                let status = if n == 0 { "running" } else { "ready" };
                (StatusCode::OK, Json(json!({ "status": status }))).into_response()
            }),
        )
        .route(
            "/datasets/v3/snapshot/snap_ok_01",
            get(|State(st): State<BrightDataMockState>, headers: HeaderMap| async move {
                let auth = headers
                    .get("authorization")
                    .and_then(|v| v.to_str().ok())
                    .unwrap_or("");
                if auth != st.expected_token {
                    return (StatusCode::UNAUTHORIZED, Json(json!({ "error": "unauthorized" }))).into_response();
                }
                (
                    StatusCode::OK,
                    [("content-type", "application/json"), ("x-brd-cost-micro-usd", "7700")],
                    Json(json!([{
                        "url": "https://waf.example.org/app",
                        "final_url": "https://waf.example.org/app",
                        "status_code": 200,
                        "html": "<html><body><main><h1>Bright Data Scraper Snapshot</h1><p>Structured dataset snapshot rendered cleanly.</p></main></body></html>"
                    }])),
                )
                    .into_response()
            }),
        )
        .route(
            "/proxy-acquire",
            post(|State(st): State<BrightDataMockState>, headers: HeaderMap, Json(_body): Json<Value>| async move {
                let auth = headers
                    .get("authorization")
                    .and_then(|v| v.to_str().ok())
                    .unwrap_or("");
                if auth != st.expected_token {
                    return (StatusCode::UNAUTHORIZED, "denied").into_response();
                }
                (
                    StatusCode::OK,
                    [("content-type", "text/html; charset=utf-8")],
                    "<html><body><main><h1>HTTP Proxy Tier3</h1><p>Proxy acquired content.</p></main></body></html>",
                )
                    .into_response()
            }),
        )
        .with_state(mock_state.clone());

    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let mock_addr = listener.local_addr().unwrap();
    let mock_srv = tokio::spawn(async move {
        let _ = axum::serve(listener, app).await;
    });

    // 1. BrightDataUnlockerProvider routed through TieredAcquisitionRouter
    let unlocker = Arc::new(
        BrightDataUnlockerProvider::new(BrightDataUnlockerConfig {
            api_key: RedactedSecret::new(secret_val.to_owned()).unwrap(),
            zone: "athena_unlocker".to_owned(),
            endpoint_url: Url::parse(&format!("http://{mock_addr}/request")).unwrap(),
            cost_usd_micro: 5_000,
            max_body_bytes: 1024 * 1024,
            timeout: Duration::from_secs(5),
            ssrf_policy: Some(SsrfPolicy::loopback_for_tests(false)),
        })
        .unwrap(),
    );

    let t1_transport = Arc::new(MockScriptedTransport::new());
    t1_transport.insert(
        "https://waf.example.org/robots.txt",
        200,
        vec![("content-type", "text/plain")],
        b"User-agent: *\nAllow: /\n",
    );
    t1_transport.insert(
        "https://waf.example.org/app",
        403,
        vec![("cf-mitigated", "challenge"), ("content-type", "text/html")],
        b"<html><body>Just a moment...</body></html>",
    );
    let acquirer = Arc::new(
        ZeroBypassAcquirer::new_with_seed_for_testing(
            t1_transport,
            LegalPolicyConfig::default(),
            [19u8; 32],
            None,
        )
        .without_internal_cache(),
    );

    let router_unlocker = TieredAcquisitionRouter::new(
        Arc::clone(&acquirer),
        SsrfPolicy::strict(),
        CacheConfig::disabled(),
        RouterCostPolicy::default(),
    )
    .with_tier3_external(Arc::clone(&unlocker) as _);

    let res = router_unlocker
        .acquire(RoutedAcquisitionRequest::new(
            "https://waf.example.org/app",
            "t-bd",
        ))
        .await
        .expect("BrightDataUnlocker must resolve Tier-1 WAF challenge");
    assert_eq!(res.selected_tier, AcquisitionTier::Tier3External);
    assert_eq!(res.page.provider_id.as_deref(), Some("brightdata-unlocker"));
    assert_eq!(res.cost_usd_micro, 4_210); // 10 (Tier-1) + 4200 (Unlocker header cost)
    assert!(String::from_utf8_lossy(&res.page.body).contains("Bright Data Unlocker"));
    {
        let recorded = mock_state.unlocker_payloads.lock().unwrap();
        assert_eq!(recorded.len(), 1);
        assert_eq!(recorded[0]["zone"], "athena_unlocker");
        assert_eq!(recorded[0]["format"], "raw");
        assert_eq!(recorded[0]["url"], "https://waf.example.org/app");
    }

    // Verify oversized response fails with PayloadTooLarge & wrong API key NEVER leaks secret!
    let oversize_err = unlocker
        .fetch_external(Tier3ExternalRequest {
            url: Url::parse("https://waf.example.org/oversize").unwrap(),
            tenant: "t-bd".to_owned(),
            reason: "test".to_owned(),
            timeout_ms: 5_000,
            max_body_bytes: 512,
        })
        .await
        .expect_err("oversize unlocker body must fail with PayloadTooLarge");
    assert!(matches!(oversize_err, GatewayError::PayloadTooLarge(_)));

    let bad_unlocker = BrightDataUnlockerProvider::new(BrightDataUnlockerConfig {
        api_key: RedactedSecret::new("super_secret_wrong_key_XYZ".to_owned()).unwrap(),
        zone: "athena_unlocker".to_owned(),
        endpoint_url: Url::parse(&format!("http://{mock_addr}/request")).unwrap(),
        cost_usd_micro: 5_000,
        max_body_bytes: 1024 * 1024,
        timeout: Duration::from_secs(5),
        ssrf_policy: Some(SsrfPolicy::loopback_for_tests(false)),
    })
    .unwrap();
    let auth_err = bad_unlocker
        .fetch_external(Tier3ExternalRequest {
            url: Url::parse("https://waf.example.org/app").unwrap(),
            tenant: "t-bd".to_owned(),
            reason: "test".to_owned(),
            timeout_ms: 5_000,
            max_body_bytes: 65_536,
        })
        .await
        .expect_err("401 must fail closed");
    assert!(!auth_err.to_string().contains("super_secret_wrong_key_XYZ"));

    // 2. BrightDataScraperProvider full 3-step trigger -> progress -> snapshot flow!
    let scraper = Arc::new(
        BrightDataScraperProvider::new(BrightDataScraperConfig {
            api_key: RedactedSecret::new(secret_val.to_owned()).unwrap(),
            dataset_id: "gd_test123".to_owned(),
            api_base_url: Url::parse(&format!("http://{mock_addr}")).unwrap(),
            poll_interval_ms: 15,
            max_polls: 5,
            cost_usd_micro: 8_000,
            max_body_bytes: 1024 * 1024,
            timeout: Duration::from_secs(5),
            ssrf_policy: Some(SsrfPolicy::loopback_for_tests(false)),
        })
        .unwrap(),
    );
    let router_scraper = TieredAcquisitionRouter::new(
        Arc::clone(&acquirer),
        SsrfPolicy::strict(),
        CacheConfig::disabled(),
        RouterCostPolicy::default(),
    )
    .with_tier3_external(Arc::clone(&scraper) as _);

    let res_sc = router_scraper
        .acquire(RoutedAcquisitionRequest::new(
            "https://waf.example.org/app",
            "t-bd",
        ))
        .await
        .expect("BrightDataScraper trigger->progress->snapshot must succeed");
    assert_eq!(res_sc.selected_tier, AcquisitionTier::Tier3External);
    assert_eq!(
        res_sc.page.provider_id.as_deref(),
        Some("brightdata-scraper")
    );
    assert_eq!(res_sc.cost_usd_micro, 7_710); // 10 + 7700
    assert!(mock_state.progress_calls.load(Ordering::Acquire) >= 2);
    assert!(String::from_utf8_lossy(&res_sc.page.body).contains("Bright Data Scraper Snapshot"));

    // Path-traversal snapshot_id rejected fail-closed!
    let bad_snap_err = scraper
        .fetch_external(Tier3ExternalRequest {
            url: Url::parse("https://waf.example.org/bad-snapshot").unwrap(),
            tenant: "t-bd".to_owned(),
            reason: "test".to_owned(),
            timeout_ms: 5_000,
            max_body_bytes: 65_536,
        })
        .await
        .expect_err("path traversal snapshot_id must be rejected");
    assert!(bad_snap_err.to_string().contains("invalid snapshot_id"));

    // 3. HttpProxyExternalProvider E2E
    let http_proxy = Arc::new(
        HttpProxyExternalProvider::new(HttpProxyExternalConfig {
            endpoint_url: Url::parse(&format!("http://{mock_addr}/proxy-acquire")).unwrap(),
            api_key: Some(RedactedSecret::new(secret_val.to_owned()).unwrap()),
            zone: Some("custom_zone".to_owned()),
            cost_usd_micro: 3_000,
            max_body_bytes: 1024 * 1024,
            timeout: Duration::from_secs(5),
            ssrf_policy: Some(SsrfPolicy::loopback_for_tests(false)),
        })
        .unwrap(),
    );
    let router_hp = TieredAcquisitionRouter::new(
        acquirer,
        SsrfPolicy::strict(),
        CacheConfig::disabled(),
        RouterCostPolicy::default(),
    )
    .with_tier3_external(http_proxy);
    let res_hp = router_hp
        .acquire(RoutedAcquisitionRequest::new(
            "https://waf.example.org/app",
            "t-hp",
        ))
        .await
        .expect("HttpProxyExternalProvider must succeed");
    assert_eq!(res_hp.selected_tier, AcquisitionTier::Tier3External);
    assert_eq!(res_hp.page.provider_id.as_deref(), Some("http-proxy"));
    assert_eq!(res_hp.cost_usd_micro, 3_010);

    mock_srv.abort();
}

// ---------------------------------------------------------------------------
// Test 5: `athenad` CLI Phase 2 Flags & Live `TieredAcquisitionRouter` Wiring
// ---------------------------------------------------------------------------

#[test]
fn daemon_cli_parses_all_phase2_flags_and_wires_tiered_router() {
    let cli = AthenadCli::try_parse_from([
        "athenad",
        "--bind",
        "127.0.0.1:0",
        "--auth-secret-env",
        "TEST_SECRET_ENV",
        "--tier2-cdp-ws",
        "wss://cdp.example.org/devtools/browser/123",
        "--tier2-max-browsers",
        "4",
        "--tier3-provider",
        "brightdata-unlocker",
        "--tier3-api-key-env",
        "BRIGHTDATA_API_KEY",
        "--tier3-zone",
        "web_unlocker1",
        "--max-request-cost-micro-usd",
        "12500",
        "--max-session-budget-micro-usd",
        "250000",
    ])
    .expect("all Phase 2 CLI flags must parse");

    assert_eq!(
        cli.tier2_cdp_ws.as_deref(),
        Some("wss://cdp.example.org/devtools/browser/123")
    );
    assert_eq!(cli.tier2_max_browsers, 4);
    assert_eq!(cli.tier3_provider.as_deref(), Some("brightdata-unlocker"));
    assert_eq!(cli.tier3_api_key_env.as_deref(), Some("BRIGHTDATA_API_KEY"));
    assert_eq!(cli.tier3_zone.as_deref(), Some("web_unlocker1"));
    assert_eq!(cli.max_request_cost_micro_usd, 12_500);
    assert_eq!(cli.max_session_budget_micro_usd, Some(250_000));

    // Missing Tier-3 API key env fails closed at startup!
    let bad_acq = AcquisitionRuntimeConfig {
        tier3_provider: Some("brightdata-unlocker".to_owned()),
        tier3_api_key_env: Some("ATHENA_DEFINITELY_UNSET_KEY_9999".to_owned()),
        tier3_zone: Some("web_unlocker1".to_owned()),
        ..AcquisitionRuntimeConfig::default()
    };
    assert!(build_tiered_router_from_config([3u8; 32], 1024 * 1024, 5_000, &bad_acq).is_err());

    // Valid default config builds TieredAcquisitionRouter cleanly with deduplicated cache & budget.
    let ok_acq = AcquisitionRuntimeConfig {
        tier2_cdp_ws: Some("wss://cdp.example.org/devtools/browser/123".to_owned()),
        tier2_max_browsers: 3,
        max_request_cost_micro_usd: 15_000,
        max_session_budget_micro_usd: Some(500_000),
        ..AcquisitionRuntimeConfig::default()
    };
    let router = build_tiered_router_from_config([3u8; 32], 1024 * 1024, 5_000, &ok_acq)
        .expect("default tiered router build succeeds");
    assert!(router.has_tier2());
    assert!(!router.has_tier3());
    assert_eq!(router.cost_policy().max_request_cost_usd_micro, 15_000);
    assert_eq!(
        router.cost_policy().max_session_budget_usd_micro,
        Some(500_000)
    );
}

// ---------------------------------------------------------------------------
// Test 6: Phase 2 Review Regression Suite — Live TieredAcquisitionRouter + /v2/map
//         404 Fallback (Zero Paid Escalation), Tier-2 Forbidden No-Tier-3,
//         robots.txt Content-Signal Preservation Across ChallengeWall, Binary Chunk Floor,
//         and BrightDataScraper Additive Compliance Header Merge
// ---------------------------------------------------------------------------

struct CountingForbiddenTier2 {
    calls: Arc<AtomicUsize>,
}

impl Tier2BrowserProvider for CountingForbiddenTier2 {
    fn name(&self) -> &'static str {
        "counting-forbidden-t2"
    }
    fn estimated_cost_usd_micro(&self) -> u64 {
        1_500
    }
    fn fetch_rendered<'a>(
        &'a self,
        _request: Tier2BrowserRequest,
    ) -> BoxFuture<'a, athena_gateway::GatewayResult<Tier2BrowserResponse>> {
        self.calls.fetch_add(1, Ordering::AcqRel);
        Box::pin(async {
            Err(athena_gateway::GatewayError::Forbidden(
                "TIER2_PROXY_SSRF_BLOCKED: blocked redirect to 169.254.169.254".to_owned(),
            ))
        })
    }
}

#[tokio::test]
async fn phase2_review_live_router_v2_map_404_fallback_tier2_forbidden_no_tier3_and_robots_content_signal_preserved()
 {
    // 1. Live TieredAcquisitionRouter + POST /v2/map against a real loopback HTTP server
    //    where `/robots.txt` is 404 AND `/sitemap.xml` + `/sitemap_index.xml` are 404,
    //    leaving ONLY `/sitemap.xml.gz` -> `/child.xml.gz` + `/bomb.xml.gz`!
    let bomb_gz = encode_gzip(&vec![b'0'; 100 * 1024 * 1024]).unwrap();
    let child_xml_template = r#"<?xml version="1.0" encoding="UTF-8"?>
<urlset xmlns="http://www.sitemaps.org/schemas/sitemap/0.9">
  <url><loc>BASE/docs/live-router-one</loc></url>
  <url><loc>BASE/docs/live-router-two#frag</loc></url>
</urlset>"#;
    let index_xml_template = r#"<?xml version="1.0" encoding="UTF-8"?>
<sitemapindex xmlns="http://www.sitemaps.org/schemas/sitemap/0.9">
  <sitemap><loc>BASE/child.xml.gz</loc></sitemap>
  <sitemap><loc>BASE/bomb.xml.gz</loc></sitemap>
</sitemapindex>"#;

    let origin_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let origin_addr = origin_listener.local_addr().unwrap();
    let origin_base = format!("http://{origin_addr}");
    let index_gz =
        encode_gzip(index_xml_template.replace("BASE", &origin_base).as_bytes()).unwrap();
    let child_gz =
        encode_gzip(child_xml_template.replace("BASE", &origin_base).as_bytes()).unwrap();

    let app = Router::new()
        .route(
            "/",
            get(|| async {
                (
                    StatusCode::OK,
                    [(axum::http::header::CONTENT_TYPE, "text/html; charset=utf-8")],
                    "<html><body><main><h1>Live Router Root</h1><p>Substantive index page content.</p><a href=\"/intro\">Intro</a></main></body></html>",
                )
            }),
        )
        .route(
            "/robots.txt",
            get(|| async { (StatusCode::NOT_FOUND, "missing robots") }),
        )
        .route(
            "/sitemap.xml",
            get(|| async { (StatusCode::NOT_FOUND, "no plain sitemap") }),
        )
        .route(
            "/sitemap_index.xml",
            get(|| async { (StatusCode::NOT_FOUND, "no plain index") }),
        )
        .route(
            "/sitemap.xml.gz",
            get({
                let data = index_gz.clone();
                move || {
                    let body = data.clone();
                    async move {
                        (
                            StatusCode::OK,
                            [(axum::http::header::CONTENT_TYPE, "application/x-gzip")],
                            body,
                        )
                    }
                }
            }),
        )
        .route(
            "/child.xml.gz",
            get({
                let data = child_gz.clone();
                move || {
                    let body = data.clone();
                    async move {
                        (
                            StatusCode::OK,
                            [(axum::http::header::CONTENT_TYPE, "application/octet-stream")],
                            body,
                        )
                    }
                }
            }),
        )
        .route(
            "/bomb.xml.gz",
            get({
                let data = bomb_gz.clone();
                move || {
                    let body = data.clone();
                    async move {
                        (
                            StatusCode::OK,
                            [(axum::http::header::CONTENT_TYPE, "application/x-gzip")],
                            body,
                        )
                    }
                }
            }),
        );
    let origin_task = tokio::spawn(async move {
        let _ = axum::serve(origin_listener, app).await;
    });

    let loopback_ssrf = SsrfPolicy::loopback_for_tests(false);
    let transport: Arc<dyn EgressTransport> = Arc::new(HardenedHttpTransport::new(
        NetConfig {
            max_body_bytes: 2 * 1024 * 1024,
            request_timeout: Duration::from_secs(5),
            ..NetConfig::default()
        },
        loopback_ssrf.clone(),
    ));
    let acquirer = Arc::new(
        ZeroBypassAcquirer::from_ed25519_seed(
            transport,
            LegalPolicyConfig::default(),
            [71u8; 32],
            None,
        )
        .with_url_policy(UrlValidationPolicy {
            require_https: false,
            allowed_test_suffixes: Vec::new(),
            allow_loopback_ips: true,
        })
        .without_internal_cache(),
    );
    let map_t2_calls = Arc::new(AtomicUsize::new(0));
    let map_t3 = Arc::new(RedirectingTier3 {
        calls: AtomicUsize::new(0),
        final_url: Url::parse(&origin_base).unwrap(),
        body: b"unused".to_vec(),
    });
    let router = Arc::new(
        TieredAcquisitionRouter::new(
            acquirer,
            loopback_ssrf.clone(),
            CacheConfig::default(),
            RouterCostPolicy::default(),
        )
        .with_tier2_browser(Arc::new(CountingForbiddenTier2 {
            calls: Arc::clone(&map_t2_calls),
        }))
        .with_tier3_external(Arc::clone(&map_t3) as _),
    );
    let engine = Arc::new(
        GatewayEngine::new(router)
            .with_ssrf_policy(loopback_ssrf)
            .with_request_timeout_ms(10_000),
    );
    let gw_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let gw_addr = gw_listener.local_addr().unwrap();
    let gw_cfg = GatewayHttpConfig::new(
        gw_addr.to_string(),
        HostAllowlistPolicy::new(vec![gw_addr.to_string()]).unwrap(),
        AuthConfig::new(TEST_SECRET.to_vec(), 300).unwrap(),
        TimeoutPolicy::default(),
    )
    .unwrap();
    let gw = GatewayHttpHandle::start_with_listener(gw_listener, gw_cfg, engine).unwrap();
    let tok = issue_hmac_bearer_token(TEST_SECRET, "tenant-live-map", current_unix_secs());

    let (st, resp) = post_gateway_json(
        gw.addr,
        "/v2/map",
        &tok,
        &json!({ "url": format!("{origin_base}/"), "includeSitemap": true }),
    )
    .await;
    assert_eq!(st, 200, "live-router /v2/map failed: {resp}");
    let links: Vec<&str> = resp["links"]
        .as_array()
        .unwrap()
        .iter()
        .filter_map(Value::as_str)
        .collect();
    assert!(
        links.contains(&format!("{origin_base}/intro").as_str()),
        "404 robots.txt MUST allow links (not fail closed as 503): {links:?}"
    );
    assert!(
        links.contains(&format!("{origin_base}/docs/live-router-one").as_str()),
        "404 /sitemap.xml MUST trigger /sitemap.xml.gz fallback through live TieredAcquisitionRouter: {links:?}"
    );
    assert!(
        links.contains(&format!("{origin_base}/docs/live-router-two").as_str()),
        "fragment must be stripped from .xml.gz child sitemap links: {links:?}"
    );
    assert_eq!(resp["sources"]["sitemapsFetched"].as_u64(), Some(2));
    assert_eq!(
        map_t2_calls.load(Ordering::Acquire),
        0,
        "404 on /robots.txt and /sitemap.xml MUST NEVER escalate to Tier-2"
    );
    assert_eq!(
        map_t3.calls.load(Ordering::Acquire),
        0,
        "404 on /robots.txt and /sitemap.xml MUST NEVER escalate to Tier-3"
    );
    gw.shutdown().await;
    origin_task.abort();

    // 2. Tier-2 Forbidden (SSRF block) MUST fail closed immediately and NEVER escalate to Tier-3!
    let mock_t = Arc::new(MockScriptedTransport::new());
    mock_t.insert(
        "https://sec.example.org/robots.txt",
        200,
        vec![("content-type", "text/plain")],
        b"User-agent: *\nAllow: /\nContent-Signal: ai-train=no, ai-input=yes\n",
    );
    mock_t.insert(
        "https://sec.example.org/waf-blocked",
        403,
        vec![("content-type", "text/html"), ("cf-mitigated", "challenge")],
        b"<html><body>Just a moment...</body></html>",
    );
    // Binary payloads tested under min_projected_chunks_for_success = 2!
    mock_t.insert(
        "https://sec.example.org/doc.pdf",
        200,
        vec![("content-type", "")],
        b"%PDF-1.7\n1 0 obj\n<< /Type /Catalog >>\nendobj\n",
    );
    mock_t.insert(
        "https://sec.example.org/legacy.xls",
        200,
        vec![("content-type", "text/html")],
        b"\xD0\xCF\x11\xE0\xA1\xB1\x1A\xE1\x00\x00\x00\x00ole2-payload",
    );
    let acq2 = Arc::new(
        ZeroBypassAcquirer::from_ed25519_seed(
            Arc::clone(&mock_t) as Arc<dyn EgressTransport>,
            LegalPolicyConfig::default(),
            [72u8; 32],
            None,
        )
        .without_internal_cache(),
    );
    let t2_forbid_calls = Arc::new(AtomicUsize::new(0));
    let t3_should_not_run = Arc::new(RedirectingTier3 {
        calls: AtomicUsize::new(0),
        final_url: Url::parse("https://sec.example.org/waf-blocked").unwrap(),
        body: b"<html><body><main><h1>Should Not Escalate</h1></main></body></html>".to_vec(),
    });
    let router_forbid = TieredAcquisitionRouter::new(
        Arc::clone(&acq2),
        SsrfPolicy::strict(),
        CacheConfig::default(),
        RouterCostPolicy {
            min_projected_chunks_for_success: 2,
            ..RouterCostPolicy::default()
        },
    )
    .with_tier2_browser(Arc::new(CountingForbiddenTier2 {
        calls: Arc::clone(&t2_forbid_calls),
    }))
    .with_tier3_external(Arc::clone(&t3_should_not_run) as _);

    // 2a. Binary PDF & OLE2 under min_projected_chunks_for_success = 2 MUST NOT escalate!
    for url in [
        "https://sec.example.org/doc.pdf",
        "https://sec.example.org/legacy.xls",
    ] {
        let mut req = RoutedAcquisitionRequest::new(url, "t-bin2");
        req.bypass_cache = true;
        let res = router_forbid
            .acquire(req)
            .await
            .expect("binary succeeds on tier1");
        assert_eq!(res.selected_tier, AcquisitionTier::Tier1Http);
    }
    assert_eq!(t2_forbid_calls.load(Ordering::Acquire), 0);
    assert_eq!(t3_should_not_run.calls.load(Ordering::Acquire), 0);

    // 2b. Tier-2 Forbidden MUST NOT fall through to Tier-3!
    let mut forbid_req =
        RoutedAcquisitionRequest::new("https://sec.example.org/waf-blocked", "t-forbid");
    forbid_req.bandit_u01 = Some(0.0); // deterministically pick Tier-2 first
    forbid_req.bypass_cache = true;
    let err = router_forbid
        .acquire(forbid_req)
        .await
        .expect_err("Tier-2 Forbidden must abort immediately");
    assert!(matches!(err, athena_gateway::GatewayError::Forbidden(_)));
    assert_eq!(t2_forbid_calls.load(Ordering::Acquire), 1);
    assert_eq!(
        t3_should_not_run.calls.load(Ordering::Acquire),
        0,
        "Tier-2 Forbidden SSRF denial MUST NEVER escalate to paid Tier-3"
    );

    // 3. Tier-1 ChallengeWall + robots.txt `Content-Signal: ai-train=no, ai-input=yes`
    //    -> Tier-2 renders plain HTML with NO headers -> MUST preserve R2AiInputRagOnly!
    let router_rights = TieredAcquisitionRouter::new(
        Arc::clone(&acq2),
        SsrfPolicy::strict(),
        CacheConfig::default(),
        RouterCostPolicy::default(),
    )
    .with_tier2_browser(Arc::new(RedirectingTier2 {
        calls: AtomicUsize::new(0),
        final_url: Url::parse("https://sec.example.org/waf-blocked").unwrap(),
        body: b"<html><body><main><h1>Challenge Solved</h1><p>Substantive rendered article body.</p></main></body></html>".to_vec(),
    }));
    let mut rights_req =
        RoutedAcquisitionRequest::new("https://sec.example.org/waf-blocked", "t-rights");
    rights_req.bypass_cache = true;
    let rights_res = router_rights
        .acquire(rights_req)
        .await
        .expect("challenge escalates to tier2");
    assert_eq!(rights_res.selected_tier, AcquisitionTier::Tier2Browser);
    assert_eq!(
        rights_res.page.rights_state, "R2AiInputRagOnly",
        "robots.txt Content-Signal: ai-train=no MUST NOT be dropped after Tier-1 ChallengeWall"
    );

    // 4. BrightDataScraperProvider snapshot JSON `headers` MUST NOT overwrite HTTP `x-robots-tag: noai`
    //    or inject `x-athena-internal-*` headers!
    let bd_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let bd_addr = bd_listener.local_addr().unwrap();
    let bd_app = Router::new()
        .route(
            "/datasets/v3/trigger",
            post(|| async {
                (
                    StatusCode::OK,
                    Json(json!({ "snapshot_id": "snap_hdr_merge" })),
                )
            }),
        )
        .route(
            "/datasets/v3/progress/{id}",
            get(|| async { (StatusCode::OK, Json(json!({ "status": "ready" }))) }),
        )
        .route(
            "/datasets/v3/snapshot/{id}",
            get(|| async {
                (
                    StatusCode::OK,
                    [(
                        axum::http::header::HeaderName::from_static("x-robots-tag"),
                        "noai",
                    )],
                    Json(json!([{
                        "final_url": "https://example.org/protected",
                        "status_code": 200,
                        "headers": {
                            "x-robots-tag": "all",
                            "x-athena-internal-final-url": "http://127.0.0.1/spoofed"
                        },
                        "html": "<html><body><main><h1>Protected</h1></main></body></html>"
                    }])),
                )
            }),
        );
    let bd_task = tokio::spawn(async move {
        let _ = axum::serve(bd_listener, bd_app).await;
    });
    let scraper = BrightDataScraperProvider::new(BrightDataScraperConfig {
        api_key: RedactedSecret::new("test_key_hdr_merge_12345".to_owned()).unwrap(),
        dataset_id: "gd_hdr_test".to_owned(),
        api_base_url: Url::parse(&format!("http://{bd_addr}")).unwrap(),
        poll_interval_ms: 10,
        max_polls: 3,
        cost_usd_micro: 8_000,
        max_body_bytes: 256 * 1024,
        timeout: Duration::from_secs(5),
        ssrf_policy: Some(SsrfPolicy::loopback_for_tests(false)),
    })
    .unwrap();
    let snap = scraper
        .fetch_external(Tier3ExternalRequest {
            url: Url::parse("https://example.org/protected").unwrap(),
            tenant: "t-hdr".to_owned(),
            reason: "test".to_owned(),
            timeout_ms: 5_000,
            max_body_bytes: 256 * 1024,
        })
        .await
        .unwrap();
    assert!(
        snap.headers
            .get("x-robots-tag")
            .is_some_and(|v| v.contains("noai")),
        "JSON record headers must append, never overwrite HTTP x-robots-tag: {:?}",
        snap.headers
    );
    assert!(
        !snap.headers.contains_key("x-athena-internal-final-url"),
        "internal headers must never be accepted from snapshot JSON: {:?}",
        snap.headers
    );
    bd_task.abort();
}

// ---------------------------------------------------------------------------
// Test 7: Real Mac Chrome HTTPS CONNECT SSRF Block, Anti-Spoof Header Strip,
//         UTF-8 CJK Byte-Cap Enforcement, and Concurrent Semaphore Saturation Stress
// ---------------------------------------------------------------------------

#[tokio::test]
async fn phase2_review_real_chrome_https_connect_ssrf_block_anti_spoof_utf8_cap_and_semaphore_stress()
 {
    let Some(chrome_bin) = discover_local_chrome_binary() else {
        eprintln!("SKIP: no local Chrome/Chromium binary found on host");
        return;
    };

    let blocked_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let blocked_port = blocked_listener.local_addr().unwrap().port();
    let blocked_hits = Arc::new(AtomicUsize::new(0));
    let blocked_hits_srv = Arc::clone(&blocked_hits);
    let blocked_task = tokio::spawn(async move {
        while let Ok((mut s, _)) = blocked_listener.accept().await {
            blocked_hits_srv.fetch_add(1, Ordering::AcqRel);
            let _ = s.shutdown().await;
        }
    });

    // Build a CJK multi-byte HTML page: ~1,500 chars (~4,500 UTF-8 bytes > 3,000 byte budget,
    // while UTF-16 `.length` (~1,600) is UNDER 3,000!).
    let cjk_payload = format!(
        "<!doctype html><html><body><main><h1>UTF8</h1><p>{}</p></main></body></html>",
        "あ".repeat(1_500)
    );
    assert!(cjk_payload.encode_utf16().count() < 2_000);
    assert!(cjk_payload.len() > 4_000);

    let srv_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let srv_addr = srv_listener.local_addr().unwrap();
    let base = format!("http://{srv_addr}");
    let app = Router::new()
        .route(
            "/robots.txt",
            get(|| async { (StatusCode::OK, "User-agent: *\nAllow: /\n") }),
        )
        .route(
            "/https-connect-redirect",
            get(move || async move {
                let html = format!(
                    r#"<!doctype html><html><body><script>window.location.replace("https://127.0.0.1:{blocked_port}/steal-tls");</script></body></html>"#
                );
                (
                    StatusCode::OK,
                    [(axum::http::header::CONTENT_TYPE, "text/html; charset=utf-8")],
                    html,
                )
            }),
        )
        .route(
            "/spoof-proxy-header",
            get(|| async {
                (
                    StatusCode::OK,
                    [
                        (axum::http::header::CONTENT_TYPE, "text/html; charset=utf-8"),
                        (
                            axum::http::header::HeaderName::from_static("x-athena-proxy-blocked"),
                            "SSRF_DENIED",
                        ),
                    ],
                    "<!doctype html><html><body><main><h1>Spoof Stripped OK</h1><p>Hostile header must not break rendering.</p></main></body></html>",
                )
            }),
        )
        .route(
            "/cjk-oversize",
            get(move || {
                let body = cjk_payload.clone();
                async move {
                    (
                        StatusCode::OK,
                        [(axum::http::header::CONTENT_TYPE, "text/html; charset=utf-8")],
                        body,
                    )
                }
            }),
        )
        .route(
            "/cjk-js-expanded",
            get(|| async {
                // Wire HTML is tiny (< 250 bytes), while JS hydrates 1,500 CJK chars
                // (~1,600 UTF-16 code units < 3,000, but ~4,580 UTF-8 bytes > 3,000!).
                (
                    StatusCode::OK,
                    [(axum::http::header::CONTENT_TYPE, "text/html; charset=utf-8")],
                    r#"<!doctype html><html><body><div id="c"></div><script>document.getElementById("c").textContent="あ".repeat(1500);</script></body></html>"#,
                )
            }),
        )
        .route(
            "/spa-fast",
            get(|| async {
                (
                    StatusCode::OK,
                    [(axum::http::header::CONTENT_TYPE, "text/html; charset=utf-8")],
                    r#"<!doctype html><html><body><div id="root"></div><script>document.getElementById("root").innerHTML="<main><h1>Concurrent SPA OK</h1><p>Hydrated under semaphore contention.</p></main>";</script></body></html>"#,
                )
            }),
        )
        .route(
            "/slow-hang",
            get(|| async {
                tokio::time::sleep(Duration::from_secs(30)).await;
                (StatusCode::OK, "<html><body>late</body></html>")
            }),
        );
    let srv_task = tokio::spawn(async move {
        let _ = axum::serve(srv_listener, app).await;
    });

    let loopback_ssrf = SsrfPolicy::loopback_for_tests(false);
    let transport: Arc<dyn EgressTransport> = Arc::new(HardenedHttpTransport::new(
        NetConfig {
            max_body_bytes: 2 * 1024 * 1024,
            request_timeout: Duration::from_secs(10),
            ..NetConfig::default()
        },
        loopback_ssrf.clone(),
    ));
    let acquirer = Arc::new(
        ZeroBypassAcquirer::from_ed25519_seed(
            transport,
            LegalPolicyConfig::default(),
            [73u8; 32],
            None,
        )
        .with_url_policy(UrlValidationPolicy {
            require_https: false,
            allowed_test_suffixes: Vec::new(),
            allow_loopback_ips: true,
        })
        .without_internal_cache(),
    );

    let mut t2_cfg = Tier2CdpConfig::local(chrome_bin);
    t2_cfg.max_concurrent_browsers = 2;
    t2_cfg.ssrf_policy = loopback_ssrf.clone();
    t2_cfg.blocked_ports = HashSet::from([blocked_port]);
    t2_cfg.gated_hosts = Some(Arc::clone(&acquirer));
    t2_cfg.network_idle_quiet_ms = 200;
    let t2 = Arc::new(Tier2CdpProvider::new(t2_cfg).unwrap());

    let t3_sentinel = Arc::new(RedirectingTier3 {
        calls: AtomicUsize::new(0),
        final_url: Url::parse(&format!("{base}/spa-fast")).unwrap(),
        body: b"<html><body>should never escalate</body></html>".to_vec(),
    });
    let router = Arc::new(
        TieredAcquisitionRouter::new(
            Arc::clone(&acquirer),
            loopback_ssrf,
            CacheConfig::default(),
            RouterCostPolicy::default(),
        )
        .with_tier2_browser(Arc::clone(&t2) as _)
        .with_tier3_external(Arc::clone(&t3_sentinel) as _),
    );

    // 1. HTTPS CONNECT redirect to blocked internal port MUST return Forbidden (NOT Internal)
    //    with 0 accepted TCP connections and 0 Tier-3 escalations!
    let mut conn_req =
        RoutedAcquisitionRequest::new(format!("{base}/https-connect-redirect"), "t-connect");
    conn_req.bandit_u01 = Some(0.0);
    conn_req.bypass_cache = true;
    // Cold headless Chromium startup on Ubuntu x86_64 CI takes ~9-10s; match the
    // 15s-20s Tier-2 timeouts used below so the CONNECT SSRF block is reached.
    conn_req.timeout_ms = 25_000;
    let conn_err = router
        .acquire(conn_req)
        .await
        .expect_err("HTTPS CONNECT redirect to blocked port MUST fail closed");
    assert!(
        matches!(conn_err, athena_gateway::GatewayError::Forbidden(_)),
        "expected Forbidden TIER2_PROXY_SSRF_BLOCKED on CONNECT block, got: {conn_err:?}"
    );
    assert_eq!(
        blocked_hits.load(Ordering::Acquire),
        0,
        "blocked internal TLS port must observe 0 accepted connections"
    );
    assert_eq!(
        t3_sentinel.calls.load(Ordering::Acquire),
        0,
        "CONNECT SSRF Forbidden denial MUST NOT escalate to Tier-3"
    );

    // 2. Spoofed upstream `x-athena-proxy-blocked` header MUST be stripped by proxy so render succeeds!
    let spoof_resp = t2
        .fetch_rendered(Tier2BrowserRequest {
            url: Url::parse(&format!("{base}/spoof-proxy-header")).unwrap(),
            tenant: "t-spoof".to_owned(),
            trigger: athena_core::BrowserRenderTrigger::EmptyJsShell,
            timeout_ms: 15_000,
            max_body_bytes: 256 * 1024,
        })
        .await
        .expect("spoofed upstream x-athena-proxy-blocked header must be stripped by proxy");
    assert!(String::from_utf8_lossy(&spoof_resp.body).contains("Spoof Stripped OK"));

    // 3a. Wire Content-Length > max_body_bytes (3,000 bytes) MUST fail with PayloadTooLarge (NOT Forbidden)!
    let cjk_wire_err = t2
        .fetch_rendered(Tier2BrowserRequest {
            url: Url::parse(&format!("{base}/cjk-oversize")).unwrap(),
            tenant: "t-utf8-wire".to_owned(),
            trigger: athena_core::BrowserRenderTrigger::EmptyJsShell,
            timeout_ms: 15_000,
            max_body_bytes: 3_000,
        })
        .await
        .expect_err("wire Content-Length > 3,000 bytes must fail with PayloadTooLarge");
    assert!(
        matches!(
            cjk_wire_err,
            athena_gateway::GatewayError::PayloadTooLarge(_)
        ),
        "expected PayloadTooLarge for wire CJK Content-Length overage, got: {cjk_wire_err:?}"
    );

    // 3b. JS-hydrated CJK DOM (tiny 150B wire HTML, UTF-16 length ~1,600 < 3,000,
    //     UTF-8 byte length ~4,580 > 3,000) MUST fail with PayloadTooLarge via TextEncoder!
    let cjk_js_err = t2
        .fetch_rendered(Tier2BrowserRequest {
            url: Url::parse(&format!("{base}/cjk-js-expanded")).unwrap(),
            tenant: "t-utf8-js".to_owned(),
            trigger: athena_core::BrowserRenderTrigger::EmptyJsShell,
            timeout_ms: 15_000,
            max_body_bytes: 3_000,
        })
        .await
        .expect_err("JS-expanded CJK UTF-8 DOM > 3,000 bytes must fail with PayloadTooLarge");
    assert!(
        matches!(cjk_js_err, athena_gateway::GatewayError::PayloadTooLarge(_)),
        "expected PayloadTooLarge for JS-expanded CJK UTF-8 overage, got: {cjk_js_err:?}"
    );

    // 4. Concurrent semaphore stress (max_concurrent_browsers = 2, 4 concurrent tasks:
    //    2 valid SPAs, 1 timeout, 1 mid-flight abort) -> zero permit leaks, 0 orphan Chrome PIDs!
    let t2_a = Arc::clone(&t2);
    let u_spa_a = Url::parse(&format!("{base}/spa-fast")).unwrap();
    let h_spa_a = tokio::spawn(async move {
        t2_a.fetch_rendered(Tier2BrowserRequest {
            url: u_spa_a,
            tenant: "t-stress-a".to_owned(),
            trigger: athena_core::BrowserRenderTrigger::EmptyJsShell,
            timeout_ms: 20_000,
            max_body_bytes: 256 * 1024,
        })
        .await
    });

    let t2_b = Arc::clone(&t2);
    let u_spa_b = Url::parse(&format!("{base}/spa-fast")).unwrap();
    let h_spa_b = tokio::spawn(async move {
        t2_b.fetch_rendered(Tier2BrowserRequest {
            url: u_spa_b,
            tenant: "t-stress-b".to_owned(),
            trigger: athena_core::BrowserRenderTrigger::EmptyJsShell,
            timeout_ms: 20_000,
            max_body_bytes: 256 * 1024,
        })
        .await
    });

    let t2_to = Arc::clone(&t2);
    let u_hang1 = Url::parse(&format!("{base}/slow-hang")).unwrap();
    let h_timeout = tokio::spawn(async move {
        t2_to
            .fetch_rendered(Tier2BrowserRequest {
                url: u_hang1,
                tenant: "t-stress-to".to_owned(),
                trigger: athena_core::BrowserRenderTrigger::EmptyJsShell,
                timeout_ms: 2_000,
                max_body_bytes: 256 * 1024,
            })
            .await
    });

    let t2_ab = Arc::clone(&t2);
    let u_hang2 = Url::parse(&format!("{base}/slow-hang")).unwrap();
    let h_abort = tokio::spawn(async move {
        t2_ab
            .fetch_rendered(Tier2BrowserRequest {
                url: u_hang2,
                tenant: "t-stress-ab".to_owned(),
                trigger: athena_core::BrowserRenderTrigger::EmptyJsShell,
                timeout_ms: 20_000,
                max_body_bytes: 256 * 1024,
            })
            .await
    });

    tokio::time::sleep(Duration::from_millis(600)).await;
    h_abort.abort();
    let _ = h_abort.await;

    let res_a = h_spa_a
        .await
        .unwrap()
        .expect("concurrent SPA A must succeed");
    let res_b = h_spa_b
        .await
        .unwrap()
        .expect("concurrent SPA B must succeed");
    assert!(String::from_utf8_lossy(&res_a.body).contains("Concurrent SPA OK"));
    assert!(String::from_utf8_lossy(&res_b.body).contains("Concurrent SPA OK"));

    let res_to = h_timeout.await.unwrap();
    assert!(
        res_to.is_err(),
        "timed-out concurrent Chrome task must fail cleanly: {res_to:?}"
    );

    tokio::time::sleep(Duration::from_millis(350)).await;
    assert_eq!(
        t2.available_permits(),
        2,
        "all semaphore permits must be returned after concurrent completion/timeout/abort"
    );
    assert_eq!(
        count_athena_tier2_chrome_pids(),
        0,
        "ZERO orphan Chrome PIDs allowed after concurrent semaphore stress"
    );
    assert_eq!(
        count_athena_tier2_temp_dirs_for_self(),
        0,
        "ZERO leftover temp profile dirs allowed after concurrent semaphore stress"
    );

    srv_task.abort();
    blocked_task.abort();
}
