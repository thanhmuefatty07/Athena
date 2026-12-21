#![forbid(unsafe_code)]

use athena_core::BoxFuture;
use athena_gateway::{
    FetchedPage, FixturePageFetcher, GatewayEngine, GatewayError, GatewayHttpConfig,
    GatewayHttpHandle, GatewayResult, PageFetcher,
};
use athena_mcp::{AuthConfig, HostAllowlistPolicy, TimeoutPolicy};
use serde_json::{Value, json};
use std::collections::HashMap;
use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Duration;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};

const TEST_SECRET: &[u8] = b"athena-wave4-test-hmac-secret-32b!!";
const STATIC_BEARER: &str = "athena-wave4-static-bearer-32bytes!";

struct FaultInjectingFetcher {
    inner: FixturePageFetcher,
}

impl PageFetcher for FaultInjectingFetcher {
    fn fetch_page<'a>(
        &'a self,
        url: &'a str,
        tenant: &'a str,
        bypass_cache: bool,
    ) -> BoxFuture<'a, GatewayResult<FetchedPage>> {
        Box::pin(async move {
            if url.contains("/transient-503") {
                return Err(GatewayError::BadGateway(
                    "upstream 503 service unavailable".to_owned(),
                ));
            }
            if url.contains("/timeout") {
                return Err(GatewayError::Timeout(
                    "upstream request timed out".to_owned(),
                ));
            }
            if url.contains("/denied-403") {
                return Err(GatewayError::Forbidden(
                    "upstream 403 access denied".to_owned(),
                ));
            }
            self.inner.fetch_page(url, tenant, bypass_cache).await
        })
    }

    fn resolve_dns<'a>(
        &'a self,
        host: &'a str,
        port: u16,
    ) -> BoxFuture<'a, GatewayResult<Vec<SocketAddr>>> {
        self.inner.resolve_dns(host, port)
    }
}

async fn start_gateway(engine: Arc<GatewayEngine>) -> (GatewayHttpHandle, SocketAddr) {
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
    cfg.static_bearer_token = Some(STATIC_BEARER.to_owned());
    cfg.allow_test_fixtures = true;
    let handle =
        GatewayHttpHandle::start_with_listener(listener, cfg, engine).expect("start gateway");
    (handle, addr)
}

async fn http_post_json(addr: SocketAddr, path: &str, body: &Value) -> (u16, Value) {
    let payload = serde_json::to_vec(body).expect("serialize");
    let req = format!(
        "POST {path} HTTP/1.1\r\nHost: {addr}\r\nAuthorization: Bearer {STATIC_BEARER}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
        payload.len()
    );
    let mut stream = TcpStream::connect(addr).await.expect("connect");
    stream.write_all(req.as_bytes()).await.expect("write head");
    stream.write_all(&payload).await.expect("write body");
    let mut raw = Vec::new();
    let _ = tokio::time::timeout(Duration::from_secs(10), stream.read_to_end(&mut raw)).await;
    let text = String::from_utf8_lossy(&raw);
    let (head, body_str) = text.split_once("\r\n\r\n").unwrap_or((text.as_ref(), "{}"));
    let status = head
        .lines()
        .next()
        .and_then(|l| l.split_whitespace().nth(1))
        .and_then(|s| s.parse::<u16>().ok())
        .unwrap_or(0);
    let val: Value = serde_json::from_str(body_str)
        .unwrap_or_else(|e| panic!("invalid JSON body ({e}): {body_str}"));
    (status, val)
}

fn score_d1_evidence(
    markdown: &str,
    source_url: &str,
    expected_url: &str,
    expected_version: &str,
    expected_marker: &str,
) -> bool {
    source_url == expected_url
        && markdown.contains(expected_version)
        && markdown.contains(expected_marker)
}

#[tokio::test]
async fn d1_versioned_docs_units_errata_and_negative_falsifier() {
    let inner = FixturePageFetcher::new();
    inner.insert_html(
        "https://docs.python.example/3.12/library/pathlib.html",
        r#"<html><head><title>pathlib Python 3.12</title></head><body><main>
        <h1>pathlib — Python 3.12</h1>
        <p>Path.rglob(pattern, *, case_sensitive=None) — Python 3.12 does not support recurse_symlinks.</p>
        <p>Distractor notes about unrelated tempfile cleanup behavior.</p>
        </main></body></html>"#,
    );
    inner.insert_html(
        "https://docs.python.example/3.13/library/pathlib.html",
        r#"<html><head><title>pathlib Python 3.13</title></head><body><main>
        <h1>pathlib — Python 3.13</h1>
        <p>Path.rglob(pattern, *, case_sensitive=None, recurse_symlinks=False) — Changed in version 3.13: Added the recurse_symlinks parameter.</p>
        <p>Distractor notes about unrelated logging handlers.</p>
        </main></body></html>"#,
    );
    inner.insert_html(
        "https://specs.example/units",
        r#"<html><head><title>Unit Conversion Table</title></head><body><main>
        <h1>Unit Definitions</h1>
        <table>
            <thead><tr><th>Unit</th><th>Base</th><th>Factor</th></tr></thead>
            <tbody>
                <tr><td>ms</td><td>s</td><td>0.001</td></tr>
                <tr><td>s</td><td>ms</td><td>1000</td></tr>
                <tr><td>KiB</td><td>bytes</td><td>1024</td></tr>
                <tr><td>KB</td><td>bytes</td><td>1000</td></tr>
            </tbody>
        </table>
        </main></body></html>"#,
    );
    inner.insert_html(
        "https://papers.example/pub-2025-erratum",
        r#"<html><head><title>Publication 2025 and Erratum</title></head><body><main>
        <article>
            <h1>Paper 2025: Original Measurement</h1>
            <p>Section 4 Table 2 originally reported latency as 42.0 ms.</p>
            <p>Distractor discussion of historical benchmarking hardware from 2019.</p>
            <h2>Erratum (2026-01-15)</h2>
            <p>ERRATUM-2026-01: Corrected Section 4 Table 2 latency from 42.0 ms to 37.5 ms.</p>
        </article>
        </main></body></html>"#,
    );

    let fetcher = Arc::new(FaultInjectingFetcher { inner });
    let engine = Arc::new(GatewayEngine::new(fetcher));
    let (handle, addr) = start_gateway(engine).await;

    // (a) Python 3.12 vs 3.13 version preservation & passage survival
    let (st12, v12) = http_post_json(
        addr,
        "/v2/scrape",
        &json!({
            "url": "https://docs.python.example/3.12/library/pathlib.html",
            "formats": ["markdown"]
        }),
    )
    .await;
    assert_eq!(st12, 200, "py3.12 scrape failed: {v12}");
    let md12 = v12["data"]["markdown"].as_str().expect("md12");
    assert!(score_d1_evidence(
        md12,
        v12["data"]["metadata"]["sourceURL"].as_str().unwrap_or(""),
        "https://docs.python.example/3.12/library/pathlib.html",
        "3.12",
        "does not support recurse_symlinks",
    ));

    let (st13, v13) = http_post_json(
        addr,
        "/v2/scrape",
        &json!({
            "url": "https://docs.python.example/3.13/library/pathlib.html",
            "formats": ["markdown"]
        }),
    )
    .await;
    assert_eq!(st13, 200, "py3.13 scrape failed: {v13}");
    let md13 = v13["data"]["markdown"].as_str().expect("md13");
    assert!(score_d1_evidence(
        md13,
        v13["data"]["metadata"]["sourceURL"].as_str().unwrap_or(""),
        "https://docs.python.example/3.13/library/pathlib.html",
        "3.13",
        "recurse_symlinks=False",
    ));
    // Negative falsifier: swapped version / wrong marker MUST fail the oracle.
    assert!(
        !score_d1_evidence(
            md12,
            v12["data"]["metadata"]["sourceURL"].as_str().unwrap_or(""),
            "https://docs.python.example/3.12/library/pathlib.html",
            "3.13",
            "Changed in version 3.13",
        ),
        "swapped version 3.13 on 3.12 doc must fail oracle"
    );

    // (b) Unit-conversion table exact cell binding (KiB=1024 vs KB=1000, s=1000 ms)
    let (stu, vu) = http_post_json(
        addr,
        "/v2/extract",
        &json!({
            "urls": ["https://specs.example/units"],
            "schema": {
                "type": "object",
                "properties": {
                    "rows": {
                        "type": "array",
                        "items": {
                            "type": "object",
                            "required": ["Unit", "Base", "Factor"],
                            "properties": {
                                "Unit": { "type": "string" },
                                "Base": { "type": "string" },
                                "Factor": { "type": "number" }
                            }
                        }
                    }
                }
            }
        }),
    )
    .await;
    assert_eq!(stu, 200, "units extract failed: {vu}");
    let rows = vu["data"]["results"][0]["extracted"]["rows"]
        .as_array()
        .unwrap_or_else(|| panic!("missing rows array: {vu}"));
    let factor_of = |unit: &str| -> Option<f64> {
        rows.iter()
            .find(|r| r["Unit"].as_str() == Some(unit))
            .and_then(|r| r["Factor"].as_f64())
    };
    assert_eq!(
        factor_of("KiB"),
        Some(1024.0),
        "KiB factor mismatch: {rows:?}"
    );
    assert_eq!(
        factor_of("KB"),
        Some(1000.0),
        "KB factor mismatch: {rows:?}"
    );
    assert_eq!(factor_of("s"), Some(1000.0), "s factor mismatch: {rows:?}");
    assert_eq!(factor_of("ms"), Some(0.001), "ms factor mismatch: {rows:?}");
    // Negative falsifier: KiB must never equal decimal KB factor 1000.
    assert_ne!(factor_of("KiB"), Some(1000.0));

    // (c) Publication + erratum pair surrounded by distractors
    let (ste, ve) = http_post_json(
        addr,
        "/v2/scrape",
        &json!({
            "url": "https://papers.example/pub-2025-erratum",
            "formats": ["markdown"]
        }),
    )
    .await;
    assert_eq!(ste, 200, "erratum scrape failed: {ve}");
    let mde = ve["data"]["markdown"].as_str().expect("mde");
    assert!(mde.contains("42.0 ms"), "original value missing: {mde}");
    assert!(mde.contains("ERRATUM-2026-01"), "erratum ID missing: {mde}");
    assert!(
        mde.contains("37.5 ms"),
        "corrected erratum value missing: {mde}"
    );

    handle.shutdown().await;
}

#[tokio::test]
async fn d2_abstention_and_failure_taxonomy_distinction() {
    let inner = FixturePageFetcher::new();
    inner.insert_html(
        "https://docs.example/sufficient",
        r#"<html><body><main><table><tr><th>Release</th><th>LatencyMs</th></tr><tr><td>v2.4</td><td>37.5</td></tr></table></main></body></html>"#,
    );
    inner.insert_html(
        "https://docs.example/missing-evidence",
        r#"<html><body><main><h1>Overview</h1><p>This page contains general background text about unrelated archival notes.</p></main></body></html>"#,
    );
    let _unused: HashMap<String, String> = HashMap::new();
    let fetcher = Arc::new(FaultInjectingFetcher { inner });
    let engine = Arc::new(GatewayEngine::new(fetcher));
    let (handle, addr) = start_gateway(engine).await;

    let schema = json!({
        "type": "object",
        "required": ["Release", "LatencyMs"],
        "properties": {
            "Release": { "type": "string" },
            "LatencyMs": { "type": "number" }
        }
    });

    // 1. Sufficient evidence -> HTTP 200, schemaValid=true, exact values present
    let (st_ok, v_ok) = http_post_json(
        addr,
        "/v2/extract",
        &json!({ "urls": ["https://docs.example/sufficient"], "schema": schema }),
    )
    .await;
    assert_eq!(st_ok, 200, "sufficient failed: {v_ok}");
    assert_eq!(
        v_ok["data"]["results"][0]["schema_valid"].as_bool(),
        Some(true),
        "{v_ok}"
    );
    assert_eq!(
        v_ok["data"]["results"][0]["extracted"]["Release"].as_str(),
        Some("v2.4"),
        "{v_ok}"
    );
    assert_eq!(
        v_ok["data"]["results"][0]["extracted"]["LatencyMs"].as_f64(),
        Some(37.5),
        "{v_ok}"
    );

    // 2. Decisive evidence removed -> HTTP 200, schemaValid=false, NO fabricated values
    let (st_miss, v_miss) = http_post_json(
        addr,
        "/v2/extract",
        &json!({ "urls": ["https://docs.example/missing-evidence"], "schema": schema }),
    )
    .await;
    assert_eq!(
        st_miss, 200,
        "missing-evidence should not impersonate 503/403: {v_miss}"
    );
    assert_eq!(
        v_miss["data"]["results"][0]["schema_valid"].as_bool(),
        Some(false),
        "missing decisive evidence must NOT validate as complete: {v_miss}"
    );
    assert!(
        v_miss["data"]["results"][0]["extracted"]["Release"].is_null(),
        "must not fabricate Release: {v_miss}"
    );
    assert!(
        v_miss["data"]["results"][0]["extracted"]["LatencyMs"].is_null(),
        "must not fabricate LatencyMs: {v_miss}"
    );

    // 3. Upstream transient error (503 / timeout) -> distinct 502 BAD_GATEWAY / 408 TIMEOUT
    let (st_503, v_503) = http_post_json(
        addr,
        "/v2/scrape",
        &json!({ "url": "https://docs.example/transient-503", "formats": ["markdown"] }),
    )
    .await;
    assert_eq!(
        st_503, 502,
        "upstream 503 must map to distinct 502 BAD_GATEWAY: {v_503}"
    );
    assert_eq!(v_503["success"].as_bool(), Some(false));
    assert_eq!(v_503["error"]["code"].as_str(), Some("BAD_GATEWAY"));

    let (st_to, v_to) = http_post_json(
        addr,
        "/v2/scrape",
        &json!({ "url": "https://docs.example/timeout", "formats": ["markdown"] }),
    )
    .await;
    assert_eq!(
        st_to, 408,
        "upstream timeout must map to distinct 408 TIMEOUT: {v_to}"
    );
    assert_eq!(v_to["error"]["code"].as_str(), Some("TIMEOUT"));

    // 4. Upstream 403 access denied -> distinct 403 FORBIDDEN
    let (st_403, v_403) = http_post_json(
        addr,
        "/v2/scrape",
        &json!({ "url": "https://docs.example/denied-403", "formats": ["markdown"] }),
    )
    .await;
    assert_eq!(
        st_403, 403,
        "upstream 403 must map to distinct 403 FORBIDDEN: {v_403}"
    );
    assert_eq!(v_403["success"].as_bool(), Some(false));
    assert_eq!(v_403["error"]["code"].as_str(), Some("FORBIDDEN"));

    // Ensure all 3 failure classes remain pairwise distinct.
    assert_ne!(st_miss, st_503);
    assert_ne!(st_miss, st_403);
    assert_ne!(st_503, st_403);

    handle.shutdown().await;
}
