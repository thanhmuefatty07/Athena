#![forbid(unsafe_code)]

use athena_gateway::{FixturePageFetcher, GatewayEngine, GatewayHttpConfig, GatewayHttpHandle};
use athena_legal::crypto::base64_encode_std;
use athena_mcp::{AuthConfig, HostAllowlistPolicy, TimeoutPolicy};
use athena_visual_diff::encode_rgba_to_png;
use serde_json::{Value, json};
use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Duration;
use tempfile::TempDir;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};

const TEST_SECRET: &[u8] = b"athena-qa-gateway-test-hmac-secret!!";
const STATIC_BEARER: &str = "athena-qa-static-bearer-token-32b!!";

async fn start_qa_gateway(ledger_path: std::path::PathBuf) -> GatewayHttpHandle {
    let fetcher = Arc::new(FixturePageFetcher::new());
    let engine = Arc::new(GatewayEngine::new(fetcher));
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
    cfg.qa_ledger_path = Some(ledger_path);
    GatewayHttpHandle::start_with_listener(listener, cfg, engine).expect("start gateway")
}

async fn http_json(
    addr: SocketAddr,
    method: &str,
    path: &str,
    body: Option<&Value>,
) -> (u16, Value) {
    let host = addr.to_string();
    let payload = body
        .map(|b| serde_json::to_string(b).expect("json"))
        .unwrap_or_default();
    let mut req = format!(
        "{method} {path} HTTP/1.1\r\nHost: {host}\r\nAuthorization: Bearer {STATIC_BEARER}\r\nAccept: application/json\r\nConnection: close\r\n"
    );
    if !payload.is_empty() {
        req.push_str(&format!(
            "Content-Type: application/json\r\nContent-Length: {}\r\n",
            payload.len()
        ));
    }
    req.push_str("\r\n");
    req.push_str(&payload);

    let mut stream = TcpStream::connect(addr).await.expect("connect");
    stream.write_all(req.as_bytes()).await.expect("write");
    let mut resp = Vec::new();
    let _ = tokio::time::timeout(Duration::from_secs(5), stream.read_to_end(&mut resp)).await;
    let text = String::from_utf8_lossy(&resp).into_owned();
    let (head, raw_body) = text.split_once("\r\n\r\n").unwrap_or((text.as_str(), ""));
    let status = head
        .lines()
        .next()
        .and_then(|l| l.split_whitespace().nth(1))
        .and_then(|s| s.parse::<u16>().ok())
        .unwrap_or(0);
    let parsed: Value = serde_json::from_str(raw_body.trim()).unwrap_or_else(|_| json!({}));
    (status, parsed)
}

fn solid_png_b64(width: u32, height: u32, rgba: [u8; 4]) -> String {
    let total = (width as usize) * (height as usize) * 4;
    let mut buf = Vec::with_capacity(total);
    for _ in 0..(width as usize * height as usize) {
        buf.extend_from_slice(&rgba);
    }
    let png = encode_rgba_to_png(&buf, width, height).expect("encode png");
    base64_encode_std(&png)
}

#[tokio::test]
async fn qa_run_clamps_max_iterations_runs_sarif_and_visual_diff_and_persists_ledger() {
    let td = TempDir::new().expect("tempdir");
    let ledger_path = td.path().join("coverage-ledger.json");
    let gw = start_qa_gateway(ledger_path.clone()).await;

    // 1. Clean HTML + identical baseline PNG -> passes in 1 iteration even if maxIterations=9
    let clean_html = r#"<!doctype html><html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1"><title>Clean UI</title></head><body><main><h1>Dashboard</h1><p>Readable copy with valid heading hierarchy and sufficient body font size.</p><button type="button">Inspect</button></main></body></html>"#;
    let expected_png = solid_png_b64(32, 32, [240, 240, 240, 255]);

    let (status, clean_resp) = http_json(
        gw.addr,
        "POST",
        "/v2/qa/run",
        Some(&json!({
            "archetypeId": "clean-dashboard",
            "mode": "static",
            "maxIterations": 9,
            "html": clean_html,
            "expectedPngBase64": expected_png,
            "actualPngBase64": expected_png,
            "includeSarif": true
        })),
    )
    .await;

    assert_eq!(status, 200, "clean run failed: {clean_resp}");
    assert_eq!(
        clean_resp["maxIterations"], 3,
        "must clamp max_iterations <= 3"
    );
    assert_eq!(clean_resp["iterationsRun"], 1);
    assert_eq!(clean_resp["passed"], true);
    assert_eq!(clean_resp["iterations"][0]["sarif"]["version"], "2.1.0");
    assert_eq!(clean_resp["iterations"][0]["visualDiff"]["diffPixels"], 0);
    assert_eq!(clean_resp["iterations"][0]["visualDiff"]["ssim"], 1.0);
    assert_eq!(
        clean_resp["iterations"][0]["criticVerdict"]["status"],
        "pass"
    );

    // 2. Defective HTML (suppressed focus outline) with autoRemediateStatic -> repairs on iteration 2
    let broken_html = r#"<!doctype html><html><head><title>Broken</title></head><body><main><h1>Title</h1><button style="outline: none">Click</button></main></body></html>"#;
    let changed_png = solid_png_b64(32, 32, [10, 10, 10, 255]);

    let (status2, broken_resp) = http_json(
        gw.addr,
        "POST",
        "/v2/qa/run",
        Some(&json!({
            "archetypeId": "broken-remediate",
            "mode": "static",
            "maxIterations": 5,
            "html": broken_html,
            "autoRemediateStatic": true,
            "includeSarif": true
        })),
    )
    .await;

    assert_eq!(status2, 200, "remediate run failed: {broken_resp}");
    assert_eq!(broken_resp["maxIterations"], 3);
    assert_eq!(broken_resp["iterationsRun"], 2);
    assert_eq!(broken_resp["passed"], true);
    assert_eq!(broken_resp["iterations"][0]["passed"], false);
    assert_eq!(broken_resp["iterations"][1]["passed"], true);
    assert_eq!(
        broken_resp["iterations"][0]["criticVerdict"]["status"],
        "fail"
    );
    assert_eq!(
        broken_resp["iterations"][1]["criticVerdict"]["status"],
        "pass"
    );

    // 3. Visual mismatch failure -> fails cleanly and records blocking reason in ledger
    let (status3, diff_fail_resp) = http_json(
        gw.addr,
        "POST",
        "/v2/qa/run",
        Some(&json!({
            "archetypeId": "visual-regression",
            "mode": "static",
            "maxIterations": 0,
            "html": clean_html,
            "expectedPngBase64": expected_png,
            "actualPngBase64": changed_png,
            "maxMismatchPercent": 1.0,
            "minSsim": 0.95
        })),
    )
    .await;

    assert_eq!(status3, 200);
    assert_eq!(diff_fail_resp["maxIterations"], 1, "0 must clamp to >= 1");
    assert_eq!(diff_fail_resp["passed"], false);
    assert!(
        diff_fail_resp["blockingReasons"]
            .as_array()
            .expect("reasons")
            .iter()
            .any(|r| r.as_str().unwrap_or("").contains("visual mismatch"))
    );

    // 4. GET /v2/qa/ledger returns all 3 entries and persisted file matches
    let (ledger_status, ledger_resp) = http_json(gw.addr, "GET", "/v2/qa/ledger", None).await;
    assert_eq!(ledger_status, 200);
    assert_eq!(ledger_resp["totalEntries"], 3);
    assert_eq!(ledger_resp["passedCount"], 2);
    assert_eq!(ledger_resp["failedCount"], 1);
    assert_eq!(ledger_resp["maxIterationsBound"], 3);
    assert!(
        ledger_path.is_file(),
        "ledger file must be persisted on disk"
    );

    let on_disk: Value =
        serde_json::from_str(&std::fs::read_to_string(&ledger_path).expect("read ledger"))
            .expect("parse ledger");
    assert_eq!(on_disk["totalEntries"], 3);

    gw.shutdown().await;
}
