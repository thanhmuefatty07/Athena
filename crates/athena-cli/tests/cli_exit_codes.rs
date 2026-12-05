#![forbid(unsafe_code)]

use serde_json::Value;
use std::io::Write;
use std::process::{Command, Stdio};

fn athena_bin() -> &'static str {
    env!("CARGO_BIN_EXE_athena")
}

#[test]
fn cli_info_reports_allocator_features_and_rustc() {
    let out = Command::new(athena_bin())
        .arg("info")
        .output()
        .expect("run athena info");
    assert!(
        out.status.success(),
        "stderr: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    let v: Value = serde_json::from_slice(&out.stdout).expect("valid JSON");
    assert_eq!(v["version"].as_str(), Some(env!("CARGO_PKG_VERSION")));
    assert!(
        v["rustc_version"]
            .as_str()
            .is_some_and(|s| s.contains("rustc"))
    );
    assert_eq!(v["mcp_protocol_version"].as_str(), Some("2026-07-28"));
    assert_eq!(v["legal_fail_closed"].as_bool(), Some(true));
    let alloc = v["allocator"].as_str().expect("allocator");
    #[cfg(feature = "alloc-mimalloc")]
    assert_eq!(alloc, "mimalloc");
    #[cfg(all(unix, feature = "alloc-jemalloc", not(feature = "alloc-mimalloc")))]
    assert_eq!(alloc, "jemalloc");
    #[cfg(not(any(feature = "alloc-mimalloc", all(unix, feature = "alloc-jemalloc"))))]
    assert_eq!(alloc, "system");
}

#[test]
fn cli_extract_markdown_and_aae_jsonl_from_stdin_and_file() {
    let html = b"<html><head><title>Athena Spec</title></head><body><h1>Intro</h1><p>Zero-bypass legal extraction works cleanly.</p></body></html>";

    // Markdown from stdin
    let mut child = Command::new(athena_bin())
        .args([
            "extract",
            "-",
            "--base-url",
            "https://docs.example.org/spec",
            "--format",
            "markdown",
            "--query",
            "legal extraction",
        ])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .expect("spawn extract");
    child
        .stdin
        .as_mut()
        .expect("stdin")
        .write_all(html)
        .expect("write");
    let out = child.wait_with_output().expect("wait");
    assert!(
        out.status.success(),
        "stderr: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    let md = String::from_utf8(out.stdout).expect("utf8");
    assert!(md.contains("# Athena Spec"));
    assert!(md.contains("Zero-bypass legal extraction works cleanly."));

    // AAE JSONL from file
    let tmp = std::env::temp_dir().join(format!("athena_cli_test_{}.html", std::process::id()));
    std::fs::write(&tmp, html).expect("write temp html");
    let out_jsonl = Command::new(athena_bin())
        .args([
            "extract",
            tmp.to_str().expect("path"),
            "--base-url",
            "https://docs.example.org/spec",
            "--format",
            "aae-jsonl",
        ])
        .output()
        .expect("run aae-jsonl");
    let _ = std::fs::remove_file(&tmp);
    assert!(out_jsonl.status.success());
    let text = String::from_utf8(out_jsonl.stdout).expect("utf8");
    let lines: Vec<&str> = text.lines().collect();
    assert!(lines.len() >= 2);
    let meta: Value = serde_json::from_str(lines[0]).expect("meta jsonl");
    assert_eq!(meta["type"].as_str(), Some("meta"));
    assert_eq!(meta["version"].as_str(), Some("aae/1"));
}

#[test]
fn cli_src_main_001_zero_panics_and_typed_exit_codes() {
    // 1. Invalid URL => exit code 2 + structured JSON error on stderr (no panic!)
    let bad_url = Command::new(athena_bin())
        .args(["extract", "-", "--base-url", "not-a-valid-url"])
        .stdin(Stdio::piped())
        .output()
        .expect("run bad url");
    assert_eq!(bad_url.status.code(), Some(2));
    let stderr_str = String::from_utf8_lossy(&bad_url.stderr);
    assert!(!stderr_str.contains("panicked"));
    let diag: Value = serde_json::from_str(stderr_str.trim()).expect("structured stderr json");
    assert_eq!(diag["code"].as_str(), Some("INVALID_URL"));
    assert_eq!(diag["exit_code"].as_u64(), Some(2));

    // 2. Oversize input (> --max-bytes / > 4 MiB) => exit code 4 (no panic!)
    let mut over = Command::new(athena_bin())
        .args([
            "extract",
            "-",
            "--base-url",
            "https://example.org/",
            "--max-bytes",
            "32",
        ])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .expect("spawn oversize");
    let _ = over.stdin.as_mut().expect("stdin").write_all(&[b'a'; 128]);
    let over_out = over.wait_with_output().expect("wait oversize");
    assert_eq!(over_out.status.code(), Some(4));
    let over_diag: Value = serde_json::from_slice(&over_out.stderr).expect("oversize stderr json");
    assert_eq!(over_diag["code"].as_str(), Some("INPUT_TOO_LARGE"));

    // 3. Invalid UTF-8 => exit code 5 (no panic!)
    let mut bad_utf8 = Command::new(athena_bin())
        .args(["extract", "-", "--base-url", "https://example.org/"])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .expect("spawn bad utf8");
    let _ = bad_utf8
        .stdin
        .as_mut()
        .expect("stdin")
        .write_all(&[0xff, 0xfe, 0xfd]);
    let utf8_out = bad_utf8.wait_with_output().expect("wait bad utf8");
    assert_eq!(utf8_out.status.code(), Some(5));
    let utf8_diag: Value = serde_json::from_slice(&utf8_out.stderr).expect("utf8 stderr json");
    assert_eq!(utf8_diag["code"].as_str(), Some("INVALID_UTF8"));

    // 4. Budget overrun (--max-bytes > 4 MiB hard cap) => exit code 6 (no panic!)
    let overrun = Command::new(athena_bin())
        .args([
            "extract",
            "-",
            "--base-url",
            "https://example.org/",
            "--max-bytes",
            "5000000",
        ])
        .output()
        .expect("run overrun");
    assert_eq!(overrun.status.code(), Some(6));
    let overrun_diag: Value = serde_json::from_slice(&overrun.stderr).expect("overrun json");
    assert_eq!(overrun_diag["code"].as_str(), Some("BUDGET_OVERRUN"));

    // 5. Missing auth secret env on `serve-mcp` => exit code 2 (no panic!)
    let no_secret = Command::new(athena_bin())
        .args([
            "serve-mcp",
            "--bind",
            "127.0.0.1:0",
            "--allowed-host",
            "127.0.0.1:8080",
            "--auth-secret-env",
            "ATHENA_DEFINITELY_UNSET_SECRET_999",
        ])
        .output()
        .expect("run serve-mcp missing secret");
    assert_eq!(no_secret.status.code(), Some(2));
    let sec_diag: Value = serde_json::from_slice(&no_secret.stderr).expect("secret diag json");
    assert_eq!(sec_diag["code"].as_str(), Some("INVALID_ARGUMENT"));
}
