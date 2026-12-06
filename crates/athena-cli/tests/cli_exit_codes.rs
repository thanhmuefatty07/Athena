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

    // 3. Invalid UTF-8 under --strict-utf8 => exit code 5 (no panic!)
    let mut bad_utf8 = Command::new(athena_bin())
        .args([
            "extract",
            "-",
            "--base-url",
            "https://example.org/",
            "--strict-utf8",
        ])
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

#[test]
fn ath_08_cli_extract_decodes_non_utf8_via_encoding_rs() {
    // Windows-1252 / ISO-8859-1 HTML bytes (0xe9 = 'é') MUST decode cleanly without InvalidUtf8 failure!
    let latin1_html = b"<html><head><meta charset=\"windows-1252\"><title>Caf\xe9</title></head><body><p>na\xefve r\xe9sum\xe9</p></body></html>";
    let tmp = std::env::temp_dir().join(format!("athena_ath08_{}.html", std::process::id()));
    std::fs::write(&tmp, latin1_html).expect("write latin1");
    let out = Command::new(athena_bin())
        .args([
            "extract",
            tmp.to_str().expect("path"),
            "--base-url",
            "https://example.org/latin1",
        ])
        .output()
        .expect("run extract on latin1");
    let _ = std::fs::remove_file(&tmp);
    assert!(
        out.status.success(),
        "non-UTF-8 HTML must decode via encoding_rs, stderr: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    let md = String::from_utf8(out.stdout).expect("stdout utf8");
    assert!(
        md.contains("Café"),
        "expected decoded title Café, got: {md}"
    );
    assert!(
        md.contains("naïve résumé"),
        "expected decoded body naïve résumé, got: {md}"
    );
}

#[test]
fn ath_11_cli_rejects_bearer_token_argv_and_supports_secret_file() {
    // --bearer-token argv secret MUST NOT exist on CLI
    let rejected = Command::new(athena_bin())
        .args([
            "serve-mcp",
            "--allowed-host",
            "127.0.0.1:8080",
            "--bearer-token",
            "secret-on-argv-should-never-exist",
        ])
        .output()
        .expect("run serve-mcp with --bearer-token");
    assert_eq!(rejected.status.code(), Some(2));

    // --auth-secret-file with short/missing file fails cleanly with INVALID_ARGUMENT (exit 2)
    let tmp_sec = std::env::temp_dir().join(format!("athena_short_sec_{}.txt", std::process::id()));
    std::fs::write(&tmp_sec, "too-short").expect("write short secret");
    let short_out = Command::new(athena_bin())
        .args([
            "serve-mcp",
            "--allowed-host",
            "127.0.0.1:8080",
            "--auth-secret-file",
            tmp_sec.to_str().expect("path"),
        ])
        .output()
        .expect("run serve-mcp with short file secret");
    let _ = std::fs::remove_file(&tmp_sec);
    assert_eq!(short_out.status.code(), Some(2));
}

#[cfg(unix)]
#[test]
fn ath_09_11_serve_mcp_loads_secret_from_file_and_drains_cleanly_on_sigterm() {
    use std::io::{BufRead, BufReader};
    let tmp_sec = std::env::temp_dir().join(format!("athena_valid_sec_{}.txt", std::process::id()));
    std::fs::write(
        &tmp_sec,
        "athena-cli-file-secret-at-least-32bytes!!
",
    )
    .expect("write secret");
    let mut child = Command::new(athena_bin())
        .args([
            "serve-mcp",
            "--bind",
            "127.0.0.1:0",
            "--allowed-host",
            "127.0.0.1:8080",
            "--auth-secret-file",
            tmp_sec.to_str().expect("path"),
        ])
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .expect("spawn serve-mcp");

    let stderr = child.stderr.take().expect("stderr");
    let mut reader = BufReader::new(stderr);
    let mut line = String::new();
    let _ = reader.read_line(&mut line).expect("read ready line");
    let _ = std::fs::remove_file(&tmp_sec);
    let ready: Value = serde_json::from_str(line.trim()).expect("ready json");
    assert_eq!(ready["event"].as_str(), Some("mcp_server_ready"));

    let pid = child.id().to_string();
    let kill_status = Command::new("kill")
        .args(["-TERM", &pid])
        .status()
        .expect("send SIGTERM");
    assert!(kill_status.success());

    let status = child.wait().expect("wait child");
    assert!(
        status.success(),
        "serve-mcp must exit cleanly on SIGTERM: {status:?}"
    );
    let mut drain_line = String::new();
    let _ = reader.read_line(&mut drain_line).expect("read drain line");
    assert!(
        drain_line.contains("mcp_server_draining"),
        "expected mcp_server_draining event, got: {drain_line}"
    );
}
