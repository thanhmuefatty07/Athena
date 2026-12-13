#![forbid(unsafe_code)]

use athena_core::{
    BoxFuture, EgressRequest, EgressResponse, EgressTransport, OuterLayerProvenance,
};
use athena_design_audit::css::StyleSheet;
use athena_gateway::a2ui::{generate_a2ui_surface, validate_a2ui_messages};
use athena_gateway::{
    AcquirerPageFetcher, FetchedPage, FixturePageFetcher, GatewayEngine, GatewayError,
    GatewayHttpConfig, GatewayHttpHandle, GatewayResult, PageFetcher, UdsConfig, UdsServerHandle,
    default_lock_path,
};
use athena_legal::{
    AcquisitionStatus, FetchOptions, LegalPolicyConfig, Purpose, UrlValidationPolicy,
    ZeroBypassAcquirer, is_likely_html_content, verify_compliance_receipt,
};
use athena_mcp::{
    AuthConfig, CancellationToken, HostAllowlistPolicy, MCP_PROTOCOL_VERSION_COMPAT, TimeoutPolicy,
    current_unix_secs, issue_hmac_bearer_token, sign_tenant_header,
};
use athena_net::ip_policy::{SsrfPolicy, validate_and_canonicalize_url};
use athena_visual_diff::png_io::decode_png_to_rgba;
use bytes::Bytes;
use serde_json::{Value, json};
use std::collections::HashMap;
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::Notify;

const TEST_SECRET: &[u8] = b"athena-phase1-audit-secret-key-32b";

async fn send_raw_http(addr: SocketAddr, raw_req: &str) -> (u16, String, String) {
    let mut stream = TcpStream::connect(addr).await.expect("connect");
    stream.write_all(raw_req.as_bytes()).await.expect("write");
    let mut buf = Vec::new();
    let _ = tokio::time::timeout(Duration::from_secs(5), stream.read_to_end(&mut buf))
        .await
        .expect("read timeout");
    let raw = String::from_utf8_lossy(&buf).into_owned();
    let (head, body) = raw.split_once("\r\n\r\n").unwrap_or((&raw, ""));
    let status = head
        .lines()
        .next()
        .and_then(|l| l.split_whitespace().nth(1))
        .and_then(|s| s.parse::<u16>().ok())
        .unwrap_or(0);
    (status, head.to_owned(), body.to_owned())
}

async fn post_json(
    addr: SocketAddr,
    path: &str,
    auth_header: &str,
    extra_headers: &[(&str, &str)],
    body: &Value,
) -> (u16, Value) {
    let payload = serde_json::to_string(body).expect("json");
    let mut extra = String::new();
    for (k, v) in extra_headers {
        extra.push_str(&format!("{k}: {v}\r\n"));
    }
    let req = format!(
        "POST {path} HTTP/1.1\r\nHost: {addr}\r\n{auth_header}\r\n{extra}Content-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{payload}",
        payload.len()
    );
    let (st, _, raw_body) = send_raw_http(addr, &req).await;
    let parsed = serde_json::from_str(&raw_body).unwrap_or_else(|_| json!({ "raw": raw_body }));
    (st, parsed)
}

async fn get_json(
    addr: SocketAddr,
    path: &str,
    auth_header: &str,
    extra_headers: &[(&str, &str)],
) -> (u16, Value) {
    let mut extra = String::new();
    for (k, v) in extra_headers {
        extra.push_str(&format!("{k}: {v}\r\n"));
    }
    let req = format!(
        "GET {path} HTTP/1.1\r\nHost: {addr}\r\n{auth_header}\r\n{extra}Connection: close\r\n\r\n"
    );
    let (st, _, raw_body) = send_raw_http(addr, &req).await;
    let parsed = serde_json::from_str(&raw_body).unwrap_or_else(|_| json!({ "raw": raw_body }));
    (st, parsed)
}

fn hpack_encode_int(buf: &mut Vec<u8>, prefix_bits: u8, first_mask: u8, mut val: usize) {
    let max_prefix = (1usize << prefix_bits) - 1;
    if val < max_prefix {
        buf.push(first_mask | (val as u8));
    } else {
        buf.push(first_mask | (max_prefix as u8));
        val -= max_prefix;
        while val >= 128 {
            buf.push(((val & 0x7f) as u8) | 0x80);
            val >>= 7;
        }
        buf.push(val as u8);
    }
}

fn hpack_push_str(buf: &mut Vec<u8>, s: &str) {
    hpack_encode_int(buf, 7, 0x00, s.len());
    buf.extend_from_slice(s.as_bytes());
}

fn hpack_literal_indexed_name(buf: &mut Vec<u8>, idx: usize, val: &str) {
    hpack_encode_int(buf, 4, 0x00, idx);
    hpack_push_str(buf, val);
}

fn hpack_literal_new_name(buf: &mut Vec<u8>, name: &str, val: &str) {
    buf.push(0x00);
    hpack_push_str(buf, name);
    hpack_push_str(buf, val);
}

fn encode_h2_frame(frame_type: u8, flags: u8, stream_id: u32, payload: &[u8]) -> Vec<u8> {
    let len = payload.len();
    let mut out = Vec::with_capacity(9 + len);
    out.push(((len >> 16) & 0xff) as u8);
    out.push(((len >> 8) & 0xff) as u8);
    out.push((len & 0xff) as u8);
    out.push(frame_type);
    out.push(flags);
    out.extend_from_slice(&(stream_id & 0x7fff_ffff).to_be_bytes());
    out.extend_from_slice(payload);
    out
}

#[tokio::test]
async fn phase1_http2_over_64kib_streaming_and_v2_body_limits_and_timeouts() {
    let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
    let addr = listener.local_addr().expect("addr");
    let timeouts = TimeoutPolicy {
        header_read_timeout: Duration::from_millis(500),
        body_read_timeout: Duration::from_millis(200),
        backend_execution_timeout: Duration::from_secs(3),
        max_request_body_bytes: 256 * 1024,
        ..TimeoutPolicy::default()
    };

    let cfg = GatewayHttpConfig::new(
        addr.to_string(),
        HostAllowlistPolicy::new(vec![addr.to_string()]).expect("host"),
        AuthConfig::new(TEST_SECRET.to_vec(), 300).expect("auth"),
        timeouts,
    )
    .expect("cfg");
    let engine = Arc::new(GatewayEngine::new(Arc::new(FixturePageFetcher::new())));
    let handle = GatewayHttpHandle::start_with_listener(listener, cfg, engine).expect("start");
    let token = issue_hmac_bearer_token(TEST_SECRET, "tenant-h2", current_unix_secs());

    // 1. Live RFC 9113 HTTP/2 (h2c) request > 80 KiB (exceeds MAX_HEADER_BYTES = 64 KiB)
    //    with fragmented 24-byte preface (18 + 6 bytes) to verify H2 preface bypass.
    let mut h2_stream = TcpStream::connect(addr).await.expect("h2 connect");
    h2_stream
        .write_all(b"PRI * HTTP/2.0\r\n\r\n")
        .await
        .expect("preface part 1");
    tokio::time::sleep(Duration::from_millis(15)).await;
    h2_stream
        .write_all(b"SM\r\n\r\n")
        .await
        .expect("preface part 2");
    // Client SETTINGS (empty) + connection WINDOW_UPDATE (+1 MiB)
    h2_stream
        .write_all(&encode_h2_frame(0x04, 0x00, 0, &[]))
        .await
        .expect("client settings");
    h2_stream
        .write_all(&encode_h2_frame(
            0x08,
            0x00,
            0,
            &(1_048_576u32.to_be_bytes()),
        ))
        .await
        .expect("conn window update");

    let mut hdr_block = Vec::new();
    hdr_block.push(0x83); // :method = POST (static index 3)
    hdr_block.push(0x86); // :scheme = http (static index 6)
    hpack_literal_indexed_name(&mut hdr_block, 4, "/v2/extract");
    hpack_literal_indexed_name(&mut hdr_block, 1, &addr.to_string());
    hpack_literal_new_name(&mut hdr_block, "authorization", &format!("Bearer {token}"));
    hpack_literal_new_name(&mut hdr_block, "content-type", "application/json");
    h2_stream
        .write_all(&encode_h2_frame(0x01, 0x04, 1, &hdr_block))
        .await
        .expect("h2 headers");
    h2_stream
        .write_all(&encode_h2_frame(
            0x08,
            0x00,
            1,
            &(1_048_576u32.to_be_bytes()),
        ))
        .await
        .expect("stream 1 window update");

    let large_filler = "AthenaH2 ".repeat(9_500); // ~85.5 KiB > 64 KiB
    let body_bytes = serde_json::to_vec(&json!({
        "html": format!("<html><head><title>H2 Big</title></head><body><main><h1>H2 Streaming Works</h1><p>{large_filler}</p></main></body></html>"),
        "baseUrl": "https://h2.example.org/big",
        "formats": ["markdown"]
    }))
    .expect("json");
    assert!(body_bytes.len() > 80 * 1024);

    let mut send_offset = 0usize;
    let mut conn_window: usize = 65_535;
    let mut stream_window: usize = 65_535;
    let mut resp_data = Vec::new();
    let mut got_headers = false;
    let mut stream_ended = false;
    let deadline = tokio::time::Instant::now() + Duration::from_secs(5);

    // Pump initial DATA frames up to the RFC 9113 65,535-byte default flow-control window.
    while send_offset < body_bytes.len() && conn_window > 0 && stream_window > 0 {
        let max_chunk = (body_bytes.len() - send_offset)
            .min(16_384)
            .min(conn_window)
            .min(stream_window);
        let next_off = send_offset + max_chunk;
        let flags = if next_off == body_bytes.len() {
            0x01
        } else {
            0x00
        };
        h2_stream
            .write_all(&encode_h2_frame(
                0x00,
                flags,
                1,
                &body_bytes[send_offset..next_off],
            ))
            .await
            .expect("write initial h2 data");
        send_offset = next_off;
        conn_window -= max_chunk;
        stream_window -= max_chunk;
    }

    while !stream_ended {
        let rem = deadline.saturating_duration_since(tokio::time::Instant::now());
        assert!(
            !rem.is_zero(),
            "timed out waiting for HTTP/2 response (sent {send_offset}/{})",
            body_bytes.len()
        );
        let mut fhdr = [0u8; 9];
        tokio::time::timeout(rem, h2_stream.read_exact(&mut fhdr))
            .await
            .expect("read frame hdr timeout")
            .expect("read frame hdr");
        let flen = ((fhdr[0] as usize) << 16) | ((fhdr[1] as usize) << 8) | (fhdr[2] as usize);
        let ftype = fhdr[3];
        let fflags = fhdr[4];
        let fstream = u32::from_be_bytes([fhdr[5] & 0x7f, fhdr[6], fhdr[7], fhdr[8]]);
        let mut fpayload = vec![0u8; flen];
        if flen > 0 {
            tokio::time::timeout(rem, h2_stream.read_exact(&mut fpayload))
                .await
                .expect("read frame body timeout")
                .expect("read frame body");
        }
        if ftype == 0x04 && (fflags & 0x01) == 0 {
            // Apply server SETTINGS_INITIAL_WINDOW_SIZE (id 0x0004) if present, then ACK!
            for entry in fpayload.as_chunks::<6>().0 {
                let id = u16::from_be_bytes([entry[0], entry[1]]);
                let val = u32::from_be_bytes([entry[2], entry[3], entry[4], entry[5]]) as usize;
                if id == 0x0004 && val > 65_535 {
                    stream_window = stream_window.saturating_add(val - 65_535);
                }
            }
            h2_stream
                .write_all(&encode_h2_frame(0x04, 0x01, 0, &[]))
                .await
                .expect("write settings ack");
        } else if ftype == 0x08 && fpayload.len() == 4 {
            let inc = (u32::from_be_bytes([fpayload[0], fpayload[1], fpayload[2], fpayload[3]])
                & 0x7fff_ffff) as usize;
            if fstream == 0 {
                conn_window = conn_window.saturating_add(inc);
            } else if fstream == 1 {
                stream_window = stream_window.saturating_add(inc);
            }
        } else if ftype == 0x01 && fstream == 1 {
            got_headers = true;
            if (fflags & 0x01) != 0 {
                stream_ended = true;
            }
        } else if ftype == 0x00 && fstream == 1 {
            resp_data.extend_from_slice(&fpayload);
            if (fflags & 0x01) != 0 {
                stream_ended = true;
            }
        } else if ftype == 0x03 && fstream == 1 {
            panic!("HTTP/2 server sent RST_STREAM on stream 1: {:?}", fpayload);
        } else if ftype == 0x07 {
            panic!("HTTP/2 server sent GOAWAY: {:?}", fpayload);
        }

        // Flush remaining DATA frames as flow-control window opens up
        while send_offset < body_bytes.len() && conn_window > 0 && stream_window > 0 {
            let max_chunk = (body_bytes.len() - send_offset)
                .min(16_384)
                .min(conn_window)
                .min(stream_window);
            let next_off = send_offset + max_chunk;
            let flags = if next_off == body_bytes.len() {
                0x01
            } else {
                0x00
            };
            h2_stream
                .write_all(&encode_h2_frame(
                    0x00,
                    flags,
                    1,
                    &body_bytes[send_offset..next_off],
                ))
                .await
                .expect("write remaining h2 data");
            send_offset = next_off;
            conn_window -= max_chunk;
            stream_window -= max_chunk;
        }
    }
    drop(h2_stream);
    assert!(got_headers, "expected HTTP/2 HEADERS frame on stream 1");
    let h2_json: Value = serde_json::from_slice(&resp_data).expect("valid H2 JSON response");
    assert_eq!(h2_json["success"], json!(true));
    assert!(
        h2_json["data"]["markdown"]
            .as_str()
            .unwrap_or("")
            .contains("H2 Streaming Works"),
        "unexpected H2 response: {h2_json}"
    );

    // 2. Oversized POST /v2/extract (> 256 KiB) => 413 Payload Too Large
    let huge = "X".repeat(300 * 1024);
    let (st_413, _) = post_json(
        addr,
        "/v2/extract",
        &format!("Authorization: Bearer {token}"),
        &[],
        &json!({ "html": huge }),
    )
    .await;
    assert_eq!(st_413, 413);

    // 3. Slow-POST body timeout on /v2/extract => 408 Request Timeout
    let mut slow = TcpStream::connect(addr).await.expect("connect");
    let slow_req = format!(
        "POST /v2/extract HTTP/1.1\r\nHost: {addr}\r\nAuthorization: Bearer {token}\r\nContent-Type: application/json\r\nContent-Length: 512\r\nConnection: close\r\n\r\n{{\"html\":"
    );
    slow.write_all(slow_req.as_bytes()).await.expect("write");
    let mut raw_408 = Vec::new();
    let _ = tokio::time::timeout(Duration::from_secs(2), slow.read_to_end(&mut raw_408))
        .await
        .expect("408 timeout");
    let s408 = String::from_utf8_lossy(&raw_408);
    assert!(
        s408.starts_with("HTTP/1.1 408"),
        "expected HTTP 408 on slow /v2 body, got: {s408}"
    );

    handle.shutdown().await;
}

#[tokio::test]
async fn phase1_qa_loop_blocks_http_rce_writes_ssrf_and_isolates_tenant_ledger() {
    let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
    let addr = listener.local_addr().expect("addr");
    let mut cfg = GatewayHttpConfig::new(
        addr.to_string(),
        HostAllowlistPolicy::new(vec![addr.to_string()]).expect("host"),
        AuthConfig::new(TEST_SECRET.to_vec(), 300).expect("auth"),
        TimeoutPolicy::default(),
    )
    .expect("cfg");
    cfg.max_connections = 16;

    let budget = athena_core::ParseBudget {
        max_html_bytes: 8 * 1024,
        ..athena_core::ParseBudget::default()
    };
    let engine =
        Arc::new(GatewayEngine::new(Arc::new(FixturePageFetcher::new())).with_budget(budget));
    let handle = GatewayHttpHandle::start_with_listener(listener, cfg, engine).expect("start");
    let tok_a = issue_hmac_bearer_token(TEST_SECRET, "tenant-a", current_unix_secs());
    let tok_b = issue_hmac_bearer_token(TEST_SECRET, "tenant-b", current_unix_secs());
    let auth_a = format!("Authorization: Bearer {tok_a}");
    let auth_b = format!("Authorization: Bearer {tok_b}");

    // 1. HTTP-supplied driverScript, outDir, ledgerPath MUST be rejected with 403 Forbidden!
    let (st_drv, _) = post_json(
        addr,
        "/v2/qa/run",
        &auth_a,
        &[],
        &json!({ "mode": "static", "html": "<h1>ok</h1>", "driverScript": "/tmp/evil.mjs" }),
    )
    .await;
    assert_eq!(st_drv, 403);

    let (st_out, _) = post_json(
        addr,
        "/v2/qa/run",
        &auth_a,
        &[],
        &json!({ "mode": "static", "html": "<h1>ok</h1>", "outDir": "/tmp/evil-out" }),
    )
    .await;
    assert_eq!(st_out, 403);

    let (st_led, _) = post_json(
        addr,
        "/v2/qa/run",
        &auth_a,
        &[],
        &json!({ "mode": "static", "html": "<h1>ok</h1>", "ledgerPath": "/tmp/evil.json" }),
    )
    .await;
    assert_eq!(st_led, 403);

    // 2. Browser mode SSRF URL MUST be rejected with 403 Forbidden!
    let (st_ssrf, _) = post_json(
        addr,
        "/v2/qa/run",
        &auth_a,
        &[],
        &json!({ "mode": "browser", "url": "http://169.254.169.254/latest/meta-data/" }),
    )
    .await;
    assert_eq!(st_ssrf, 403);

    // 3. Oversized HTML > max_html_bytes => 413 Payload Too Large!
    let (st_big, _) = post_json(
        addr,
        "/v2/qa/run",
        &auth_a,
        &[],
        &json!({ "mode": "static", "html": "A".repeat(16 * 1024) }),
    )
    .await;
    assert_eq!(st_big, 413);

    // 4. Legitimate HTML run by tenant-a is visible ONLY to tenant-a, NEVER to tenant-b!
    let (st_ok, _) = post_json(
        addr,
        "/v2/qa/run",
        &auth_a,
        &[],
        &json!({ "mode": "static", "html": "<html><body><main><h1>Safe QA</h1><p>Content</p></main></body></html>" }),
    )
    .await;
    assert_eq!(st_ok, 200);

    let (st_la, led_a) = get_json(addr, "/v2/qa/ledger", &auth_a, &[]).await;
    assert_eq!(st_la, 200);
    assert_eq!(led_a["entries"].as_array().map(Vec::len), Some(1));
    assert_eq!(led_a["entries"][0]["tenantId"], json!("tenant-a"));

    let (st_lb, led_b) = get_json(addr, "/v2/qa/ledger", &auth_b, &[]).await;
    assert_eq!(st_lb, 200);
    assert_eq!(led_b["entries"].as_array().map(Vec::len), Some(0));

    handle.shutdown().await;
}

#[tokio::test]
async fn phase1_skills_verify_blocks_http_root_override_and_uses_server_skills_root() {
    let dir = tempfile::tempdir().expect("tempdir");
    let skills_base = dir.path().join("skills");
    let skill_dir = skills_base.join("athena-demo-skill");
    std::fs::create_dir_all(&skill_dir).expect("mkdir");
    let skill_bytes = b"---\nname: athena-demo-skill\ndescription: Demo skill\n---\n# Demo\n";
    std::fs::write(skill_dir.join("SKILL.md"), skill_bytes).expect("write skill");
    let skill_digest = athena_legal::crypto::hex_encode(&athena_legal::crypto::sha256(skill_bytes));
    let well_known = dir.path().join(".well-known").join("agent-skills");
    std::fs::create_dir_all(&well_known).expect("mkdir well-known");
    let index_json = serde_json::to_vec_pretty(&json!({
        "version": "1.0.0",
        "skills": [{
            "name": "athena-demo-skill",
            "version": "1.0.0",
            "description": "Demo skill",
            "triggers": ["demo"],
            "path": "skills/athena-demo-skill/SKILL.md",
            "sha256": skill_digest
        }]
    }))
    .expect("index json");
    std::fs::write(well_known.join("index.json"), &index_json).expect("write index");
    let index_digest = athena_legal::crypto::hex_encode(&athena_legal::crypto::sha256(&index_json));
    std::fs::write(
        skills_base.join("digests.sha256"),
        format!(
            "{skill_digest}  skills/athena-demo-skill/SKILL.md\n\
             {index_digest}  .well-known/agent-skills/index.json\n"
        ),
    )
    .expect("write digests");

    let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
    let addr = listener.local_addr().expect("addr");
    let mut cfg = GatewayHttpConfig::new(
        addr.to_string(),
        HostAllowlistPolicy::new(vec![addr.to_string()]).expect("host"),
        AuthConfig::new(TEST_SECRET.to_vec(), 300).expect("auth"),
        TimeoutPolicy::default(),
    )
    .expect("cfg");
    cfg.skills_root = Some(dir.path().to_path_buf());

    let engine = Arc::new(GatewayEngine::new(Arc::new(FixturePageFetcher::new())));
    let handle = GatewayHttpHandle::start_with_listener(listener, cfg, engine).expect("start");
    let tok = issue_hmac_bearer_token(TEST_SECRET, "tenant-skills", current_unix_secs());
    let auth = format!("Authorization: Bearer {tok}");

    let (st_trav, _) = post_json(
        addr,
        "/v2/skills/verify",
        &auth,
        &[],
        &json!({ "root": "/etc" }),
    )
    .await;
    assert_eq!(st_trav, 403);

    let (st_ok, body_ok) = post_json(addr, "/v2/skills/verify", &auth, &[], &json!({})).await;
    assert_eq!(st_ok, 200);
    assert_eq!(body_ok["verified"], json!(true));

    let (st_ls, body_ls) = get_json(addr, "/v2/skills", &auth, &[]).await;
    assert_eq!(st_ls, 200);
    let skills = body_ls["index"]["skills"].as_array().expect("skills array");
    assert_eq!(skills.len(), 1);
    assert_eq!(skills[0]["name"], json!("athena-demo-skill"));

    handle.shutdown().await;
}

#[tokio::test]
async fn phase1_design_extract_real_css_tokens_var_resolution_png_bomb_and_html_budget() {
    // 1. Nested var() balanced parens + 8 KiB expansion cap in athena-design-audit::css
    let sheet = StyleSheet::parse_blocks([
        ":root { --fallback: #12ab34; --nested: var(--missing, var(--fallback, #000000)); \
         --e0: xxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxx; \
         --e1: var(--e0) var(--e0) var(--e0) var(--e0); \
         --e2: var(--e1) var(--e1) var(--e1) var(--e1); \
         --e3: var(--e2) var(--e2) var(--e2) var(--e2); \
         --e4: var(--e3) var(--e3) var(--e3) var(--e3); \
         --e5: var(--e4) var(--e4) var(--e4) var(--e4); }",
    ]);
    assert_eq!(sheet.resolve_var("var(--nested)"), "#12ab34");
    let expanded = sheet.resolve_var("var(--e5)");
    assert!(
        expanded.len() <= 8192,
        "CSS var expansion exceeded 8 KiB cap: {}",
        expanded.len()
    );

    // 2. PNG bomb (IHDR claiming 10000 x 10000) rejected pre-decode!
    let mut bomb_png = Vec::new();
    bomb_png.extend_from_slice(b"\x89PNG\r\n\x1a\n");
    bomb_png.extend_from_slice(&13u32.to_be_bytes());
    let mut ihdr = Vec::new();
    ihdr.extend_from_slice(b"IHDR");
    ihdr.extend_from_slice(&10_000u32.to_be_bytes());
    ihdr.extend_from_slice(&10_000u32.to_be_bytes());
    ihdr.extend_from_slice(&[8, 6, 0, 0, 0]);
    bomb_png.extend_from_slice(&ihdr);
    bomb_png.extend_from_slice(&[0u8; 4]); // CRC (dimensions checked before pixel allocation)
    assert!(
        decode_png_to_rgba(&bomb_png).is_err(),
        "10000x10000 PNG bomb must be rejected"
    );

    // 3. Live /v2/design/extract extracts real CSS tokens (NOT hardcoded #FA5D19) & enforces HTML budget
    let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
    let addr = listener.local_addr().expect("addr");
    let cfg = GatewayHttpConfig::new(
        addr.to_string(),
        HostAllowlistPolicy::new(vec![addr.to_string()]).expect("host"),
        AuthConfig::new(TEST_SECRET.to_vec(), 300).expect("auth"),
        TimeoutPolicy::default(),
    )
    .expect("cfg");
    let budget = athena_core::ParseBudget {
        max_html_bytes: 4 * 1024,
        ..athena_core::ParseBudget::default()
    };
    let engine =
        Arc::new(GatewayEngine::new(Arc::new(FixturePageFetcher::new())).with_budget(budget));
    let handle = GatewayHttpHandle::start_with_listener(listener, cfg, engine).expect("start");
    let tok = issue_hmac_bearer_token(TEST_SECRET, "tenant-design", current_unix_secs());
    let auth = format!("Authorization: Bearer {tok}");

    let html = r#"<html><head><style>
        :root { --brand: #123456; --fg: var(--missing, var(--brand, #abcdef)); --font-ui: "Space Grotesk", sans-serif; }
        body { background: #f8f9fa; color: var(--fg); font-family: var(--font-ui); }
    </style></head><body><h1>Real CSS</h1></body></html>"#;

    let (st_ex, ex_json) = post_json(
        addr,
        "/v2/design/extract",
        &auth,
        &[],
        &json!({ "html": html }),
    )
    .await;
    assert_eq!(st_ex, 200);
    let ex_str = serde_json::to_string(&ex_json).expect("str");
    assert!(
        ex_str.to_ascii_lowercase().contains("#123456"),
        "expected real CSS color #123456 in extract response: {ex_str}"
    );
    assert!(
        !ex_str.to_ascii_uppercase().contains("#FA5D19"),
        "hardcoded static #FA5D19 must not appear in real CSS extract: {ex_str}"
    );

    // Oversized HTML on /v2/design/audit and /v2/design/extract => 413
    let big_html = "A".repeat(8 * 1024);
    let (st_audit_413, _) = post_json(
        addr,
        "/v2/design/audit",
        &auth,
        &[],
        &json!({ "html": big_html }),
    )
    .await;
    assert_eq!(st_audit_413, 413);

    let (st_ex_413, _) = post_json(
        addr,
        "/v2/design/extract",
        &auth,
        &[],
        &json!({ "html": big_html }),
    )
    .await;
    assert_eq!(st_ex_413, 413);

    // Huge raw RGBA dimensions on /v2/design/diff rejected before base64 decode
    let (st_diff_400, _) = post_json(
        addr,
        "/v2/design/diff",
        &auth,
        &[],
        &json!({
            "baselineRgbaBase64": "AAAA",
            "candidateRgbaBase64": "AAAA",
            "width": 9000,
            "height": 9000
        }),
    )
    .await;
    assert_eq!(st_diff_400, 400);

    handle.shutdown().await;
}

type RecordedCall = (String, Vec<(String, String)>);

struct RecordingRedirectTransport {
    requests: Mutex<Vec<RecordedCall>>,
}

impl RecordingRedirectTransport {
    fn new() -> Self {
        Self {
            requests: Mutex::new(Vec::new()),
        }
    }

    fn recorded(&self) -> Vec<RecordedCall> {
        self.requests.lock().expect("lock").clone()
    }
}

impl EgressTransport for RecordingRedirectTransport {
    fn name(&self) -> &'static str {
        "recording-redirect-transport"
    }

    fn fetch<'a>(
        &'a self,
        req: EgressRequest,
    ) -> BoxFuture<'a, athena_core::CoreResult<EgressResponse>> {
        let url_str = req.url.as_str().to_owned();
        let req_url = req.url.clone();
        let hdrs = req.headers.clone();
        self.requests
            .lock()
            .expect("lock")
            .push((url_str.clone(), hdrs));
        Box::pin(async move {
            let mk = |status: u16, ct: &str, headers: Vec<(&str, &str)>, body: &[u8]| {
                Ok(EgressResponse {
                    final_url: req_url.clone(),
                    status,
                    headers: headers
                        .into_iter()
                        .map(|(k, v)| (k.to_owned(), v.to_owned()))
                        .collect(),
                    body: Bytes::copy_from_slice(body),
                    content_type: if ct.is_empty() {
                        None
                    } else {
                        Some(ct.to_owned())
                    },
                    etag: None,
                    protocol: "http/1.1".to_owned(),
                    tls_backend: None,
                    revalidated_304: false,
                    provenance: OuterLayerProvenance::default(),
                })
            };
            match url_str.as_str() {
                "https://src.example.test/robots.txt"
                | "https://dest.example.test/robots.txt" => {
                    mk(200, "text/plain", vec![], b"User-agent: *\nAllow: /\n")
                }
                "https://blocked.example.test/robots.txt" => mk(
                    200,
                    "text/plain",
                    vec![],
                    b"User-agent: *\nDisallow: /private\n",
                ),
                "https://src.example.test/start" => {
                    mk(302, "", vec![("location", "/mid")], b"")
                }
                "https://src.example.test/mid" => mk(
                    301,
                    "",
                    vec![("location", "https://dest.example.test/docs/page.html")],
                    b"",
                ),
                "https://dest.example.test/docs/page.html" => mk(
                    200,
                    "text/html; charset=utf-8",
                    vec![("cache-control", "public, max-age=300")],
                    b"<html><head><title>Final Page</title></head><body><main><h1>Redirected</h1><a href=\"sibling.html\">Sibling</a></main></body></html>",
                ),
                "https://src.example.test/to-ssrf" => mk(
                    302,
                    "",
                    vec![("location", "http://169.254.169.254/latest/meta-data/")],
                    b"",
                ),
                "https://src.example.test/to-denied" => mk(
                    302,
                    "",
                    vec![("location", "https://blocked.example.test/private")],
                    b"",
                ),
                "https://src.example.test/to-gated" => mk(
                    302,
                    "",
                    vec![("location", "https://gated.example.test/article")],
                    b"",
                ),
                "https://src.example.test/loop" => {
                    mk(302, "", vec![("location", "/loop")], b"")
                }
                other => mk(404, "text/plain", vec![], format!("not found: {other}").as_bytes()),
            }
        })
    }
}

#[tokio::test]
async fn phase1_acquirer_3xx_redirect_ssrf_robots_gated_cred_strip_and_final_url_propagation() {
    // 1. Default UrlValidationPolicy disables IP literals; SsrfPolicy label boundary rejects evil-example.test
    assert!(
        !UrlValidationPolicy::default()
            .to_ssrf_policy()
            .allow_ip_literals
    );
    let mut suffix_policy = SsrfPolicy::strict();
    suffix_policy.allowed_host_suffixes = vec![".example.test".to_owned()];
    assert!(validate_and_canonicalize_url("https://sub.example.test/ok", &suffix_policy).is_ok());
    assert!(
        validate_and_canonicalize_url("https://evil-example.test/bad", &suffix_policy).is_err(),
        "allowed_host_suffixes must enforce DNS label boundary"
    );

    // 2. Non-HTML binary payloads skip HTML <meta> DOM parsing
    assert!(!is_likely_html_content(
        None,
        b"%PDF-1.7\n<meta name='robots' content='noai'>"
    ));
    assert!(!is_likely_html_content(
        Some("application/json"),
        b"{\"html\":\"<meta>\"}"
    ));
    assert!(is_likely_html_content(
        Some("text/html; charset=utf-8"),
        b"<html><body>ok</body></html>"
    ));

    // 3. ZeroBypassAcquirer 3xx redirect chain checks
    let transport = Arc::new(RecordingRedirectTransport::new());
    let acquirer = Arc::new(
        ZeroBypassAcquirer::from_ed25519_seed(
            Arc::clone(&transport) as Arc<dyn EgressTransport>,
            LegalPolicyConfig::default(),
            [7u8; 32],
            None,
        )
        .with_url_policy(UrlValidationPolicy {
            require_https: true,
            allowed_test_suffixes: vec![".example.test".to_owned()],
            allow_loopback_ips: false,
        }),
    );
    let vk = acquirer.verifying_key();
    acquirer.add_gated_host("gated.example.test");

    // 3a. Valid 2-hop cross-origin redirect strips Authorization/Cookie/Web-Bot-Auth & preserves final_url
    let mut opts = FetchOptions::new(Purpose::AiInput, "redir-1");
    opts.sign_web_bot_auth = true;
    opts.extra_headers = vec![
        ("authorization".to_owned(), "Bearer top-secret".to_owned()),
        ("cookie".to_owned(), "session=xyz".to_owned()),
    ];
    let res = acquirer.fetch("https://src.example.test/start", opts).await;
    assert_eq!(res.status, AcquisitionStatus::Ok);
    assert_eq!(
        res.final_url.as_str(),
        "https://dest.example.test/docs/page.html"
    );
    let receipt = res.receipt.as_ref().expect("signed compliance receipt");
    assert_eq!(receipt.url, res.final_url);
    assert!(verify_compliance_receipt(&vk, receipt));

    // Verify cross-origin hop stripped sensitive credentials & checked dest robots.txt
    let calls = transport.recorded();
    assert!(
        calls
            .iter()
            .any(|(u, _)| u == "https://dest.example.test/robots.txt")
    );
    let dest_call = calls
        .iter()
        .find(|(u, _)| u == "https://dest.example.test/docs/page.html")
        .expect("dest call");
    for forbidden in [
        "authorization",
        "cookie",
        "signature",
        "signature-input",
        "signature-agent",
    ] {
        assert!(
            !dest_call
                .1
                .iter()
                .any(|(k, _)| k.eq_ignore_ascii_case(forbidden)),
            "cross-origin redirect leaked header `{forbidden}`: {:?}",
            dest_call.1
        );
    }

    // 3b. Unauthenticated fetch caches and preserves final_url on cache hit!
    let res_first = acquirer
        .fetch(
            "https://src.example.test/start",
            FetchOptions::new(Purpose::AiInput, "redir-cache-1"),
        )
        .await;
    assert_eq!(res_first.status, AcquisitionStatus::Ok);
    assert!(!res_first.from_cache);
    assert_eq!(
        res_first.final_url.as_str(),
        "https://dest.example.test/docs/page.html"
    );
    let res_cached = acquirer
        .fetch(
            "https://src.example.test/start",
            FetchOptions::new(Purpose::AiInput, "redir-cache-2"),
        )
        .await;
    assert_eq!(res_cached.status, AcquisitionStatus::Ok);
    assert!(res_cached.from_cache);
    assert_eq!(
        res_cached.final_url.as_str(),
        "https://dest.example.test/docs/page.html"
    );

    // 3c. SSRF redirect blocked with zero packets to 169.254.169.254
    let res_ssrf = acquirer
        .fetch(
            "https://src.example.test/to-ssrf",
            FetchOptions::new(Purpose::AiInput, "redir-ssrf"),
        )
        .await;
    assert_eq!(res_ssrf.status, AcquisitionStatus::SsrfBlocked);
    assert!(
        !transport
            .recorded()
            .iter()
            .any(|(u, _)| u.contains("169.254.169.254"))
    );

    // 3d. Robots-disallowed redirect blocked with zero packets to /private
    let res_rob = acquirer
        .fetch(
            "https://src.example.test/to-denied",
            FetchOptions::new(Purpose::AiInput, "redir-rob"),
        )
        .await;
    assert_eq!(res_rob.status, AcquisitionStatus::RobotsDisallowed);
    assert!(
        !transport
            .recorded()
            .iter()
            .any(|(u, _)| u == "https://blocked.example.test/private")
    );

    // 3e. Gated-host redirect blocked with zero packets to gated.example.test
    let res_gated = acquirer
        .fetch(
            "https://src.example.test/to-gated",
            FetchOptions::new(Purpose::AiInput, "redir-gated"),
        )
        .await;
    assert_eq!(res_gated.status, AcquisitionStatus::AbstainedGatedExclusive);
    assert!(
        !transport
            .recorded()
            .iter()
            .any(|(u, _)| u.contains("gated.example.test"))
    );

    // 3f. >5-hop redirect loop bounded fail-closed
    let res_loop = acquirer
        .fetch(
            "https://src.example.test/loop",
            FetchOptions::new(Purpose::AiInput, "redir-loop"),
        )
        .await;
    assert_eq!(res_loop.status, AcquisitionStatus::HttpError);

    // 4. GatewayEngine::scrape_url resolves relative DOM links against final_url!
    struct StaticDnsAcquirerFetcher {
        inner: AcquirerPageFetcher,
    }
    impl PageFetcher for StaticDnsAcquirerFetcher {
        fn resolve_dns<'a>(
            &'a self,
            _host: &'a str,
            port: u16,
        ) -> BoxFuture<'a, GatewayResult<Vec<SocketAddr>>> {
            Box::pin(async move {
                Ok(vec![SocketAddr::new(
                    IpAddr::V4(Ipv4Addr::new(93, 184, 216, 34)),
                    port,
                )])
            })
        }
        fn fetch_page<'a>(
            &'a self,
            url: &'a str,
            tenant: &'a str,
            bypass_cache: bool,
        ) -> BoxFuture<'a, GatewayResult<FetchedPage>> {
            self.inner.fetch_page(url, tenant, bypass_cache)
        }
    }
    let engine = GatewayEngine::new(Arc::new(StaticDnsAcquirerFetcher {
        inner: AcquirerPageFetcher::new(Arc::clone(&acquirer), suffix_policy.clone()),
    }))
    .with_ssrf_policy(suffix_policy);

    let (page, payload) = engine
        .scrape_url(
            "https://src.example.test/start",
            "tenant-redir",
            &["markdown".to_owned(), "links".to_owned()],
            None,
            true,
            false,
        )
        .await
        .expect("scrape_url across redirect");
    assert_eq!(page.final_url, "https://dest.example.test/docs/page.html");
    assert_eq!(
        payload.document.provenance.source_url,
        "https://src.example.test/start"
    );
    assert_eq!(
        payload.document.provenance.final_url.as_deref(),
        Some("https://dest.example.test/docs/page.html")
    );
    assert!(
        payload
            .links
            .iter()
            .any(|l| l == "https://dest.example.test/docs/sibling.html"),
        "relative link must resolve against final_url, got: {:?}",
        payload.links
    );
}

#[tokio::test]
async fn phase1_unified_auth_static_bearer_mcp_method2_4tools_and_2025_session_enforcement() {
    // 1. Short static bearer token (< 16 bytes) MUST fail closed at startup!
    let bad_listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
    let bad_addr = bad_listener.local_addr().expect("addr");
    let mut bad_cfg = GatewayHttpConfig::new(
        bad_addr.to_string(),
        HostAllowlistPolicy::new(vec![bad_addr.to_string()]).expect("host"),
        AuthConfig::new(TEST_SECRET.to_vec(), 300).expect("auth"),
        TimeoutPolicy::default(),
    )
    .expect("cfg");
    bad_cfg.static_bearer_token = Some("too-short".to_owned());
    let eng = Arc::new(GatewayEngine::new(Arc::new(FixturePageFetcher::new())));
    assert!(
        GatewayHttpHandle::start_with_listener(bad_listener, bad_cfg, Arc::clone(&eng)).is_err(),
        "< 16-byte static bearer token must be rejected"
    );

    // 2. Valid >=16-byte static bearer token works uniformly on /v2/* AND /mcp with case-insensitive Bearer
    let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
    let addr = listener.local_addr().expect("addr");
    let static_tok = "athena-static-bearer-24b!";
    let mut cfg = GatewayHttpConfig::new(
        addr.to_string(),
        HostAllowlistPolicy::new(vec![addr.to_string()]).expect("host"),
        AuthConfig::new(TEST_SECRET.to_vec(), 300).expect("auth"),
        TimeoutPolicy {
            max_request_body_bytes: 2048,
            ..TimeoutPolicy::default()
        },
    )
    .expect("cfg");
    cfg.static_bearer_token = Some(static_tok.to_owned());
    let handle = GatewayHttpHandle::start_with_listener(listener, cfg, eng).expect("start");

    // Case-insensitive "BEARER " on /v2/health and /mcp
    let (st_v2, _) = get_json(
        addr,
        "/v2/health",
        &format!("Authorization: BEARER {static_tok}"),
        &[],
    )
    .await;
    assert_eq!(st_v2, 200);

    let (st_mcp_static, mcp_static_json) = post_json(
        addr,
        "/mcp",
        &format!("Authorization: bEaReR {static_tok}"),
        &[],
        &json!({ "jsonrpc": "2.0", "id": 1, "method": "tools/list", "params": {} }),
    )
    .await;
    assert_eq!(
        st_mcp_static, 200,
        "static bearer must work on /mcp: {mcp_static_json}"
    );
    assert_eq!(
        mcp_static_json["result"]["tools"].as_array().map(Vec::len),
        Some(4)
    );

    // Duplicate Authorization rejected (401)
    let (st_dup, _) = get_json(
        addr,
        "/v2/health",
        &format!("Authorization: Bearer {static_tok}"),
        &[("Authorization", &format!("Bearer {static_tok}"))],
    )
    .await;
    assert_eq!(st_dup, 401);

    // Conflicting X-Athena-Tenant with static bearer rejected (401)
    let sig_evil = sign_tenant_header(TEST_SECRET, "tenant-evil");
    let (st_conf, _) = get_json(
        addr,
        "/v2/health",
        &format!("Authorization: Bearer {static_tok}"),
        &[
            ("X-Athena-Tenant", "tenant-evil"),
            ("X-Athena-Signature", &sig_evil),
        ],
    )
    .await;
    assert_eq!(st_conf, 401);

    // Method-2 (X-Athena-Tenant + X-Athena-Signature) on POST /mcp tools/list returns ALL 4 tools!
    let sig_m2 = sign_tenant_header(TEST_SECRET, "tenant-m2");
    let (st_m2, m2_json) = post_json(
        addr,
        "/mcp",
        "X-Athena-Tenant: tenant-m2",
        &[("X-Athena-Signature", &sig_m2)],
        &json!({ "jsonrpc": "2.0", "id": 2, "method": "tools/list", "params": {} }),
    )
    .await;
    assert_eq!(st_m2, 200, "Method-2 MCP tools/list failed: {m2_json}");
    let tool_names: Vec<&str> = m2_json["result"]["tools"]
        .as_array()
        .expect("tools array")
        .iter()
        .filter_map(|t| t["name"].as_str())
        .collect();
    assert_eq!(
        tool_names,
        vec![
            "athena_extract",
            "athena_fetch",
            "athena_health",
            "athena_scrape"
        ]
    );

    // Unauthenticated POST /mcp with bogus Authorization + huge Content-Length gets 401 (NOT 413 pre-auth read!)
    let bogus_req = format!(
        "POST /mcp HTTP/1.1\r\nHost: {addr}\r\nAuthorization: Bearer invalid-token\r\nContent-Type: application/json\r\nContent-Length: 999999\r\nConnection: close\r\n\r\n"
    );
    let (st_unauth, _, _) = send_raw_http(addr, &bogus_req).await;
    assert_eq!(st_unauth, 401);

    // MCP 2025-11-25 WITHOUT Mcp-Session-Id rejected with 400 MISSING_SESSION_ID on tools/list AND tools/call
    let hmac_tok = issue_hmac_bearer_token(TEST_SECRET, "tenant-2025", current_unix_secs());
    let (st_2025_list, body_2025_list) = post_json(
        addr,
        "/mcp",
        &format!("Authorization: Bearer {hmac_tok}"),
        &[("Mcp-Protocol-Version", MCP_PROTOCOL_VERSION_COMPAT)],
        &json!({ "jsonrpc": "2.0", "id": 3, "method": "tools/list", "params": {} }),
    )
    .await;
    assert_eq!(st_2025_list, 400);
    assert_eq!(
        body_2025_list["error"]["message"],
        json!("MISSING_SESSION_ID")
    );

    let (st_2025_call, body_2025_call) = post_json(
        addr,
        "/mcp",
        &format!("Authorization: Bearer {hmac_tok}"),
        &[("Mcp-Protocol-Version", MCP_PROTOCOL_VERSION_COMPAT)],
        &json!({
            "jsonrpc": "2.0",
            "id": 4,
            "method": "tools/call",
            "params": { "name": "athena_health", "arguments": {} }
        }),
    )
    .await;
    assert_eq!(st_2025_call, 400);
    assert_eq!(
        body_2025_call["error"]["message"],
        json!("MISSING_SESSION_ID")
    );

    handle.shutdown().await;
}

#[tokio::test]
async fn phase1_singleflight_non_starvation_canonical_cache_and_markdown_output_cap() {
    let engine =
        Arc::new(GatewayEngine::new(Arc::new(FixturePageFetcher::new())).with_blocking_permits(2));

    // 1. 20 concurrent coalesced callers on doc A + 1 unrelated doc B under only 2 permits
    let doc_a = format!(
        "<html><head><title>Doc A</title></head><body><main><p>{}</p></main></body></html>",
        "Alpha paragraph content. ".repeat(200)
    );
    let doc_b = "<html><head><title>Doc B</title></head><body><main><h1>Unrelated B</h1><p>Fast result.</p></main></body></html>".to_owned();

    let mut tasks = Vec::new();
    for _ in 0..20 {
        let eng = Arc::clone(&engine);
        let html = doc_a.clone();
        tasks.push(tokio::spawn(async move {
            eng.extract_html_with_cache_control(
                html,
                "https://sf.example.org/a",
                &["markdown".to_owned()],
                None,
                true,
                true,
            )
            .await
        }));
    }
    let eng_b = Arc::clone(&engine);
    let b_res = tokio::time::timeout(
        Duration::from_secs(5),
        eng_b.extract_html(
            doc_b,
            "https://sf.example.org/b",
            &["markdown".to_owned()],
            None,
            true,
        ),
    )
    .await
    .expect("unrelated extraction must not starve behind SingleFlight followers")
    .expect("doc B ok");
    assert!(
        b_res
            .markdown
            .as_deref()
            .unwrap_or("")
            .contains("Unrelated B")
    );
    for t in tasks {
        let res = t.await.expect("join").expect("doc A ok");
        assert!(
            res.markdown
                .as_deref()
                .unwrap_or("")
                .contains("Alpha paragraph")
        );
    }

    // 2. Title-prepended AND query-focused Markdown strictly obey max_output_bytes (200)
    let capped_engine = Arc::new(
        GatewayEngine::new(Arc::new(FixturePageFetcher::new())).with_max_output_bytes(200),
    );
    let doc_cap = format!(
        "<html><head><title>{}</title></head><body><main><p>Alpha query focus content {}</p></main></body></html>",
        "VeryLongDocumentTitle".repeat(6),
        "word ".repeat(30)
    );
    let cap_res = capped_engine
        .extract_html(
            doc_cap.clone(),
            "https://sf.example.org/title-cap",
            &["markdown".to_owned()],
            None,
            true,
        )
        .await
        .expect("title cap extract");
    let cap_md = cap_res.markdown.as_deref().unwrap_or("");
    assert!(
        cap_md.len() <= 200,
        "title-prepended markdown exceeded 200 bytes: {}",
        cap_md.len()
    );

    let q_res = capped_engine
        .extract_html(
            doc_cap,
            "https://sf.example.org/query-cap",
            &["markdown".to_owned()],
            Some("Alpha query focus"),
            true,
        )
        .await
        .expect("query extract");
    let q_md = q_res.markdown.as_deref().unwrap_or("");
    assert!(
        q_md.len() <= 200,
        "query-focused markdown exceeded 200 bytes: {}",
        q_md.len()
    );

    // 3. Canonical BLAKE3 cache key matches across reordered formats & uppercase host canonicalization
    let html_c =
        "<html><body><main><h1>Canonical</h1><p>Hello cache world.</p></main></body></html>";
    let p1 = engine
        .extract_html(
            html_c.to_owned(),
            "https://EXAMPLE.ORG",
            &["toon".to_owned(), "markdown".to_owned()],
            None,
            true,
        )
        .await
        .expect("p1");
    let hit = engine
        .lookup_extract_cache(
            html_c,
            "https://example.org/",
            &["markdown".to_owned(), "toon".to_owned()],
            None,
            true,
        )
        .expect("canonical cache hit across format order + URL normalization");
    assert!(Arc::ptr_eq(&p1, &hit));
}

#[cfg(unix)]
#[tokio::test]
async fn phase1_uds_symlink_rejection_flock_safety_idle_read_timeout_and_coordinated_shutdown() {
    use std::os::unix::fs::{PermissionsExt, symlink};
    use tokio::net::UnixStream;

    let dir = tempfile::tempdir().expect("tempdir");
    std::fs::set_permissions(dir.path(), std::fs::Permissions::from_mode(0o700)).expect("chmod");
    let engine = Arc::new(GatewayEngine::new(Arc::new(FixturePageFetcher::new())));

    // 1. Symlink at lock_path rejected fail-closed
    let sock_lock_sym = dir.path().join("sym-lock.sock");
    let lock_sym = default_lock_path(&sock_lock_sym);
    let decoy = dir.path().join("decoy.txt");
    std::fs::write(&decoy, "decoy").expect("write decoy");
    symlink(&decoy, &lock_sym).expect("symlink lock");
    assert!(
        UdsServerHandle::start(UdsConfig::new(sock_lock_sym), Arc::clone(&engine))
            .await
            .is_err(),
        "symlink lockfile must be rejected"
    );

    // 2. Symlink at pid_file rejected fail-closed
    let sock_pid_sym = dir.path().join("sym-pid.sock");
    let mut cfg_pid = UdsConfig::new(sock_pid_sym.clone());
    let pid_sym = dir.path().join("evil.pid");
    symlink(&decoy, &pid_sym).expect("symlink pid");
    cfg_pid.pid_file = Some(pid_sym);
    assert!(
        UdsServerHandle::start(cfg_pid, Arc::clone(&engine))
            .await
            .is_err(),
        "symlink pidfile must be rejected"
    );

    // 3. Per-connection idle read timeout disconnects stalled client & frees semaphore permit,
    //    AND coordinated CancellationToken stops BOTH HTTP and UDS on UDS shutdown RPC
    //    WITHOUT unlinking the lockfile (eliminating flock/unlink race).
    let sock_ok = dir.path().join("coord.sock");
    let lock_ok = default_lock_path(&sock_ok);
    let mut uds_cfg = UdsConfig::new(sock_ok.clone());
    uds_cfg.conn_read_timeout = Duration::from_millis(150);

    let shared_cancel = CancellationToken::new();
    let mut uds =
        UdsServerHandle::start_with_shutdown(uds_cfg, Arc::clone(&engine), shared_cancel.clone())
            .await
            .expect("uds start");

    let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
    let addr = listener.local_addr().expect("addr");
    let http_cfg = GatewayHttpConfig::new(
        addr.to_string(),
        HostAllowlistPolicy::new(vec![addr.to_string()]).expect("host"),
        AuthConfig::new(TEST_SECRET.to_vec(), 300).expect("auth"),
        TimeoutPolicy::default(),
    )
    .expect("http cfg");
    let http = GatewayHttpHandle::start_with_listener_and_shutdown(
        listener,
        http_cfg,
        Arc::clone(&engine),
        shared_cancel.clone(),
    )
    .expect("http start");

    // Stalled client disconnects after ~150ms conn_read_timeout
    let mut stalled = UnixStream::connect(&sock_ok).await.expect("uds connect");
    let mut eof_buf = [0u8; 16];
    let n = tokio::time::timeout(Duration::from_secs(2), stalled.read(&mut eof_buf))
        .await
        .expect("idle UDS client must be disconnected")
        .expect("read");
    assert_eq!(n, 0);
    drop(stalled);
    tokio::time::sleep(Duration::from_millis(30)).await;
    assert_eq!(uds.active_connections(), 0);

    // Offloaded UDS extract (>32 KiB) + inline cached extract (<32 KiB)
    let mut client = UnixStream::connect(&sock_ok).await.expect("uds connect 2");
    let big_doc = format!(
        "<html><body><main><h1>Offloaded UDS</h1><p>{}</p></main></body></html>",
        "UdsBody ".repeat(5_000)
    );
    let req_big = format!(
        "{}\n",
        json!({ "id": 1, "method": "extract", "params": { "html": big_doc, "base_url": "https://uds.example.org/big" } })
    );
    client.write_all(req_big.as_bytes()).await.expect("write");
    let mut line = Vec::new();
    let mut b = [0u8; 1];
    tokio::time::timeout(Duration::from_secs(5), async {
        while client.read_exact(&mut b).await.is_ok() {
            line.push(b[0]);
            if b[0] == b'\n' {
                break;
            }
        }
    })
    .await
    .expect("timed out reading UDS extract response");
    let big_resp: Value = serde_json::from_slice(&line).expect("json");
    assert_eq!(big_resp["ok"], json!(true));
    assert!(
        big_resp["result"]["markdown"]
            .as_str()
            .unwrap_or("")
            .contains("Offloaded UDS")
    );

    // Send UDS shutdown RPC -> shared CancellationToken cancels BOTH UDS and HTTP!
    client
        .write_all(b"{\"id\":2,\"method\":\"shutdown\",\"params\":{}}\n")
        .await
        .expect("write shutdown");
    let mut sd_line = Vec::new();
    tokio::time::timeout(Duration::from_secs(5), async {
        while client.read_exact(&mut b).await.is_ok() {
            sd_line.push(b[0]);
            if b[0] == b'\n' {
                break;
            }
        }
    })
    .await
    .expect("timed out reading UDS shutdown response");
    let sd_resp: Value = serde_json::from_slice(&sd_line).expect("shutdown json");
    assert_eq!(sd_resp["ok"], json!(true));

    tokio::time::timeout(Duration::from_secs(2), shared_cancel.cancelled())
        .await
        .expect("shared CancellationToken must trigger on UDS shutdown RPC");
    tokio::time::timeout(Duration::from_secs(5), uds.wait())
        .await
        .expect("UDS server hung waiting for shutdown");
    http.shutdown().await;
    assert!(
        lock_ok.exists(),
        "lockfile must NOT be unlinked during unlock (flock/unlink race prevention)"
    );
}

#[tokio::test]
async fn phase1_a2ui_technical_docs_preserved_xss_blocked_and_ag_ui_incremental_streaming() {
    // 1. A2UI preserves escaped technical prose mentioning javascript:/onerror= while still blocking XSS props
    let surface = generate_a2ui_surface(
        "tech-docs-1",
        "XSS Prevention Guide",
        "https://docs.example.org/security",
        "Never use javascript:alert(1) URLs or inline onerror=handle() attributes in HTML templates.",
    )
    .expect("technical documentation mentioning javascript:/onerror= must NOT self-reject");
    assert!(surface.success);

    // Badge & Code are aligned in Rust A2UI allowlist
    let aligned_msgs = vec![
        json!({ "beginRendering": { "surfaceId": "aligned-1", "root": "col-1" } }),
        json!({
            "surfaceUpdate": {
                "surfaceId": "aligned-1",
                "components": [
                    { "id": "col-1", "component": { "Column": { "children": { "explicitList": ["b1", "c1"] } } } },
                    { "id": "b1", "component": { "Badge": { "label": { "literalString": "VERIFIED" } } } },
                    { "id": "c1", "component": { "Code": { "text": { "path": "/doc/snippet" } } } }
                ]
            }
        }),
        json!({
            "dataModelUpdate": {
                "surfaceId": "aligned-1",
                "contents": [
                    { "key": "doc", "valueMap": [{ "key": "snippet", "valueString": "avoid javascript:void(0) and onclick=fn()" }] }
                ]
            }
        }),
    ];
    assert_eq!(
        validate_a2ui_messages(&aligned_msgs).expect("Badge/Code + prose allowed"),
        3
    );

    // Component prop XSS MUST still be blocked
    let prop_xss = vec![json!({
        "surfaceUpdate": {
            "surfaceId": "xss-1",
            "components": [
                { "id": "t1", "component": { "Text": { "text": { "literalString": "javascript:alert(1)" } } } }
            ]
        }
    })];
    assert!(validate_a2ui_messages(&prop_xss).is_err());

    // Raw <script> even in dataModelUpdate prose MUST still be blocked
    let raw_script_dm = vec![json!({
        "dataModelUpdate": {
            "surfaceId": "xss-2",
            "contents": [{ "key": "summary", "valueString": "<script>alert(1)</script>" }]
        }
    })];
    assert!(validate_a2ui_messages(&raw_script_dm).is_err());

    // URL key in dataModelUpdate with javascript: MUST still be blocked
    let url_dm_xss = vec![json!({
        "dataModelUpdate": {
            "surfaceId": "xss-3",
            "contents": [{ "key": "sourceUrl", "valueString": "javascript:alert(1)" }]
        }
    })];
    assert!(validate_a2ui_messages(&url_dm_xss).is_err());

    // 2. AG-UI real incremental SSE streaming (RUN_STARTED + TOOL_CALL_START arrive BEFORE slow fetch finishes!)
    struct GatedSlowFetcher {
        started: Arc<Notify>,
        release: Arc<Notify>,
    }
    impl PageFetcher for GatedSlowFetcher {
        fn resolve_dns<'a>(
            &'a self,
            _host: &'a str,
            port: u16,
        ) -> BoxFuture<'a, GatewayResult<Vec<SocketAddr>>> {
            Box::pin(async move {
                Ok(vec![SocketAddr::new(
                    IpAddr::V4(Ipv4Addr::new(93, 184, 216, 34)),
                    port,
                )])
            })
        }
        fn fetch_page<'a>(
            &'a self,
            url: &'a str,
            _tenant: &'a str,
            _bypass_cache: bool,
        ) -> BoxFuture<'a, GatewayResult<FetchedPage>> {
            let url_s = url.to_owned();
            let started = Arc::clone(&self.started);
            let release = Arc::clone(&self.release);
            Box::pin(async move {
                started.notify_one();
                release.notified().await;
                Ok(FetchedPage {
                    final_url: url_s,
                    status_code: 200,
                    content_type: "text/html; charset=utf-8".to_owned(),
                    body: b"<html><head><title>Streamed</title></head><body><main><h1>Incremental OK</h1></main></body></html>".to_vec(),
                    headers: HashMap::new(),
                    rights_state: "R2AiInputRagOnly".to_owned(),
                    from_cache: false,
                    cost_micro_usd: 0,
                    receipt_signed: true,
                    selected_tier: None,
                    provider_id: None,
                    pre_projected: None,
                })
            })
        }
    }

    let started = Arc::new(Notify::new());
    let release = Arc::new(Notify::new());
    let fetcher = Arc::new(GatedSlowFetcher {
        started: Arc::clone(&started),
        release: Arc::clone(&release),
    });
    let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
    let addr = listener.local_addr().expect("addr");
    let timeouts = TimeoutPolicy {
        keep_alive_timeout: Duration::from_millis(120),
        backend_execution_timeout: Duration::from_secs(2),
        ..TimeoutPolicy::default()
    };
    let cfg = GatewayHttpConfig::new(
        addr.to_string(),
        HostAllowlistPolicy::new(vec![addr.to_string()]).expect("host"),
        AuthConfig::new(TEST_SECRET.to_vec(), 300).expect("auth"),
        timeouts,
    )
    .expect("cfg");
    let engine = Arc::new(GatewayEngine::new(fetcher));
    let handle = GatewayHttpHandle::start_with_listener(listener, cfg, engine).expect("start");
    let tok = issue_hmac_bearer_token(TEST_SECRET, "tenant-agui", current_unix_secs());

    let mut sse = TcpStream::connect(addr).await.expect("connect");
    let payload = serde_json::to_string(&json!({
        "threadId": "t-inc",
        "runId": "r-inc",
        "url": "https://slow.example.org/doc"
    }))
    .expect("json");
    let req = format!(
        "POST /v2/ag-ui/stream HTTP/1.1\r\nHost: {addr}\r\nAuthorization: Bearer {tok}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{payload}",
        payload.len()
    );
    sse.write_all(req.as_bytes()).await.expect("write");

    // Wait for fetch to begin AND read initial SSE chunks WHILE fetch is STILL BLOCKED!
    tokio::time::timeout(Duration::from_secs(2), started.notified())
        .await
        .expect("fetch started");
    let mut early_buf = Vec::new();
    let mut chunk = [0u8; 4096];
    let early_deadline = tokio::time::Instant::now() + Duration::from_secs(2);
    loop {
        let rem = early_deadline.saturating_duration_since(tokio::time::Instant::now());
        assert!(
            !rem.is_zero(),
            "early SSE events did not stream before fetch completed: {}",
            String::from_utf8_lossy(&early_buf)
        );
        let n = tokio::time::timeout(rem, sse.read(&mut chunk))
            .await
            .expect("read timeout")
            .expect("read ok");
        assert!(n > 0, "stream closed prematurely");
        early_buf.extend_from_slice(&chunk[..n]);
        let s = String::from_utf8_lossy(&early_buf);
        if s.contains("event: RUN_STARTED") && s.contains("event: TOOL_CALL_START") {
            break;
        }
    }
    let early_str = String::from_utf8_lossy(&early_buf);
    assert!(
        !early_str.contains("event: RUN_FINISHED"),
        "RUN_FINISHED cannot arrive before fetch is released!"
    );

    // Wait longer than keep_alive_timeout (120ms) before releasing fetch to also prove
    // BoundedTimeoutStream does NOT prematurely arm keep_alive mid-chunked-SSE-response!
    tokio::time::sleep(Duration::from_millis(180)).await;
    release.notify_one();

    let mut rest = Vec::new();
    tokio::time::timeout(Duration::from_secs(3), sse.read_to_end(&mut rest))
        .await
        .expect("read tail")
        .expect("tail ok");
    let full = format!("{early_str}{}", String::from_utf8_lossy(&rest));
    assert!(full.contains("event: TOOL_CALL_RESULT"));
    assert!(full.contains("Incremental OK"));
    assert!(full.contains("event: RUN_FINISHED"));

    handle.shutdown().await;
}

#[tokio::test]
async fn phase1_v2_crawl_map_and_sandbox_wasmtime_version() {
    // 1. athena_sandbox::WASMTIME_VERSION dynamically matches crates/Cargo.lock
    assert!(!athena_sandbox::WASMTIME_VERSION.is_empty());
    assert_ne!(athena_sandbox::WASMTIME_VERSION, "unknown");
    let lock_txt = std::fs::read_to_string(
        std::path::PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../Cargo.lock"),
    )
    .expect("read Cargo.lock");
    assert!(
        lock_txt.contains(&format!(
            "name = \"wasmtime\"\nversion = \"{}\"",
            athena_sandbox::WASMTIME_VERSION
        )),
        "WASMTIME_VERSION `{}` does not match Cargo.lock",
        athena_sandbox::WASMTIME_VERSION
    );

    // 2. /v2/crawl: depth==0 failure fetches ONCE (not twice); #fragment dedup; rejects non-matching port
    struct CountingFetcher {
        inner: FixturePageFetcher,
        fail_root_hits: AtomicUsize,
    }
    impl PageFetcher for CountingFetcher {
        fn resolve_dns<'a>(
            &'a self,
            host: &'a str,
            port: u16,
        ) -> BoxFuture<'a, GatewayResult<Vec<SocketAddr>>> {
            self.inner.resolve_dns(host, port)
        }
        fn fetch_page<'a>(
            &'a self,
            url: &'a str,
            tenant: &'a str,
            bypass_cache: bool,
        ) -> BoxFuture<'a, GatewayResult<FetchedPage>> {
            if url == "https://crawl.example.org/broken" {
                self.fail_root_hits.fetch_add(1, Ordering::AcqRel);
                return Box::pin(async { Err(GatewayError::NotFound("root missing".to_owned())) });
            }
            self.inner.fetch_page(url, tenant, bypass_cache)
        }
    }

    let inner = FixturePageFetcher::new();
    inner.insert_html(
        "https://crawl.example.org/start",
        r#"<html><body><main>
            <h1>Start</h1>
            <a href="/page#sec1">P1</a>
            <a href="/page#sec2">P2</a>
            <a href="https://crawl.example.org:8443/evil-port">Bad Port</a>
            <a href="https://other.example.org/out">Out</a>
        </main></body></html>"#,
    );
    inner.insert_html(
        "https://crawl.example.org/page",
        "<html><body><main><h1>Page</h1><p>Unique body.</p></main></body></html>",
    );
    inner.insert_html(
        "https://crawl.example.org:8443/evil-port",
        "<html><body><main><h1>Should Not Crawl</h1></main></body></html>",
    );
    // For /v2/map: invalid XML at /sitemap.xml should yield sitemapsFetched == 0
    inner.insert_html(
        "https://badmap.example.org/",
        r#"<html><body><a href="/a#one">A1</a><a href="/a#two">A2</a></body></html>"#,
    );
    inner.insert_html(
        "https://badmap.example.org/sitemap.xml",
        "<html><body>Not valid XML sitemap!</body></html>",
    );
    // Valid XML sitemap with #fragment duplicates
    inner.insert_html(
        "https://goodmap.example.org/",
        "<html><body>Home</body></html>",
    );
    inner.insert_page(
        "https://goodmap.example.org/sitemap.xml",
        "application/xml",
        r#"<?xml version="1.0"?><urlset><url><loc>https://goodmap.example.org/doc#h1</loc></url><url><loc>https://goodmap.example.org/doc#h2</loc></url></urlset>"#,
    );

    let fetcher = Arc::new(CountingFetcher {
        inner,
        fail_root_hits: AtomicUsize::new(0),
    });
    let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
    let addr = listener.local_addr().expect("addr");
    let cfg = GatewayHttpConfig::new(
        addr.to_string(),
        HostAllowlistPolicy::new(vec![addr.to_string()]).expect("host"),
        AuthConfig::new(TEST_SECRET.to_vec(), 300).expect("auth"),
        TimeoutPolicy::default(),
    )
    .expect("cfg");
    let engine = Arc::new(GatewayEngine::new(
        Arc::clone(&fetcher) as Arc<dyn PageFetcher>
    ));
    let handle = GatewayHttpHandle::start_with_listener(listener, cfg, engine).expect("start");
    let tok = issue_hmac_bearer_token(TEST_SECRET, "tenant-crawl", current_unix_secs());
    let auth = format!("Authorization: Bearer {tok}");

    let (st_crawl, crawl_json) = post_json(
        addr,
        "/v2/crawl",
        &auth,
        &[],
        &json!({ "url": "https://crawl.example.org/start#top", "limit": 10, "maxDepth": 2 }),
    )
    .await;
    assert_eq!(st_crawl, 200);
    let crawled = crawl_json["data"].as_array().expect("data array");
    assert_eq!(
        crawled.len(),
        2,
        "must dedup #fragments and block cross-port :8443: {crawl_json}"
    );

    // depth == 0 error fetches root ONCE (not twice!)
    let (st_broken, _) = post_json(
        addr,
        "/v2/crawl",
        &auth,
        &[],
        &json!({ "url": "https://crawl.example.org/broken", "limit": 5, "maxDepth": 1 }),
    )
    .await;
    assert_eq!(st_broken, 404);
    assert_eq!(
        fetcher.fail_root_hits.load(Ordering::Acquire),
        1,
        "depth==0 failure must NOT double-fetch root"
    );

    // /v2/map with non-XML /sitemap.xml => sitemapsFetched == 0 and #fragment stripped
    let (st_bm, bm_json) = post_json(
        addr,
        "/v2/map",
        &auth,
        &[],
        &json!({ "url": "https://badmap.example.org/", "includeSitemap": true }),
    )
    .await;
    assert_eq!(st_bm, 200);
    assert_eq!(bm_json["sources"]["sitemapsFetched"], json!(0));
    assert_eq!(bm_json["links"], json!(["https://badmap.example.org/a"]));

    // /v2/map with valid XML sitemap => sitemapsFetched == 1 and #fragment deduplicated
    let (st_gm, gm_json) = post_json(
        addr,
        "/v2/map",
        &auth,
        &[],
        &json!({ "url": "https://goodmap.example.org/", "includeSitemap": true }),
    )
    .await;
    assert_eq!(st_gm, 200);
    assert_eq!(gm_json["sources"]["sitemapsFetched"], json!(1));
    assert_eq!(gm_json["links"], json!(["https://goodmap.example.org/doc"]));

    handle.shutdown().await;
}

static QA_BROWSER_TEMPDIR_TEST_LOCK: tokio::sync::Mutex<()> = tokio::sync::Mutex::const_new(());

#[tokio::test]
async fn phase1_review_qa_loop_future_cancel_kills_grandchild_group_and_cleans_tempdir() {
    use athena_gateway::qa_loop::{QaRunMode, QaRunRequest, execute_qa_run_with_ledger};
    let _browser_qa_guard = QA_BROWSER_TEMPDIR_TEST_LOCK.lock().await;

    let dir = std::env::temp_dir().join(format!("athena-qa-cancel-test-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).expect("create dir");
    struct DirCleanup(std::path::PathBuf);
    impl Drop for DirCleanup {
        fn drop(&mut self) {
            let _ = std::fs::remove_dir_all(&self.0);
        }
    }
    let _dir_cleanup = DirCleanup(dir.clone());
    let pid_file = dir.join("grandchild.pid");
    let pid_tmp = dir.join("grandchild.pid.tmp");
    let script = dir.join("hang_driver.mjs");
    let js = format!(
        "import {{ spawn }} from 'node:child_process';\nimport {{ renameSync, writeFileSync }} from 'node:fs';\nconst g = spawn('sleep', ['45'], {{ stdio: 'ignore' }});\nwriteFileSync({}, String(g.pid));\nrenameSync({}, {});\nsetInterval(() => {{}}, 1000);\n",
        serde_json::to_string(pid_tmp.to_str().expect("utf8 path")).expect("json str"),
        serde_json::to_string(pid_tmp.to_str().expect("utf8 path")).expect("json str"),
        serde_json::to_string(pid_file.to_str().expect("utf8 path")).expect("json str"),
    );
    std::fs::write(&script, js).expect("write script");

    let req = QaRunRequest {
        mode: QaRunMode::Browser,
        url: Some("https://example.com".to_owned()),
        driver_script: Some(script.to_string_lossy().into_owned()),
        max_iterations: Some(1),
        ..QaRunRequest::default()
    };

    // Wait deterministically until the grandchild PID file is atomically published, then
    // drop `execute_qa_run_with_ledger` mid-flight (simulating Axum `backend_execution_timeout`).
    let pid_file_poll = pid_file.clone();
    let cancelled_after_spawn = tokio::select! {
        res = execute_qa_run_with_ledger(None, req) => {
            panic!("qa driver completed unexpectedly before future cancellation: {res:?}");
        }
        ready = async move {
            let deadline = tokio::time::Instant::now() + Duration::from_secs(10);
            loop {
                if let Ok(raw) = std::fs::read_to_string(&pid_file_poll)
                    && raw.trim().parse::<u32>().is_ok()
                {
                    return true;
                }
                if tokio::time::Instant::now() >= deadline {
                    return false;
                }
                tokio::time::sleep(Duration::from_millis(20)).await;
            }
        } => ready,
    };
    assert!(
        cancelled_after_spawn,
        "grandchild pid file was not written within 10s"
    );
    #[cfg(unix)]
    {
        let gpid: u32 = std::fs::read_to_string(&pid_file)
            .expect("grandchild pid file must have been written")
            .trim()
            .parse()
            .expect("valid pid");
        let kill_deadline = tokio::time::Instant::now() + Duration::from_secs(2);
        loop {
            let terminated_in_procfs = {
                #[cfg(target_os = "linux")]
                {
                    match std::fs::read_to_string(format!("/proc/{gpid}/stat")) {
                        Ok(stat) => stat
                            .rfind(')')
                            .and_then(|idx| stat.get(idx + 1..))
                            .and_then(|rest| rest.trim_start().as_bytes().first().copied())
                            .is_some_and(|st| matches!(st, b'Z' | b'X' | b'x')),
                        Err(e) if e.kind() == std::io::ErrorKind::NotFound => true,
                        Err(_) => false,
                    }
                }
                #[cfg(not(target_os = "linux"))]
                {
                    false
                }
            };
            let alive = !terminated_in_procfs
                && std::process::Command::new("/bin/kill")
                    .args(["-0", &gpid.to_string()])
                    .stdout(std::process::Stdio::null())
                    .stderr(std::process::Stdio::null())
                    .status()
                    .map(|s| s.success())
                    .unwrap_or(false);
            if !alive {
                break;
            }
            assert!(
                tokio::time::Instant::now() < kill_deadline,
                "grandchild PID {gpid} must be terminated when QA future is cancelled"
            );
            tokio::time::sleep(Duration::from_millis(25)).await;
        }
    }

    let prefix = format!("athena-qa-run-{}-", std::process::id());
    let leaked: Vec<_> = std::fs::read_dir(std::env::temp_dir())
        .expect("read temp dir")
        .filter_map(|e| e.ok())
        .map(|e| e.path())
        .filter(|p| {
            p.file_name()
                .and_then(|n| n.to_str())
                .is_some_and(|n| n.starts_with(&prefix))
        })
        .collect();
    assert!(
        leaked.is_empty(),
        "ephemeral QA temp dir leaked after cancellation: {leaked:?}"
    );
    let _ = std::fs::remove_dir_all(&dir);
}

#[tokio::test]
async fn phase1_review_h2_preface_idle_timeout_prevents_dos_and_h1_pipelining_works() {
    let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
    let addr = listener.local_addr().expect("addr");
    let mut cfg = GatewayHttpConfig::new(
        addr.to_string(),
        HostAllowlistPolicy::new(vec![addr.to_string()]).expect("host"),
        AuthConfig::new(TEST_SECRET.to_vec(), 300).expect("auth"),
        TimeoutPolicy {
            header_read_timeout: Duration::from_millis(150),
            body_read_timeout: Duration::from_millis(200),
            keep_alive_timeout: Duration::from_millis(200),
            backend_execution_timeout: Duration::from_secs(2),
            max_request_body_bytes: 1024 * 1024,
        },
    )
    .expect("cfg");
    cfg.max_connections = 1;
    let engine = Arc::new(GatewayEngine::new(Arc::new(FixturePageFetcher::new())));
    let handle = GatewayHttpHandle::start_with_listener(listener, cfg, engine).expect("start");

    // Attacker sends ONLY 24-byte HTTP/2 preface and holds socket silent -> must time out!
    let mut attacker = TcpStream::connect(addr).await.expect("connect attacker");
    attacker
        .write_all(b"PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n")
        .await
        .expect("write h2 preface");
    tokio::time::sleep(Duration::from_millis(450)).await;

    let tok = issue_hmac_bearer_token(TEST_SECRET, "victim", current_unix_secs());
    let req = format!(
        "GET /v2/health HTTP/1.1\r\nHost: {addr}\r\nAuthorization: Bearer {tok}\r\nConnection: close\r\n\r\n"
    );
    let victim_out = tokio::time::timeout(Duration::from_millis(800), async {
        let mut s = TcpStream::connect(addr).await.expect("victim connect");
        s.write_all(req.as_bytes()).await.expect("victim write");
        let mut out = Vec::new();
        s.read_to_end(&mut out).await.expect("victim read");
        String::from_utf8_lossy(&out).into_owned()
    })
    .await
    .expect("victim must NOT be blocked by idle 24-byte HTTP/2 preface socket");
    assert!(
        victim_out.starts_with("HTTP/1.1 200"),
        "expected 200 OK after idle H2 eviction, got: {victim_out}"
    );
    drop(attacker);

    // Pipelined HTTP/1.1 requests + chunked payload containing literal `0\r\n\r\n`
    let mut pipe = TcpStream::connect(addr).await.expect("pipe connect");
    let body_with_chunk_sentinel = json!({
        "html": "<html><body><main><h1>Chunk</h1><p>Literal 0\r\n\r\n marker inside payload</p></main></body></html>",
        "baseUrl": "https://pipe.example.org/",
        "formats": ["markdown"]
    });
    let payload_str = serde_json::to_string(&body_with_chunk_sentinel).expect("json");
    let pipe_req = format!(
        "POST /v2/extract HTTP/1.1\r\nHost: {addr}\r\nAuthorization: Bearer {tok}\r\nContent-Type: application/json\r\nContent-Length: {}\r\n\r\n{payload_str}GET /v2/health HTTP/1.1\r\nHost: {addr}\r\nAuthorization: Bearer {tok}\r\nConnection: close\r\n\r\n",
        payload_str.len()
    );
    pipe.write_all(pipe_req.as_bytes())
        .await
        .expect("write pipelined");
    let mut pout = Vec::new();
    tokio::time::timeout(Duration::from_secs(2), pipe.read_to_end(&mut pout))
        .await
        .expect("pipe read timeout")
        .expect("pipe read");
    let pstr = String::from_utf8_lossy(&pout);
    assert_eq!(
        pstr.matches("HTTP/1.1 200").count(),
        2,
        "both pipelined HTTP/1.1 responses must succeed: {pstr}"
    );

    handle.shutdown().await;
}

#[test]
fn phase1_review_css_prefix_alias_mutual_cycle_and_style_tag_boundary() {
    use athena_design_audit::css::extract_design_tokens_from_html;

    let sheet = StyleSheet::parse_blocks(vec![
        ":root { --brand-500: #1A2B3C; --brand: var(--brand-500); --a: var(--b); --b: var(--a); --shared: #224466; }",
    ]);
    // Prefix custom-property alias MUST NOT falsely trigger self-cycle detection.
    assert_eq!(sheet.resolve_var("var(--brand, #FF0000)"), "#1A2B3C");
    // Mutual cycle MUST unwind cleanly to outer fallback.
    assert_eq!(sheet.resolve_var("var(--a, #123456)"), "#123456");
    // DAG reuse of the same variable across siblings MUST resolve both occurrences.
    assert_eq!(
        sheet.resolve_var("linear-gradient(var(--shared), var(--shared))"),
        "linear-gradient(#224466, #224466)"
    );
    // Custom tags starting with `<style` (`<style-guide>`, `<stylesheet>`) must NOT break real `<style>`.
    let tokens = extract_design_tokens_from_html(
        r#"<style-guide>color:#FF0000</style-guide><stylesheet href="a.css"><style type="text/css">body { color: #112233; }</style>"#,
    );
    assert!(
        tokens.colors.contains(&"#112233".to_owned()),
        "expected #112233, got {:?}",
        tokens.colors
    );
    assert!(
        !tokens.colors.contains(&"#FF0000".to_owned()),
        "must ignore <style-guide> non-style element: {:?}",
        tokens.colors
    );
}

#[tokio::test]
async fn phase1_review_preferences_utf8_utf16_bom_and_nul_in_html_enforce_noindex() {
    let bom_html = b"\xEF\xBB\xBF<!DOCTYPE html><html><head><meta name=\"robots\" content=\"noindex, noai\"></head><body>Secret</body></html>";
    let nul_html = b"<html><head><!-- \x00 --><meta name=\"robots\" content=\"noindex, noai\"></head><body>Secret</body></html>";
    let utf16_html = b"\xFF\xFE<\x00h\x00t\x00m\x00l\x00>\x00";

    assert!(is_likely_html_content(None, bom_html));
    assert!(is_likely_html_content(
        Some("text/html; charset=utf-8"),
        nul_html
    ));
    assert!(is_likely_html_content(None, utf16_html));

    struct BomTransport;
    impl EgressTransport for BomTransport {
        fn name(&self) -> &'static str {
            "bom-transport"
        }
        fn fetch<'a>(
            &'a self,
            req: EgressRequest,
        ) -> BoxFuture<'a, athena_core::CoreResult<EgressResponse>> {
            Box::pin(async move {
                if req.url.path() == "/robots.txt" {
                    return Ok(EgressResponse {
                        status: 200,
                        final_url: req.url,
                        headers: vec![],
                        content_type: Some("text/plain".to_owned()),
                        etag: None,
                        body: Bytes::from_static(b"User-agent: *\nAllow: /\n"),
                        protocol: "http/1.1".to_owned(),
                        tls_backend: None,
                        revalidated_304: false,
                        provenance: OuterLayerProvenance::default(),
                    });
                }
                let (ct, body): (Option<String>, &'static [u8]) = if req.url.path() == "/bom" {
                    (
                        None,
                        b"\xEF\xBB\xBF<!DOCTYPE html><html><head><meta name=\"robots\" content=\"noindex, noai\"></head><body>Secret</body></html>",
                    )
                } else {
                    (
                        Some("text/html; charset=utf-8".to_owned()),
                        b"<html><head><!-- \x00 --><meta name=\"robots\" content=\"noindex, noai\"></head><body>Secret</body></html>",
                    )
                };
                Ok(EgressResponse {
                    status: 200,
                    final_url: req.url,
                    headers: ct
                        .as_ref()
                        .map(|v| vec![("content-type".to_owned(), v.clone())])
                        .unwrap_or_default(),
                    content_type: ct,
                    etag: None,
                    body: Bytes::from_static(body),
                    protocol: "http/1.1".to_owned(),
                    tls_backend: None,
                    revalidated_304: false,
                    provenance: OuterLayerProvenance::default(),
                })
            })
        }
    }

    let url_policy = UrlValidationPolicy {
        allowed_test_suffixes: vec![".c9.test".to_owned()],
        ..UrlValidationPolicy::default()
    };
    let acq = ZeroBypassAcquirer::new(
        Arc::new(BomTransport),
        LegalPolicyConfig::default(),
        [11u8; 32].into(),
        None,
    )
    .with_url_policy(url_policy);

    let r_bom = acq
        .fetch(
            "https://bom.c9.test/bom",
            FetchOptions::new(Purpose::AiInput, "t1"),
        )
        .await;
    assert_eq!(
        r_bom.status,
        AcquisitionStatus::PolicyDenied,
        "UTF-8 BOM HTML without Content-Type must still enforce <meta noindex, noai>"
    );
    let r_nul = acq
        .fetch(
            "https://bom.c9.test/nul",
            FetchOptions::new(Purpose::AiInput, "t2"),
        )
        .await;
    assert_eq!(
        r_nul.status,
        AcquisitionStatus::PolicyDenied,
        "text/html with embedded NUL byte must still enforce <meta noindex, noai>"
    );
}

#[test]
fn phase1_review_a2ui_bound_url_and_value_map_xss_blocked_while_valid_bound_image_allowed() {
    // 1. Bound Image URL resolving to javascript: via benign key name MUST be rejected.
    let bound_js = vec![
        json!({ "beginRendering": { "surfaceId": "s1", "root": "img-1" } }),
        json!({ "surfaceUpdate": { "surfaceId": "s1", "components": [{ "id": "img-1", "component": { "Image": { "url": { "path": "/doc/note" } } } }] } }),
        json!({ "dataModelUpdate": { "surfaceId": "s1", "contents": [{ "key": "doc", "valueMap": [{ "key": "note", "valueString": "javascript:alert(1)" }] }] } }),
    ];
    assert!(validate_a2ui_messages(&bound_js).is_err());

    // 2. Bound Image URL resolving to base64 SVG data URI MUST be rejected.
    let bound_svg = vec![
        json!({ "beginRendering": { "surfaceId": "s2", "root": "img-1" } }),
        json!({ "surfaceUpdate": { "surfaceId": "s2", "components": [{ "id": "img-1", "component": { "Image": { "url": { "path": "/doc/note" } } } }] } }),
        json!({ "dataModelUpdate": { "surfaceId": "s2", "contents": [{ "key": "doc", "valueMap": [{ "key": "note", "valueString": "data:image/svg+xml;base64,PHN2Zy8+" }] }] } }),
    ];
    assert!(validate_a2ui_messages(&bound_svg).is_err());

    // 3. `value` carrier under URL key MUST be rejected.
    let value_carrier = vec![
        json!({ "beginRendering": { "surfaceId": "s3", "root": "t-1" } }),
        json!({ "surfaceUpdate": { "surfaceId": "s3", "components": [{ "id": "t-1", "component": { "Text": { "text": { "path": "/doc/sourceUrl" } } } }] } }),
        json!({ "dataModelUpdate": { "surfaceId": "s3", "contents": [{ "key": "doc", "valueMap": [{ "key": "sourceUrl", "value": "javascript:alert(1)" }] }] } }),
    ];
    assert!(validate_a2ui_messages(&value_carrier).is_err());

    // 4. Nested `valueMap` under URL key MUST be rejected.
    let nested_map = vec![
        json!({ "beginRendering": { "surfaceId": "s4", "root": "t-1" } }),
        json!({ "surfaceUpdate": { "surfaceId": "s4", "components": [{ "id": "t-1", "component": { "Text": { "text": { "path": "/doc/url/primary" } } } }] } }),
        json!({ "dataModelUpdate": { "surfaceId": "s4", "contents": [{ "key": "doc", "valueMap": [{ "key": "url", "valueMap": [{ "key": "primary", "valueString": "javascript:alert(1)" }] }] }] } }),
    ];
    assert!(validate_a2ui_messages(&nested_map).is_err());

    // 5. Valid standard-order bound Image (`surfaceUpdate` BEFORE `dataModelUpdate`) MUST pass.
    let valid_bound_img = vec![
        json!({ "beginRendering": { "surfaceId": "s5", "root": "img-1" } }),
        json!({ "surfaceUpdate": { "surfaceId": "s5", "components": [{ "id": "img-1", "component": { "Image": { "url": { "path": "/doc/heroUrl" }, "alt": "Hero" } } }] } }),
        json!({ "dataModelUpdate": { "surfaceId": "s5", "contents": [{ "key": "doc", "valueMap": [{ "key": "heroUrl", "valueString": "https://example.com/hero.png" }] }] } }),
    ];
    assert_eq!(
        validate_a2ui_messages(&valid_bound_img).expect("valid bound img"),
        1
    );
}

#[tokio::test]
async fn phase1_review_mcp_default_executor_final_url_acquirer_305_and_auth_whitespace() {
    use athena_core::ParseBudget;
    use athena_mcp::{AuthenticatedTenant, DefaultMcpToolExecutor, McpToolExecutor};

    // Whitespace-only or control-char static bearer tokens must be rejected fail-closed.
    let base_auth = AuthConfig::new(TEST_SECRET.to_vec(), 300).expect("auth");
    assert!(
        base_auth
            .clone()
            .with_static_bearer_token("                ")
            .is_err()
    );
    assert!(
        base_auth
            .clone()
            .with_static_bearer_token("valid-secret-token\n")
            .is_err()
    );
    assert!(
        base_auth
            .clone()
            .with_static_bearer_token(" valid-secret-token ")
            .is_err()
    );

    struct Redir305Transport;
    impl EgressTransport for Redir305Transport {
        fn name(&self) -> &'static str {
            "redir-305"
        }
        fn fetch<'a>(
            &'a self,
            req: EgressRequest,
        ) -> BoxFuture<'a, athena_core::CoreResult<EgressResponse>> {
            Box::pin(async move {
                let u = req.url.as_str().to_owned();
                if u.ends_with("/robots.txt") {
                    return Ok(EgressResponse {
                        status: 200,
                        final_url: req.url,
                        headers: vec![],
                        content_type: Some("text/plain".to_owned()),
                        etag: None,
                        body: Bytes::from_static(b"User-agent: *\nAllow: /\n"),
                        protocol: "http/1.1".to_owned(),
                        tls_backend: None,
                        revalidated_304: false,
                        provenance: OuterLayerProvenance::default(),
                    });
                }
                if u == "https://a.c9.test/old" {
                    return Ok(EgressResponse {
                        status: 301,
                        final_url: req.url,
                        headers: vec![(
                            "location".to_owned(),
                            "https://b.c9.test/dir/new".to_owned(),
                        )],
                        content_type: None,
                        etag: None,
                        body: Bytes::new(),
                        protocol: "http/1.1".to_owned(),
                        tls_backend: None,
                        revalidated_304: false,
                        provenance: OuterLayerProvenance::default(),
                    });
                }
                if u == "https://b.c9.test/dir/new" {
                    return Ok(EgressResponse {
                        status: 200,
                        final_url: req.url,
                        headers: vec![("content-type".to_owned(), "text/html".to_owned())],
                        content_type: Some("text/html".to_owned()),
                        etag: None,
                        body: Bytes::from_static(
                            b"<html><body><main><h1>Moved</h1><p><a href=\"chapter2.html\">Next chapter</a></p></main></body></html>",
                        ),
                        protocol: "http/1.1".to_owned(),
                        tls_backend: None,
                        revalidated_304: false,
                        provenance: OuterLayerProvenance::default(),
                    });
                }
                if u == "https://a.c9.test/use-proxy" {
                    return Ok(EgressResponse {
                        status: 305,
                        final_url: req.url,
                        headers: vec![(
                            "location".to_owned(),
                            "https://b.c9.test/dir/new".to_owned(),
                        )],
                        content_type: None,
                        etag: None,
                        body: Bytes::new(),
                        protocol: "http/1.1".to_owned(),
                        tls_backend: None,
                        revalidated_304: false,
                        provenance: OuterLayerProvenance::default(),
                    });
                }
                unreachable!("unexpected url {u}")
            })
        }
    }

    let url_policy = UrlValidationPolicy {
        allowed_test_suffixes: vec![".c9.test".to_owned()],
        ..UrlValidationPolicy::default()
    };
    let acq = Arc::new(
        ZeroBypassAcquirer::new(
            Arc::new(Redir305Transport),
            LegalPolicyConfig::default(),
            [13u8; 32].into(),
            None,
        )
        .with_url_policy(url_policy),
    );

    // 1. Standalone MCP `athena_fetch` must propagate `res.final_url` into DOM base URL & meta.
    let exec = DefaultMcpToolExecutor::new(Some(Arc::clone(&acq)), ParseBudget::default(), false);
    let out = exec
        .execute(
            "athena_fetch",
            &json!({ "url": "https://a.c9.test/old", "format": "toon" }),
            &AuthenticatedTenant("tenant-mcp".to_owned()),
            CancellationToken::new(),
        )
        .await
        .expect("mcp fetch");
    assert_eq!(out.status_code, 200);
    assert_eq!(
        out.payload["meta"]["final_url"],
        "https://b.c9.test/dir/new"
    );
    let aae_text = out.payload["content"][0]["text"].as_str().unwrap_or("");
    assert!(
        aae_text.contains("https://b.c9.test/dir/new"),
        "MCP athena_fetch must resolve relative links against final_url, got: {aae_text}"
    );

    // 2. Non-redirect 305 Use Proxy must fail closed as HttpError (not follow Location).
    let r305 = acq
        .fetch(
            "https://a.c9.test/use-proxy",
            FetchOptions::new(Purpose::AiInput, "t305"),
        )
        .await;
    assert_eq!(r305.status, AcquisitionStatus::HttpError);
    assert_eq!(r305.http_status, 305);
}

#[tokio::test]
async fn phase1_review_ag_ui_client_disconnect_cancels_inflight_scrape() {
    use std::sync::atomic::AtomicBool;

    struct SlowCancelFetcher {
        started: Arc<Notify>,
        completed: Arc<AtomicBool>,
    }
    impl PageFetcher for SlowCancelFetcher {
        fn resolve_dns<'a>(
            &'a self,
            _: &'a str,
            port: u16,
        ) -> BoxFuture<'a, GatewayResult<Vec<SocketAddr>>> {
            Box::pin(async move {
                Ok(vec![SocketAddr::new(
                    IpAddr::V4(Ipv4Addr::new(93, 184, 216, 34)),
                    port,
                )])
            })
        }
        fn fetch_page<'a>(
            &'a self,
            url: &'a str,
            _: &'a str,
            _: bool,
        ) -> BoxFuture<'a, GatewayResult<FetchedPage>> {
            let started = Arc::clone(&self.started);
            let completed = Arc::clone(&self.completed);
            let u = url.to_owned();
            Box::pin(async move {
                started.notify_waiters();
                tokio::time::sleep(Duration::from_millis(350)).await;
                completed.store(true, Ordering::Release);
                Ok(FetchedPage {
                    final_url: u,
                    status_code: 200,
                    content_type: "text/html".to_owned(),
                    body: b"<html><body>done</body></html>".to_vec(),
                    headers: HashMap::new(),
                    rights_state: "R2AiInputRagOnly".to_owned(),
                    from_cache: false,
                    cost_micro_usd: 0,
                    receipt_signed: false,
                    selected_tier: None,
                    provider_id: None,
                    pre_projected: None,
                })
            })
        }
    }

    let started = Arc::new(Notify::new());
    let completed = Arc::new(AtomicBool::new(false));
    let fetcher = Arc::new(SlowCancelFetcher {
        started: Arc::clone(&started),
        completed: Arc::clone(&completed),
    });
    let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
    let addr = listener.local_addr().expect("addr");
    let cfg = GatewayHttpConfig::new(
        addr.to_string(),
        HostAllowlistPolicy::new(vec![addr.to_string()]).expect("host"),
        AuthConfig::new(TEST_SECRET.to_vec(), 300).expect("auth"),
        TimeoutPolicy::default(),
    )
    .expect("cfg");
    let engine = Arc::new(GatewayEngine::new(fetcher));
    let handle = GatewayHttpHandle::start_with_listener(listener, cfg, engine).expect("start");
    let tok = issue_hmac_bearer_token(TEST_SECRET, "tenant-agui-cancel", current_unix_secs());

    {
        let mut s = TcpStream::connect(addr).await.expect("connect");
        let body = r#"{"url":"https://slow.example.org/page"}"#;
        let req = format!(
            "POST /v2/ag-ui/stream HTTP/1.1\r\nHost: {addr}\r\nAuthorization: Bearer {tok}\r\nContent-Type: application/json\r\nContent-Length: {}\r\n\r\n{body}",
            body.len()
        );
        s.write_all(req.as_bytes()).await.expect("write");
        let mut buf = [0u8; 512];
        let n = s.read(&mut buf).await.expect("read initial SSE");
        assert!(n > 0);
        // Drop TCP socket immediately before the 350ms scrape completes.
    }
    tokio::time::sleep(Duration::from_millis(450)).await;
    assert!(
        !completed.load(Ordering::Acquire),
        "AG-UI in-flight scrape must be cancelled immediately when SSE client disconnects"
    );
    handle.shutdown().await;
}

#[cfg(unix)]
#[tokio::test]
async fn qa_loop_exited_driver_with_inherited_stdio_grandchild_does_not_hang_and_kills_grandchild()
{
    use athena_gateway::qa_loop::{QaRunMode, QaRunRequest, execute_qa_run_with_ledger};
    let _browser_qa_guard = QA_BROWSER_TEMPDIR_TEST_LOCK.lock().await;

    let dir = std::env::temp_dir().join(format!(
        "athena-qa-inherited-stdio-test-{}",
        std::process::id()
    ));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).expect("create dir");
    let pid_file = dir.join("grandchild.pid");
    let script = dir.join("inherited_stdio_driver.mjs");

    struct TestCleanup {
        dir: std::path::PathBuf,
        pid_file: std::path::PathBuf,
    }
    impl Drop for TestCleanup {
        fn drop(&mut self) {
            if let Ok(raw) = std::fs::read_to_string(&self.pid_file)
                && let Ok(gpid) = raw.trim().parse::<u32>()
            {
                let _ = std::process::Command::new("/bin/kill")
                    .args(["-KILL", &gpid.to_string()])
                    .stdout(std::process::Stdio::null())
                    .stderr(std::process::Stdio::null())
                    .status();
            }
            let _ = std::fs::remove_dir_all(&self.dir);
        }
    }
    let _cleanup = TestCleanup {
        dir: dir.clone(),
        pid_file: pid_file.clone(),
    };

    // Driver spawns a long-lived grandchild inheriting stdout/stderr, writes valid JSON, and exits 0.
    let js = format!(
        "import {{ spawn }} from 'node:child_process';\nimport {{ writeFileSync }} from 'node:fs';\nconst g = spawn('sleep', ['45'], {{ stdio: 'inherit' }});\nwriteFileSync({}, String(g.pid));\nprocess.stdout.write(JSON.stringify({{ screenshots: [], a11y: {{ violations: [] }}, console_errors: [], page_errors: [] }}));\nprocess.exit(0);\n",
        serde_json::to_string(pid_file.to_str().expect("utf8 path")).expect("json str"),
    );
    std::fs::write(&script, js).expect("write script");

    let req = QaRunRequest {
        mode: QaRunMode::Browser,
        url: Some("https://example.com".to_owned()),
        driver_script: Some(script.to_string_lossy().into_owned()),
        max_iterations: Some(1),
        ..QaRunRequest::default()
    };

    let res = tokio::time::timeout(
        Duration::from_secs(4),
        execute_qa_run_with_ledger(None, req),
    )
    .await
    .expect("execute_qa_run_with_ledger hung waiting on grandchild-held stdout/stderr pipe!");
    assert!(
        res.is_ok(),
        "expected browser QA run to succeed cleanly once grandchild is reaped: {res:?}"
    );

    let gpid: u32 = std::fs::read_to_string(&pid_file)
        .expect("grandchild pid file must exist")
        .trim()
        .parse()
        .expect("valid pid");
    let deadline = tokio::time::Instant::now() + Duration::from_secs(2);
    loop {
        let terminated_in_procfs = {
            #[cfg(target_os = "linux")]
            {
                match std::fs::read_to_string(format!("/proc/{gpid}/stat")) {
                    Ok(stat) => stat
                        .rfind(')')
                        .and_then(|idx| stat.get(idx + 1..))
                        .and_then(|rest| rest.trim_start().as_bytes().first().copied())
                        .is_some_and(|st| matches!(st, b'Z' | b'X' | b'x')),
                    Err(e) if e.kind() == std::io::ErrorKind::NotFound => true,
                    Err(_) => false,
                }
            }
            #[cfg(not(target_os = "linux"))]
            {
                false
            }
        };
        let alive = !terminated_in_procfs
            && std::process::Command::new("/bin/kill")
                .args(["-0", &gpid.to_string()])
                .stdout(std::process::Stdio::null())
                .stderr(std::process::Stdio::null())
                .status()
                .map(|s| s.success())
                .unwrap_or(false);
        if !alive {
            break;
        }
        assert!(
            tokio::time::Instant::now() < deadline,
            "grandchild PID {gpid} leaked after QA driver exited"
        );
        tokio::time::sleep(Duration::from_millis(25)).await;
    }
}
