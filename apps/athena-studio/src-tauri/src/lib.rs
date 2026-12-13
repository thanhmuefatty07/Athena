#![forbid(unsafe_code)]

use serde::{Deserialize, Serialize};
use std::io::{BufRead, BufReader, Read, Write};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr, TcpStream};
use std::time::Duration;

const DEFAULT_GATEWAY_URL: &str = "http://127.0.0.1:8787";
const MAX_PATH_BYTES: usize = 2_048;
const MAX_REQUEST_BODY_BYTES: usize = 4 * 1024 * 1024;
const MAX_RESPONSE_BODY_BYTES: usize = 8 * 1024 * 1024;
const CONNECT_TIMEOUT: Duration = Duration::from_secs(3);
const IO_TIMEOUT: Duration = Duration::from_secs(15);

/// Request envelope sent from Athena Studio WebView via `window.__TAURI_INTERNALS__.invoke`.
#[derive(Debug, Clone, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct GatewayIpcRequest {
    pub method: String,
    pub path: String,
    #[serde(default)]
    pub body: Option<String>,
    #[serde(default)]
    pub accept: Option<String>,
    #[serde(default)]
    pub gateway_url: Option<String>,
    #[serde(default)]
    pub socket_path: Option<String>,
    #[serde(default)]
    pub bearer_token: Option<String>,
}

/// Response envelope returned to Athena Studio WebView over Tauri IPC.
#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct GatewayIpcResponse {
    pub status: u16,
    pub ok: bool,
    pub content_type: String,
    pub body: String,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LoopbackTarget {
    pub socket_addr: SocketAddr,
    pub host_header: String,
}

fn contains_ctl(s: &str) -> bool {
    s.bytes().any(|b| b.is_ascii_control())
}

fn validate_ipc_method(raw: &str) -> Result<&'static str, String> {
    match raw.trim().to_ascii_uppercase().as_str() {
        "GET" => Ok("GET"),
        "POST" => Ok("POST"),
        "DELETE" => Ok("DELETE"),
        other => Err(format!(
            "IPC_METHOD_FORBIDDEN: disallowed HTTP method `{other}`"
        )),
    }
}

fn validate_ipc_path(raw: &str) -> Result<String, String> {
    let trimmed = raw.trim();
    if trimmed.is_empty()
        || trimmed.len() > MAX_PATH_BYTES
        || !trimmed.starts_with('/')
        || trimmed.starts_with("//")
        || trimmed.contains('\\')
        || trimmed.contains("..")
        || trimmed
            .bytes()
            .any(|b| b.is_ascii_control() || b.is_ascii_whitespace())
    {
        return Err("IPC_PATH_FORBIDDEN: invalid gateway request path".to_owned());
    }
    let path_only = trimmed.split('?').next().unwrap_or(trimmed);
    let allowed = path_only.starts_with("/v2/")
        || path_only == "/mcp"
        || path_only.starts_with("/mcp/")
        || path_only.starts_with("/utcp/")
        || path_only.starts_with("/.well-known/")
        || path_only == "/openapi.json"
        || path_only == "/llms.txt"
        || path_only == "/auth.md"
        || path_only == "/healthz";
    if !allowed {
        return Err(format!(
            "IPC_PATH_FORBIDDEN: path `{path_only}` is outside Athena gateway namespace"
        ));
    }
    Ok(trimmed.to_owned())
}

/// Fail-closed parser allowing ONLY loopback HTTP (`127.0.0.1`, `[::1]`, or `localhost` pinned
/// directly to `127.0.0.1` without DNS resolution). Blocks IMDS, RFC1918, `0.0.0.0`, and external hosts.
pub fn parse_loopback_gateway_target(raw: &str) -> Result<LoopbackTarget, String> {
    let trimmed = raw.trim().trim_end_matches('/');
    if trimmed.is_empty()
        || contains_ctl(trimmed)
        || trimmed.bytes().any(|b| b.is_ascii_whitespace())
    {
        return Err("IPC_TARGET_FORBIDDEN: malformed gatewayUrl".to_owned());
    }
    let authority = trimmed.strip_prefix("http://").ok_or_else(|| {
        "IPC_TARGET_FORBIDDEN: only loopback http:// gatewayUrl is permitted".to_owned()
    })?;
    if authority.contains('@')
        || authority.contains('/')
        || authority.contains('?')
        || authority.contains('#')
    {
        return Err("IPC_TARGET_FORBIDDEN: gatewayUrl must contain only host:port".to_owned());
    }

    let (ip, port, host_header) = if let Some(rest) = authority.strip_prefix('[') {
        let (host_str, port_part) = rest
            .split_once(']')
            .ok_or_else(|| "IPC_TARGET_FORBIDDEN: malformed IPv6 bracket host".to_owned())?;
        let ip: Ipv6Addr = host_str
            .parse()
            .map_err(|_| "IPC_TARGET_FORBIDDEN: invalid IPv6 address".to_owned())?;
        if !ip.is_loopback() {
            return Err("IPC_TARGET_FORBIDDEN: non-loopback IPv6 host rejected".to_owned());
        }
        let port = if let Some(p_raw) = port_part.strip_prefix(':') {
            p_raw
                .parse::<u16>()
                .map_err(|_| "IPC_TARGET_FORBIDDEN: invalid port".to_owned())?
        } else if port_part.is_empty() {
            80u16
        } else {
            return Err("IPC_TARGET_FORBIDDEN: unexpected trailing host chars".to_owned());
        };
        (IpAddr::V6(ip), port, format!("[{ip}]:{port}"))
    } else {
        let (host_str, port) = match authority.rsplit_once(':') {
            Some((h, p_raw)) => {
                let p = p_raw
                    .parse::<u16>()
                    .map_err(|_| "IPC_TARGET_FORBIDDEN: invalid port".to_owned())?;
                (h, p)
            }
            None => (authority, 80u16),
        };
        let ip: Ipv4Addr = if host_str.eq_ignore_ascii_case("localhost") {
            Ipv4Addr::LOCALHOST
        } else {
            host_str.parse().map_err(|_| {
                "IPC_TARGET_FORBIDDEN: external or non-IPv4 host rejected".to_owned()
            })?
        };
        if !ip.is_loopback() {
            return Err("IPC_TARGET_FORBIDDEN: non-loopback IPv4 host rejected".to_owned());
        }
        (IpAddr::V4(ip), port, format!("{ip}:{port}"))
    };

    if port == 0 {
        return Err("IPC_TARGET_FORBIDDEN: port 0 rejected".to_owned());
    }

    Ok(LoopbackTarget {
        socket_addr: SocketAddr::new(ip, port),
        host_header,
    })
}

fn decode_chunked_body(raw: &[u8]) -> Result<Vec<u8>, String> {
    let mut out = Vec::new();
    let mut idx = 0usize;
    while idx < raw.len() {
        let Some(rel_crlf) = raw[idx..].windows(2).position(|w| w == b"\r\n") else {
            return Err("IPC_HTTP_ERROR: truncated chunked encoding header".to_owned());
        };
        let size_line = std::str::from_utf8(&raw[idx..idx + rel_crlf])
            .map_err(|_| "IPC_HTTP_ERROR: invalid UTF-8 chunk size".to_owned())?;
        let hex_part = size_line.split(';').next().unwrap_or("").trim();
        let chunk_len = usize::from_str_radix(hex_part, 16)
            .map_err(|_| "IPC_HTTP_ERROR: invalid chunk size hex".to_owned())?;
        idx += rel_crlf + 2;
        if chunk_len == 0 {
            break;
        }
        if out.len().saturating_add(chunk_len) > MAX_RESPONSE_BODY_BYTES {
            return Err("IPC_RESPONSE_TOO_LARGE: chunked body exceeded limit".to_owned());
        }
        if idx.saturating_add(chunk_len + 2) > raw.len() {
            return Err("IPC_HTTP_ERROR: truncated chunk payload".to_owned());
        }
        out.extend_from_slice(&raw[idx..idx + chunk_len]);
        idx += chunk_len + 2;
    }
    Ok(out)
}

fn execute_loopback_http(
    target: &LoopbackTarget,
    method: &str,
    path: &str,
    body: Option<&str>,
    accept: &str,
    bearer_token: Option<&str>,
) -> Result<GatewayIpcResponse, String> {
    let body_bytes = body.map(str::as_bytes).unwrap_or(&[]);
    if body_bytes.len() > MAX_REQUEST_BODY_BYTES {
        return Err("IPC_BODY_TOO_LARGE: request body exceeded 4 MiB limit".to_owned());
    }

    let mut stream = TcpStream::connect_timeout(&target.socket_addr, CONNECT_TIMEOUT)
        .map_err(|e| format!("IPC_CONNECT_FAILED: {e}"))?;
    stream
        .set_read_timeout(Some(IO_TIMEOUT))
        .map_err(|e| format!("IPC_TIMEOUT_ERROR: {e}"))?;
    stream
        .set_write_timeout(Some(IO_TIMEOUT))
        .map_err(|e| format!("IPC_TIMEOUT_ERROR: {e}"))?;

    // Explicitly OMIT browser Origin header so athenad Host/Origin policy accepts IPC cleanly.
    let mut req_buf = format!(
        "{method} {path} HTTP/1.1\r\nHost: {}\r\nAccept: {accept}\r\nUser-Agent: athena-studio-tauri-ipc/0.1.0\r\nConnection: close\r\n",
        target.host_header
    );
    if let Some(tok) = bearer_token {
        req_buf.push_str(&format!("Authorization: Bearer {tok}\r\n"));
    }
    if !body_bytes.is_empty() {
        req_buf.push_str(&format!(
            "Content-Type: application/json\r\nContent-Length: {}\r\n",
            body_bytes.len()
        ));
    }
    req_buf.push_str("\r\n");

    let mut wire = Vec::with_capacity(req_buf.len() + body_bytes.len());
    wire.extend_from_slice(req_buf.as_bytes());
    wire.extend_from_slice(body_bytes);
    stream
        .write_all(&wire)
        .and_then(|()| stream.flush())
        .map_err(|e| format!("IPC_WRITE_FAILED: {e}"))?;

    let mut raw_resp = Vec::new();
    stream
        .take((MAX_RESPONSE_BODY_BYTES + 65_536) as u64)
        .read_to_end(&mut raw_resp)
        .map_err(|e| format!("IPC_READ_FAILED: {e}"))?;
    if raw_resp.len() > MAX_RESPONSE_BODY_BYTES + 65_535 {
        return Err("IPC_RESPONSE_TOO_LARGE: gateway response exceeded limit".to_owned());
    }

    let header_end = raw_resp
        .windows(4)
        .position(|w| w == b"\r\n\r\n")
        .ok_or_else(|| "IPC_HTTP_ERROR: malformed HTTP response (missing CRLFCRLF)".to_owned())?;
    let head_str = std::str::from_utf8(&raw_resp[..header_end])
        .map_err(|_| "IPC_HTTP_ERROR: non-UTF8 response headers".to_owned())?;
    let mut lines = head_str.split("\r\n");
    let status_line = lines
        .next()
        .ok_or_else(|| "IPC_HTTP_ERROR: missing HTTP status line".to_owned())?;
    let status: u16 = status_line
        .split_whitespace()
        .nth(1)
        .and_then(|s| s.parse::<u16>().ok())
        .ok_or_else(|| "IPC_HTTP_ERROR: invalid HTTP status code".to_owned())?;

    let mut content_type = "application/json".to_owned();
    let mut is_chunked = false;
    for line in lines {
        if let Some((k, v)) = line.split_once(':') {
            if k.eq_ignore_ascii_case("content-type") {
                content_type = v.trim().to_owned();
            } else if k.eq_ignore_ascii_case("transfer-encoding")
                && v.to_ascii_lowercase().contains("chunked")
            {
                is_chunked = true;
            }
        }
    }

    let raw_body = &raw_resp[header_end + 4..];
    let decoded = if is_chunked {
        decode_chunked_body(raw_body)?
    } else {
        if raw_body.len() > MAX_RESPONSE_BODY_BYTES {
            return Err("IPC_RESPONSE_TOO_LARGE: response body exceeded 8 MiB".to_owned());
        }
        raw_body.to_vec()
    };

    Ok(GatewayIpcResponse {
        status,
        ok: (200..300).contains(&status),
        content_type,
        body: String::from_utf8_lossy(&decoded).into_owned(),
    })
}

#[cfg(unix)]
fn execute_local_uds(
    socket_path: &str,
    method: &str,
    path: &str,
    body: Option<&str>,
) -> Result<GatewayIpcResponse, String> {
    use std::os::unix::fs::FileTypeExt;
    use std::os::unix::net::UnixStream;
    use std::path::{Component, Path};

    let trimmed = socket_path.trim();
    if trimmed.is_empty() || contains_ctl(trimmed) {
        return Err("IPC_UDS_FORBIDDEN: invalid socket path".to_owned());
    }
    let p = Path::new(trimmed);
    if !p.is_absolute() || p.components().any(|c| matches!(c, Component::ParentDir)) {
        return Err("IPC_UDS_FORBIDDEN: socket path must be absolute without `..`".to_owned());
    }
    let meta = std::fs::symlink_metadata(p)
        .map_err(|e| format!("IPC_UDS_UNAVAILABLE: cannot stat socket: {e}"))?;
    if meta.file_type().is_symlink() || !meta.file_type().is_socket() {
        return Err(
            "IPC_UDS_FORBIDDEN: target must be a non-symlink Unix domain socket".to_owned(),
        );
    }

    let uds_method = match (method, path.split('?').next().unwrap_or(path)) {
        ("GET", "/v2/health" | "/healthz") => "health",
        ("POST", "/v2/extract") => "extract",
        ("POST", "/v2/scrape") => "scrape",
        _ => {
            return Err(format!(
                "IPC_UDS_UNSUPPORTED_ROUTE: UDS NDJSON bridge supports health/extract/scrape, got {method} {path}"
            ));
        }
    };
    let params: serde_json::Value = match body {
        Some(raw) if !raw.trim().is_empty() => {
            serde_json::from_str(raw).map_err(|e| format!("IPC_UDS_INVALID_JSON: {e}"))?
        }
        _ => serde_json::json!({}),
    };
    let req_line = serde_json::to_string(&serde_json::json!({
        "id": "tauri-ipc-1",
        "method": uds_method,
        "params": params
    }))
    .map_err(|e| format!("IPC_UDS_SERIALIZE_ERROR: {e}"))?;

    let mut stream = UnixStream::connect(p).map_err(|e| format!("IPC_UDS_CONNECT_FAILED: {e}"))?;
    stream
        .set_read_timeout(Some(IO_TIMEOUT))
        .map_err(|e| format!("IPC_TIMEOUT_ERROR: {e}"))?;
    stream
        .set_write_timeout(Some(IO_TIMEOUT))
        .map_err(|e| format!("IPC_TIMEOUT_ERROR: {e}"))?;
    stream
        .write_all(format!("{req_line}\n").as_bytes())
        .and_then(|()| stream.flush())
        .map_err(|e| format!("IPC_UDS_WRITE_FAILED: {e}"))?;

    let mut line = String::new();
    let mut reader = BufReader::new(stream.take(MAX_RESPONSE_BODY_BYTES as u64));
    reader
        .read_line(&mut line)
        .map_err(|e| format!("IPC_UDS_READ_FAILED: {e}"))?;

    let resp_json: serde_json::Value =
        serde_json::from_str(line.trim()).map_err(|e| format!("IPC_UDS_PARSE_ERROR: {e}"))?;
    let ok = resp_json
        .get("ok")
        .and_then(serde_json::Value::as_bool)
        .unwrap_or(false);
    let payload = if ok {
        let mut inner = resp_json
            .get("result")
            .cloned()
            .unwrap_or(serde_json::Value::Null);
        if uds_method == "health" {
            if let Some(obj) = inner.as_object_mut() {
                obj.entry("success".to_owned())
                    .or_insert_with(|| serde_json::json!(true));
            }
            inner
        } else {
            serde_json::json!({ "success": true, "data": inner })
        }
    } else {
        serde_json::json!({
            "success": false,
            "error": resp_json.get("error").cloned().unwrap_or_else(|| serde_json::json!({"code": "UDS_ERROR", "message": "UDS call failed"}))
        })
    };
    Ok(GatewayIpcResponse {
        status: if ok { 200 } else { 400 },
        ok,
        content_type: "application/json".to_owned(),
        body: serde_json::to_string(&payload).unwrap_or_else(|_| "{}".to_owned()),
    })
}

#[cfg(not(unix))]
fn execute_local_uds(
    _socket_path: &str,
    _method: &str,
    _path: &str,
    _body: Option<&str>,
) -> Result<GatewayIpcResponse, String> {
    Err("IPC_UDS_UNSUPPORTED: Unix domain sockets are unavailable on this platform".to_owned())
}

/// Core fail-closed IPC request executor shared between `#[tauri::command]` and unit tests.
pub fn execute_gateway_ipc_request(
    request: GatewayIpcRequest,
) -> Result<GatewayIpcResponse, String> {
    let method = validate_ipc_method(&request.method)?;
    let path = validate_ipc_path(&request.path)?;

    if let Some(ref sock) = request.socket_path
        && !sock.trim().is_empty()
    {
        return execute_local_uds(sock, method, &path, request.body.as_deref());
    }

    let raw_url = request
        .gateway_url
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_owned)
        .or_else(|| {
            std::env::var("ATHENA_GATEWAY_URL")
                .ok()
                .map(|v| v.trim().to_owned())
                .filter(|v| !v.is_empty())
        })
        .unwrap_or_else(|| DEFAULT_GATEWAY_URL.to_owned());
    let target = parse_loopback_gateway_target(&raw_url)?;

    let accept = request
        .accept
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty() && !contains_ctl(s) && s.len() <= 128)
        .unwrap_or("application/json");

    let token = request
        .bearer_token
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_owned)
        .or_else(|| {
            std::env::var("ATHENA_STUDIO_API_TOKEN")
                .ok()
                .map(|v| v.trim().to_owned())
                .filter(|v| !v.is_empty())
        });
    if let Some(ref tok) = token
        && contains_ctl(tok)
    {
        return Err("IPC_AUTH_FORBIDDEN: bearer token contains control characters".to_owned());
    }

    execute_loopback_http(
        &target,
        method,
        &path,
        request.body.as_deref(),
        accept,
        token.as_deref(),
    )
}

/// Authenticated Tauri v2 IPC bridge to loopback `athenad` HTTP or local Unix socket.
/// Eliminates browser WebView `Origin: tauri://localhost` CORS/allowlist rejections with zero SSRF.
#[tauri::command]
async fn athena_gateway_request(request: GatewayIpcRequest) -> Result<GatewayIpcResponse, String> {
    tauri::async_runtime::spawn_blocking(move || execute_gateway_ipc_request(request))
        .await
        .map_err(|e| format!("IPC_WORKER_JOIN_ERROR: {e}"))?
}

/// Launches the standalone Athena Studio Tauri v2 shell.
#[cfg_attr(mobile, tauri::mobile_entry_point)]
pub fn run() {
    tauri::Builder::default()
        .invoke_handler(tauri::generate_handler![athena_gateway_request])
        .run(tauri::generate_context!())
        .expect("error while running Athena Studio shell");
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::TcpListener;
    use std::thread;

    #[test]
    fn tauri_config_embeds_hardened_csp() {
        let conf: &str = include_str!("../tauri.conf.json");
        assert!(conf.contains("dev.athena.omega.studio"));
        assert!(conf.contains("object-src 'none'"));
        assert!(conf.contains("script-src 'self'"));
        assert!(conf.contains("img-src 'self' data: blob:"));
        assert!(conf.contains("style-src 'self' 'unsafe-inline'"));
    }

    #[test]
    fn loopback_target_parser_blocks_ssrf_and_external_hosts() {
        let ok_v4 = parse_loopback_gateway_target("http://127.0.0.1:8787").expect("v4 loopback");
        assert_eq!(ok_v4.host_header, "127.0.0.1:8787");
        let ok_lh = parse_loopback_gateway_target("http://localhost:9000/").expect("localhost");
        assert_eq!(ok_lh.socket_addr, SocketAddr::from(([127, 0, 0, 1], 9000)));
        let ok_v6 = parse_loopback_gateway_target("http://[::1]:8787").expect("v6 loopback");
        assert_eq!(ok_v6.host_header, "[::1]:8787");

        for blocked in [
            "http://169.254.169.254:80",
            "http://169.254.169.254/latest/meta-data/",
            "http://0.0.0.0:8787",
            "http://10.0.0.1:8787",
            "http://192.168.1.1:8787",
            "http://example.com:8787",
            "https://127.0.0.1:8787",
            "http://user:pass@127.0.0.1:8787",
            "http://127.0.0.1:0",
            "http://127.0.0.1:8787/extra",
            "file:///etc/passwd",
        ] {
            assert!(
                parse_loopback_gateway_target(blocked).is_err(),
                "expected SSRF/non-loopback target to be blocked: {blocked}"
            );
        }
    }

    #[test]
    fn path_and_method_validation_rejects_injection_and_outside_routes() {
        assert!(validate_ipc_path("/v2/health").is_ok());
        assert!(validate_ipc_path("/v2/design/diff").is_ok());
        assert!(validate_ipc_path("/openapi.json").is_ok());
        assert!(validate_ipc_path("/mcp").is_ok());

        for bad in [
            "/etc/passwd",
            "//169.254.169.254/latest",
            "/v2/health\r\nX-Injected: 1",
            "/v2/../etc/passwd",
            "v2/health",
        ] {
            assert!(
                validate_ipc_path(bad).is_err(),
                "expected path rejected: {bad}"
            );
        }
        assert!(validate_ipc_method("TRACE").is_err());
        assert!(validate_ipc_method("CONNECT").is_err());
    }

    #[test]
    fn loopback_http_ipc_omits_origin_injects_bearer_and_decodes_chunked_response() {
        let listener = TcpListener::bind("127.0.0.1:0").expect("bind loopback");
        let addr = listener.local_addr().expect("addr");

        let srv = thread::spawn(move || {
            let (mut sock, _) = listener.accept().expect("accept");
            let mut req_buf = Vec::new();
            let mut chunk = [0u8; 1024];
            loop {
                let n = sock.read(&mut chunk).expect("read");
                if n == 0 {
                    break;
                }
                req_buf.extend_from_slice(&chunk[..n]);
                if let Some(pos) = req_buf.windows(4).position(|w| w == b"\r\n\r\n") {
                    let hdr = String::from_utf8_lossy(&req_buf[..pos]);
                    let expected_len = hdr
                        .lines()
                        .find_map(|l| {
                            let (k, v) = l.split_once(':')?;
                            k.eq_ignore_ascii_case("content-length")
                                .then(|| v.trim().parse::<usize>().ok())
                                .flatten()
                        })
                        .unwrap_or(0);
                    if req_buf.len() >= pos + 4 + expected_len {
                        break;
                    }
                }
            }
            let req_text = String::from_utf8_lossy(&req_buf).into_owned();
            assert!(req_text.starts_with("POST /v2/design/diff HTTP/1.1\r\n"));
            assert!(
                !req_text.to_ascii_lowercase().contains("\r\norigin:"),
                "Tauri IPC MUST NOT send browser Origin header: {req_text}"
            );
            assert!(req_text.contains("Authorization: Bearer test-ipc-secret-token-32b!\r\n"));
            let body = r#"{"success":true,"ssim":0.995,"mismatchPercent":0.12}"#;
            let chunked = format!("{:x}\r\n{body}\r\n0\r\n\r\n", body.len());
            let resp = format!(
                "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nTransfer-Encoding: chunked\r\nConnection: close\r\n\r\n{chunked}"
            );
            sock.write_all(resp.as_bytes()).expect("write");
        });

        let res = execute_gateway_ipc_request(GatewayIpcRequest {
            method: "POST".to_owned(),
            path: "/v2/design/diff".to_owned(),
            body: Some(r#"{"width":4,"height":4}"#.to_owned()),
            accept: Some("application/json".to_owned()),
            gateway_url: Some(format!("http://{addr}")),
            socket_path: None,
            bearer_token: Some("test-ipc-secret-token-32b!".to_owned()),
        })
        .expect("ipc response");

        srv.join().expect("server thread");
        assert_eq!(res.status, 200);
        assert!(res.ok);
        let parsed: serde_json::Value = serde_json::from_str(&res.body).expect("json body");
        assert_eq!(parsed["success"], serde_json::json!(true));
        assert_eq!(parsed["ssim"], serde_json::json!(0.995));
    }

    #[cfg(unix)]
    #[test]
    fn unix_socket_ipc_roundtrip_and_symlink_rejection() {
        use std::os::unix::net::UnixListener;

        let dir = std::env::temp_dir().join(format!("athena-tauri-uds-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).expect("mkdir");
        let sock_path = dir.join("athenad.sock");
        let symlink_path = dir.join("link.sock");

        let listener = UnixListener::bind(&sock_path).expect("bind uds");
        std::os::unix::fs::symlink(&sock_path, &symlink_path).expect("symlink");

        // Symlink MUST be rejected fail-closed
        let sym_res = execute_gateway_ipc_request(GatewayIpcRequest {
            method: "GET".to_owned(),
            path: "/v2/health".to_owned(),
            body: None,
            accept: None,
            gateway_url: None,
            socket_path: Some(symlink_path.to_string_lossy().into_owned()),
            bearer_token: None,
        });
        assert!(sym_res.is_err(), "symlink socket must be rejected");

        let srv = thread::spawn(move || {
            let (mut s, _) = listener.accept().expect("accept uds");
            let mut line = String::new();
            let mut rdr = BufReader::new(&mut s);
            rdr.read_line(&mut line).expect("read uds line");
            let req: serde_json::Value = serde_json::from_str(line.trim()).expect("uds req json");
            assert_eq!(req["method"], serde_json::json!("health"));
            s.write_all(b"{\"id\":\"tauri-ipc-1\",\"ok\":true,\"result\":{\"status\":\"ok\"}}\n")
                .expect("write uds");
        });

        let ok_res = execute_gateway_ipc_request(GatewayIpcRequest {
            method: "GET".to_owned(),
            path: "/v2/health".to_owned(),
            body: None,
            accept: None,
            gateway_url: None,
            socket_path: Some(sock_path.to_string_lossy().into_owned()),
            bearer_token: None,
        })
        .expect("uds health ok");
        srv.join().expect("uds srv");
        assert_eq!(ok_res.status, 200);
        let parsed: serde_json::Value = serde_json::from_str(&ok_res.body).expect("uds json");
        assert_eq!(parsed["status"], serde_json::json!("ok"));
        assert_eq!(parsed["success"], serde_json::json!(true));

        let _ = std::fs::remove_dir_all(&dir);
    }
}
