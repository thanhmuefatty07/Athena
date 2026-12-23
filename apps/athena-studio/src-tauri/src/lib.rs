#![forbid(unsafe_code)]

use serde::{Deserialize, Serialize};
use std::io::{BufRead, BufReader, Read, Write};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr, TcpStream};
use std::time::Duration;

const DEFAULT_GATEWAY_URL: &str = "http://127.0.0.1:8787";
const MAX_PATH_BYTES: usize = 2_048;
const MAX_BEARER_TOKEN_BYTES: usize = 4_096;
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
    #[serde(default)]
    pub mcp_protocol_version: Option<String>,
    #[serde(default)]
    pub mcp_session_id: Option<String>,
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

fn is_allowed_ipc_namespace(path_only: &str) -> bool {
    path_only.starts_with("/v2/")
        || path_only == "/mcp"
        || path_only.starts_with("/mcp/")
        || path_only.starts_with("/utcp/")
        || path_only.starts_with("/.well-known/")
        || path_only == "/openapi.json"
        || path_only == "/llms.txt"
        || path_only == "/auth.md"
        || path_only == "/healthz"
}

fn hex_digit_value(b: u8) -> Option<u8> {
    match b {
        b'0'..=b'9' => Some(b - b'0'),
        b'a'..=b'f' => Some(b - b'a' + 10),
        b'A'..=b'F' => Some(b - b'A' + 10),
        _ => None,
    }
}

fn percent_decode_once(input: &[u8]) -> (Vec<u8>, bool) {
    let mut out = Vec::with_capacity(input.len());
    let mut i = 0usize;
    let mut changed = false;
    while i < input.len() {
        if input[i] == b'%'
            && i + 2 < input.len()
            && let (Some(hi), Some(lo)) =
                (hex_digit_value(input[i + 1]), hex_digit_value(input[i + 2]))
        {
            out.push((hi << 4) | lo);
            i += 3;
            changed = true;
        } else {
            out.push(input[i]);
            i += 1;
        }
    }
    (out, changed)
}

fn validate_ipc_path(raw: &str) -> Result<String, String> {
    let trimmed = raw.trim();
    if trimmed.is_empty()
        || trimmed.len() > MAX_PATH_BYTES
        || !trimmed.starts_with('/')
        || trimmed.starts_with("//")
        || trimmed.contains('\\')
        || trimmed.contains("..")
        || trimmed.contains('#')
        || trimmed
            .bytes()
            .any(|b| b.is_ascii_control() || b.is_ascii_whitespace())
    {
        return Err("IPC_PATH_FORBIDDEN: invalid gateway request path".to_owned());
    }
    let path_only = trimmed.split('?').next().unwrap_or(trimmed);
    if !is_allowed_ipc_namespace(path_only) {
        return Err(format!(
            "IPC_PATH_FORBIDDEN: path `{path_only}` is outside Athena gateway namespace"
        ));
    }
    let mut decoded = path_only.to_owned();
    for _ in 0..3 {
        let (next_bytes, changed) = percent_decode_once(decoded.as_bytes());
        if !changed {
            break;
        }
        if next_bytes.iter().any(|b| b.is_ascii_control()) {
            return Err(
                "IPC_PATH_FORBIDDEN: percent-decoded path contains control characters".to_owned(),
            );
        }
        let next_str = String::from_utf8(next_bytes).map_err(|_| {
            "IPC_PATH_FORBIDDEN: percent-decoded path contains invalid UTF-8".to_owned()
        })?;
        if next_str.starts_with("//")
            || next_str.contains('\\')
            || next_str.contains("..")
            || next_str.contains('#')
        {
            return Err("IPC_PATH_FORBIDDEN: invalid percent-decoded gateway path".to_owned());
        }
        if !is_allowed_ipc_namespace(&next_str) {
            return Err(format!(
                "IPC_PATH_FORBIDDEN: decoded path `{next_str}` is outside Athena gateway namespace"
            ));
        }
        decoded = next_str;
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
    let authority = if trimmed.len() >= 7 && trimmed[..7].eq_ignore_ascii_case("http://") {
        &trimmed[7..]
    } else {
        return Err(
            "IPC_TARGET_FORBIDDEN: only loopback http:// gatewayUrl is permitted".to_owned(),
        );
    };
    if authority.is_empty()
        || authority.contains('@')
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
        if ip != Ipv6Addr::LOCALHOST {
            return Err("IPC_TARGET_FORBIDDEN: only [::1] IPv6 loopback is permitted".to_owned());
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
        if ip != Ipv4Addr::LOCALHOST {
            return Err(
                "IPC_TARGET_FORBIDDEN: only 127.0.0.1 IPv4 loopback is permitted".to_owned(),
            );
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
    let mut saw_eof = false;
    while idx < raw.len() {
        let Some(rel_crlf) = raw[idx..].windows(2).position(|w| w == b"\r\n") else {
            return Err("IPC_HTTP_ERROR: truncated chunked encoding header".to_owned());
        };
        let size_line = std::str::from_utf8(&raw[idx..idx + rel_crlf])
            .map_err(|_| "IPC_HTTP_ERROR: invalid UTF-8 chunk size".to_owned())?;
        let hex_part = size_line.split(';').next().unwrap_or("").trim();
        if hex_part.is_empty() || !hex_part.bytes().all(|b| b.is_ascii_hexdigit()) {
            return Err("IPC_HTTP_ERROR: invalid chunk size hex".to_owned());
        }
        let chunk_len = usize::from_str_radix(hex_part, 16)
            .map_err(|_| "IPC_HTTP_ERROR: chunk size overflow".to_owned())?;
        idx += rel_crlf + 2;
        if chunk_len == 0 {
            let tail = &raw[idx..];
            let valid_trailer_end =
                tail.starts_with(b"\r\n") || tail.windows(4).any(|w| w == b"\r\n\r\n");
            if !valid_trailer_end {
                return Err("IPC_HTTP_ERROR: truncated chunked trailer terminator".to_owned());
            }
            saw_eof = true;
            break;
        }
        if out.len().saturating_add(chunk_len) > MAX_RESPONSE_BODY_BYTES {
            return Err("IPC_RESPONSE_TOO_LARGE: chunked body exceeded limit".to_owned());
        }
        let chunk_end = idx
            .checked_add(chunk_len)
            .and_then(|end| end.checked_add(2))
            .ok_or_else(|| "IPC_HTTP_ERROR: chunk bounds overflow".to_owned())?;
        if chunk_end > raw.len() {
            return Err("IPC_HTTP_ERROR: truncated chunk payload".to_owned());
        }
        if &raw[idx + chunk_len..idx + chunk_len + 2] != b"\r\n" {
            return Err("IPC_HTTP_ERROR: missing CRLF after chunk payload".to_owned());
        }
        out.extend_from_slice(&raw[idx..idx + chunk_len]);
        idx = chunk_end;
    }
    if !saw_eof {
        return Err("IPC_HTTP_ERROR: truncated chunked body (missing 0 terminator)".to_owned());
    }
    Ok(out)
}

fn validate_optional_header(name: &str, value: Option<&str>) -> Result<Option<String>, String> {
    let Some(raw) = value.map(str::trim).filter(|s| !s.is_empty()) else {
        return Ok(None);
    };
    if raw.len() > 256 || contains_ctl(raw) {
        return Err(format!(
            "IPC_HEADER_FORBIDDEN: invalid `{name}` header value"
        ));
    }
    Ok(Some(raw.to_owned()))
}

#[allow(clippy::too_many_arguments)]
fn execute_loopback_http(
    target: &LoopbackTarget,
    method: &str,
    path: &str,
    body: Option<&str>,
    accept: &str,
    bearer_token: Option<&str>,
    mcp_protocol_version: Option<&str>,
    mcp_session_id: Option<&str>,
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
    if let Some(ver) = mcp_protocol_version {
        req_buf.push_str(&format!("MCP-Protocol-Version: {ver}\r\n"));
    }
    if let Some(sid) = mcp_session_id {
        req_buf.push_str(&format!("Mcp-Session-Id: {sid}\r\n"));
    }
    if !body_bytes.is_empty() {
        req_buf.push_str(&format!(
            "Content-Type: application/json\r\nContent-Length: {}\r\n",
            body_bytes.len()
        ));
    } else if method == "POST" {
        req_buf.push_str("Content-Length: 0\r\n");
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
    let mut content_length: Option<usize> = None;
    for line in lines {
        if let Some((k, v)) = line.split_once(':') {
            if k.eq_ignore_ascii_case("content-type") {
                content_type = v.trim().to_owned();
            } else if k.eq_ignore_ascii_case("transfer-encoding")
                && v.to_ascii_lowercase().contains("chunked")
            {
                is_chunked = true;
            } else if k.eq_ignore_ascii_case("content-length") {
                let parsed_cl = v
                    .trim()
                    .parse::<usize>()
                    .map_err(|_| "IPC_HTTP_ERROR: invalid Content-Length header".to_owned())?;
                if parsed_cl > MAX_RESPONSE_BODY_BYTES {
                    return Err("IPC_RESPONSE_TOO_LARGE: Content-Length exceeded 8 MiB".to_owned());
                }
                if let Some(prev) = content_length
                    && prev != parsed_cl
                {
                    return Err("IPC_HTTP_ERROR: conflicting duplicate Content-Length".to_owned());
                }
                content_length = Some(parsed_cl);
            }
        }
    }

    let raw_body = &raw_resp[header_end + 4..];
    let decoded = if is_chunked {
        decode_chunked_body(raw_body)?
    } else if let Some(expected_len) = content_length {
        if raw_body.len() < expected_len {
            return Err("IPC_HTTP_ERROR: truncated HTTP response body".to_owned());
        }
        raw_body[..expected_len].to_vec()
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
fn verify_no_symlink_ancestors(path: &std::path::Path) -> Result<(), String> {
    use std::path::{Component, PathBuf};

    let mut cur = PathBuf::new();
    for comp in path.components() {
        cur.push(comp.as_os_str());
        if matches!(comp, Component::RootDir) {
            continue;
        }
        #[cfg(target_os = "macos")]
        if cur == std::path::Path::new("/tmp")
            || cur == std::path::Path::new("/var")
            || cur == std::path::Path::new("/etc")
        {
            continue;
        }
        let meta = std::fs::symlink_metadata(&cur)
            .map_err(|e| format!("IPC_UDS_UNAVAILABLE: cannot stat `{}`: {e}", cur.display()))?;
        if meta.file_type().is_symlink() {
            return Err(format!(
                "IPC_UDS_FORBIDDEN: symlink component rejected at `{}`",
                cur.display()
            ));
        }
    }
    Ok(())
}

#[cfg(unix)]
fn normalize_uds_params(params: &mut serde_json::Value) {
    let Some(obj) = params.as_object_mut() else {
        return;
    };
    const RENAMES: &[(&str, &str)] = &[
        ("baseUrl", "base_url"),
        ("onlyMainContent", "only_main_content"),
        ("bypassCache", "bypass_cache"),
        ("contentBase64", "content_base64"),
        ("contentType", "content_type"),
    ];
    for (camel, snake) in RENAMES {
        if !obj.contains_key(*snake)
            && let Some(val) = obj.remove(*camel)
        {
            obj.insert((*snake).to_owned(), val);
        }
    }
}

#[cfg(unix)]
fn validate_uds_socket_meta(meta: &std::fs::Metadata) -> Result<(), String> {
    use std::os::unix::fs::{FileTypeExt, MetadataExt};

    if meta.file_type().is_symlink() || !meta.file_type().is_socket() {
        return Err(
            "IPC_UDS_FORBIDDEN: target must be a non-symlink Unix domain socket".to_owned(),
        );
    }
    if meta.mode() & 0o077 != 0 {
        return Err(
            "IPC_UDS_FORBIDDEN: socket permissions must disallow group/other access".to_owned(),
        );
    }
    #[cfg(target_os = "linux")]
    {
        let my_uid = std::fs::metadata("/proc/self")
            .map_err(|e| format!("IPC_UDS_FORBIDDEN: cannot determine process UID: {e}"))?
            .uid();
        if meta.uid() != my_uid {
            return Err("IPC_UDS_FORBIDDEN: socket owner UID mismatch".to_owned());
        }
    }
    // Non-Linux (macOS) `euid` check is deferred to PR 2 (requires `rustix` dep because
    // `unsafe_code = "forbid"` forbids `libc::geteuid()` and Cargo.lock is frozen).
    // The 0600 mode check above applies on all Unix platforms.
    Ok(())
}

#[cfg(unix)]
fn execute_local_uds(
    socket_path: &str,
    method: &str,
    path: &str,
    body: Option<&str>,
) -> Result<GatewayIpcResponse, String> {
    use std::os::unix::net::UnixStream;
    use std::path::{Component, Path};

    if let Some(raw_body) = body
        && raw_body.len() > MAX_REQUEST_BODY_BYTES
    {
        return Err("IPC_BODY_TOO_LARGE: request body exceeded 4 MiB limit".to_owned());
    }

    let trimmed = socket_path.trim();
    if trimmed.is_empty() || contains_ctl(trimmed) {
        return Err("IPC_UDS_FORBIDDEN: invalid socket path".to_owned());
    }
    let p = Path::new(trimmed);
    if !p.is_absolute() || p.components().any(|c| matches!(c, Component::ParentDir)) {
        return Err("IPC_UDS_FORBIDDEN: socket path must be absolute without `..`".to_owned());
    }
    verify_no_symlink_ancestors(p)?;
    let meta = std::fs::symlink_metadata(p)
        .map_err(|e| format!("IPC_UDS_UNAVAILABLE: cannot stat socket: {e}"))?;
    validate_uds_socket_meta(&meta)?;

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
    let mut params: serde_json::Value = match body {
        Some(raw) if !raw.trim().is_empty() => {
            serde_json::from_str(raw).map_err(|e| format!("IPC_UDS_INVALID_JSON: {e}"))?
        }
        _ => serde_json::json!({}),
    };
    normalize_uds_params(&mut params);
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
    let mut reader = BufReader::new(
        stream
            .try_clone()
            .map_err(|e| format!("IPC_UDS_CLONE: {e}"))?
            .take(MAX_RESPONSE_BODY_BYTES as u64),
    );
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
            let needs_info = inner
                .as_object()
                .is_some_and(|o| !o.contains_key("version") || !o.contains_key("parser_backend"));
            if needs_info {
                let info_req = "{\"id\":\"tauri-ipc-2\",\"method\":\"info\",\"params\":{}}\n";
                if stream.write_all(info_req.as_bytes()).is_ok() && stream.flush().is_ok() {
                    let mut info_line = String::new();
                    if reader.read_line(&mut info_line).is_ok()
                        && let Ok(info_json) =
                            serde_json::from_str::<serde_json::Value>(info_line.trim())
                        && info_json.get("ok").and_then(serde_json::Value::as_bool) == Some(true)
                        && let (Some(dst), Some(src)) = (
                            inner.as_object_mut(),
                            info_json
                                .get("result")
                                .and_then(serde_json::Value::as_object),
                        )
                    {
                        for k in ["version", "parser_backend", "tls_backend"] {
                            if let Some(v) = src.get(k) {
                                dst.entry(k.to_owned()).or_insert_with(|| v.clone());
                            }
                        }
                    }
                }
            }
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

fn validate_bearer_token(token: &str) -> Result<(), String> {
    if contains_ctl(token) {
        return Err("IPC_AUTH_FORBIDDEN: bearer token contains control characters".to_owned());
    }
    if token.len() > MAX_BEARER_TOKEN_BYTES {
        return Err(format!(
            "IPC_AUTH_FORBIDDEN: bearer token exceeded {MAX_BEARER_TOKEN_BYTES} byte limit"
        ));
    }
    Ok(())
}

/// Resolves the bearer token for a loopback IPC request, binding the `ATHENA_STUDIO_API_TOKEN`
/// environment fallback strictly to the configured `ATHENA_GATEWAY_URL` (or `DEFAULT_GATEWAY_URL`).
fn resolve_ipc_bearer_token(
    request_token: Option<&str>,
    target: &LoopbackTarget,
    env_gateway_url: Option<&str>,
    env_token: Option<&str>,
) -> Option<String> {
    if let Some(tok) = request_token.map(str::trim).filter(|s| !s.is_empty()) {
        return Some(tok.to_owned());
    }
    let trusted_raw = env_gateway_url
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .unwrap_or(DEFAULT_GATEWAY_URL);
    let trusted_target = parse_loopback_gateway_target(trusted_raw).ok()?;
    if trusted_target != *target {
        return None;
    }
    env_token
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_owned)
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

    let explicit_url = request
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
        });

    if explicit_url.is_none()
        && let Ok(env_sock) = std::env::var("ATHENA_UDS_SOCKET")
        && !env_sock.trim().is_empty()
    {
        return execute_local_uds(&env_sock, method, &path, request.body.as_deref());
    }

    let raw_url = explicit_url.unwrap_or_else(|| DEFAULT_GATEWAY_URL.to_owned());
    let target = parse_loopback_gateway_target(&raw_url)?;

    let accept = request
        .accept
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty() && !contains_ctl(s) && s.len() <= 128)
        .unwrap_or("application/json");
    let mcp_proto = validate_optional_header(
        "MCP-Protocol-Version",
        request.mcp_protocol_version.as_deref(),
    )?;
    let mcp_sid = validate_optional_header("Mcp-Session-Id", request.mcp_session_id.as_deref())?;

    let env_gateway_url = std::env::var("ATHENA_GATEWAY_URL").ok();
    let env_token = std::env::var("ATHENA_STUDIO_API_TOKEN").ok();
    let token = resolve_ipc_bearer_token(
        request.bearer_token.as_deref(),
        &target,
        env_gateway_url.as_deref(),
        env_token.as_deref(),
    );
    if let Some(ref tok) = token {
        validate_bearer_token(tok)?;
    }

    execute_loopback_http(
        &target,
        method,
        &path,
        request.body.as_deref(),
        accept,
        token.as_deref(),
        mcp_proto.as_deref(),
        mcp_sid.as_deref(),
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
        assert!(conf.contains("default-src 'self';"));
        assert!(conf.contains("connect-src 'self' http://127.0.0.1:* ws://127.0.0.1:*;"));
        assert!(conf.contains("object-src 'none'"));
        assert!(conf.contains("script-src 'self'"));
        assert!(conf.contains("img-src 'self' data: blob:"));
        assert!(conf.contains("style-src 'self' 'unsafe-inline'"));
        assert!(conf.contains("base-uri 'none'"));
        assert!(conf.contains("form-action 'none'"));
        assert!(conf.contains("frame-ancestors 'none'"));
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
            mcp_protocol_version: None,
            mcp_session_id: None,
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
        use std::os::unix::fs::PermissionsExt;
        use std::os::unix::net::UnixListener;

        let dir = std::env::temp_dir().join(format!("athena-tauri-uds-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).expect("mkdir");
        let sock_path = dir.join("athenad.sock");
        let symlink_path = dir.join("link.sock");

        let listener = UnixListener::bind(&sock_path).expect("bind uds");
        std::fs::set_permissions(&sock_path, std::fs::Permissions::from_mode(0o600))
            .expect("chmod uds 0600");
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
            mcp_protocol_version: None,
            mcp_session_id: None,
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
            mcp_protocol_version: None,
            mcp_session_id: None,
        })
        .expect("uds health ok");
        srv.join().expect("uds srv");
        assert_eq!(ok_res.status, 200);
        let parsed: serde_json::Value = serde_json::from_str(&ok_res.body).expect("uds json");
        assert_eq!(parsed["status"], serde_json::json!("ok"));
        assert_eq!(parsed["success"], serde_json::json!(true));

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn chunked_and_http_edge_cases_and_strict_127_0_0_1_guard() {
        assert!(parse_loopback_gateway_target("HTTP://127.0.0.1:8787").is_ok());
        assert!(parse_loopback_gateway_target("http://127.0.0.2:8787").is_err());
        assert!(parse_loopback_gateway_target("http://[::ffff:127.0.0.1]:8787").is_err());
        assert!(validate_ipc_path("/v2/health#frag").is_err());

        assert_eq!(
            decode_chunked_body(b"4;ext=1\r\n{\"a\"\r\n3\r\n:1}\r\n0\r\nX-Trailer: ok\r\n\r\n")
                .unwrap(),
            b"{\"a\":1}"
        );
        for bad in [
            &b""[..],
            b"5\r\nhello\r\n",
            b"5\r\nhelloXX0\r\n\r\n",
            b"0\r\n",
            b"0\r\nX-Trailer: noend\r\n",
            b"zz\r\nhi\r\n0\r\n\r\n",
            b"+5\r\nhello\r\n0\r\n\r\n",
            b"10\r\nshort\r\n0\r\n\r\n",
        ] {
            assert!(
                decode_chunked_body(bad).is_err(),
                "expected malformed/truncated chunked body to fail: {:?}",
                String::from_utf8_lossy(bad)
            );
        }

        // Empty POST sends Content-Length: 0 and truncated Content-Length response fails closed
        let listener = TcpListener::bind("127.0.0.1:0").expect("bind loopback");
        let addr = listener.local_addr().expect("addr");
        let srv = thread::spawn(move || {
            let (mut sock, _) = listener.accept().expect("accept");
            let mut req_buf = Vec::new();
            let mut chunk = [0u8; 1024];
            while let Ok(n) = sock.read(&mut chunk) {
                if n == 0 {
                    break;
                }
                req_buf.extend_from_slice(&chunk[..n]);
                if req_buf.windows(4).any(|w| w == b"\r\n\r\n") {
                    break;
                }
            }
            let req_text = String::from_utf8_lossy(&req_buf);
            assert!(req_text.contains("Content-Length: 0\r\n"));
            let resp = "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: 50\r\nConnection: close\r\n\r\n{\"short\":1}";
            sock.write_all(resp.as_bytes()).expect("write");
        });

        let err = execute_gateway_ipc_request(GatewayIpcRequest {
            method: "POST".to_owned(),
            path: "/v2/skills/verify".to_owned(),
            body: None,
            accept: None,
            gateway_url: Some(format!("http://{addr}")),
            socket_path: None,
            bearer_token: None,
            mcp_protocol_version: None,
            mcp_session_id: None,
        })
        .expect_err("truncated Content-Length must fail closed");
        srv.join().expect("srv");
        assert!(err.contains("truncated"), "unexpected err: {err}");
    }

    #[cfg(unix)]
    #[test]
    fn uds_rejects_symlink_parent_dir_and_normalizes_camel_case_and_enriches_health() {
        use std::os::unix::fs::PermissionsExt;
        use std::os::unix::net::UnixListener;

        let dir = std::env::temp_dir().join(format!("athena-tauri-uds-adv-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        let real_sub = dir.join("real");
        std::fs::create_dir_all(&real_sub).expect("mkdir");
        let sock_path = real_sub.join("athenad.sock");
        let sym_dir = dir.join("link_dir");

        let listener = UnixListener::bind(&sock_path).expect("bind uds");
        std::fs::set_permissions(&sock_path, std::fs::Permissions::from_mode(0o600))
            .expect("chmod uds 0600");
        std::os::unix::fs::symlink(&real_sub, &sym_dir).expect("symlink dir");

        let blocked = execute_gateway_ipc_request(GatewayIpcRequest {
            method: "GET".to_owned(),
            path: "/v2/health".to_owned(),
            body: None,
            accept: None,
            gateway_url: None,
            socket_path: Some(sym_dir.join("athenad.sock").to_string_lossy().into_owned()),
            bearer_token: None,
            mcp_protocol_version: None,
            mcp_session_id: None,
        });
        assert!(
            blocked.is_err(),
            "symlink parent directory must be rejected"
        );

        let srv = thread::spawn(move || {
            let (mut s, _) = listener.accept().expect("accept1");
            let mut rdr = BufReader::new(s.try_clone().expect("clone"));
            let mut l1 = String::new();
            rdr.read_line(&mut l1).expect("read1");
            s.write_all(b"{\"id\":\"tauri-ipc-1\",\"ok\":true,\"result\":{\"status\":\"ok\"}}\n")
                .expect("write1");
            let mut l2 = String::new();
            rdr.read_line(&mut l2).expect("read2");
            let q2: serde_json::Value = serde_json::from_str(l2.trim()).expect("json2");
            assert_eq!(q2["method"], serde_json::json!("info"));
            s.write_all(b"{\"id\":\"tauri-ipc-2\",\"ok\":true,\"result\":{\"version\":\"0.1.0\",\"parser_backend\":\"html5ever\",\"tls_backend\":\"rustls-aws-lc\"}}\n")
                .expect("write2");
            drop(s);

            let (mut s2, _) = listener.accept().expect("accept2");
            let mut rdr2 = BufReader::new(s2.try_clone().expect("clone2"));
            let mut l3 = String::new();
            rdr2.read_line(&mut l3).expect("read3");
            let q3: serde_json::Value = serde_json::from_str(l3.trim()).expect("json3");
            assert_eq!(
                q3["params"]["base_url"],
                serde_json::json!("https://docs.example.org/")
            );
            assert_eq!(q3["params"]["only_main_content"], serde_json::json!(false));
            s2.write_all(
                b"{\"id\":\"tauri-ipc-1\",\"ok\":true,\"result\":{\"markdown\":\"# Ok\"}}\n",
            )
            .expect("write3");
        });

        let h = execute_gateway_ipc_request(GatewayIpcRequest {
            method: "GET".to_owned(),
            path: "/v2/health".to_owned(),
            body: None,
            accept: None,
            gateway_url: None,
            socket_path: Some(sock_path.to_string_lossy().into_owned()),
            bearer_token: None,
            mcp_protocol_version: None,
            mcp_session_id: None,
        })
        .expect("health");
        let hj: serde_json::Value = serde_json::from_str(&h.body).unwrap();
        assert_eq!(hj["version"], serde_json::json!("0.1.0"));
        assert_eq!(hj["parser_backend"], serde_json::json!("html5ever"));

        let e = execute_gateway_ipc_request(GatewayIpcRequest {
            method: "POST".to_owned(),
            path: "/v2/extract".to_owned(),
            body: Some(r#"{"html":"<h1>Ok</h1>","baseUrl":"https://docs.example.org/","onlyMainContent":false}"#.to_owned()),
            accept: None,
            gateway_url: None,
            socket_path: Some(sock_path.to_string_lossy().into_owned()),
            bearer_token: None,
            mcp_protocol_version: None,
            mcp_session_id: None,
        })
        .expect("extract");
        srv.join().expect("srv");
        let ej: serde_json::Value = serde_json::from_str(&e.body).unwrap();
        assert_eq!(ej["data"]["markdown"], serde_json::json!("# Ok"));
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn wave5c_studio_ipc_001_env_token_bound_strictly_to_trusted_gateway_target() {
        let default_target =
            parse_loopback_gateway_target(DEFAULT_GATEWAY_URL).expect("default target");
        let localhost_default =
            parse_loopback_gateway_target("http://localhost:8787").expect("localhost default");
        let attacker_port =
            parse_loopback_gateway_target("http://127.0.0.1:9999").expect("other port");
        let ipv6_other = parse_loopback_gateway_target("http://[::1]:8787").expect("ipv6 target");
        let secret = "athena-studio-secret-token-wave5c";

        // Default trusted target receives env fallback
        assert_eq!(
            resolve_ipc_bearer_token(None, &default_target, None, Some(secret)).as_deref(),
            Some(secret)
        );
        // Canonical alias `localhost:8787` resolves to identical `127.0.0.1:8787`
        assert_eq!(
            resolve_ipc_bearer_token(None, &localhost_default, None, Some(secret)).as_deref(),
            Some(secret)
        );
        // Overridden loopback port or IPv6 host MUST NOT receive env fallback
        assert_eq!(
            resolve_ipc_bearer_token(None, &attacker_port, None, Some(secret)),
            None
        );
        assert_eq!(
            resolve_ipc_bearer_token(None, &ipv6_other, None, Some(secret)),
            None
        );
        // When ATHENA_GATEWAY_URL points to custom port, ONLY that port gets the env token
        assert_eq!(
            resolve_ipc_bearer_token(
                None,
                &attacker_port,
                Some("http://127.0.0.1:9999"),
                Some(secret)
            )
            .as_deref(),
            Some(secret)
        );
        assert_eq!(
            resolve_ipc_bearer_token(
                None,
                &default_target,
                Some("http://127.0.0.1:9999"),
                Some(secret)
            ),
            None
        );
        // Explicit per-request bearer token still wins
        assert_eq!(
            resolve_ipc_bearer_token(Some("explicit"), &attacker_port, None, Some(secret))
                .as_deref(),
            Some("explicit")
        );
    }

    #[test]
    fn studio_ipc_002_percent_decode_and_bearer_cap() {
        assert!(validate_ipc_path("/v2/extract").is_ok());
        assert!(validate_ipc_path("/v2/items/100%25").is_ok());
        assert!(validate_ipc_path("/v2/%ZZ/ok").is_ok());
        assert!(validate_ipc_path("/v2/%2").is_ok());

        for bad in [
            "/v2/%2e%2e/admin",
            "/v2/%2E%2E/admin",
            "/v2/%252e%252e/admin",
            "/v2/%25252e%25252e/admin",
            "/v2/%5cfoo",
            "/v2/%255cfoo",
            "/v2/%00foo",
            "/v2/%0d%0afoo",
            "/v2/%23frag",
        ] {
            let err = validate_ipc_path(bad).expect_err("encoded traversal/ctl must be rejected");
            assert!(err.starts_with("IPC_PATH_FORBIDDEN:"), "got: {err}");
        }

        let valid_64 = "a".repeat(64);
        assert!(validate_bearer_token(&valid_64).is_ok());
        let valid_max = "b".repeat(MAX_BEARER_TOKEN_BYTES);
        assert!(validate_bearer_token(&valid_max).is_ok());

        let too_long = "c".repeat(MAX_BEARER_TOKEN_BYTES + 1);
        let err = validate_bearer_token(&too_long).expect_err("oversized bearer must fail");
        assert!(err.starts_with("IPC_AUTH_FORBIDDEN:"), "got: {err}");

        let ipc_err = execute_gateway_ipc_request(GatewayIpcRequest {
            method: "GET".to_owned(),
            path: "/v2/health".to_owned(),
            body: None,
            accept: None,
            gateway_url: Some(DEFAULT_GATEWAY_URL.to_owned()),
            socket_path: None,
            bearer_token: Some(too_long),
            mcp_protocol_version: None,
            mcp_session_id: None,
        })
        .expect_err("oversized bearer must fail before connect");
        assert!(ipc_err.starts_with("IPC_AUTH_FORBIDDEN:"), "got: {ipc_err}");
    }

    #[cfg(unix)]
    #[test]
    fn studio_ipc_002_uds_rejects_group_or_world_accessible_socket() {
        use std::os::unix::fs::PermissionsExt;
        use std::os::unix::net::UnixListener;

        let dir =
            std::env::temp_dir().join(format!("athena-tauri-uds-mode-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).expect("mkdir");
        let sock_path = dir.join("athenad.sock");
        let _listener = UnixListener::bind(&sock_path).expect("bind uds");

        for bad_mode in [0o666u32, 0o644u32] {
            std::fs::set_permissions(&sock_path, std::fs::Permissions::from_mode(bad_mode))
                .expect("chmod bad mode");
            let meta = std::fs::symlink_metadata(&sock_path).expect("stat");
            let meta_err =
                validate_uds_socket_meta(&meta).expect_err("permissive socket must be rejected");
            assert!(
                meta_err.starts_with("IPC_UDS_FORBIDDEN:"),
                "mode {bad_mode:o}: {meta_err}"
            );
            let ipc_err = execute_gateway_ipc_request(GatewayIpcRequest {
                method: "GET".to_owned(),
                path: "/v2/health".to_owned(),
                body: None,
                accept: None,
                gateway_url: None,
                socket_path: Some(sock_path.to_string_lossy().into_owned()),
                bearer_token: None,
                mcp_protocol_version: None,
                mcp_session_id: None,
            })
            .expect_err("permissive socket IPC must be rejected");
            assert!(
                ipc_err.starts_with("IPC_UDS_FORBIDDEN:"),
                "mode {bad_mode:o}: {ipc_err}"
            );
        }

        std::fs::set_permissions(&sock_path, std::fs::Permissions::from_mode(0o600))
            .expect("chmod 0600");
        let good_meta = std::fs::symlink_metadata(&sock_path).expect("stat 0600");
        assert!(validate_uds_socket_meta(&good_meta).is_ok());

        let _ = std::fs::remove_dir_all(&dir);
    }
}
