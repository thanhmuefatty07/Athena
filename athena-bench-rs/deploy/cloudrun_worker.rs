//! Lightweight pure-Rust HTTP `/health` & `/bench` Cloud Run worker for Athena-CloudBench v6 W5v6.
//!
//! Zero external crates, `#![forbid(unsafe_code)]`, sub-50ms cold start on Debian 13 slim.
//! Supports `--healthcheck` for distroless/slim Docker `HEALTHCHECK` without `curl`.

#![forbid(unsafe_code)]

use std::collections::HashMap;
use std::env;
use std::fs;
use std::io::{Read, Write};
use std::net::{IpAddr, SocketAddr, TcpListener, TcpStream, ToSocketAddrs};
use std::process;
use std::sync::OnceLock;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::thread;
use std::time::{Duration, Instant};

static START_INSTANT: OnceLock<Instant> = OnceLock::new();
static COLD_START: AtomicBool = AtomicBool::new(true);
static REQUEST_SEQ: AtomicU64 = AtomicU64::new(0);

const MAX_REQUEST_BYTES: usize = 65_536;
const IO_TIMEOUT: Duration = Duration::from_secs(5);

fn main() {
    let args: Vec<String> = env::args().collect();
    if args.iter().any(|a| a == "--healthcheck") {
        let port = resolve_port();
        if run_healthcheck(port) {
            process::exit(0);
        }
        process::exit(1);
    }

    let _ = START_INSTANT.set(Instant::now());
    let port = resolve_port();
    let bind_addr = format!("0.0.0.0:{port}");
    let listener = TcpListener::bind(&bind_addr).unwrap_or_else(|err| {
        eprintln!("FATAL: failed to bind {bind_addr}: {err}");
        process::exit(1);
    });
    eprintln!(
        "athena-cloudrun-worker listening on {} (arch={}, egress_mode={})",
        bind_addr,
        env::consts::ARCH,
        egress_mode()
    );

    for stream in listener.incoming() {
        match stream {
            Ok(conn) => {
                thread::spawn(move || handle_connection(conn));
            }
            Err(err) => {
                eprintln!("accept error: {err}");
            }
        }
    }
}

fn resolve_port() -> u16 {
    env::var("PORT")
        .ok()
        .and_then(|s| s.trim().parse::<u16>().ok())
        .filter(|&p| p > 0)
        .unwrap_or(8080)
}

fn egress_mode() -> String {
    env::var("ATHENA_CLOUDRUN_EGRESS_MODE").unwrap_or_else(|_| "unknown".to_owned())
}

fn run_healthcheck(port: u16) -> bool {
    let addr = SocketAddr::from(([127, 0, 0, 1], port));
    let Ok(mut stream) = TcpStream::connect_timeout(&addr, Duration::from_secs(2)) else {
        return false;
    };
    let _ = stream.set_read_timeout(Some(Duration::from_secs(2)));
    let _ = stream.set_write_timeout(Some(Duration::from_secs(2)));
    if stream
        .write_all(b"GET /health HTTP/1.1\r\nHost: 127.0.0.1\r\nConnection: close\r\n\r\n")
        .is_err()
    {
        return false;
    }
    let mut resp = [0u8; 512];
    let Ok(n) = stream.read(&mut resp) else {
        return false;
    };
    let head = String::from_utf8_lossy(&resp[..n]);
    head.starts_with("HTTP/1.1 200")
}

fn handle_connection(mut stream: TcpStream) {
    let _ = stream.set_read_timeout(Some(IO_TIMEOUT));
    let _ = stream.set_write_timeout(Some(IO_TIMEOUT));
    let _ = stream.set_nodelay(true);

    let Some((method, target, body)) = read_http_request(&mut stream) else {
        let _ = write_json_response(
            &mut stream,
            400,
            "Bad Request",
            r#"{"error":"bad_request"}"#,
        );
        return;
    };

    let (path, query_str) = match target.split_once('?') {
        Some((p, q)) => (p, q),
        None => (target.as_str(), ""),
    };

    match (method.as_str(), path) {
        ("GET", "/health") | ("HEAD", "/health") => {
            let uptime_ms = START_INSTANT
                .get()
                .map(|t| t.elapsed().as_millis())
                .unwrap_or(0);
            let seq = REQUEST_SEQ.load(Ordering::Relaxed);
            let json = format!(
                "{{\"status\":\"ok\",\"service\":\"athena-v6-cloudrun-worker\",\"wave_id\":\"W5v6\",\"arch\":\"{}\",\"egress_mode\":\"{}\",\"pid\":{},\"uptime_ms\":{},\"requests_served\":{}}}",
                json_escape(env::consts::ARCH),
                json_escape(&egress_mode()),
                process::id(),
                uptime_ms,
                seq,
            );
            let _ = write_json_response(&mut stream, 200, "OK", &json);
        }
        ("GET", "/bench") | ("POST", "/bench") => {
            let params = parse_query(query_str);
            let kb: usize = params
                .get("kb")
                .and_then(|s| s.parse::<usize>().ok())
                .unwrap_or(180)
                .clamp(1, 2048);
            let iters: usize = params
                .get("iters")
                .and_then(|s| s.parse::<usize>().ok())
                .unwrap_or(4)
                .clamp(1, 64);

            let is_cold = COLD_START.swap(false, Ordering::AcqRel);
            let seq = REQUEST_SEQ.fetch_add(1, Ordering::Relaxed) + 1;

            let cpu_before = read_proc_cpu_us();
            let t0 = Instant::now();

            let input_html = if body.is_empty() {
                build_structured_html_payload(kb * 1024)
            } else {
                body
            };
            let mut extracted_bytes = 0usize;
            let mut digest = 0xcbf2_9ce4_8422_2325_u64;
            for _ in 0..iters {
                let (ext_len, h) = extract_and_hash_html(&input_html);
                extracted_bytes = ext_len;
                digest ^= h;
                digest = digest.wrapping_mul(0x0000_0100_0000_01b3);
            }

            let egress_probe_ms = params
                .get("egress_host")
                .filter(|s| !s.is_empty())
                .and_then(|h| probe_public_egress(h));

            let wall_us = t0.elapsed().as_micros() as u64;
            let cpu_after = read_proc_cpu_us();
            let worker_cpu_us = match (cpu_before, cpu_after) {
                (Some(b), Some(a)) if a >= b => a - b,
                _ => wall_us,
            };
            let rss_kib = read_proc_rss_kib().unwrap_or(0);
            let egress_json = match egress_probe_ms {
                Some(ms) => format!("{ms:.3}"),
                None => "null".to_owned(),
            };

            let json = format!(
                "{{\"status\":\"ok\",\"wave_id\":\"W5v6\",\"arch\":\"{}\",\"egress_mode\":\"{}\",\"cold_start\":{},\"request_seq\":{},\"input_bytes\":{},\"extracted_bytes\":{},\"iters\":{},\"wall_us\":{},\"worker_cpu_us\":{},\"rss_kib\":{},\"egress_probe_ms\":{},\"digest_hex\":\"{:016x}\"}}",
                json_escape(env::consts::ARCH),
                json_escape(&egress_mode()),
                is_cold,
                seq,
                input_html.len(),
                extracted_bytes,
                iters,
                wall_us,
                worker_cpu_us,
                rss_kib,
                egress_json,
                digest,
            );
            let _ = write_json_response(&mut stream, 200, "OK", &json);
        }
        _ => {
            let _ = write_json_response(&mut stream, 404, "Not Found", r#"{"error":"not_found"}"#);
        }
    }
}

fn read_http_request(stream: &mut TcpStream) -> Option<(String, String, Vec<u8>)> {
    let mut buf = Vec::with_capacity(2048);
    let mut chunk = [0u8; 2048];
    let mut header_end = None;

    while buf.len() < MAX_REQUEST_BYTES {
        let n = match stream.read(&mut chunk) {
            Ok(0) => break,
            Ok(n) => n,
            Err(_) => return None,
        };
        buf.extend_from_slice(&chunk[..n]);
        if let Some(pos) = find_header_end(&buf) {
            header_end = Some(pos);
            break;
        }
    }

    let head_end = header_end?;
    let head_str = std::str::from_utf8(&buf[..head_end]).ok()?;
    let mut lines = head_str.split("\r\n");
    let first = lines.next()?;
    let mut parts = first.split_whitespace();
    let method = parts.next()?.to_owned();
    let target = parts.next()?.to_owned();

    let mut content_len = 0usize;
    for line in lines {
        if let Some((k, v)) = line.split_once(':')
            && k.trim().eq_ignore_ascii_case("content-length")
        {
            content_len = v
                .trim()
                .parse::<usize>()
                .unwrap_or(0)
                .min(MAX_REQUEST_BYTES);
        }
    }

    let body_start = head_end + 4;
    let mut body = Vec::with_capacity(content_len);
    if body_start < buf.len() {
        body.extend_from_slice(&buf[body_start..]);
    }
    while body.len() < content_len {
        let rem = content_len - body.len();
        let to_read = rem.min(chunk.len());
        let n = match stream.read(&mut chunk[..to_read]) {
            Ok(0) => break,
            Ok(n) => n,
            Err(_) => break,
        };
        body.extend_from_slice(&chunk[..n]);
    }
    body.truncate(content_len);
    Some((method, target, body))
}

fn find_header_end(buf: &[u8]) -> Option<usize> {
    buf.windows(4).position(|w| w == b"\r\n\r\n")
}

fn write_json_response(
    stream: &mut TcpStream,
    status: u16,
    reason: &str,
    body: &str,
) -> std::io::Result<()> {
    let resp = format!(
        "HTTP/1.1 {status} {reason}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
        body.len()
    );
    stream.write_all(resp.as_bytes())?;
    stream.flush()
}

fn parse_query(query: &str) -> HashMap<String, String> {
    let mut out = HashMap::new();
    for pair in query.split('&') {
        if pair.is_empty() {
            continue;
        }
        if let Some((k, v)) = pair.split_once('=') {
            out.insert(percent_decode(k), percent_decode(v));
        }
    }
    out
}

fn percent_decode(s: &str) -> String {
    let bytes = s.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'+' {
            out.push(b' ');
            i += 1;
        } else if bytes[i] == b'%' && i + 2 < bytes.len() {
            if let (Some(hi), Some(lo)) = (hex_val(bytes[i + 1]), hex_val(bytes[i + 2])) {
                out.push((hi << 4) | lo);
                i += 3;
            } else {
                out.push(bytes[i]);
                i += 1;
            }
        } else {
            out.push(bytes[i]);
            i += 1;
        }
    }
    String::from_utf8_lossy(&out).into_owned()
}

fn hex_val(b: u8) -> Option<u8> {
    match b {
        b'0'..=b'9' => Some(b - b'0'),
        b'a'..=b'f' => Some(b - b'a' + 10),
        b'A'..=b'F' => Some(b - b'A' + 10),
        _ => None,
    }
}

fn json_escape(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for ch in s.chars() {
        match ch {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            c if c.is_control() => out.push(' '),
            c => out.push(c),
        }
    }
    out
}

fn build_structured_html_payload(target_bytes: usize) -> Vec<u8> {
    let mut out = Vec::with_capacity(target_bytes + 512);
    out.extend_from_slice(b"<!doctype html><html><head><title>Athena W5v6</title><style>.hidden{display:none}</style></head><body><main><article>");
    let block = b"<section><h2>Telemetry Segment</h2><p>Athena CloudBench v6 evaluates streaming HTML extraction latency, allocator overhead, and egress path stability across GCP planes.</p><table><tr><th>Metric</th><th>Value</th></tr><tr><td>p99_us</td><td>412.5</td></tr></table><script>var ignored = 1;</script></section>";
    while out.len() < target_bytes {
        out.extend_from_slice(block);
    }
    out.extend_from_slice(b"</article></main></body></html>");
    out.truncate(target_bytes.max(128));
    out
}

fn extract_and_hash_html(html: &[u8]) -> (usize, u64) {
    let mut in_tag = false;
    let mut in_script_or_style = false;
    let mut last_ws = true;
    let mut extracted = 0usize;
    let mut hash: u64 = 0xcbf2_9ce4_8422_2325;

    let mut i = 0;
    while i < html.len() {
        let b = html[i];
        if b == b'<' {
            in_tag = true;
            if starts_with_ignore_ascii_case(&html[i..], b"<script")
                || starts_with_ignore_ascii_case(&html[i..], b"<style")
            {
                in_script_or_style = true;
            } else if starts_with_ignore_ascii_case(&html[i..], b"</script")
                || starts_with_ignore_ascii_case(&html[i..], b"</style")
            {
                in_script_or_style = false;
            }
            i += 1;
            continue;
        }
        if b == b'>' && in_tag {
            in_tag = false;
            if !last_ws {
                hash ^= u64::from(b' ');
                hash = hash.wrapping_mul(0x0000_0100_0000_01b3);
                extracted += 1;
                last_ws = true;
            }
            i += 1;
            continue;
        }
        if !in_tag && !in_script_or_style {
            if b.is_ascii_whitespace() {
                if !last_ws {
                    hash ^= u64::from(b' ');
                    hash = hash.wrapping_mul(0x0000_0100_0000_01b3);
                    extracted += 1;
                    last_ws = true;
                }
            } else {
                hash ^= u64::from(b);
                hash = hash.wrapping_mul(0x0000_0100_0000_01b3);
                extracted += 1;
                last_ws = false;
            }
        }
        i += 1;
    }
    (extracted, hash)
}

fn starts_with_ignore_ascii_case(haystack: &[u8], needle: &[u8]) -> bool {
    haystack.len() >= needle.len() && haystack[..needle.len()].eq_ignore_ascii_case(needle)
}

fn is_forbidden_ssrf_ip(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(v4) => {
            let o = v4.octets();
            v4.is_loopback()
                || v4.is_private()
                || v4.is_link_local()
                || v4.is_broadcast()
                || v4.is_unspecified()
                || v4.is_multicast()
                || (o[0] == 100 && (o[1] & 0b1100_0000) == 64) // CGNAT 100.64.0.0/10
                || (o[0] == 169 && o[1] == 254) // GCP metadata 169.254.169.254
        }
        IpAddr::V6(v6) => {
            if let Some(mapped) = v6.to_ipv4_mapped() {
                return is_forbidden_ssrf_ip(IpAddr::V4(mapped));
            }
            let seg0 = v6.segments()[0];
            v6.is_loopback()
                || v6.is_unspecified()
                || v6.is_multicast()
                || (seg0 & 0xfe00) == 0xfc00 // ULA fc00::/7
                || (seg0 & 0xffc0) == 0xfe80 // Link-local fe80::/10
        }
    }
}

fn probe_public_egress(host_port: &str) -> Option<f64> {
    let lowered = host_port.to_ascii_lowercase();
    if lowered.contains("metadata.google.internal") || lowered.contains("localhost") {
        return None;
    }
    let addrs: Vec<SocketAddr> = host_port.to_socket_addrs().ok()?.collect();
    let target = addrs.into_iter().find(|a| !is_forbidden_ssrf_ip(a.ip()))?;
    let t0 = Instant::now();
    let stream = TcpStream::connect_timeout(&target, Duration::from_secs(3)).ok()?;
    let elapsed_ms = t0.elapsed().as_secs_f64() * 1000.0;
    drop(stream);
    Some(elapsed_ms)
}

fn read_proc_rss_kib() -> Option<u64> {
    let txt = fs::read_to_string("/proc/self/status").ok()?;
    for line in txt.lines() {
        if let Some(rest) = line.strip_prefix("VmRSS:") {
            let tok = rest.split_whitespace().next()?;
            return tok.parse::<u64>().ok();
        }
    }
    None
}

fn read_proc_cpu_us() -> Option<u64> {
    let txt = fs::read_to_string("/proc/self/stat").ok()?;
    let rparen = txt.rfind(')')?;
    let fields: Vec<&str> = txt[rparen + 2..].split_whitespace().collect();
    // fields[11] = utime, fields[12] = stime in clock ticks (100 Hz typical on Linux)
    let utime = fields.get(11)?.parse::<u64>().ok()?;
    let stime = fields.get(12)?.parse::<u64>().ok()?;
    Some((utime + stime) * 10_000)
}
