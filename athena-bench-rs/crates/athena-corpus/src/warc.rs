//! Streaming WARC 1.0/1.1 decompression (`flate2` multi-member gzip & `zstd`),
//! HTTP response framing, and WHATWG `encoding_rs` charset sniffing/decoding.
//!
//! Zero silent truncation: raw HTML payload bytes are preserved verbatim.

use std::fs::File;
use std::io::{self, BufRead, BufReader, Read};
use std::path::Path;

use encoding_rs::Encoding;
use flate2::read::MultiGzDecoder;

/// Maximum single WARC payload accepted (64 MiB) to guard against corrupted headers
/// while remaining >12x above Common Crawl's 5 MiB capture ceiling (zero HTML truncation).
pub const MAX_WARC_RECORD_BYTES: usize = 64 * 1024 * 1024;

/// A single decompressed WARC record.
#[derive(Debug, Clone)]
pub struct WarcRecord {
    pub warc_type: String,
    pub target_uri: Option<String>,
    pub record_id: Option<String>,
    pub warc_date: Option<String>,
    pub truncated_reason: Option<String>,
    pub payload: Vec<u8>,
}

/// Parsed HTTP response embedded in a `WARC-Type: response` record.
#[derive(Debug, Clone)]
pub struct HttpResponseSlice<'a> {
    pub status_code: u16,
    pub mime_type: String,
    pub http_charset: Option<String>,
    pub content_encoding: Option<String>,
    pub body: &'a [u8],
}

/// Result of WHATWG charset sniffing and `encoding_rs` decoding.
#[derive(Debug, Clone)]
pub struct CharsetDecodeResult {
    /// Original declared charset label from HTTP header or HTML `<meta>` (or `"(none)"`).
    pub declared_charset: String,
    /// Canonical WHATWG `encoding_rs` charset name (lowercased, e.g. `"utf-8"`, `"windows-1252"`).
    pub detected_charset: String,
    /// Where the charset decision came from: `"bom"`, `"http"`, `"meta"`, `"sniff"`, or `"fallback"`.
    pub evidence_source: &'static str,
    /// Decoded UTF-8 view used for indexing/stratification/dedup (raw bytes remain untouched).
    pub decoded_utf8: String,
    /// Whether `encoding_rs` replaced malformed byte sequences.
    pub had_decode_errors: bool,
}

/// Streaming reader over `.warc.gz` (multi-member gzip), `.warc.zst`, or uncompressed `.warc`.
pub struct WarcStreamReader {
    inner: Box<dyn BufRead>,
    line_buf: Vec<u8>,
}

impl WarcStreamReader {
    /// Open a WARC file with automatic streaming decompression by extension.
    pub fn open(path: impl AsRef<Path>) -> io::Result<Self> {
        let path_ref = path.as_ref();
        let file = File::open(path_ref)?;
        let buffered = BufReader::with_capacity(256 * 1024, file);
        let name = path_ref
            .file_name()
            .and_then(|s| s.to_str())
            .unwrap_or_default()
            .to_ascii_lowercase();

        let inner: Box<dyn BufRead> = if name.ends_with(".gz") {
            let gz = MultiGzDecoder::new(buffered);
            Box::new(BufReader::with_capacity(256 * 1024, gz))
        } else if name.ends_with(".zst") || name.ends_with(".zstd") {
            let zst = zstd::stream::read::Decoder::new(buffered)?;
            Box::new(BufReader::with_capacity(256 * 1024, zst))
        } else {
            Box::new(buffered)
        };

        Ok(Self {
            inner,
            line_buf: Vec::with_capacity(4096),
        })
    }

    /// Construct a WARC reader from any `BufRead` (useful for unit tests and in-memory streams).
    pub fn from_reader<R: BufRead + 'static>(reader: R) -> Self {
        Self {
            inner: Box::new(reader),
            line_buf: Vec::with_capacity(4096),
        }
    }

    /// Stream the next WARC record, returning `Ok(None)` cleanly at EOF.
    pub fn next_record(&mut self) -> io::Result<Option<WarcRecord>> {
        // Locate next WARC/1.x magic header line, skipping blank separator lines.
        loop {
            self.line_buf.clear();
            let n = self.inner.read_until(b'\n', &mut self.line_buf)?;
            if n == 0 {
                return Ok(None);
            }
            let trimmed = trim_crlf(&self.line_buf);
            if trimmed.is_empty() {
                continue;
            }
            if trimmed.starts_with(b"WARC/") {
                break;
            }
        }

        let mut warc_type = String::new();
        let mut target_uri = None;
        let mut record_id = None;
        let mut warc_date = None;
        let mut truncated_reason = None;
        let mut content_length: Option<usize> = None;

        // Parse WARC header key-value lines until empty line.
        loop {
            self.line_buf.clear();
            let n = self.inner.read_until(b'\n', &mut self.line_buf)?;
            if n == 0 {
                break;
            }
            let trimmed = trim_crlf(&self.line_buf);
            if trimmed.is_empty() {
                break;
            }
            if let Some(colon) = memchr::memchr(b':', trimmed) {
                let key = &trimmed[..colon];
                let val_bytes = trim_ascii_ws(&trimmed[colon + 1..]);
                if key.eq_ignore_ascii_case(b"WARC-Type") {
                    warc_type = String::from_utf8_lossy(val_bytes).to_ascii_lowercase();
                } else if key.eq_ignore_ascii_case(b"WARC-Target-URI") {
                    let mut s = String::from_utf8_lossy(val_bytes).into_owned();
                    if s.starts_with('<') && s.ends_with('>') && s.len() >= 2 {
                        s = s[1..s.len() - 1].to_owned();
                    }
                    target_uri = Some(s);
                } else if key.eq_ignore_ascii_case(b"WARC-Record-ID") {
                    record_id = Some(String::from_utf8_lossy(val_bytes).into_owned());
                } else if key.eq_ignore_ascii_case(b"WARC-Date") {
                    warc_date = Some(String::from_utf8_lossy(val_bytes).into_owned());
                } else if key.eq_ignore_ascii_case(b"WARC-Truncated") {
                    truncated_reason = Some(String::from_utf8_lossy(val_bytes).into_owned());
                } else if key.eq_ignore_ascii_case(b"Content-Length")
                    && let Ok(s) = std::str::from_utf8(val_bytes)
                    && let Ok(len) = s.trim().parse::<usize>()
                {
                    content_length = Some(len);
                }
            }
        }

        let len = match content_length {
            Some(l) if l <= MAX_WARC_RECORD_BYTES => l,
            Some(l) => {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    format!("WARC Content-Length {l} exceeds ceiling {MAX_WARC_RECORD_BYTES}"),
                ));
            }
            None => 0,
        };

        let mut payload = vec![0u8; len];
        if len > 0 {
            self.inner.read_exact(&mut payload)?;
        }

        Ok(Some(WarcRecord {
            warc_type,
            target_uri,
            record_id,
            warc_date,
            truncated_reason,
            payload,
        }))
    }
}

/// Parse an HTTP response payload inside a WARC `response` record.
pub fn parse_http_response(payload: &[u8]) -> Option<HttpResponseSlice<'_>> {
    let (header_bytes, body) = split_http_head_body(payload)?;
    let mut lines = header_bytes.split(|&b| b == b'\n');
    let status_line = trim_crlf(lines.next()?);
    if !status_line.starts_with(b"HTTP/") {
        return None;
    }

    let mut parts = status_line
        .split(|&b| b == b' ' || b == b'\t')
        .filter(|p| !p.is_empty());
    let _proto = parts.next()?;
    let status_code = std::str::from_utf8(parts.next()?)
        .ok()?
        .parse::<u16>()
        .ok()?;

    let mut mime_type = String::new();
    let mut http_charset = None;
    let mut content_encoding = None;

    for raw_line in lines {
        let line = trim_crlf(raw_line);
        if let Some(colon) = memchr::memchr(b':', line) {
            let key = trim_ascii_ws(&line[..colon]);
            let val = trim_ascii_ws(&line[colon + 1..]);
            if key.eq_ignore_ascii_case(b"Content-Type") {
                let val_str = String::from_utf8_lossy(val);
                let mut segs = val_str.split(';');
                if let Some(m) = segs.next() {
                    mime_type = m.trim().to_ascii_lowercase();
                }
                for param in segs {
                    let p = param.trim();
                    if let Some((k, v)) = p.split_once('=')
                        && k.trim().eq_ignore_ascii_case("charset")
                    {
                        let cleaned = v.trim().trim_matches('"').trim_matches('\'').trim();
                        if !cleaned.is_empty() {
                            http_charset = Some(cleaned.to_ascii_lowercase());
                        }
                    }
                }
            } else if key.eq_ignore_ascii_case(b"Content-Encoding") {
                let val_str = String::from_utf8_lossy(val).trim().to_ascii_lowercase();
                if !val_str.is_empty() {
                    content_encoding = Some(val_str);
                }
            }
        }
    }

    Some(HttpResponseSlice {
        status_code,
        mime_type,
        http_charset,
        content_encoding,
        body,
    })
}

/// Returns true if the HTTP response MIME indicates an HTML/XHTML document.
#[must_use]
pub fn is_html_mime(mime: &str) -> bool {
    let m = mime.trim().to_ascii_lowercase();
    m == "text/html" || m == "application/xhtml+xml" || m.starts_with("text/html;")
}

/// Sniff and decode HTML bytes using WHATWG Encoding Standard precedence via `encoding_rs`,
/// preserving the original `declared_charset` label verbatim alongside the canonical
/// `detected_charset` label.
#[must_use]
pub fn sniff_and_decode_html(raw_bytes: &[u8], http_charset: Option<&str>) -> CharsetDecodeResult {
    let clean_http = http_charset
        .map(|s| {
            s.trim()
                .trim_matches('"')
                .trim_matches('\'')
                .trim()
                .to_ascii_lowercase()
        })
        .filter(|s| !s.is_empty());
    let meta_label = prescan_meta_charset(raw_bytes);

    let declared_charset = clean_http
        .clone()
        .or_else(|| meta_label.clone())
        .unwrap_or_else(|| "(none)".to_owned());

    // 1. BOM takes highest WHATWG precedence.
    if let Some((bom_enc, _bom_len)) = Encoding::for_bom(raw_bytes) {
        let (cow, used_enc, had_errors) = bom_enc.decode(raw_bytes);
        return CharsetDecodeResult {
            declared_charset,
            detected_charset: used_enc.name().to_ascii_lowercase(),
            evidence_source: "bom",
            decoded_utf8: cow.into_owned(),
            had_decode_errors: had_errors,
        };
    }

    // 2. HTTP Content-Type charset label.
    if let Some(ref lbl) = clean_http
        && let Some(enc) = Encoding::for_label(lbl.as_bytes())
    {
        let (cow, used_enc, had_errors) = enc.decode(raw_bytes);
        return CharsetDecodeResult {
            declared_charset,
            detected_charset: used_enc.name().to_ascii_lowercase(),
            evidence_source: "http",
            decoded_utf8: cow.into_owned(),
            had_decode_errors: had_errors,
        };
    }

    // 3. HTML <meta charset> / <meta http-equiv="content-type"> prescan.
    if let Some(ref lbl) = meta_label
        && let Some(mut enc) = Encoding::for_label(lbl.as_bytes())
    {
        // WHATWG HTML §13.2.3.2: UTF-16 declared inside an ASCII-scanned <meta> maps to UTF-8.
        if enc == encoding_rs::UTF_16LE || enc == encoding_rs::UTF_16BE {
            enc = encoding_rs::UTF_8;
        }
        let (cow, used_enc, had_errors) = enc.decode(raw_bytes);
        return CharsetDecodeResult {
            declared_charset,
            detected_charset: used_enc.name().to_ascii_lowercase(),
            evidence_source: "meta",
            decoded_utf8: cow.into_owned(),
            had_decode_errors: had_errors,
        };
    }

    // 4. Valid UTF-8 sniff.
    if let Ok(valid_utf8) = std::str::from_utf8(raw_bytes) {
        return CharsetDecodeResult {
            declared_charset,
            detected_charset: "utf-8".to_owned(),
            evidence_source: "sniff",
            decoded_utf8: valid_utf8.to_owned(),
            had_decode_errors: false,
        };
    }

    // 5. WHATWG fallback to windows-1252.
    let (cow, used_enc, had_errors) = encoding_rs::WINDOWS_1252.decode(raw_bytes);
    CharsetDecodeResult {
        declared_charset,
        detected_charset: used_enc.name().to_ascii_lowercase(),
        evidence_source: "fallback",
        decoded_utf8: cow.into_owned(),
        had_decode_errors: had_errors,
    }
}

/// WHATWG-style ASCII prescan of the first 4096 bytes for `<meta charset=...>` or
/// `<meta http-equiv="content-type" content="...; charset=...">`.
#[must_use]
pub fn prescan_meta_charset(raw_bytes: &[u8]) -> Option<String> {
    let limit = raw_bytes.len().min(4096);
    let head = &raw_bytes[..limit];
    let mut i = 0usize;

    while i < head.len() {
        let Some(rel) = memchr::memchr(b'<', &head[i..]) else {
            break;
        };
        let start = i + rel;
        // Skip HTML comments <!-- ... -->
        if head[start..].starts_with(b"<!--") {
            if let Some(end_rel) = find_subslice(&head[start + 4..], b"-->") {
                i = start + 4 + end_rel + 3;
                continue;
            }
            break;
        }

        if start + 5 < head.len()
            && head[start + 1..start + 5].eq_ignore_ascii_case(b"meta")
            && (head[start + 5].is_ascii_whitespace() || head[start + 5] == b'/')
        {
            let tag_end = memchr::memchr(b'>', &head[start + 5..])
                .map(|r| start + 5 + r)
                .unwrap_or(head.len());
            let tag_str = String::from_utf8_lossy(&head[start + 5..tag_end]);
            if let Some(cs) = extract_charset_from_meta_attrs(&tag_str) {
                return Some(cs);
            }
            i = tag_end.saturating_add(1);
            continue;
        }

        i = start + 1;
    }

    None
}

fn extract_charset_from_meta_attrs(attrs: &str) -> Option<String> {
    let lower = attrs.to_ascii_lowercase();
    let bytes = lower.as_bytes();
    let mut pos = 0;
    while let Some(idx) = lower[pos..].find("charset") {
        let abs = pos + idx;
        let boundary_ok = abs == 0
            || !(bytes[abs - 1].is_ascii_alphanumeric()
                || bytes[abs - 1] == b'-'
                || bytes[abs - 1] == b'_');
        if boundary_ok {
            let after = attrs[abs + "charset".len()..].trim_start();
            if let Some(rest) = after.strip_prefix('=') {
                let val = extract_attr_token(rest);
                if !val.is_empty() {
                    return Some(val.to_ascii_lowercase());
                }
            }
        }
        pos = abs + "charset".len();
    }
    None
}

fn extract_attr_token(after_eq: &str) -> String {
    let s = after_eq.trim_start();
    if let Some(rest) = s.strip_prefix('"') {
        rest.split(['"', ';', '\r', '\n'])
            .next()
            .unwrap_or_default()
            .trim()
            .to_owned()
    } else if let Some(rest) = s.strip_prefix('\'') {
        rest.split(['\'', ';', '\r', '\n'])
            .next()
            .unwrap_or_default()
            .trim()
            .to_owned()
    } else {
        s.split(|c: char| {
            c.is_ascii_whitespace() || c == ';' || c == '"' || c == '\'' || c == '>' || c == '/'
        })
        .next()
        .unwrap_or_default()
        .trim()
        .to_owned()
    }
}

fn split_http_head_body(payload: &[u8]) -> Option<(&[u8], &[u8])> {
    if let Some(pos) = find_subslice(payload, b"\r\n\r\n") {
        return Some((&payload[..pos], &payload[pos + 4..]));
    }
    if let Some(pos) = find_subslice(payload, b"\n\n") {
        return Some((&payload[..pos], &payload[pos + 2..]));
    }
    None
}

fn find_subslice(haystack: &[u8], needle: &[u8]) -> Option<usize> {
    if needle.is_empty() || haystack.len() < needle.len() {
        return None;
    }
    let first = needle[0];
    let mut offset = 0;
    while let Some(rel) = memchr::memchr(first, &haystack[offset..]) {
        let idx = offset + rel;
        if idx + needle.len() > haystack.len() {
            return None;
        }
        if &haystack[idx..idx + needle.len()] == needle {
            return Some(idx);
        }
        offset = idx + 1;
    }
    None
}

fn trim_crlf(slice: &[u8]) -> &[u8] {
    let mut end = slice.len();
    while end > 0 && (slice[end - 1] == b'\n' || slice[end - 1] == b'\r') {
        end -= 1;
    }
    &slice[..end]
}

fn trim_ascii_ws(slice: &[u8]) -> &[u8] {
    let start = slice
        .iter()
        .position(|b| !b.is_ascii_whitespace())
        .unwrap_or(slice.len());
    let end = slice
        .iter()
        .rposition(|b| !b.is_ascii_whitespace())
        .map(|i| i + 1)
        .unwrap_or(start);
    &slice[start..end]
}
