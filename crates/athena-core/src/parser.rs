use crate::{
    config::{ParseBudget, ProjectionOptions},
    error::{CoreError, CoreResult},
    projection::project_html,
    table::CompactGroundedTable,
    types::Chunk,
};
use encoding_rs::Encoding;
use serde::{Deserialize, Serialize};
use std::borrow::Cow;
use unicode_normalization::UnicodeNormalization;
use url::Url;

/// Worst-case valid BMP single-byte to UTF-8 expansion ratio (e.g. Shift_JIS half-width katakana).
pub const MAX_POST_DECODE_EXPANSION_FACTOR: usize = 3;

/// Validates post-decode / post-unwrap HTML length against `MAX_POST_DECODE_EXPANSION_FACTOR * max_html_bytes`.
#[inline]
pub fn check_decoded_html_budget(decoded_len: usize, max_html_bytes: usize) -> CoreResult<usize> {
    let limit = max_html_bytes.saturating_mul(MAX_POST_DECODE_EXPANSION_FACTOR);
    if decoded_len > limit {
        return Err(CoreError::BudgetExceeded {
            resource: "decoded_html_bytes",
            limit,
            observed: decoded_len,
        });
    }
    Ok(max_html_bytes.max(decoded_len))
}

/// Raw structured output emitted by an [`HtmlParserBackend`] before rendering/ranking.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct ParsedDocument {
    pub title: Option<String>,
    pub chunks: Vec<Chunk>,
    pub links: Vec<String>,
    pub tables: Vec<CompactGroundedTable>,
    pub parse_warnings: usize,
    pub detected_charset: Option<String>,
    pub backend_name: String,
}

impl ParsedDocument {
    /// Serializes this parsed document into canonical TOON (`--format toon`).
    pub fn to_toon_string(&self) -> String {
        crate::toon::parsed_document_to_toon(self)
    }
}

/// Pluggable HTML5 parser backend contract (`html5ever` default, optional `athena-lexbor-ffi`).
pub trait HtmlParserBackend: Send + Sync {
    fn name(&self) -> &'static str;

    fn parse_html(
        &self,
        html: &str,
        base_url: &Url,
        budget: &ParseBudget,
    ) -> CoreResult<ParsedDocument>;

    /// Decodes raw HTTP bytes via BOM / `Content-Type` / `<meta charset>` / UTF-8 and parses HTML.
    fn parse_bytes(
        &self,
        bytes: &[u8],
        content_type: Option<&str>,
        base_url: &Url,
        budget: &ParseBudget,
    ) -> CoreResult<ParsedDocument> {
        if bytes.len() > budget.max_html_bytes {
            return Err(CoreError::BudgetExceeded {
                resource: "html_bytes",
                limit: budget.max_html_bytes,
                observed: bytes.len(),
            });
        }
        let (decoded, charset_label) = decode_html_bytes(bytes, content_type);
        let mut eff_budget = *budget;
        eff_budget.max_html_bytes =
            check_decoded_html_budget(decoded.len(), budget.max_html_bytes)?;
        let mut parsed = self.parse_html(&decoded, base_url, &eff_budget)?;
        parsed.detected_charset = Some(charset_label);
        Ok(parsed)
    }
}

/// Default pure-Rust `#![forbid(unsafe_code)]` HTML5 parser backend backed by `html5ever`.
#[derive(Debug, Default, Clone, Copy)]
pub struct Html5EverBackend;

impl Html5EverBackend {
    pub const fn new() -> Self {
        Self
    }
}

impl HtmlParserBackend for Html5EverBackend {
    fn name(&self) -> &'static str {
        "html5ever"
    }

    fn parse_html(
        &self,
        html: &str,
        base_url: &Url,
        budget: &ParseBudget,
    ) -> CoreResult<ParsedDocument> {
        let opts = ProjectionOptions {
            budget: *budget,
            max_output_bytes: budget.max_text_bytes,
            ..ProjectionOptions::default()
        };
        let projected = project_html(html, base_url, &opts)?;
        Ok(projected.into_parsed_document("html5ever"))
    }
}

/// Result of WHATWG §13.2.3 charset sniffing and `encoding_rs` transcoding.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DecodedHtml {
    pub text: String,
    pub resolved_charset: String,
    pub transcoded: bool,
}

/// Full Unicode NFC normalization (`D12`) with zero-copy ASCII fast path.
pub fn normalize_nfc_full(text: &str) -> Cow<'_, str> {
    if text.is_ascii() {
        Cow::Borrowed(text)
    } else {
        Cow::Owned(text.nfc().collect())
    }
}

/// Full Unicode NFKC normalization (`ATH-43`) with zero-copy ASCII fast path.
pub fn normalize_nfkc_full(text: &str) -> Cow<'_, str> {
    if text.is_ascii() {
        Cow::Borrowed(text)
    } else {
        Cow::Owned(text.nfkc().collect())
    }
}

/// Extracts a `charset=` parameter from an HTTP `Content-Type` header value.
pub fn extract_charset_param(content_type: &str) -> Option<&str> {
    for param in content_type.split(';').skip(1) {
        let trimmed = param.trim();
        if let Some((k, v)) = trimmed.split_once('=')
            && k.trim().eq_ignore_ascii_case("charset")
        {
            let value = v.trim().trim_matches('"').trim_matches('\'').trim();
            if !value.is_empty() {
                return Some(value);
            }
        }
    }
    None
}

/// Prescans the leading 4 KiB of raw HTML bytes for `<meta charset>` or `<meta http-equiv="content-type">`,
/// skipping HTML comments.
pub fn prescan_meta_charset(raw: &[u8]) -> Option<String> {
    let head = &raw[..raw.len().min(4096)];
    let mut i = 0usize;
    let len = head.len();

    while i < len {
        if head[i] != b'<' {
            i += 1;
            continue;
        }
        if head[i..].starts_with(b"<!--") {
            let start = i + 4;
            if let Some(rel) = find_bytes(&head[start..], b"-->") {
                i = start + rel + 3;
            } else {
                break;
            }
            continue;
        }
        if i + 5 < len
            && head[i + 1..i + 5].eq_ignore_ascii_case(b"meta")
            && (head[i + 5].is_ascii_whitespace() || head[i + 5] == b'/')
        {
            let tag_start = i + 5;
            let mut j = tag_start;
            let mut quote = 0u8;
            while j < len {
                let b = head[j];
                if quote != 0 {
                    if b == quote {
                        quote = 0;
                    }
                } else if b == b'"' || b == b'\'' {
                    quote = b;
                } else if b == b'>' {
                    break;
                }
                j += 1;
            }
            let tag_slice = &head[tag_start..j.min(len)];
            let tag_str = String::from_utf8_lossy(tag_slice);
            if let Some(label) = extract_meta_tag_charset(&tag_str) {
                return Some(label);
            }
            i = (j + 1).min(len);
            continue;
        }
        i += 1;
    }
    None
}

fn extract_meta_tag_charset(tag_attrs: &str) -> Option<String> {
    let bytes = tag_attrs.as_bytes();
    let mut i = 0usize;
    let mut http_equiv_ct = false;
    let mut content_val: Option<&str> = None;

    while i < bytes.len() {
        while i < bytes.len() && (bytes[i].is_ascii_whitespace() || bytes[i] == b'/') {
            i += 1;
        }
        if i >= bytes.len() {
            break;
        }
        let name_start = i;
        while i < bytes.len()
            && !bytes[i].is_ascii_whitespace()
            && bytes[i] != b'='
            && bytes[i] != b'/'
        {
            i += 1;
        }
        let attr_name = &tag_attrs[name_start..i];
        while i < bytes.len() && bytes[i].is_ascii_whitespace() {
            i += 1;
        }
        let mut attr_val = "";
        if i < bytes.len() && bytes[i] == b'=' {
            i += 1;
            while i < bytes.len() && bytes[i].is_ascii_whitespace() {
                i += 1;
            }
            if i < bytes.len() && (bytes[i] == b'"' || bytes[i] == b'\'') {
                let q = bytes[i];
                i += 1;
                let v_start = i;
                while i < bytes.len() && bytes[i] != q {
                    i += 1;
                }
                attr_val = &tag_attrs[v_start..i];
                if i < bytes.len() {
                    i += 1;
                }
            } else {
                let v_start = i;
                while i < bytes.len() && !bytes[i].is_ascii_whitespace() {
                    i += 1;
                }
                attr_val = &tag_attrs[v_start..i];
            }
        }
        if attr_name.eq_ignore_ascii_case("charset") {
            let label: String = attr_val
                .trim()
                .chars()
                .take_while(|c| c.is_ascii_alphanumeric() || matches!(*c, '-' | '_' | '.'))
                .collect();
            if !label.is_empty() {
                return Some(label);
            }
        } else if attr_name.eq_ignore_ascii_case("http-equiv")
            && attr_val.trim().eq_ignore_ascii_case("content-type")
        {
            http_equiv_ct = true;
        } else if attr_name.eq_ignore_ascii_case("content") {
            content_val = Some(attr_val);
        }
    }

    if http_equiv_ct && let Some(ct) = content_val {
        let lower = ct.to_ascii_lowercase();
        if let Some(pos) = lower.find("charset") {
            let after = lower[pos + 7..].trim_start();
            if let Some(eq_rest) = after.strip_prefix('=') {
                let trimmed = eq_rest.trim_start_matches([' ', '\t', '\r', '\n', '"', '\'']);
                let label: String = trimmed
                    .chars()
                    .take_while(|c| c.is_ascii_alphanumeric() || matches!(*c, '-' | '_' | '.'))
                    .collect();
                if !label.is_empty() {
                    return Some(label);
                }
            }
        }
    }
    None
}

fn find_bytes(haystack: &[u8], needle: &[u8]) -> Option<usize> {
    if needle.is_empty() || needle.len() > haystack.len() {
        return None;
    }
    haystack.windows(needle.len()).position(|w| w == needle)
}

fn has_iso_2022_jp_escape(raw: &[u8]) -> bool {
    raw.windows(3)
        .any(|w| w == b"\x1b$B" || w == b"\x1b$@" || w == b"\x1b(J")
}

/// WHATWG §13.2.3 charset resolution (`BOM` -> `Content-Type` / `declared_charset` -> `<meta charset>`
/// -> `ISO-2022-JP` sniff -> `UTF-8` / `windows-1252` fallback via `encoding_rs`).
pub fn decode_html_whatwg(
    raw: &[u8],
    content_type: Option<&str>,
    declared_charset: Option<&str>,
) -> DecodedHtml {
    if raw.is_empty() {
        return DecodedHtml {
            text: String::new(),
            resolved_charset: "UTF-8".to_owned(),
            transcoded: false,
        };
    }

    if let Some((enc, bom_len)) = Encoding::for_bom(raw) {
        let (cow, _, _) = enc.decode(&raw[bom_len..]);
        return DecodedHtml {
            text: cow.into_owned(),
            resolved_charset: enc.name().to_owned(),
            transcoded: enc != encoding_rs::UTF_8,
        };
    }

    let transport_label = content_type
        .and_then(extract_charset_param)
        .or_else(|| {
            declared_charset
                .map(str::trim)
                .filter(|s| !s.is_empty() && !s.eq_ignore_ascii_case("unknown"))
        })
        .map(str::to_ascii_lowercase);

    if let Some(ref label) = transport_label {
        if (label == "utf-8" || label == "utf8")
            && !has_iso_2022_jp_escape(raw)
            && let Ok(valid_utf8) = std::str::from_utf8(raw)
        {
            return DecodedHtml {
                text: valid_utf8.to_owned(),
                resolved_charset: "UTF-8".to_owned(),
                transcoded: false,
            };
        }
        if let Some(enc) = Encoding::for_label(label.as_bytes()) {
            let (cow, _, _) = enc.decode(raw);
            return DecodedHtml {
                text: cow.into_owned(),
                resolved_charset: enc.name().to_owned(),
                transcoded: enc != encoding_rs::UTF_8,
            };
        }
    }

    if let Some(label) = prescan_meta_charset(raw) {
        let effective = if label.eq_ignore_ascii_case("utf-16")
            || label.eq_ignore_ascii_case("utf-16le")
            || label.eq_ignore_ascii_case("utf-16be")
        {
            Some(encoding_rs::UTF_8)
        } else {
            Encoding::for_label(label.as_bytes())
        };
        if let Some(enc) = effective {
            let (cow, _, _) = enc.decode(raw);
            return DecodedHtml {
                text: cow.into_owned(),
                resolved_charset: enc.name().to_owned(),
                transcoded: enc != encoding_rs::UTF_8,
            };
        }
    }

    if has_iso_2022_jp_escape(raw) {
        let (cow, _, _) = encoding_rs::ISO_2022_JP.decode(raw);
        return DecodedHtml {
            text: cow.into_owned(),
            resolved_charset: encoding_rs::ISO_2022_JP.name().to_owned(),
            transcoded: true,
        };
    }

    match std::str::from_utf8(raw) {
        Ok(s) => DecodedHtml {
            text: s.to_owned(),
            resolved_charset: "UTF-8".to_owned(),
            transcoded: false,
        },
        Err(_) => {
            let (cow, _, _) = encoding_rs::WINDOWS_1252.decode(raw);
            DecodedHtml {
                text: cow.into_owned(),
                resolved_charset: encoding_rs::WINDOWS_1252.name().to_owned(),
                transcoded: true,
            }
        }
    }
}

/// Decodes raw HTML bytes using WHATWG BOM / `Content-Type` / `<meta charset>` / UTF-8 rules.
pub fn decode_html_bytes(bytes: &[u8], content_type: Option<&str>) -> (String, String) {
    let decoded = decode_html_whatwg(bytes, content_type, None);
    (decoded.text, decoded.resolved_charset)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn decoded_html_budget_allows_valid_3x_expansion_and_rejects_excess() {
        let sjis_halfwidth: Vec<u8> = vec![0xB1; 1024];
        let decoded =
            decode_html_whatwg(&sjis_halfwidth, Some("text/html; charset=shift_jis"), None);
        assert_eq!(decoded.text.len(), 3072);
        assert_eq!(
            check_decoded_html_budget(decoded.text.len(), 1024).expect("3x allowed"),
            3072
        );

        let vn_1258 = b"<html><body><p>Vi\xec\x74</p></body></html>";
        let decoded_vn = decode_html_whatwg(vn_1258, Some("text/html; charset=windows-1258"), None);
        assert!(check_decoded_html_budget(decoded_vn.text.len(), vn_1258.len()).is_ok());

        let err = check_decoded_html_budget(3073, 1024).expect_err(">3x must fail closed");
        assert!(matches!(
            err,
            CoreError::BudgetExceeded {
                resource: "decoded_html_bytes",
                limit: 3072,
                observed: 3073,
            }
        ));
    }
}
