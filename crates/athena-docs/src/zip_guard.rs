#![forbid(unsafe_code)]

use crate::budget::{DocsBudget, ParseDeadline};
use crate::error::{DocsError, DocsResult};
use std::collections::{HashMap, HashSet};
use std::io::{Cursor, Read};

const RATIO_CHECK_MIN_UNCOMPRESSED_BYTES: usize = 64 * 1024;
const XML_SNIFF_HEAD_BYTES: usize = 64;

/// Rejects zip-slip traversal paths (`..`, leading `/`/`\`, Windows drive prefixes, NUL/control).
pub fn validate_zip_entry_name(name: &str) -> DocsResult<()> {
    if name.is_empty() {
        return Err(DocsError::ZipSlip {
            entry: "<empty>".to_owned(),
        });
    }
    if name.bytes().any(|b| b == 0 || b < 0x20) {
        return Err(DocsError::ZipSlip {
            entry: name.to_owned(),
        });
    }
    if name.starts_with('/') || name.starts_with('\\') {
        return Err(DocsError::ZipSlip {
            entry: name.to_owned(),
        });
    }
    let bytes = name.as_bytes();
    if bytes.len() >= 2 && bytes[0].is_ascii_alphabetic() && bytes[1] == b':' {
        return Err(DocsError::ZipSlip {
            entry: name.to_owned(),
        });
    }
    for segment in name.split(['/', '\\']) {
        if segment == ".." {
            return Err(DocsError::ZipSlip {
                entry: name.to_owned(),
            });
        }
    }
    Ok(())
}

#[inline]
#[must_use]
pub fn is_xml_entry_name(name: &str) -> bool {
    name.rsplit_once('.')
        .is_some_and(|(_, ext)| ext.eq_ignore_ascii_case("xml") || ext.eq_ignore_ascii_case("rels"))
}

/// Validates EVERY entry in a ZIP archive against entry-count, zip-slip, streaming decompression
/// bombs (`Read::take(limit + 1)`), expansion ratio (`<= max_zip_expansion_ratio`), and optional
/// XML DTD/XXE declarations (ASCII/UTF-8, UTF-16LE, and UTF-16BE).
pub fn validate_zip_archive_safe(
    bytes: &[u8],
    budget: &DocsBudget,
    deadline: ParseDeadline,
    format: &'static str,
    check_xml_xxe: bool,
) -> DocsResult<()> {
    let _ =
        validate_and_optionally_cache_zip(bytes, budget, deadline, format, check_xml_xxe, false)?;
    Ok(())
}

struct ValidatedZipState {
    entry_names: Vec<String>,
    xml_cache: HashMap<String, Vec<u8>>,
}

fn validate_and_optionally_cache_zip(
    bytes: &[u8],
    budget: &DocsBudget,
    deadline: ParseDeadline,
    format: &'static str,
    check_xml_xxe: bool,
    cache_xml_entries: bool,
) -> DocsResult<ValidatedZipState> {
    budget.check_input_len(bytes.len())?;
    let mut archive =
        zip::ZipArchive::new(Cursor::new(bytes)).map_err(|e| DocsError::MalformedDocument {
            format,
            detail: format!("invalid ZIP container: {e}"),
        })?;

    let entry_count = archive.len();
    if entry_count > budget.max_zip_entries {
        return Err(DocsError::ZipBomb {
            reason: format!(
                "ZIP entry count {entry_count} exceeds max {}",
                budget.max_zip_entries
            ),
        });
    }

    let mut total_uncompressed = 0usize;
    let mut scratch = [0u8; 16 * 1024];
    let archive_compressed_floor = bytes.len().max(1);
    let mut entry_names = Vec::with_capacity(entry_count);
    let mut seen_norm_names: HashSet<String> = HashSet::with_capacity(entry_count);
    let mut xml_cache: HashMap<String, Vec<u8>> = HashMap::new();

    for idx in 0..entry_count {
        deadline.check(format)?;
        let entry = archive
            .by_index(idx)
            .map_err(|e| DocsError::MalformedDocument {
                format,
                detail: format!("failed reading ZIP entry #{idx}: {e}"),
            })?;
        let name =
            entry
                .name()
                .map(|c| c.into_owned())
                .map_err(|e| DocsError::MalformedDocument {
                    format,
                    detail: format!("invalid UTF-8 ZIP entry name #{idx}: {e}"),
                })?;
        validate_zip_entry_name(&name)?;
        let norm_key = normalize_zip_lookup_key(&name);
        if !seen_norm_names.insert(norm_key.clone()) {
            return Err(DocsError::MalformedDocument {
                format,
                detail: format!("duplicate normalized ZIP entry `{name}`"),
            });
        }

        let declared_size = entry.size();
        if declared_size > budget.max_zip_entry_bytes as u64 {
            return Err(DocsError::ZipBomb {
                reason: format!(
                    "ZIP entry `{name}` declared uncompressed size {declared_size} exceeds limit {}",
                    budget.max_zip_entry_bytes
                ),
            });
        }
        // Clamp declared compressed_size to actual input length so forged headers cannot bypass ratio checks.
        let compressed_size = usize::try_from(entry.compressed_size())
            .unwrap_or(archive_compressed_floor)
            .min(archive_compressed_floor)
            .max(1);

        let rem_total = budget
            .max_zip_total_bytes
            .saturating_sub(total_uncompressed);
        let entry_limit = budget.max_zip_entry_bytes.min(rem_total);
        let is_xml = is_xml_entry_name(&name);
        let mut xml_sniffed = is_xml;
        let mut scan_xxe = check_xml_xxe && is_xml;
        let retain_buf = cache_xml_entries && is_xml;

        let mut reader = entry.take(entry_limit as u64 + 1);
        let mut entry_bytes = 0usize;
        let mut sniff_head = Vec::<u8>::new();
        let mut xxe_tail = Vec::<u8>::new();
        let mut retained = if retain_buf {
            Vec::with_capacity(usize::try_from(declared_size).unwrap_or(0).min(64 * 1024))
        } else {
            Vec::new()
        };

        loop {
            deadline.check(format)?;
            let n = reader
                .read(&mut scratch)
                .map_err(|e| DocsError::MalformedDocument {
                    format,
                    detail: format!("decompression error in `{name}`: {e}"),
                })?;
            if n == 0 {
                break;
            }
            if !xml_sniffed {
                let need = XML_SNIFF_HEAD_BYTES.saturating_sub(sniff_head.len());
                let take = n.min(need);
                let prior_len = sniff_head.len();
                sniff_head.extend_from_slice(&scratch[..take]);
                if check_xml_xxe && sniff_xml_bytes(&sniff_head) {
                    xml_sniffed = true;
                    scan_xxe = true;
                    if prior_len > 0 {
                        check_xxe_chunk(&mut xxe_tail, &sniff_head[..prior_len], &name)?;
                    }
                    sniff_head.clear();
                } else if sniff_head.len() >= XML_SNIFF_HEAD_BYTES {
                    xml_sniffed = true;
                    sniff_head.clear();
                }
            }
            entry_bytes = entry_bytes.saturating_add(n);
            total_uncompressed = total_uncompressed.saturating_add(n);

            if entry_bytes > budget.max_zip_entry_bytes {
                return Err(DocsError::ZipBomb {
                    reason: format!(
                        "ZIP entry `{name}` decompressed past per-entry limit {}",
                        budget.max_zip_entry_bytes
                    ),
                });
            }
            if total_uncompressed > budget.max_zip_total_bytes {
                return Err(DocsError::ZipBomb {
                    reason: format!(
                        "ZIP archive decompressed past total limit {}",
                        budget.max_zip_total_bytes
                    ),
                });
            }
            if entry_bytes >= RATIO_CHECK_MIN_UNCOMPRESSED_BYTES
                && entry_bytes > compressed_size.saturating_mul(budget.max_zip_expansion_ratio)
            {
                return Err(DocsError::ZipBomb {
                    reason: format!(
                        "ZIP entry `{name}` expansion ratio {}x exceeds limit {}x",
                        entry_bytes / compressed_size,
                        budget.max_zip_expansion_ratio
                    ),
                });
            }
            if total_uncompressed >= RATIO_CHECK_MIN_UNCOMPRESSED_BYTES
                && total_uncompressed
                    > archive_compressed_floor.saturating_mul(budget.max_zip_expansion_ratio)
            {
                return Err(DocsError::ZipBomb {
                    reason: format!(
                        "ZIP archive expansion ratio {}x exceeds limit {}x",
                        total_uncompressed / archive_compressed_floor,
                        budget.max_zip_expansion_ratio
                    ),
                });
            }

            if scan_xxe {
                check_xxe_chunk(&mut xxe_tail, &scratch[..n], &name)?;
            }
            if retain_buf {
                retained.extend_from_slice(&scratch[..n]);
            }
        }

        if retain_buf {
            xml_cache.insert(norm_key, retained);
        }
        entry_names.push(name);
    }

    Ok(ValidatedZipState {
        entry_names,
        xml_cache,
    })
}

fn normalize_zip_lookup_key(name: &str) -> String {
    let mut out = String::with_capacity(name.len());
    for seg in name.split(['/', '\\']) {
        if seg.is_empty() || seg == "." {
            continue;
        }
        if !out.is_empty() {
            out.push('/');
        }
        out.push_str(&seg.to_ascii_lowercase());
    }
    if !out.is_empty() && name.ends_with(['/', '\\']) {
        out.push('/');
    }
    out
}

fn sniff_xml_bytes(head: &[u8]) -> bool {
    if head.starts_with(b"\xFF\xFE") {
        let mut rest = &head[2..];
        while let [a, b, tail @ ..] = rest
            && matches!((*a, *b), (b' ', 0) | (b'\t', 0) | (b'\r', 0) | (b'\n', 0))
        {
            rest = tail;
        }
        return rest.starts_with(b"<\0");
    }
    if head.starts_with(b"\xFE\xFF") {
        let mut rest = &head[2..];
        while let [a, b, tail @ ..] = rest
            && matches!((*a, *b), (0, b' ') | (0, b'\t') | (0, b'\r') | (0, b'\n'))
        {
            rest = tail;
        }
        return rest.starts_with(b"\0<");
    }
    let stripped = head.strip_prefix(b"\xEF\xBB\xBF").unwrap_or(head);
    let trimmed = stripped.trim_ascii_start();
    (trimmed.len() >= 5 && trimmed[..5].eq_ignore_ascii_case(b"<?xml"))
        || (trimmed.len() >= 9 && trimmed[..9].eq_ignore_ascii_case(b"<!doctype"))
        || (trimmed.len() >= 8 && trimmed[..8].eq_ignore_ascii_case(b"<!entity"))
}

/// Single-pass validated ZIP archive caching `.xml`/`.rels` payloads in memory (strictly bounded
/// by `max_zip_total_bytes <= 16 MiB`) while streaming/discarding binary media with O(1) RAM.
pub struct SafeZipArchive<'a> {
    archive: zip::ZipArchive<Cursor<&'a [u8]>>,
    budget: DocsBudget,
    deadline: ParseDeadline,
    format: &'static str,
    total_uncompressed: usize,
    archive_compressed_floor: usize,
    entry_names: Vec<String>,
    xml_cache: HashMap<String, Vec<u8>>,
}

impl<'a> SafeZipArchive<'a> {
    pub fn open(
        bytes: &'a [u8],
        budget: DocsBudget,
        deadline: ParseDeadline,
        format: &'static str,
    ) -> DocsResult<Self> {
        let validated =
            validate_and_optionally_cache_zip(bytes, &budget, deadline, format, true, true)?;
        let archive =
            zip::ZipArchive::new(Cursor::new(bytes)).map_err(|e| DocsError::MalformedDocument {
                format,
                detail: format!("invalid ZIP container: {e}"),
            })?;
        Ok(Self {
            archive,
            budget,
            deadline,
            format,
            total_uncompressed: 0,
            archive_compressed_floor: bytes.len().max(1),
            entry_names: validated.entry_names,
            xml_cache: validated.xml_cache,
        })
    }

    #[must_use]
    pub fn entry_names(&self) -> Vec<String> {
        self.entry_names.clone()
    }

    /// Reads an entry using ASCII case-insensitive path matching, serving validated `.xml`/`.rels`
    /// directly from cache with zero redundant decompression.
    pub fn read_entry_optional_ci(&mut self, name: &str) -> DocsResult<Option<Vec<u8>>> {
        self.deadline.check(self.format)?;
        validate_zip_entry_name(name)?;
        let key = normalize_zip_lookup_key(name);
        if let Some(cached) = self.xml_cache.get(&key) {
            return Ok(Some(cached.clone()));
        }
        let exact_name = self
            .entry_names
            .iter()
            .find(|n| normalize_zip_lookup_key(n) == key)
            .cloned();
        match exact_name {
            Some(actual) => self.read_entry_optional(&actual),
            None => Ok(None),
        }
    }

    /// Reads an XML entry using ASCII case-insensitive path matching, serving cached `.xml`/`.rels`
    /// payloads directly and running streaming DTD/XXE inspection on non-cached targets (e.g.
    /// custom-extension relationship targets such as `.dat`).
    pub(crate) fn read_entry_xml_optional_ci(&mut self, name: &str) -> DocsResult<Option<Vec<u8>>> {
        self.deadline.check(self.format)?;
        validate_zip_entry_name(name)?;
        let key = normalize_zip_lookup_key(name);
        if let Some(cached) = self.xml_cache.get(&key) {
            return Ok(Some(cached.clone()));
        }
        let exact_name = self
            .entry_names
            .iter()
            .find(|n| normalize_zip_lookup_key(n) == key)
            .cloned();
        match exact_name {
            Some(actual) => self.read_entry_optional_inner(&actual, true),
            None => Ok(None),
        }
    }

    pub fn read_entry_optional(&mut self, name: &str) -> DocsResult<Option<Vec<u8>>> {
        self.read_entry_optional_inner(name, false)
    }

    fn read_entry_optional_inner(
        &mut self,
        name: &str,
        scan_xxe: bool,
    ) -> DocsResult<Option<Vec<u8>>> {
        self.deadline.check(self.format)?;
        validate_zip_entry_name(name)?;
        let key = normalize_zip_lookup_key(name);
        if let Some(cached) = self.xml_cache.get(&key) {
            return Ok(Some(cached.clone()));
        }
        let entry = match self.archive.by_name(name) {
            Ok(e) => e,
            Err(zip::result::ZipError::FileNotFound) => return Ok(None),
            Err(e) => {
                return Err(DocsError::MalformedDocument {
                    format: self.format,
                    detail: format!("error opening ZIP entry `{name}`: {e}"),
                });
            }
        };

        let compressed_size = usize::try_from(entry.compressed_size())
            .unwrap_or(self.archive_compressed_floor)
            .min(self.archive_compressed_floor)
            .max(1);
        let rem_total = self
            .budget
            .max_zip_total_bytes
            .saturating_sub(self.total_uncompressed);
        let entry_limit = self.budget.max_zip_entry_bytes.min(rem_total);

        let mut reader = entry.take(entry_limit as u64 + 1);
        let mut out = Vec::new();
        let mut xxe_tail = Vec::<u8>::new();
        let mut chunk = [0u8; 16 * 1024];

        loop {
            self.deadline.check(self.format)?;
            let n = reader
                .read(&mut chunk)
                .map_err(|e| DocsError::MalformedDocument {
                    format: self.format,
                    detail: format!("error reading ZIP entry `{name}`: {e}"),
                })?;
            if n == 0 {
                break;
            }
            if out.len().saturating_add(n) > self.budget.max_zip_entry_bytes {
                return Err(DocsError::ZipBomb {
                    reason: format!(
                        "ZIP entry `{name}` exceeded max_zip_entry_bytes {}",
                        self.budget.max_zip_entry_bytes
                    ),
                });
            }
            self.total_uncompressed = self.total_uncompressed.saturating_add(n);
            if self.total_uncompressed > self.budget.max_zip_total_bytes {
                return Err(DocsError::ZipBomb {
                    reason: format!(
                        "ZIP archive exceeded max_zip_total_bytes {}",
                        self.budget.max_zip_total_bytes
                    ),
                });
            }
            if scan_xxe {
                check_xxe_chunk(&mut xxe_tail, &chunk[..n], name)?;
            }
            out.extend_from_slice(&chunk[..n]);
            if out.len() >= RATIO_CHECK_MIN_UNCOMPRESSED_BYTES
                && out.len() > compressed_size.saturating_mul(self.budget.max_zip_expansion_ratio)
            {
                return Err(DocsError::ZipBomb {
                    reason: format!(
                        "ZIP entry `{name}` expansion ratio exceeded {}x",
                        self.budget.max_zip_expansion_ratio
                    ),
                });
            }
            if self.total_uncompressed >= RATIO_CHECK_MIN_UNCOMPRESSED_BYTES
                && self.total_uncompressed
                    > self
                        .archive_compressed_floor
                        .saturating_mul(self.budget.max_zip_expansion_ratio)
            {
                return Err(DocsError::ZipBomb {
                    reason: format!(
                        "ZIP archive expansion ratio exceeded {}x",
                        self.budget.max_zip_expansion_ratio
                    ),
                });
            }
        }

        Ok(Some(out))
    }
}

fn check_xxe_chunk(tail: &mut Vec<u8>, chunk: &[u8], entry_name: &str) -> DocsResult<()> {
    let mut combined = Vec::with_capacity(tail.len() + chunk.len());
    combined.extend_from_slice(tail);
    combined.extend_from_slice(chunk);

    if contains_ascii_ci(&combined, b"<!doctype")
        || contains_ascii_ci(&combined, b"<!entity")
        || contains_utf16_ascii_ci(&combined, b"<!doctype")
        || contains_utf16_ascii_ci(&combined, b"<!entity")
    {
        return Err(DocsError::XxeRejected {
            detail: format!("DTD/ENTITY declaration forbidden in `{entry_name}`"),
        });
    }

    let keep = combined.len().min(32);
    tail.clear();
    tail.extend_from_slice(&combined[combined.len() - keep..]);
    Ok(())
}

#[inline]
fn contains_ascii_ci(haystack: &[u8], needle: &[u8]) -> bool {
    haystack.len() >= needle.len()
        && haystack
            .windows(needle.len())
            .any(|w| w.eq_ignore_ascii_case(needle))
}

fn contains_utf16_ascii_ci(haystack: &[u8], needle: &[u8]) -> bool {
    let span = needle.len() * 2;
    if haystack.len() < span || !haystack.contains(&0u8) {
        return false;
    }
    for start in 0..=(haystack.len() - span) {
        let win = &haystack[start..start + span];
        let mut match_le = true;
        for (i, &nb) in needle.iter().enumerate() {
            if !win[i * 2].eq_ignore_ascii_case(&nb) || win[i * 2 + 1] != 0 {
                match_le = false;
                break;
            }
        }
        if match_le {
            return true;
        }
        let mut match_be = true;
        for (i, &nb) in needle.iter().enumerate() {
            if win[i * 2] != 0 || !win[i * 2 + 1].eq_ignore_ascii_case(&nb) {
                match_be = false;
                break;
            }
        }
        if match_be {
            return true;
        }
    }
    false
}

/// Resolves an XML `Event::GeneralRef` safely: permits ONLY the 5 predefined XML entities
/// (`amp`, `lt`, `gt`, `quot`, `apos`) and numeric character references (`&#...;` / `&#x...;`).
pub fn resolve_safe_xml_ref(r: &quick_xml::events::BytesRef<'_>) -> DocsResult<String> {
    let name: &str = r.as_ref();
    match name {
        "amp" => Ok("&".to_owned()),
        "lt" => Ok("<".to_owned()),
        "gt" => Ok(">".to_owned()),
        "quot" => Ok("\"".to_owned()),
        "apos" => Ok("'".to_owned()),
        _ => {
            if r.is_char_ref() {
                match r.resolve_char_ref() {
                    Ok(Some(ch)) if ch != '\0' => Ok(ch.to_string()),
                    _ => Ok(String::new()),
                }
            } else {
                Err(DocsError::XxeRejected {
                    detail: format!("custom XML entity `&{name};` rejected"),
                })
            }
        }
    }
}

#[must_use]
pub fn decode_xml_bytes(bytes: &[u8]) -> (String, String) {
    let hint = extract_xml_encoding_hint(bytes);
    crate::sanitize::decode_text_bytes(bytes, hint.as_deref())
}

fn extract_xml_encoding_hint(bytes: &[u8]) -> Option<String> {
    let head = &bytes[..bytes.len().min(256)];
    let s = std::str::from_utf8(head).ok()?;
    let decl_start = s.find("<?xml")?;
    let decl_end = s[decl_start..].find("?>")?;
    let decl = &s[decl_start..decl_start + decl_end];
    let enc_idx = decl.find("encoding")?;
    let after = decl[enc_idx + "encoding".len()..].trim_start();
    let after = after.strip_prefix('=')?.trim_start();
    let quote = after.chars().next()?;
    if quote != '"' && quote != '\'' {
        return None;
    }
    let rest = &after[1..];
    let end = rest.find(quote)?;
    Some(rest[..end].trim().to_owned())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn normalize_zip_lookup_key_collapses_interior_dots_and_slashes() {
        assert_eq!(
            normalize_zip_lookup_key("word/document.xml"),
            "word/document.xml"
        );
        assert_eq!(
            normalize_zip_lookup_key("word/./document.xml"),
            "word/document.xml"
        );
        assert_eq!(
            normalize_zip_lookup_key("word//document.xml"),
            "word/document.xml"
        );
        assert_eq!(
            normalize_zip_lookup_key("./WORD\\./sub//a.XML"),
            "word/sub/a.xml"
        );
        assert_eq!(normalize_zip_lookup_key("word/"), "word/");
        assert_ne!(
            normalize_zip_lookup_key("word/"),
            normalize_zip_lookup_key("word")
        );
    }

    #[test]
    fn buffered_xml_sniff_detects_split_prefix_chunks() {
        let chunks = [
            b"<?".as_slice(),
            b"xml version=\"1.0\"?><!ENTITY xxe SYSTEM \"file:///etc/passwd\">".as_slice(),
        ];
        let mut sniff_head = Vec::new();
        let mut xxe_tail = Vec::new();
        let mut xml_sniffed = false;
        let mut scan_xxe = false;
        let mut rejected = false;
        for chunk in chunks {
            if !xml_sniffed {
                let need = XML_SNIFF_HEAD_BYTES.saturating_sub(sniff_head.len());
                let prior_len = sniff_head.len();
                sniff_head.extend_from_slice(&chunk[..chunk.len().min(need)]);
                if sniff_xml_bytes(&sniff_head) {
                    xml_sniffed = true;
                    scan_xxe = true;
                    if prior_len > 0
                        && check_xxe_chunk(&mut xxe_tail, &sniff_head[..prior_len], "blob.dat")
                            .is_err()
                    {
                        rejected = true;
                    }
                    sniff_head.clear();
                } else if sniff_head.len() >= XML_SNIFF_HEAD_BYTES {
                    xml_sniffed = true;
                    sniff_head.clear();
                }
            }
            if scan_xxe && check_xxe_chunk(&mut xxe_tail, chunk, "blob.dat").is_err() {
                rejected = true;
            }
        }
        assert!(scan_xxe && rejected, "split XML prefix XXE must be caught");
    }
}
