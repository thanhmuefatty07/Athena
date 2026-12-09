#![forbid(unsafe_code)]

use crate::budget::{DocsBudget, ParseDeadline};
use crate::error::{DocsError, DocsResult};
use std::io::{Cursor, Read};

const RATIO_CHECK_MIN_UNCOMPRESSED_BYTES: usize = 64 * 1024;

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

/// Validates EVERY entry in a ZIP archive against entry-count, zip-slip, streaming decompression
/// bombs (`Read::take(limit + 1)`), expansion ratio (`<= max_zip_expansion_ratio`), and optional
/// XML DTD/XXE declarations.
pub fn validate_zip_archive_safe(
    bytes: &[u8],
    budget: &DocsBudget,
    deadline: ParseDeadline,
    format: &'static str,
    check_xml_xxe: bool,
) -> DocsResult<()> {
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

        let declared_size = entry.size();
        if declared_size > budget.max_zip_entry_bytes as u64 {
            return Err(DocsError::ZipBomb {
                reason: format!(
                    "ZIP entry `{name}` declared uncompressed size {declared_size} exceeds limit {}",
                    budget.max_zip_entry_bytes
                ),
            });
        }
        let compressed_size = usize::try_from(entry.compressed_size())
            .unwrap_or(usize::MAX)
            .max(1);

        let rem_total = budget
            .max_zip_total_bytes
            .saturating_sub(total_uncompressed);
        let entry_limit = budget.max_zip_entry_bytes.min(rem_total);
        let is_xml = check_xml_xxe
            && (name.ends_with(".xml")
                || name.ends_with(".rels")
                || name.ends_with(".XML")
                || name.ends_with(".RELS"));

        let mut reader = entry.take(entry_limit as u64 + 1);
        let mut entry_bytes = 0usize;
        let mut xxe_tail = Vec::<u8>::new();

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

            if is_xml {
                check_xxe_chunk(&mut xxe_tail, &scratch[..n], &name)?;
            }
        }
    }

    Ok(())
}

/// Validated ZIP archive extracting requested entries via streaming `Read::take(limit + 1)`.
pub struct SafeZipArchive<'a> {
    archive: zip::ZipArchive<Cursor<&'a [u8]>>,
    budget: DocsBudget,
    deadline: ParseDeadline,
    format: &'static str,
    total_uncompressed: usize,
    archive_compressed_floor: usize,
}

impl<'a> SafeZipArchive<'a> {
    pub fn open(
        bytes: &'a [u8],
        budget: DocsBudget,
        deadline: ParseDeadline,
        format: &'static str,
    ) -> DocsResult<Self> {
        validate_zip_archive_safe(bytes, &budget, deadline, format, true)?;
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
        })
    }

    pub fn entry_names(&mut self) -> Vec<String> {
        let mut names = Vec::with_capacity(self.archive.len());
        for idx in 0..self.archive.len() {
            if let Ok(entry) = self.archive.by_index_raw(idx)
                && let Ok(name) = entry.name()
            {
                names.push(name.into_owned());
            }
        }
        names
    }

    pub fn read_entry_optional(&mut self, name: &str) -> DocsResult<Option<Vec<u8>>> {
        self.deadline.check(self.format)?;
        validate_zip_entry_name(name)?;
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
            .unwrap_or(usize::MAX)
            .max(1);
        let rem_total = self
            .budget
            .max_zip_total_bytes
            .saturating_sub(self.total_uncompressed);
        let entry_limit = self.budget.max_zip_entry_bytes.min(rem_total);

        let mut reader = entry.take(entry_limit as u64 + 1);
        let mut out = Vec::new();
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

    if contains_ascii_ci(&combined, b"<!doctype") || contains_ascii_ci(&combined, b"<!entity") {
        return Err(DocsError::XxeRejected {
            detail: format!("DTD/ENTITY declaration forbidden in `{entry_name}`"),
        });
    }

    let keep = combined.len().min(16);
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
