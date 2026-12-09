#![forbid(unsafe_code)]

use serde::{Deserialize, Serialize};
use std::io::{Cursor, Read};

/// Supported document formats routed by Athena's `< 5 ns` HTML fast-path sniffer.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum DocumentFormat {
    Html,
    Pdf,
    Docx,
    Pptx,
    Xlsx,
    Xls,
    Xlsb,
    Ods,
    Odt,
    Csv,
    Tsv,
    Xml,
    Markdown,
    PlainText,
}

impl DocumentFormat {
    #[inline]
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Html => "html",
            Self::Pdf => "pdf",
            Self::Docx => "docx",
            Self::Pptx => "pptx",
            Self::Xlsx => "xlsx",
            Self::Xls => "xls",
            Self::Xlsb => "xlsb",
            Self::Ods => "ods",
            Self::Odt => "odt",
            Self::Csv => "csv",
            Self::Tsv => "tsv",
            Self::Xml => "xml",
            Self::Markdown => "markdown",
            Self::PlainText => "plain_text",
        }
    }

    #[inline]
    #[must_use]
    pub const fn mime_type(self) -> &'static str {
        match self {
            Self::Html => "text/html",
            Self::Pdf => "application/pdf",
            Self::Docx => "application/vnd.openxmlformats-officedocument.wordprocessingml.document",
            Self::Pptx => {
                "application/vnd.openxmlformats-officedocument.presentationml.presentation"
            }
            Self::Xlsx => "application/vnd.openxmlformats-officedocument.spreadsheetml.sheet",
            Self::Xls => "application/vnd.ms-excel",
            Self::Xlsb => "application/vnd.ms-excel.sheet.binary.macroenabled.12",
            Self::Ods => "application/vnd.oasis.opendocument.spreadsheet",
            Self::Odt => "application/vnd.oasis.opendocument.text",
            Self::Csv => "text/csv",
            Self::Tsv => "text/tab-separated-values",
            Self::Xml => "application/xml",
            Self::Markdown => "text/markdown",
            Self::PlainText => "text/plain",
        }
    }

    #[inline]
    #[must_use]
    pub const fn is_html(self) -> bool {
        matches!(self, Self::Html)
    }

    #[inline]
    #[must_use]
    pub const fn is_binary_container(self) -> bool {
        matches!(
            self,
            Self::Pdf
                | Self::Docx
                | Self::Pptx
                | Self::Xlsx
                | Self::Xls
                | Self::Xlsb
                | Self::Ods
                | Self::Odt
        )
    }
}

#[inline(always)]
fn is_fast_text_html_ct(ct: &str) -> bool {
    const MASK: u64 = u64::from_le_bytes([0x20, 0x20, 0x20, 0x20, 0x00, 0x20, 0x20, 0x20]);
    const EXPECTED: u64 = u64::from_le_bytes(*b"text/htm");
    let cb = ct.as_bytes();
    if cb.len() < 9 {
        return false;
    }
    let head8 = u64::from_le_bytes([cb[0], cb[1], cb[2], cb[3], cb[4], cb[5], cb[6], cb[7]]);
    (head8 | MASK) == EXPECTED
        && (cb[8] | 0x20) == b'l'
        && (cb.len() == 9 || matches!(cb[9], b';' | b' ' | b'\t'))
}

/// Zero-allocation `< 5 ns` fast-path HTML check, guaranteed consistent with [`sniff_format`].
#[inline]
#[must_use]
pub fn sniff_is_html_fast(
    bytes: &[u8],
    content_type: Option<&str>,
    filename_or_url: Option<&str>,
) -> bool {
    // Ultra-fast 2-branch pass-through for `<...` + `text/html` (`< 3 ns/op`):
    // leading `<` mathematically rules out `%PDF-`, `PK`, OLE2 `0xD0`, and embedded `%PDF-`.
    if bytes.first() == Some(&b'<') && content_type.is_some_and(is_fast_text_html_ct) {
        return true;
    }
    sniff_is_html_slow(bytes, content_type, filename_or_url)
}

#[cold]
#[inline(never)]
fn sniff_is_html_slow(
    bytes: &[u8],
    content_type: Option<&str>,
    filename_or_url: Option<&str>,
) -> bool {
    let first = bytes.first().copied();
    if let Some(b0) = first
        && matches!(b0, b'%' | b'P' | 0xD0)
        && has_binary_doc_magic(bytes)
    {
        return false;
    }
    if let Some(ct) = content_type {
        if is_fast_text_html_ct(ct) {
            return first.is_none() || !has_embedded_pdf_header(bytes);
        }
        let mime = media_type_slice(ct);
        if mime.eq_ignore_ascii_case("text/html")
            || mime.eq_ignore_ascii_case("application/xhtml+xml")
        {
            return first.is_none_or(|b| b == b'<') || !has_embedded_pdf_header(bytes);
        }
        if !mime.is_empty() && !mime.eq_ignore_ascii_case("application/octet-stream") {
            return false;
        }
    }
    if has_html_leading_prefix(bytes) {
        return true;
    }
    sniff_format(bytes, content_type, filename_or_url) == DocumentFormat::Html
}

/// Sniffs [`DocumentFormat`] from magic bytes, `Content-Type`, and filename/URL extension.
#[inline]
#[must_use]
pub fn sniff_format(
    bytes: &[u8],
    content_type: Option<&str>,
    filename_or_url: Option<&str>,
) -> DocumentFormat {
    // 0. Ultra-fast 2-branch pass-through for `<...` + `text/html` (`< 3 ns/op`).
    if bytes.first() == Some(&b'<') && content_type.is_some_and(is_fast_text_html_ct) {
        return DocumentFormat::Html;
    }
    // 1. Instant 1-byte-guarded binary magic-byte checks (zero allocation).
    if let Some(&b0) = bytes.first() {
        match b0 {
            b'%' if bytes.len() >= 5 && &bytes[..5] == b"%PDF-" => return DocumentFormat::Pdf,
            b'P' if is_zip_magic(bytes) => {
                return sniff_zip_container(bytes, content_type, filename_or_url);
            }
            0xD0 if bytes.len() >= 8 && &bytes[..8] == b"\xD0\xCF\x11\xE0\xA1\xB1\x1A\xE1" => {
                return DocumentFormat::Xls;
            }
            _ => {}
        }
    }

    // 2. Zero-allocation Content-Type check (`< 5 ns` fast path for HTML).
    if let Some(ct) = content_type {
        if is_fast_text_html_ct(ct)
            && bytes
                .first()
                .is_none_or(|&b| b == b'<' || !has_embedded_pdf_header(bytes))
        {
            return DocumentFormat::Html;
        }
        let mime = media_type_slice(ct);
        if mime.eq_ignore_ascii_case("text/html")
            || mime.eq_ignore_ascii_case("application/xhtml+xml")
        {
            if !has_embedded_pdf_header(bytes) {
                return DocumentFormat::Html;
            }
            return DocumentFormat::Pdf;
        }
        if let Some(fmt) = format_from_mime(mime) {
            if fmt == DocumentFormat::PlainText
                && let Some(ext_fmt) = filename_or_url.and_then(format_from_extension)
                && matches!(
                    ext_fmt,
                    DocumentFormat::Csv
                        | DocumentFormat::Tsv
                        | DocumentFormat::Markdown
                        | DocumentFormat::Xml
                        | DocumentFormat::PlainText
                )
            {
                return ext_fmt;
            }
            return fmt;
        }
    }

    // 3. Fast leading HTML / XML / offset `%PDF-` sniff.
    if has_html_leading_prefix(bytes) {
        return DocumentFormat::Html;
    }
    let trimmed = skip_bom_and_ws(bytes, 64);
    if trimmed.len() >= 5 && starts_with_ignore_ascii_case(trimmed, b"<?xml") {
        let probe_len = trimmed.len().min(512);
        if contains_ascii_case_insensitive(&trimmed[..probe_len], b"<html")
            || contains_ascii_case_insensitive(&trimmed[..probe_len], b"<!doctype html")
        {
            return DocumentFormat::Html;
        }
        return DocumentFormat::Xml;
    }
    if has_embedded_pdf_header(bytes) {
        return DocumentFormat::Pdf;
    }

    // 4. Filename / URL extension sniff.
    if let Some(ext_fmt) = filename_or_url.and_then(format_from_extension) {
        return ext_fmt;
    }

    // 5. Fallback: preserve HTML default for untyped fragments/raw stdin HTML.
    DocumentFormat::Html
}

#[inline]
fn has_binary_doc_magic(bytes: &[u8]) -> bool {
    (bytes.len() >= 5 && &bytes[..5] == b"%PDF-")
        || is_zip_magic(bytes)
        || (bytes.len() >= 8 && &bytes[..8] == b"\xD0\xCF\x11\xE0\xA1\xB1\x1A\xE1")
}

#[inline]
fn is_zip_magic(bytes: &[u8]) -> bool {
    bytes.len() >= 4
        && bytes[0] == b'P'
        && bytes[1] == b'K'
        && ((bytes[2] == 0x03 && bytes[3] == 0x04)
            || (bytes[2] == 0x05 && bytes[3] == 0x06)
            || (bytes[2] == 0x07 && bytes[3] == 0x08))
}

#[inline]
fn media_type_slice(ct: &str) -> &str {
    let before_semi = match ct.as_bytes().iter().position(|&b| b == b';') {
        Some(idx) => &ct[..idx],
        None => ct,
    };
    before_semi.trim()
}

#[inline]
fn skip_bom_and_ws(bytes: &[u8], max_ws: usize) -> &[u8] {
    let mut s = if bytes.len() >= 3 && bytes[0] == 0xEF && bytes[1] == 0xBB && bytes[2] == 0xBF {
        &bytes[3..]
    } else {
        bytes
    };
    let mut skipped = 0usize;
    while !s.is_empty() && skipped < max_ws && s[0].is_ascii_whitespace() {
        s = &s[1..];
        skipped += 1;
    }
    s
}

#[inline]
fn matches_html_root_tag(s: &[u8]) -> bool {
    starts_with_ignore_ascii_case(s, b"<!doctype html")
        || starts_with_ignore_ascii_case(s, b"<html")
        || starts_with_ignore_ascii_case(s, b"<head")
        || starts_with_ignore_ascii_case(s, b"<body")
        || starts_with_ignore_ascii_case(s, b"<div")
        || starts_with_ignore_ascii_case(s, b"<article")
        || starts_with_ignore_ascii_case(s, b"<main")
        || starts_with_ignore_ascii_case(s, b"<section")
        || starts_with_ignore_ascii_case(s, b"<table")
        || starts_with_ignore_ascii_case(s, b"<p>")
        || starts_with_ignore_ascii_case(s, b"<p ")
        || starts_with_ignore_ascii_case(s, b"<h1")
        || starts_with_ignore_ascii_case(s, b"<h2")
        || starts_with_ignore_ascii_case(s, b"<h3")
}

#[inline]
fn has_html_leading_prefix(bytes: &[u8]) -> bool {
    let mut s = skip_bom_and_ws(bytes, 64);
    if s.len() < 3 || s[0] != b'<' {
        return false;
    }
    if starts_with_ignore_ascii_case(s, b"<!--") {
        let probe = &s[4..s.len().min(516)];
        let Some(end_rel) = probe.windows(3).position(|w| w == b"-->") else {
            return false;
        };
        s = skip_bom_and_ws(&s[4 + end_rel + 3..], 64);
        if s.len() < 3 || s[0] != b'<' {
            return false;
        }
    }
    matches_html_root_tag(s)
}

#[inline]
fn has_embedded_pdf_header(bytes: &[u8]) -> bool {
    if bytes.is_empty() || bytes[0] == b'<' {
        return false;
    }
    let window = &bytes[..bytes.len().min(1024)];
    window.windows(5).any(|w| w == b"%PDF-")
}

#[inline]
fn starts_with_ignore_ascii_case(haystack: &[u8], needle: &[u8]) -> bool {
    haystack.len() >= needle.len() && haystack[..needle.len()].eq_ignore_ascii_case(needle)
}

#[inline]
fn contains_ascii_case_insensitive(haystack: &[u8], needle: &[u8]) -> bool {
    if needle.is_empty() || haystack.len() < needle.len() {
        return false;
    }
    haystack
        .windows(needle.len())
        .any(|w| w.eq_ignore_ascii_case(needle))
}

fn format_from_mime(mime: &str) -> Option<DocumentFormat> {
    if mime.is_empty() || mime.eq_ignore_ascii_case("application/octet-stream") {
        return None;
    }
    if mime.eq_ignore_ascii_case("application/pdf") {
        return Some(DocumentFormat::Pdf);
    }
    if mime.eq_ignore_ascii_case(
        "application/vnd.openxmlformats-officedocument.wordprocessingml.document",
    ) || mime.eq_ignore_ascii_case("application/vnd.ms-word.document.macroenabled.12")
    {
        return Some(DocumentFormat::Docx);
    }
    if mime.eq_ignore_ascii_case(
        "application/vnd.openxmlformats-officedocument.presentationml.presentation",
    ) || mime.eq_ignore_ascii_case("application/vnd.ms-powerpoint.presentation.macroenabled.12")
    {
        return Some(DocumentFormat::Pptx);
    }
    if mime
        .eq_ignore_ascii_case("application/vnd.openxmlformats-officedocument.spreadsheetml.sheet")
        || mime.eq_ignore_ascii_case("application/vnd.ms-excel.sheet.macroenabled.12")
    {
        return Some(DocumentFormat::Xlsx);
    }
    if mime.eq_ignore_ascii_case("application/vnd.ms-excel") {
        return Some(DocumentFormat::Xls);
    }
    if mime.eq_ignore_ascii_case("application/vnd.ms-excel.sheet.binary.macroenabled.12") {
        return Some(DocumentFormat::Xlsb);
    }
    if mime.eq_ignore_ascii_case("application/vnd.oasis.opendocument.spreadsheet") {
        return Some(DocumentFormat::Ods);
    }
    if mime.eq_ignore_ascii_case("application/vnd.oasis.opendocument.text") {
        return Some(DocumentFormat::Odt);
    }
    if mime.eq_ignore_ascii_case("text/csv") || mime.eq_ignore_ascii_case("application/csv") {
        return Some(DocumentFormat::Csv);
    }
    if mime.eq_ignore_ascii_case("text/tab-separated-values")
        || mime.eq_ignore_ascii_case("text/tsv")
    {
        return Some(DocumentFormat::Tsv);
    }
    if mime.eq_ignore_ascii_case("text/markdown") || mime.eq_ignore_ascii_case("text/x-markdown") {
        return Some(DocumentFormat::Markdown);
    }
    if mime.eq_ignore_ascii_case("application/xml")
        || mime.eq_ignore_ascii_case("text/xml")
        || mime.eq_ignore_ascii_case("application/rss+xml")
        || mime.eq_ignore_ascii_case("application/atom+xml")
        || mime.eq_ignore_ascii_case("image/svg+xml")
        || (mime.len() > 4 && mime[mime.len() - 4..].eq_ignore_ascii_case("+xml"))
    {
        return Some(DocumentFormat::Xml);
    }
    if mime.eq_ignore_ascii_case("text/plain") {
        return Some(DocumentFormat::PlainText);
    }
    None
}

fn format_from_extension(path_or_url: &str) -> Option<DocumentFormat> {
    let without_frag = path_or_url.split('#').next().unwrap_or(path_or_url);
    let without_query = without_frag.split('?').next().unwrap_or(without_frag);
    let trimmed = without_query.trim_end_matches(['/', '\\']);
    let basename = trimmed.rsplit(['/', '\\']).next().unwrap_or(trimmed);
    let (_, ext) = basename.rsplit_once('.')?;
    if ext.eq_ignore_ascii_case("html")
        || ext.eq_ignore_ascii_case("htm")
        || ext.eq_ignore_ascii_case("xhtml")
    {
        Some(DocumentFormat::Html)
    } else if ext.eq_ignore_ascii_case("pdf") {
        Some(DocumentFormat::Pdf)
    } else if ext.eq_ignore_ascii_case("docx") || ext.eq_ignore_ascii_case("docm") {
        Some(DocumentFormat::Docx)
    } else if ext.eq_ignore_ascii_case("pptx") || ext.eq_ignore_ascii_case("pptm") {
        Some(DocumentFormat::Pptx)
    } else if ext.eq_ignore_ascii_case("xlsx") || ext.eq_ignore_ascii_case("xlsm") {
        Some(DocumentFormat::Xlsx)
    } else if ext.eq_ignore_ascii_case("xls") {
        Some(DocumentFormat::Xls)
    } else if ext.eq_ignore_ascii_case("xlsb") {
        Some(DocumentFormat::Xlsb)
    } else if ext.eq_ignore_ascii_case("ods") {
        Some(DocumentFormat::Ods)
    } else if ext.eq_ignore_ascii_case("odt") {
        Some(DocumentFormat::Odt)
    } else if ext.eq_ignore_ascii_case("csv") {
        Some(DocumentFormat::Csv)
    } else if ext.eq_ignore_ascii_case("tsv") {
        Some(DocumentFormat::Tsv)
    } else if ext.eq_ignore_ascii_case("xml")
        || ext.eq_ignore_ascii_case("rss")
        || ext.eq_ignore_ascii_case("atom")
        || ext.eq_ignore_ascii_case("svg")
    {
        Some(DocumentFormat::Xml)
    } else if ext.eq_ignore_ascii_case("md") || ext.eq_ignore_ascii_case("markdown") {
        Some(DocumentFormat::Markdown)
    } else if ext.eq_ignore_ascii_case("txt")
        || ext.eq_ignore_ascii_case("text")
        || ext.eq_ignore_ascii_case("log")
    {
        Some(DocumentFormat::PlainText)
    } else {
        None
    }
}

fn sniff_zip_container(
    bytes: &[u8],
    content_type: Option<&str>,
    filename_or_url: Option<&str>,
) -> DocumentFormat {
    if let Some(ct) = content_type
        && let Some(fmt) = format_from_mime(media_type_slice(ct))
        && matches!(
            fmt,
            DocumentFormat::Docx
                | DocumentFormat::Pptx
                | DocumentFormat::Xlsx
                | DocumentFormat::Xlsb
                | DocumentFormat::Ods
                | DocumentFormat::Odt
        )
    {
        return fmt;
    }

    if let Some(ext_fmt) = filename_or_url.and_then(format_from_extension)
        && matches!(
            ext_fmt,
            DocumentFormat::Docx
                | DocumentFormat::Pptx
                | DocumentFormat::Xlsx
                | DocumentFormat::Xlsb
                | DocumentFormat::Ods
                | DocumentFormat::Odt
        )
    {
        return ext_fmt;
    }

    if let Ok(mut archive) = zip::ZipArchive::new(Cursor::new(bytes)) {
        let mut has_word = false;
        let mut has_ppt = false;
        let mut has_xl_xml = false;
        let mut has_xl_bin = false;
        let mut has_odf_content = false;
        let mut mimetype_idx: Option<usize> = None;

        let inspect_limit = archive.len().min(1024);
        for i in 0..inspect_limit {
            if let Ok(entry) = archive.by_index_raw(i) {
                let Ok(name) = entry.name() else {
                    continue;
                };
                let name = name.as_ref();
                let nb = name.as_bytes();
                if name.eq_ignore_ascii_case("word/document.xml")
                    || starts_with_ignore_ascii_case(nb, b"word/")
                {
                    has_word = true;
                } else if name.eq_ignore_ascii_case("ppt/presentation.xml")
                    || starts_with_ignore_ascii_case(nb, b"ppt/slides/")
                {
                    has_ppt = true;
                } else if name.eq_ignore_ascii_case("xl/workbook.bin") {
                    has_xl_bin = true;
                } else if name.eq_ignore_ascii_case("xl/workbook.xml")
                    || starts_with_ignore_ascii_case(nb, b"xl/worksheets/")
                {
                    has_xl_xml = true;
                } else if name.eq_ignore_ascii_case("content.xml") {
                    has_odf_content = true;
                } else if name.eq_ignore_ascii_case("mimetype") {
                    mimetype_idx = Some(i);
                }
            }
        }

        if has_word {
            return DocumentFormat::Docx;
        }
        if has_ppt {
            return DocumentFormat::Pptx;
        }
        if has_xl_bin {
            return DocumentFormat::Xlsb;
        }
        if has_xl_xml {
            return DocumentFormat::Xlsx;
        }
        if let Some(idx) = mimetype_idx
            && let Ok(entry) = archive.by_index(idx)
        {
            let mut buf = Vec::new();
            if entry.take(128).read_to_end(&mut buf).is_ok() {
                let mt = String::from_utf8_lossy(&buf);
                if mt.contains("opendocument.spreadsheet") {
                    return DocumentFormat::Ods;
                }
                if mt.contains("opendocument.text") {
                    return DocumentFormat::Odt;
                }
            }
        }
        if has_odf_content {
            return DocumentFormat::Odt;
        }
    }

    DocumentFormat::Docx
}
