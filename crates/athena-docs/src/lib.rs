#![forbid(unsafe_code)]
//! Bomb-safe, pure-Rust non-HTML document parsing crate for Athena vNext.
//!
//! Supports PDF, DOCX, PPTX, ODT, XLSX, XLS, XLSB, ODS, CSV, TSV, XML, Markdown, and PlainText
//! with a `< 5 ns` HTML fast-path sniff router, strict pre-parse bomb/zip-slip/XXE guards,
//! hidden-run / invisible-text / BiDi-Unicode IPI scrubbing, `needs_ocr` detection for scanned
//! PDFs, and canonical `athena_core::ProjectedDocument` + `CompactGroundedTable` output.

pub mod budget;
pub mod error;
pub mod ooxml;
pub mod pdf;
pub mod sanitize;
pub mod sniff;
pub mod spreadsheet;
pub mod text;
pub mod zip_guard;

pub use budget::{
    DEFAULT_MAX_INPUT_BYTES, DEFAULT_MAX_OUTPUT_BYTES, DEFAULT_MAX_PDF_OBJECTS,
    DEFAULT_MAX_PDF_PAGES, DEFAULT_MAX_PDF_STREAM_BYTES, DEFAULT_MAX_PDF_TOTAL_DECOMPRESSED_BYTES,
    DEFAULT_MAX_SHEETS, DEFAULT_MAX_TABLE_CELLS, DEFAULT_MAX_TABLE_COLS, DEFAULT_MAX_TABLE_ROWS,
    DEFAULT_MAX_XML_DEPTH, DEFAULT_MAX_ZIP_ENTRIES, DEFAULT_MAX_ZIP_ENTRY_BYTES,
    DEFAULT_MAX_ZIP_EXPANSION_RATIO, DEFAULT_MAX_ZIP_TOTAL_BYTES, DEFAULT_PARSE_DEADLINE_MS,
    DocsBudget, ParseDeadline,
};
pub use error::{DocsError, DocsResult};
pub use sanitize::sanitize_doc_text;
pub use sniff::{DocumentFormat, sniff_format, sniff_is_html_fast};

use athena_core::ProjectedDocument;

/// Canonical non-HTML document parsing output consumed by `athena-gateway`, `athena-cli`,
/// UDS, MCP, Markdown/TOON/AAE-JSONL renderers, WASI-P2 `toon-sandbox`, and L05 reranking.
#[derive(Debug, Clone)]
pub struct ParsedNonHtmlDocument {
    pub format: DocumentFormat,
    pub document: ProjectedDocument,
    pub needs_ocr: bool,
    pub page_count: Option<usize>,
    pub sheet_count: Option<usize>,
    pub truncated: bool,
    pub parser_backend: &'static str,
}

/// Auto-sniffs format and parses any non-HTML document under strict bomb/IPI budgets.
///
/// Returns `Err(DocsError::UnsupportedFormat)` if the input sniffs as [`DocumentFormat::Html`]
/// (HTML should take the zero-overhead `athena-core` / `athena-lexbor-ffi` DOM pipeline).
pub fn parse_document(
    bytes: &[u8],
    content_type: Option<&str>,
    filename_or_url: Option<&str>,
    budget: &DocsBudget,
) -> DocsResult<ParsedNonHtmlDocument> {
    budget.check_input_len(bytes.len())?;
    let format = sniff_format(bytes, content_type, filename_or_url);
    parse_document_as(bytes, format, budget)
}

/// Parses raw bytes as an explicit [`DocumentFormat`] under strict bomb/IPI budgets.
pub fn parse_document_as(
    bytes: &[u8],
    format: DocumentFormat,
    budget: &DocsBudget,
) -> DocsResult<ParsedNonHtmlDocument> {
    budget.check_input_len(bytes.len())?;
    match format {
        DocumentFormat::Html => Err(DocsError::UnsupportedFormat {
            detail: "HTML documents must be routed through Athena's HTML DOM pipeline".to_owned(),
        }),
        DocumentFormat::Pdf => {
            let out = pdf::parse_pdf(bytes, budget)?;
            if out.needs_ocr {
                tracing::debug!(pages = out.page_count, "PDF flagged as needs_ocr=true");
            }
            Ok(ParsedNonHtmlDocument {
                format,
                document: out.document,
                needs_ocr: out.needs_ocr,
                page_count: Some(out.page_count),
                sheet_count: None,
                truncated: out.truncated,
                parser_backend: "athena-docs/pdf-lopdf",
            })
        }
        DocumentFormat::Docx => {
            let out = ooxml::parse_docx(bytes, budget)?;
            Ok(ParsedNonHtmlDocument {
                format,
                document: out.document,
                needs_ocr: false,
                page_count: None,
                sheet_count: None,
                truncated: out.truncated,
                parser_backend: "athena-docs/ooxml-docx",
            })
        }
        DocumentFormat::Pptx => {
            let out = ooxml::parse_pptx(bytes, budget)?;
            Ok(ParsedNonHtmlDocument {
                format,
                document: out.document,
                needs_ocr: false,
                page_count: None,
                sheet_count: None,
                truncated: out.truncated,
                parser_backend: "athena-docs/ooxml-pptx",
            })
        }
        DocumentFormat::Odt => {
            let out = ooxml::parse_odt(bytes, budget)?;
            Ok(ParsedNonHtmlDocument {
                format,
                document: out.document,
                needs_ocr: false,
                page_count: None,
                sheet_count: None,
                truncated: out.truncated,
                parser_backend: "athena-docs/odf-odt",
            })
        }
        DocumentFormat::Xlsx | DocumentFormat::Xls | DocumentFormat::Xlsb | DocumentFormat::Ods => {
            let out = spreadsheet::parse_spreadsheet(bytes, format, budget)?;
            Ok(ParsedNonHtmlDocument {
                format,
                document: out.document,
                needs_ocr: false,
                page_count: None,
                sheet_count: Some(out.sheet_count),
                truncated: out.truncated,
                parser_backend: "athena-docs/spreadsheet-calamine",
            })
        }
        DocumentFormat::Csv | DocumentFormat::Tsv => {
            let out = spreadsheet::parse_csv_or_tsv(bytes, format == DocumentFormat::Tsv, budget)?;
            Ok(ParsedNonHtmlDocument {
                format,
                document: out.document,
                needs_ocr: false,
                page_count: None,
                sheet_count: Some(out.sheet_count),
                truncated: out.truncated,
                parser_backend: if format == DocumentFormat::Tsv {
                    "athena-docs/tsv"
                } else {
                    "athena-docs/csv"
                },
            })
        }
        DocumentFormat::Xml => {
            let out = text::parse_xml(bytes, budget)?;
            Ok(ParsedNonHtmlDocument {
                format,
                document: out.document,
                needs_ocr: false,
                page_count: None,
                sheet_count: None,
                truncated: out.truncated,
                parser_backend: "athena-docs/xml",
            })
        }
        DocumentFormat::Markdown => {
            let out = text::parse_markdown(bytes, budget)?;
            Ok(ParsedNonHtmlDocument {
                format,
                document: out.document,
                needs_ocr: false,
                page_count: None,
                sheet_count: None,
                truncated: out.truncated,
                parser_backend: "athena-docs/markdown",
            })
        }
        DocumentFormat::PlainText => {
            let out = text::parse_plain_text(bytes, budget)?;
            Ok(ParsedNonHtmlDocument {
                format,
                document: out.document,
                needs_ocr: false,
                page_count: None,
                sheet_count: None,
                truncated: out.truncated,
                parser_backend: "athena-docs/plaintext",
            })
        }
    }
}
