#![forbid(unsafe_code)]

use crate::error::{DocsError, DocsResult};
use std::time::{Duration, Instant};

pub const DEFAULT_MAX_INPUT_BYTES: usize = 4 * 1024 * 1024;
pub const DEFAULT_MAX_OUTPUT_BYTES: usize = 1024 * 1024;
pub const DEFAULT_MAX_PDF_PAGES: usize = 256;
pub const DEFAULT_MAX_PDF_STREAM_BYTES: usize = 4 * 1024 * 1024;
pub const DEFAULT_MAX_PDF_TOTAL_DECOMPRESSED_BYTES: usize = 16 * 1024 * 1024;
pub const DEFAULT_MAX_PDF_OBJECTS: usize = 50_000;
pub const DEFAULT_MAX_ZIP_ENTRIES: usize = 1_024;
pub const DEFAULT_MAX_ZIP_ENTRY_BYTES: usize = 4 * 1024 * 1024;
pub const DEFAULT_MAX_ZIP_TOTAL_BYTES: usize = 16 * 1024 * 1024;
pub const DEFAULT_MAX_ZIP_EXPANSION_RATIO: usize = 100;
pub const DEFAULT_MAX_TABLE_ROWS: usize = 10_000;
pub const DEFAULT_MAX_TABLE_COLS: usize = 256;
pub const DEFAULT_MAX_TABLE_CELLS: usize = 100_000;
pub const DEFAULT_MAX_SHEETS: usize = 64;
pub const DEFAULT_MAX_XML_DEPTH: usize = 128;
pub const DEFAULT_PARSE_DEADLINE_MS: u64 = 10_000;

/// Strict resource and anti-bomb budget enforced across every non-HTML parser.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct DocsBudget {
    pub max_input_bytes: usize,
    pub max_output_bytes: usize,
    pub max_pdf_pages: usize,
    pub max_pdf_stream_bytes: usize,
    pub max_pdf_total_decompressed_bytes: usize,
    pub max_pdf_objects: usize,
    pub max_zip_entries: usize,
    pub max_zip_entry_bytes: usize,
    pub max_zip_total_bytes: usize,
    pub max_zip_expansion_ratio: usize,
    pub max_table_rows: usize,
    pub max_table_cols: usize,
    pub max_table_cells: usize,
    pub max_sheets: usize,
    pub max_xml_depth: usize,
    pub parse_deadline_ms: u64,
}

impl Default for DocsBudget {
    fn default() -> Self {
        Self {
            max_input_bytes: DEFAULT_MAX_INPUT_BYTES,
            max_output_bytes: DEFAULT_MAX_OUTPUT_BYTES,
            max_pdf_pages: DEFAULT_MAX_PDF_PAGES,
            max_pdf_stream_bytes: DEFAULT_MAX_PDF_STREAM_BYTES,
            max_pdf_total_decompressed_bytes: DEFAULT_MAX_PDF_TOTAL_DECOMPRESSED_BYTES,
            max_pdf_objects: DEFAULT_MAX_PDF_OBJECTS,
            max_zip_entries: DEFAULT_MAX_ZIP_ENTRIES,
            max_zip_entry_bytes: DEFAULT_MAX_ZIP_ENTRY_BYTES,
            max_zip_total_bytes: DEFAULT_MAX_ZIP_TOTAL_BYTES,
            max_zip_expansion_ratio: DEFAULT_MAX_ZIP_EXPANSION_RATIO,
            max_table_rows: DEFAULT_MAX_TABLE_ROWS,
            max_table_cols: DEFAULT_MAX_TABLE_COLS,
            max_table_cells: DEFAULT_MAX_TABLE_CELLS,
            max_sheets: DEFAULT_MAX_SHEETS,
            max_xml_depth: DEFAULT_MAX_XML_DEPTH,
            parse_deadline_ms: DEFAULT_PARSE_DEADLINE_MS,
        }
    }
}

impl DocsBudget {
    #[inline]
    pub fn check_input_len(&self, len: usize) -> DocsResult<()> {
        if len > self.max_input_bytes {
            return Err(DocsError::PayloadTooLarge {
                resource: "input_bytes",
                limit: self.max_input_bytes,
                observed: len,
            });
        }
        Ok(())
    }

    #[inline]
    pub fn deadline(&self) -> ParseDeadline {
        ParseDeadline::new(self.parse_deadline_ms)
    }
}

/// Cooperative monotonic parse watchdog checked inside parser loops.
#[derive(Debug, Clone, Copy)]
pub struct ParseDeadline {
    started: Instant,
    limit_ms: u64,
    deadline: Instant,
}

impl ParseDeadline {
    #[inline]
    pub fn new(limit_ms: u64) -> Self {
        let started = Instant::now();
        let clamped = limit_ms.max(1);
        Self {
            started,
            limit_ms: clamped,
            deadline: started + Duration::from_millis(clamped),
        }
    }

    #[inline]
    pub fn check(&self, format: &'static str) -> DocsResult<()> {
        if Instant::now() > self.deadline {
            return Err(DocsError::DeadlineExceeded {
                format,
                elapsed_ms: u64::try_from(self.started.elapsed().as_millis()).unwrap_or(u64::MAX),
                limit_ms: self.limit_ms,
            });
        }
        Ok(())
    }
}
