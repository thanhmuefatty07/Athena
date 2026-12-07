//! Error types for the Athena Design Knowledge Base.

use thiserror::Error;

/// Errors returned when loading embedded CSV datasets or generating design artifacts.
#[derive(Debug, Error)]
pub enum DesignKbError {
    /// Failed to parse an embedded RFC-4180 CSV dataset.
    #[error("CSV parse error in `{dataset}` at row {row}: {message}")]
    CsvParse {
        /// Embedded dataset identifier.
        dataset: &'static str,
        /// 1-based row number where the failure occurred.
        row: usize,
        /// Detailed reason for the failure.
        message: String,
    },

    /// Missing expected column in a CSV header.
    #[error("missing expected column `{column}` in dataset `{dataset}`")]
    MissingColumn {
        /// Embedded dataset identifier.
        dataset: &'static str,
        /// Expected header column name.
        column: &'static str,
    },

    /// Failed to serialize W3C DTCG JSON output.
    #[error("JSON serialization failed: {0}")]
    Serialize(#[from] serde_json::Error),
}
