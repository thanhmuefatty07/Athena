use thiserror::Error;

/// Errors returned by [`crate::VisualDiff`] and PNG helper functions.
#[derive(Debug, Error, Clone, PartialEq)]
pub enum VisualDiffError {
    /// Image dimensions must both be non-zero and fit in `usize`.
    #[error("invalid image dimensions: {width}x{height}")]
    InvalidDimensions { width: u32, height: u32 },

    /// An RGBA buffer or output slice did not match `width * height * 4` bytes.
    #[error("{label} buffer length mismatch: expected {expected} bytes, got {actual}")]
    BufferLengthMismatch {
        label: &'static str,
        expected: usize,
        actual: usize,
    },

    /// Threshold must be finite and within `0.0..=1.0`.
    #[error("invalid threshold {0}: expected finite value in 0.0..=1.0")]
    InvalidThreshold(f64),

    /// Background alpha must be finite and within `0.0..=1.0`.
    #[error("invalid alpha {0}: expected finite value in 0.0..=1.0")]
    InvalidAlpha(f64),

    /// Expected and actual images had different dimensions when decoding PNG inputs.
    #[error(
        "image dimension mismatch: expected {expected_width}x{expected_height}, got {actual_width}x{actual_height}"
    )]
    DimensionMismatch {
        expected_width: u32,
        expected_height: u32,
        actual_width: u32,
        actual_height: u32,
    },

    /// Failed to decode a PNG byte stream into RGBA8 pixels.
    #[error("PNG decode error: {0}")]
    PngDecode(String),

    /// Failed to encode an RGBA8 buffer as PNG.
    #[error("PNG encode error: {0}")]
    PngEncode(String),
}
