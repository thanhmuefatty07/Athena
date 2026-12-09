use std::io::Cursor;

use crate::error::VisualDiffError;

/// Maximum permitted image width or height in pixels (`8192`).
pub const MAX_IMAGE_DIM: u32 = 8192;
/// Maximum permitted total pixels (`16_777_216` = 4096x4096).
pub const MAX_IMAGE_PIXELS: u64 = 16_777_216;
/// Maximum permitted PNG decoder working memory (`64 MiB`).
pub const MAX_PNG_DECODE_BYTES: usize = 64 * 1024 * 1024;

/// Enforces hard dimension and pixel-count caps prior to buffer allocation.
pub fn validate_image_dimensions(width: u32, height: u32) -> Result<u64, VisualDiffError> {
    if width == 0 || height == 0 || width > MAX_IMAGE_DIM || height > MAX_IMAGE_DIM {
        return Err(VisualDiffError::InvalidDimensions { width, height });
    }
    let pixels = u64::from(width)
        .checked_mul(u64::from(height))
        .ok_or(VisualDiffError::InvalidDimensions { width, height })?;
    if pixels > MAX_IMAGE_PIXELS {
        return Err(VisualDiffError::InvalidDimensions { width, height });
    }
    Ok(pixels)
}

/// Decoded RGBA8 image buffer (`4 * width * height` bytes).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RgbaImage {
    pub width: u32,
    pub height: u32,
    pub data: Vec<u8>,
}

/// Decodes PNG bytes into a packed 8-bit RGBA image (`[R, G, B, A, ...]`).
pub fn decode_png_to_rgba(bytes: &[u8]) -> Result<RgbaImage, VisualDiffError> {
    let limits = png::Limits {
        bytes: MAX_PNG_DECODE_BYTES,
    };
    let mut decoder = png::Decoder::new_with_limits(Cursor::new(bytes), limits);
    decoder.set_transformations(
        png::Transformations::EXPAND | png::Transformations::STRIP_16 | png::Transformations::ALPHA,
    );
    let mut reader = decoder
        .read_info()
        .map_err(|e| VisualDiffError::PngDecode(e.to_string()))?;
    let hdr = reader.info();
    validate_image_dimensions(hdr.width, hdr.height)?;
    let buf_size = reader
        .output_buffer_size()
        .ok_or_else(|| VisualDiffError::PngDecode("output buffer size overflow".to_string()))?;
    if buf_size > MAX_PNG_DECODE_BYTES {
        return Err(VisualDiffError::PngDecode(format!(
            "PNG decoded frame size {buf_size} exceeds {MAX_PNG_DECODE_BYTES} byte limit"
        )));
    }
    let mut raw = vec![0u8; buf_size];
    let info = reader
        .next_frame(&mut raw)
        .map_err(|e| VisualDiffError::PngDecode(e.to_string()))?;
    raw.truncate(info.buffer_size());

    let pixels = (info.width as usize)
        .checked_mul(info.height as usize)
        .ok_or(VisualDiffError::InvalidDimensions {
            width: info.width,
            height: info.height,
        })?;

    let data = match info.color_type {
        png::ColorType::Rgba => raw,
        png::ColorType::Rgb => {
            let mut rgba = Vec::with_capacity(pixels * 4);
            for rgb in raw.as_chunks::<3>().0 {
                rgba.extend_from_slice(&[rgb[0], rgb[1], rgb[2], 255]);
            }
            rgba
        }
        png::ColorType::Grayscale => {
            let mut rgba = Vec::with_capacity(pixels * 4);
            for &y in &raw {
                rgba.extend_from_slice(&[y, y, y, 255]);
            }
            rgba
        }
        png::ColorType::GrayscaleAlpha => {
            let mut rgba = Vec::with_capacity(pixels * 4);
            for ya in raw.as_chunks::<2>().0 {
                rgba.extend_from_slice(&[ya[0], ya[0], ya[0], ya[1]]);
            }
            rgba
        }
        png::ColorType::Indexed => {
            return Err(VisualDiffError::PngDecode(
                "unexpected indexed color type after EXPAND transform".to_string(),
            ));
        }
    };

    Ok(RgbaImage {
        width: info.width,
        height: info.height,
        data,
    })
}

/// Encodes a packed 8-bit RGBA slice (`width * height * 4` bytes) into PNG bytes.
pub fn encode_rgba_to_png(
    rgba: &[u8],
    width: u32,
    height: u32,
) -> Result<Vec<u8>, VisualDiffError> {
    validate_image_dimensions(width, height)?;
    let expected = (width as usize)
        .checked_mul(height as usize)
        .and_then(|p| p.checked_mul(4))
        .ok_or(VisualDiffError::InvalidDimensions { width, height })?;
    if rgba.len() != expected {
        return Err(VisualDiffError::BufferLengthMismatch {
            label: "rgba",
            expected,
            actual: rgba.len(),
        });
    }

    let mut out = Vec::new();
    {
        let mut encoder = png::Encoder::new(&mut out, width, height);
        encoder.set_color(png::ColorType::Rgba);
        encoder.set_depth(png::BitDepth::Eight);
        encoder.set_compression(png::Compression::Fast);
        let mut writer = encoder
            .write_header()
            .map_err(|e| VisualDiffError::PngEncode(e.to_string()))?;
        writer
            .write_image_data(rgba)
            .map_err(|e| VisualDiffError::PngEncode(e.to_string()))?;
    }
    Ok(out)
}
