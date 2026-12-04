#![no_main]

//! `libFuzzer` target for HTTP Content-Encoding parsing, DEFLATE `D8` raw fallback, and
//! cumulative multi-member GZIP decompression budgets (`SRC-NET-001`, `SRC-NET-002`).

use arbitrary::Arbitrary;
use athena_core_v2::network::{ContentEncodingMode, decode_content_encoding};
use athena_sec_fuzz::claude_bughunter::{
    decode_deflate_d8_safe, decode_gzip_cumulative_budget, validate_content_encoding_headers,
};
use libfuzzer_sys::fuzz_target;

#[derive(Arbitrary, Debug)]
struct CompressionFuzzInput {
    wire: Vec<u8>,
    mode_tag: u8,
    max_body_bytes: u16,
    header_a: String,
    header_b: Option<String>,
}

fuzz_target!(|input: CompressionFuzzInput| {
    let max_out = usize::from(input.max_body_bytes).clamp(1, 8_192);
    let mode = match input.mode_tag % 3 {
        0 => ContentEncodingMode::Identity,
        1 => ContentEncodingMode::Gzip,
        _ => ContentEncodingMode::Deflate,
    };

    if let Ok(decoded) = decode_content_encoding(&input.wire, mode, max_out) {
        assert!(decoded.len() <= max_out);
    }

    if let Ok(d8) = decode_deflate_d8_safe(&input.wire, max_out) {
        assert!(d8.len() <= max_out);
    }

    if let Ok(gz) = decode_gzip_cumulative_budget(&input.wire, max_out, 1_024, 64) {
        assert!(gz.len() <= max_out);
    }

    if let Some(ref second) = input.header_b {
        assert!(
            validate_content_encoding_headers(&[input.header_a.as_str(), second.as_str()]).is_err()
        );
    } else {
        let _ = validate_content_encoding_headers(&[input.header_a.as_str()]);
    }
});
