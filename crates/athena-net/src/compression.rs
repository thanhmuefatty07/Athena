#![forbid(unsafe_code)]
//! Hardened bounded HTTP decompression (`SRC-NET-001`, `SRC-NET-002`, `D8`).
//!
//! Guarantees:
//! - Iterates ALL `Content-Encoding` header lines and rejects stacked/duplicate encodings
//!   (both multi-header and comma-separated, `SRC-NET-001`).
//! - Zero premature 4 KiB Identity truncation (`SRC-NET-001`).
//! - Safe RFC 1951 raw-deflate fallback when a stream accidentally satisfies the RFC 1950
//!   `mod 31 == 0` zlib header heuristic (`D8`), without bypassing budget errors.
//! - Cumulative multi-member GZIP block, consecutive-empty-block, member-count, and output-byte
//!   budgets that NEVER reset across concatenated members (`SRC-NET-002`).
//! - Bounded streaming `brotli` and `zstd` decompression with strict byte & expansion-ratio caps.

use flate2::Compression;
use flate2::write::{DeflateEncoder, GzEncoder, ZlibEncoder};
use serde::{Deserialize, Serialize};
use std::io::{Read, Write};

/// Cumulative decompression safety budgets enforcing `SRC-NET-002`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct DecompressionBudget {
    pub max_output_bytes: usize,
    pub max_deflate_blocks: usize,
    pub max_consecutive_empty_blocks: usize,
    pub max_gzip_members: usize,
    pub max_expansion_ratio: usize,
}

impl Default for DecompressionBudget {
    fn default() -> Self {
        Self {
            max_output_bytes: 16 * 1024 * 1024,
            max_deflate_blocks: 65_536,
            max_consecutive_empty_blocks: 64,
            max_gzip_members: 16,
            max_expansion_ratio: 128,
        }
    }
}

/// Supported single-layer HTTP `Content-Encoding` modes.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ContentEncoding {
    Identity,
    Gzip,
    Deflate,
    Brotli,
    Zstd,
}

impl ContentEncoding {
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Identity => "identity",
            Self::Gzip => "gzip",
            Self::Deflate => "deflate",
            Self::Brotli => "br",
            Self::Zstd => "zstd",
        }
    }
}

/// Errors produced by `Content-Encoding` negotiation or bounded decompression.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum CompressionError {
    #[error("stacked or duplicate Content-Encoding rejected (SRC-NET-001): {0}")]
    StackedEncoding(String),
    #[error("unsupported Content-Encoding `{0}`")]
    UnsupportedEncoding(String),
    #[error("decompression output limit exceeded: max_output_bytes={limit}")]
    OutputLimitExceeded { limit: usize },
    #[error("decompression budget exceeded (SRC-NET-002): {0}")]
    BudgetExceeded(String),
    #[error("malformed compressed stream: {0}")]
    MalformedStream(String),
}

/// Parses ALL `Content-Encoding` header values (rejecting duplicate lines and comma-stacked
/// values per `SRC-NET-001`).
pub fn parse_content_encoding_values<'a, I>(values: I) -> Result<ContentEncoding, CompressionError>
where
    I: IntoIterator<Item = &'a str>,
{
    let mut found: Option<ContentEncoding> = None;
    let mut count = 0usize;
    for raw in values {
        count += 1;
        if count > 1 {
            return Err(CompressionError::StackedEncoding(
                "multiple Content-Encoding header lines".to_owned(),
            ));
        }
        if raw.contains(',') {
            return Err(CompressionError::StackedEncoding(raw.to_owned()));
        }
        found = Some(parse_single_token(raw)?);
    }
    Ok(found.unwrap_or(ContentEncoding::Identity))
}

/// Parses ALL `Content-Encoding` entries from a generic `(name, value)` header slice.
pub fn parse_content_encoding_pairs(
    headers: &[(&str, &str)],
) -> Result<ContentEncoding, CompressionError> {
    parse_content_encoding_values(
        headers
            .iter()
            .filter(|(k, _)| k.eq_ignore_ascii_case("content-encoding"))
            .map(|(_, v)| *v),
    )
}

/// Parses ALL `Content-Encoding` entries from a `reqwest::header::HeaderMap` via `.get_all()`.
#[cfg(not(loom))]
pub fn parse_content_encoding_header_map(
    headers: &reqwest::header::HeaderMap,
) -> Result<ContentEncoding, CompressionError> {
    let mut strs = Vec::new();
    for val in headers.get_all(reqwest::header::CONTENT_ENCODING) {
        let s = val
            .to_str()
            .map_err(|_| CompressionError::UnsupportedEncoding("<non-utf8>".to_owned()))?;
        strs.push(s);
    }
    parse_content_encoding_values(strs)
}

fn parse_single_token(raw: &str) -> Result<ContentEncoding, CompressionError> {
    let trimmed = raw.trim();
    if trimmed.is_empty() || trimmed.eq_ignore_ascii_case("identity") {
        Ok(ContentEncoding::Identity)
    } else if trimmed.eq_ignore_ascii_case("gzip") || trimmed.eq_ignore_ascii_case("x-gzip") {
        Ok(ContentEncoding::Gzip)
    } else if trimmed.eq_ignore_ascii_case("deflate") {
        Ok(ContentEncoding::Deflate)
    } else if trimmed.eq_ignore_ascii_case("br") {
        Ok(ContentEncoding::Brotli)
    } else if trimmed.eq_ignore_ascii_case("zstd") {
        Ok(ContentEncoding::Zstd)
    } else {
        Err(CompressionError::UnsupportedEncoding(trimmed.to_owned()))
    }
}

/// RFC 1950 zlib header heuristic (`(CMF & 0x0f) == 8`, `CMF >> 4 <= 7`, `((CMF<<8)|FLG) % 31 == 0`).
#[must_use]
pub const fn looks_like_zlib_header(wire: &[u8]) -> bool {
    wire.len() >= 2
        && (wire[0] & 0x0F) == 8
        && (wire[0] >> 4) <= 7
        && (((wire[0] as u16) << 8) | (wire[1] as u16)).is_multiple_of(31)
}

/// Hardened bounded decompression supporting `Identity`, `Gzip`, `Deflate` (`D8` fallback),
/// `Brotli`, and `Zstd`, enforcing `SRC-NET-002` cumulative multi-member budgets.
pub fn decompress_body(
    wire: &[u8],
    encoding: ContentEncoding,
    budget: DecompressionBudget,
) -> Result<Vec<u8>, CompressionError> {
    match encoding {
        ContentEncoding::Identity => {
            if wire.len() > budget.max_output_bytes {
                return Err(CompressionError::OutputLimitExceeded {
                    limit: budget.max_output_bytes,
                });
            }
            Ok(wire.to_vec())
        }
        ContentEncoding::Deflate => decode_deflate_with_d8_fallback(wire, budget),
        ContentEncoding::Gzip => decode_gzip_cumulative(wire, budget),
        ContentEncoding::Brotli => decode_brotli_bounded(wire, budget),
        ContentEncoding::Zstd => decode_zstd_bounded(wire, budget),
    }
}

#[derive(Debug, Clone, Copy, Default)]
struct CumulativeInflateState {
    total_blocks: usize,
    consecutive_empty_blocks: usize,
    members: usize,
}

#[inline]
fn effective_ratio_cap(wire_len: usize, budget: DecompressionBudget) -> usize {
    wire_len
        .max(64)
        .saturating_mul(budget.max_expansion_ratio)
        .min(budget.max_output_bytes)
}

struct BoundedOutput {
    buf: Vec<u8>,
    max_bytes: usize,
    ratio_cap: usize,
    codec: &'static str,
}

impl BoundedOutput {
    fn new(wire_len: usize, budget: DecompressionBudget, codec: &'static str) -> Self {
        Self {
            buf: Vec::new(),
            max_bytes: budget.max_output_bytes,
            ratio_cap: effective_ratio_cap(wire_len, budget),
            codec,
        }
    }

    #[inline]
    fn check_capacity(&self, additional: usize) -> Result<(), CompressionError> {
        let next_len = self.buf.len().saturating_add(additional);
        if next_len > self.max_bytes {
            return Err(CompressionError::OutputLimitExceeded {
                limit: self.max_bytes,
            });
        }
        if next_len > self.ratio_cap {
            return Err(CompressionError::BudgetExceeded(format!(
                "{} decompression expansion bomb rejected: {next_len} > ratio_cap={}",
                self.codec, self.ratio_cap
            )));
        }
        Ok(())
    }

    #[inline]
    fn push_byte(&mut self, b: u8) -> Result<(), CompressionError> {
        self.check_capacity(1)?;
        self.buf.push(b);
        Ok(())
    }

    #[inline]
    fn push_slice(&mut self, slice: &[u8]) -> Result<(), CompressionError> {
        self.check_capacity(slice.len())?;
        self.buf.extend_from_slice(slice);
        Ok(())
    }

    #[inline]
    fn copy_backref(&mut self, dist: usize, len: usize) -> Result<(), CompressionError> {
        if dist == 0 || dist > self.buf.len() {
            return Err(CompressionError::MalformedStream(
                "invalid LZ77 back-reference distance".to_owned(),
            ));
        }
        self.check_capacity(len)?;
        self.buf.reserve(len);
        if dist == 1 {
            let b = self.buf[self.buf.len() - 1];
            self.buf.resize(self.buf.len() + len, b);
        } else if dist >= len {
            let start = self.buf.len() - dist;
            self.buf.extend_from_within(start..start + len);
        } else {
            for _ in 0..len {
                let idx = self.buf.len() - dist;
                let b = self.buf[idx];
                self.buf.push(b);
            }
        }
        Ok(())
    }
}

struct BitReader<'a> {
    data: &'a [u8],
    byte_pos: usize,
    bit_buf: u64,
    bit_count: u8,
}

impl<'a> BitReader<'a> {
    const fn new(data: &'a [u8]) -> Self {
        Self {
            data,
            byte_pos: 0,
            bit_buf: 0,
            bit_count: 0,
        }
    }

    #[inline]
    fn fill(&mut self) {
        while self.bit_count <= 56 && self.byte_pos < self.data.len() {
            self.bit_buf |= u64::from(self.data[self.byte_pos]) << self.bit_count;
            self.byte_pos += 1;
            self.bit_count += 8;
        }
    }

    #[inline]
    fn read_bits(&mut self, n: u8) -> Result<u32, CompressionError> {
        if n == 0 {
            return Ok(0);
        }
        self.fill();
        if self.bit_count < n {
            return Err(CompressionError::MalformedStream(
                "unexpected EOF in deflate bitstream".to_owned(),
            ));
        }
        let mask = (1u64 << n) - 1;
        let val = (self.bit_buf & mask) as u32;
        self.bit_buf >>= n;
        self.bit_count -= n;
        Ok(val)
    }

    fn read_aligned_bytes(&mut self, len: usize) -> Result<&'a [u8], CompressionError> {
        let drop_bits = self.bit_count & 7;
        self.bit_buf >>= drop_bits;
        self.bit_count -= drop_bits;
        let rewind_bytes = usize::from(self.bit_count / 8);
        self.byte_pos = self.byte_pos.saturating_sub(rewind_bytes);
        self.bit_buf = 0;
        self.bit_count = 0;
        let end = self.byte_pos.checked_add(len).ok_or_else(|| {
            CompressionError::MalformedStream("stored block length overflow".to_owned())
        })?;
        if end > self.data.len() {
            return Err(CompressionError::MalformedStream(
                "truncated stored deflate block".to_owned(),
            ));
        }
        let slice = &self.data[self.byte_pos..end];
        self.byte_pos = end;
        Ok(slice)
    }

    fn aligned_pos(&self) -> usize {
        self.byte_pos
            .saturating_sub(usize::from(self.bit_count / 8))
    }
}

struct HuffmanTree {
    counts: [u16; 16],
    symbols: Vec<u16>,
    max_bits: u8,
    fast_lut: [u16; 512],
}

impl HuffmanTree {
    fn from_lengths(lengths: &[u8]) -> Result<Self, CompressionError> {
        let mut counts = [0u16; 16];
        for &len in lengths {
            if len > 15 {
                return Err(CompressionError::MalformedStream(
                    "invalid Huffman code length > 15".to_owned(),
                ));
            }
            if len > 0 {
                counts[usize::from(len)] += 1;
            }
        }
        let mut left = 1i32;
        for &count in &counts[1..=15] {
            left <<= 1;
            left -= i32::from(count);
            if left < 0 {
                return Err(CompressionError::MalformedStream(
                    "oversubscribed Huffman tree".to_owned(),
                ));
            }
        }
        let mut offs = [0u16; 16];
        let mut next_code = [0u16; 16];
        let mut code = 0u16;
        let mut total = 0u16;
        let mut max_bits = 0u8;
        for len in 1..=15 {
            offs[len] = total;
            total += counts[len];
            code = (code + counts[len - 1]) << 1;
            next_code[len] = code;
            if counts[len] > 0 {
                max_bits = len as u8;
            }
        }
        let mut symbols = vec![0u16; usize::from(total)];
        let mut fast_lut = [0u16; 512];
        for (sym, &len) in lengths.iter().enumerate() {
            if len > 0 {
                let len_usize = usize::from(len);
                let idx = usize::from(offs[len_usize]);
                offs[len_usize] += 1;
                symbols[idx] = sym as u16;
                let c = next_code[len_usize];
                next_code[len_usize] = c.wrapping_add(1);
                if len <= 9 {
                    let rev = c.reverse_bits() >> (16 - len);
                    let entry = ((sym as u16) << 4) | u16::from(len);
                    let step = 1usize << len;
                    let mut slot = usize::from(rev);
                    while slot < 512 {
                        fast_lut[slot] = entry;
                        slot += step;
                    }
                }
            }
        }
        Ok(Self {
            counts,
            symbols,
            max_bits,
            fast_lut,
        })
    }

    #[inline(always)]
    fn decode(&self, reader: &mut BitReader<'_>) -> Result<u16, CompressionError> {
        reader.fill();
        let entry = self.fast_lut[(reader.bit_buf & 0x1FF) as usize];
        let fast_len = (entry & 0x0F) as u8;
        if fast_len > 0 && fast_len <= reader.bit_count {
            reader.bit_buf >>= fast_len;
            reader.bit_count -= fast_len;
            return Ok(entry >> 4);
        }
        if self.max_bits == 0 {
            return Err(CompressionError::MalformedStream(
                "empty Huffman tree".to_owned(),
            ));
        }
        let mut code = 0i32;
        let mut first = 0i32;
        let mut index = 0i32;
        for len in 1..=usize::from(self.max_bits) {
            code |= reader.read_bits(1)? as i32;
            let count = i32::from(self.counts[len]);
            if code - count < first {
                return Ok(self.symbols[(index + (code - first)) as usize]);
            }
            index += count;
            first = (first + count) << 1;
            code <<= 1;
        }
        Err(CompressionError::MalformedStream(
            "invalid Huffman symbol".to_owned(),
        ))
    }
}

fn fixed_huffman_trees() -> Result<(HuffmanTree, HuffmanTree), CompressionError> {
    let mut lit_len = [0u8; 288];
    lit_len[..144].fill(8);
    lit_len[144..256].fill(9);
    lit_len[256..280].fill(7);
    lit_len[280..288].fill(8);
    let dist = [5u8; 32];
    Ok((
        HuffmanTree::from_lengths(&lit_len)?,
        HuffmanTree::from_lengths(&dist)?,
    ))
}

fn dynamic_huffman_trees(
    reader: &mut BitReader<'_>,
) -> Result<(HuffmanTree, HuffmanTree), CompressionError> {
    const ORDER: [usize; 19] = [
        16, 17, 18, 0, 8, 7, 9, 6, 10, 5, 11, 4, 12, 3, 13, 2, 14, 1, 15,
    ];
    let hlit = reader.read_bits(5)? as usize + 257;
    let hdist = reader.read_bits(5)? as usize + 1;
    let hclen = reader.read_bits(4)? as usize + 4;
    if hlit > 286 || hdist > 30 {
        return Err(CompressionError::MalformedStream(
            "invalid dynamic Huffman header counts".to_owned(),
        ));
    }
    let mut cl_lengths = [0u8; 19];
    for &slot in &ORDER[..hclen] {
        cl_lengths[slot] = reader.read_bits(3)? as u8;
    }
    let cl_tree = HuffmanTree::from_lengths(&cl_lengths)?;
    let mut lengths = vec![0u8; hlit + hdist];
    let mut i = 0usize;
    while i < lengths.len() {
        let sym = cl_tree.decode(reader)?;
        match sym {
            0..=15 => {
                lengths[i] = sym as u8;
                i += 1;
            }
            16 => {
                if i == 0 {
                    return Err(CompressionError::MalformedStream(
                        "repeat code 16 at index 0".to_owned(),
                    ));
                }
                let repeat = reader.read_bits(2)? as usize + 3;
                let prev = lengths[i - 1];
                if i + repeat > lengths.len() {
                    return Err(CompressionError::MalformedStream(
                        "repeat code 16 overflow".to_owned(),
                    ));
                }
                lengths[i..i + repeat].fill(prev);
                i += repeat;
            }
            17 => {
                let repeat = reader.read_bits(3)? as usize + 3;
                if i + repeat > lengths.len() {
                    return Err(CompressionError::MalformedStream(
                        "repeat code 17 overflow".to_owned(),
                    ));
                }
                i += repeat;
            }
            18 => {
                let repeat = reader.read_bits(7)? as usize + 11;
                if i + repeat > lengths.len() {
                    return Err(CompressionError::MalformedStream(
                        "repeat code 18 overflow".to_owned(),
                    ));
                }
                i += repeat;
            }
            _ => {
                return Err(CompressionError::MalformedStream(
                    "invalid code-length Huffman symbol".to_owned(),
                ));
            }
        }
    }
    if lengths[256] == 0 {
        return Err(CompressionError::MalformedStream(
            "missing EOB symbol 256 in dynamic Huffman tree".to_owned(),
        ));
    }
    Ok((
        HuffmanTree::from_lengths(&lengths[..hlit])?,
        HuffmanTree::from_lengths(&lengths[hlit..])?,
    ))
}

fn inflate_raw_cumulative(
    reader: &mut BitReader<'_>,
    out: &mut BoundedOutput,
    budget: DecompressionBudget,
    state: &mut CumulativeInflateState,
) -> Result<(), CompressionError> {
    const LENGTH_BASE: [u16; 29] = [
        3, 4, 5, 6, 7, 8, 9, 10, 11, 13, 15, 17, 19, 23, 27, 31, 35, 43, 51, 59, 67, 83, 99, 115,
        131, 163, 195, 227, 258,
    ];
    const LENGTH_EXTRA: [u8; 29] = [
        0, 0, 0, 0, 0, 0, 0, 0, 1, 1, 1, 1, 2, 2, 2, 2, 3, 3, 3, 3, 4, 4, 4, 4, 5, 5, 5, 5, 0,
    ];
    const DIST_BASE: [u16; 30] = [
        1, 2, 3, 4, 5, 7, 9, 13, 17, 25, 33, 49, 65, 97, 129, 193, 257, 385, 513, 769, 1025, 1537,
        2049, 3073, 4097, 6145, 8193, 12289, 16385, 24577,
    ];
    const DIST_EXTRA: [u8; 30] = [
        0, 0, 0, 0, 1, 1, 2, 2, 3, 3, 4, 4, 5, 5, 6, 6, 7, 7, 8, 8, 9, 9, 10, 10, 11, 11, 12, 12,
        13, 13,
    ];

    loop {
        state.total_blocks += 1;
        if state.total_blocks > budget.max_deflate_blocks {
            return Err(CompressionError::BudgetExceeded(format!(
                "cumulative DEFLATE block count {} exceeded cap {}",
                state.total_blocks, budget.max_deflate_blocks
            )));
        }
        let bfinal = reader.read_bits(1)?;
        let btype = reader.read_bits(2)?;
        let before_len = out.buf.len();

        match btype {
            0 => {
                let hdr = reader.read_aligned_bytes(4)?;
                let len = u16::from_le_bytes([hdr[0], hdr[1]]);
                let nlen = u16::from_le_bytes([hdr[2], hdr[3]]);
                if len != !nlen {
                    return Err(CompressionError::MalformedStream(
                        "stored block LEN != !NLEN".to_owned(),
                    ));
                }
                let payload = reader.read_aligned_bytes(usize::from(len))?;
                out.push_slice(payload)?;
            }
            1 | 2 => {
                let (lit_tree, dist_tree) = if btype == 1 {
                    fixed_huffman_trees()?
                } else {
                    dynamic_huffman_trees(reader)?
                };
                loop {
                    let sym = lit_tree.decode(reader)?;
                    match sym {
                        0..=255 => out.push_byte(sym as u8)?,
                        256 => break,
                        257..=285 => {
                            let idx = usize::from(sym - 257);
                            let extra = reader.read_bits(LENGTH_EXTRA[idx])? as usize;
                            let length = usize::from(LENGTH_BASE[idx]) + extra;
                            let dsym = dist_tree.decode(reader)? as usize;
                            if dsym >= 30 {
                                return Err(CompressionError::MalformedStream(
                                    "invalid distance symbol >= 30".to_owned(),
                                ));
                            }
                            let dextra = reader.read_bits(DIST_EXTRA[dsym])? as usize;
                            let dist = usize::from(DIST_BASE[dsym]) + dextra;
                            out.copy_backref(dist, length)?;
                        }
                        _ => {
                            return Err(CompressionError::MalformedStream(
                                "invalid literal/length symbol".to_owned(),
                            ));
                        }
                    }
                }
            }
            _ => {
                return Err(CompressionError::MalformedStream(
                    "reserved deflate BTYPE=3".to_owned(),
                ));
            }
        }

        if out.buf.len() == before_len {
            state.consecutive_empty_blocks += 1;
            if state.consecutive_empty_blocks > budget.max_consecutive_empty_blocks {
                return Err(CompressionError::BudgetExceeded(format!(
                    "cumulative consecutive empty DEFLATE blocks {} exceeded cap {}",
                    state.consecutive_empty_blocks, budget.max_consecutive_empty_blocks
                )));
            }
        } else {
            state.consecutive_empty_blocks = 0;
        }

        if bfinal == 1 {
            break;
        }
    }
    Ok(())
}

fn adler32_rfc1950(data: &[u8]) -> u32 {
    const MOD: u32 = 65_521;
    let mut a = 1u32;
    let mut b = 0u32;
    for &byte in data {
        a = (a + u32::from(byte)) % MOD;
        b = (b + a) % MOD;
    }
    (b << 16) | a
}

fn crc32_ieee(data: &[u8]) -> u32 {
    let mut crc = 0xFFFF_FFFFu32;
    for &byte in data {
        crc ^= u32::from(byte);
        for _ in 0..8 {
            let mask = (crc & 1).wrapping_neg();
            crc = (crc >> 1) ^ (0xEDB8_8320 & mask);
        }
    }
    !crc
}

fn parse_gzip_header(data: &[u8]) -> Result<usize, CompressionError> {
    if data.len() < 18 || data[0] != 0x1F || data[1] != 0x8B || data[2] != 0x08 {
        return Err(CompressionError::MalformedStream(
            "invalid GZIP magic/method header".to_owned(),
        ));
    }
    let flg = data[3];
    if (flg & 0xE0) != 0 {
        return Err(CompressionError::MalformedStream(
            "invalid reserved GZIP header flags".to_owned(),
        ));
    }
    let mut pos = 10usize;
    if (flg & 0x04) != 0 {
        if pos + 2 > data.len() {
            return Err(CompressionError::MalformedStream(
                "truncated GZIP FEXTRA length".to_owned(),
            ));
        }
        let xlen = usize::from(u16::from_le_bytes([data[pos], data[pos + 1]]));
        pos = pos.saturating_add(2 + xlen);
    }
    if (flg & 0x08) != 0 {
        while pos < data.len() && data[pos] != 0 {
            pos += 1;
        }
        pos = pos.saturating_add(1);
    }
    if (flg & 0x10) != 0 {
        while pos < data.len() && data[pos] != 0 {
            pos += 1;
        }
        pos = pos.saturating_add(1);
    }
    if (flg & 0x02) != 0 {
        pos = pos.saturating_add(2);
    }
    if pos + 8 > data.len() {
        return Err(CompressionError::MalformedStream(
            "truncated GZIP header/trailer".to_owned(),
        ));
    }
    Ok(pos)
}

fn decode_zlib_strict(
    wire: &[u8],
    budget: DecompressionBudget,
) -> Result<Vec<u8>, CompressionError> {
    if wire.len() < 6 || (wire[1] & 0x20) != 0 {
        return Err(CompressionError::MalformedStream(
            "invalid or preset-dictionary zlib header".to_owned(),
        ));
    }
    let mut reader = BitReader::new(&wire[2..]);
    let mut out = BoundedOutput::new(wire.len(), budget, "zlib");
    let mut state = CumulativeInflateState::default();
    inflate_raw_cumulative(&mut reader, &mut out, budget, &mut state)?;
    let trailer_pos = 2 + reader.aligned_pos();
    if trailer_pos + 4 > wire.len() {
        return Err(CompressionError::MalformedStream(
            "truncated zlib Adler-32 trailer".to_owned(),
        ));
    }
    let expected = u32::from_be_bytes([
        wire[trailer_pos],
        wire[trailer_pos + 1],
        wire[trailer_pos + 2],
        wire[trailer_pos + 3],
    ]);
    if adler32_rfc1950(&out.buf) != expected {
        return Err(CompressionError::MalformedStream(
            "zlib Adler-32 checksum mismatch".to_owned(),
        ));
    }
    Ok(out.buf)
}

fn decode_raw_deflate(
    wire: &[u8],
    budget: DecompressionBudget,
) -> Result<Vec<u8>, CompressionError> {
    let mut reader = BitReader::new(wire);
    let mut out = BoundedOutput::new(wire.len(), budget, "deflate");
    let mut state = CumulativeInflateState::default();
    inflate_raw_cumulative(&mut reader, &mut out, budget, &mut state)?;
    Ok(out.buf)
}

/// D8 fix: try strict RFC 1950 zlib when `looks_like_zlib_header(wire)` holds, falling back to
/// RFC 1951 raw-deflate ONLY on stream-format errors (never bypassing budget/output limits).
fn decode_deflate_with_d8_fallback(
    wire: &[u8],
    budget: DecompressionBudget,
) -> Result<Vec<u8>, CompressionError> {
    if looks_like_zlib_header(wire) {
        match decode_zlib_strict(wire, budget) {
            Ok(decoded) => Ok(decoded),
            Err(
                err @ (CompressionError::BudgetExceeded(_)
                | CompressionError::OutputLimitExceeded { .. }),
            ) => Err(err),
            Err(_) => decode_raw_deflate(wire, budget),
        }
    } else {
        decode_raw_deflate(wire, budget)
    }
}

/// SRC-NET-002 fix: cumulative multi-member GZIP decode preserving block, empty-block, member,
/// and output-byte budgets across ALL concatenated GZIP members.
fn decode_gzip_cumulative(
    wire: &[u8],
    budget: DecompressionBudget,
) -> Result<Vec<u8>, CompressionError> {
    if wire.is_empty() {
        return Err(CompressionError::MalformedStream(
            "empty GZIP stream".to_owned(),
        ));
    }
    let mut out = BoundedOutput::new(wire.len(), budget, "gzip");
    let mut offset = 0usize;
    let mut cumulative = CumulativeInflateState::default();

    while offset < wire.len() {
        cumulative.members += 1;
        if cumulative.members > budget.max_gzip_members {
            return Err(CompressionError::BudgetExceeded(format!(
                "GZIP member count {} exceeded cap {}",
                cumulative.members, budget.max_gzip_members
            )));
        }
        let member_slice = &wire[offset..];
        let hdr_len = parse_gzip_header(member_slice)?;
        let member_out_start = out.buf.len();
        let mut reader = BitReader::new(&member_slice[hdr_len..]);
        inflate_raw_cumulative(&mut reader, &mut out, budget, &mut cumulative)?;
        let trailer_pos = hdr_len + reader.aligned_pos();
        if trailer_pos + 8 > member_slice.len() {
            return Err(CompressionError::MalformedStream(
                "truncated GZIP CRC32/ISIZE trailer".to_owned(),
            ));
        }
        let expected_crc = u32::from_le_bytes([
            member_slice[trailer_pos],
            member_slice[trailer_pos + 1],
            member_slice[trailer_pos + 2],
            member_slice[trailer_pos + 3],
        ]);
        let expected_isize = u32::from_le_bytes([
            member_slice[trailer_pos + 4],
            member_slice[trailer_pos + 5],
            member_slice[trailer_pos + 6],
            member_slice[trailer_pos + 7],
        ]);
        let produced = &out.buf[member_out_start..];
        if (produced.len() as u32) != expected_isize || crc32_ieee(produced) != expected_crc {
            return Err(CompressionError::MalformedStream(
                "GZIP CRC32 or ISIZE mismatch".to_owned(),
            ));
        }
        offset += trailer_pos + 8;
    }

    Ok(out.buf)
}

fn decode_brotli_bounded(
    wire: &[u8],
    budget: DecompressionBudget,
) -> Result<Vec<u8>, CompressionError> {
    let mut decoder = brotli::Decompressor::new(wire, 4_096);
    read_bounded_stream(&mut decoder, wire.len(), budget, "brotli")
}

fn decode_zstd_bounded(
    wire: &[u8],
    budget: DecompressionBudget,
) -> Result<Vec<u8>, CompressionError> {
    let mut decoder = zstd::stream::read::Decoder::new(wire)
        .map_err(|e| CompressionError::MalformedStream(format!("zstd init error: {e}")))?;
    read_bounded_stream(&mut decoder, wire.len(), budget, "zstd")
}

fn read_bounded_stream<R: Read>(
    reader: &mut R,
    wire_len: usize,
    budget: DecompressionBudget,
    codec: &str,
) -> Result<Vec<u8>, CompressionError> {
    let mut out = Vec::new();
    let mut chunk = [0u8; 8_192];
    let ratio_cap = effective_ratio_cap(wire_len, budget);
    loop {
        let n = reader
            .read(&mut chunk)
            .map_err(|e| CompressionError::MalformedStream(format!("{codec} decode error: {e}")))?;
        if n == 0 {
            break;
        }
        let next_len = out.len().saturating_add(n);
        if next_len > budget.max_output_bytes {
            return Err(CompressionError::OutputLimitExceeded {
                limit: budget.max_output_bytes,
            });
        }
        if next_len > ratio_cap {
            return Err(CompressionError::BudgetExceeded(format!(
                "{codec} decompression expansion bomb rejected: {next_len} > ratio_cap={ratio_cap}"
            )));
        }
        out.extend_from_slice(&chunk[..n]);
    }
    Ok(out)
}

/// Encodes bytes as GZIP using `flate2`.
pub fn encode_gzip(payload: &[u8]) -> Result<Vec<u8>, CompressionError> {
    let mut enc = GzEncoder::new(Vec::new(), Compression::default());
    enc.write_all(payload)
        .map_err(|e| CompressionError::MalformedStream(e.to_string()))?;
    enc.finish()
        .map_err(|e| CompressionError::MalformedStream(e.to_string()))
}

/// Encodes bytes as RFC 1950 zlib using `flate2`.
pub fn encode_zlib(payload: &[u8]) -> Result<Vec<u8>, CompressionError> {
    let mut enc = ZlibEncoder::new(Vec::new(), Compression::default());
    enc.write_all(payload)
        .map_err(|e| CompressionError::MalformedStream(e.to_string()))?;
    enc.finish()
        .map_err(|e| CompressionError::MalformedStream(e.to_string()))
}

/// Encodes bytes as RFC 1951 raw deflate using `flate2`.
pub fn encode_raw_deflate(payload: &[u8]) -> Result<Vec<u8>, CompressionError> {
    let mut enc = DeflateEncoder::new(Vec::new(), Compression::default());
    enc.write_all(payload)
        .map_err(|e| CompressionError::MalformedStream(e.to_string()))?;
    enc.finish()
        .map_err(|e| CompressionError::MalformedStream(e.to_string()))
}

/// Encodes bytes as Brotli.
pub fn encode_brotli(payload: &[u8]) -> Result<Vec<u8>, CompressionError> {
    let mut out = Vec::new();
    {
        let mut enc = brotli::CompressorWriter::new(&mut out, 4_096, 4, 20);
        enc.write_all(payload)
            .map_err(|e| CompressionError::MalformedStream(e.to_string()))?;
        enc.flush()
            .map_err(|e| CompressionError::MalformedStream(e.to_string()))?;
    }
    Ok(out)
}

/// Encodes bytes as Zstd.
pub fn encode_zstd(payload: &[u8]) -> Result<Vec<u8>, CompressionError> {
    zstd::stream::encode_all(payload, 3)
        .map_err(|e| CompressionError::MalformedStream(e.to_string()))
}

#[cfg(all(test, not(loom)))]
mod tests {
    use super::*;
    use flate2::read::DeflateDecoder;

    fn craft_mod31_raw_deflate(payload: &[u8]) -> Vec<u8> {
        // First two bytes 0x78 0x01 satisfy RFC 1950 zlib check (0x7801 % 31 == 0)
        // while actually being a valid RFC 1951 raw-deflate stored block for payload[0]
        // followed by a standard deflate block for payload[1..].
        let mut wire = Vec::with_capacity(payload.len() + 16);
        wire.extend_from_slice(&[0x78, 0x01, 0x00, 0xFE, 0xFF, payload[0]]);
        wire.extend_from_slice(&encode_raw_deflate(&payload[1..]).expect("encode tail"));
        let mut verify = Vec::new();
        DeflateDecoder::new(wire.as_slice())
            .read_to_end(&mut verify)
            .expect("flate2 self-check");
        assert_eq!(verify, payload);
        assert!(looks_like_zlib_header(&wire));
        wire
    }

    fn craft_multimember_gzip_empty_bomb(members: usize, empty_per_member: usize) -> Vec<u8> {
        let mut single = Vec::new();
        single.extend_from_slice(&[0x1F, 0x8B, 0x08, 0x00, 0, 0, 0, 0, 0x00, 0xFF]);
        for _ in 0..empty_per_member {
            single.extend_from_slice(&[0x00, 0x00, 0x00, 0xFF, 0xFF]);
        }
        single.extend_from_slice(&[0x01, 0x00, 0x00, 0xFF, 0xFF]);
        single.extend_from_slice(&[0, 0, 0, 0, 0, 0, 0, 0]);
        let mut wire = Vec::with_capacity(single.len() * members);
        for _ in 0..members {
            wire.extend_from_slice(&single);
        }
        wire
    }

    fn craft_multimember_gzip_block_bomb(members: usize, blocks_per_member: usize) -> Vec<u8> {
        let mut single = Vec::new();
        single.extend_from_slice(&[0x1F, 0x8B, 0x08, 0x00, 0, 0, 0, 0, 0x00, 0xFF]);
        for i in 0..blocks_per_member {
            let bfinal = u8::from(i + 1 == blocks_per_member);
            single.extend_from_slice(&[bfinal, 0x01, 0x00, 0xFE, 0xFF, b'a']);
        }
        let payload = vec![b'a'; blocks_per_member];
        let crc = crc32_ieee(&payload);
        single.extend_from_slice(&crc.to_le_bytes());
        single.extend_from_slice(&(blocks_per_member as u32).to_le_bytes());
        let mut wire = Vec::with_capacity(single.len() * members);
        for _ in 0..members {
            wire.extend_from_slice(&single);
        }
        wire
    }

    #[test]
    fn src_net_001_rejects_stacked_and_duplicate_content_encoding_headers() {
        assert_eq!(
            parse_content_encoding_pairs(&[("Content-Encoding", "gzip")]),
            Ok(ContentEncoding::Gzip)
        );
        assert!(matches!(
            parse_content_encoding_pairs(&[
                ("Content-Encoding", "gzip"),
                ("content-encoding", "gzip"),
            ]),
            Err(CompressionError::StackedEncoding(_))
        ));
        assert!(matches!(
            parse_content_encoding_pairs(&[("Content-Encoding", "gzip, br")]),
            Err(CompressionError::StackedEncoding(_))
        ));

        let mut map = reqwest::header::HeaderMap::new();
        map.append(
            reqwest::header::CONTENT_ENCODING,
            reqwest::header::HeaderValue::from_static("gzip"),
        );
        map.append(
            reqwest::header::CONTENT_ENCODING,
            reqwest::header::HeaderValue::from_static("br"),
        );
        assert!(matches!(
            parse_content_encoding_header_map(&map),
            Err(CompressionError::StackedEncoding(_))
        ));
    }

    #[test]
    fn d8_raw_deflate_mod31_header_collision_decodes_cleanly() {
        let payload = b"Athena vNext D8 raw-deflate mod-31 collision regression vector!";
        let wire = craft_mod31_raw_deflate(payload);
        let decoded = decompress_body(
            &wire,
            ContentEncoding::Deflate,
            DecompressionBudget::default(),
        )
        .expect("D8 fallback must decode mod-31 raw deflate");
        assert_eq!(decoded, payload);

        let zlib_wire = encode_zlib(payload).expect("zlib encode");
        assert_eq!(
            decompress_body(
                &zlib_wire,
                ContentEncoding::Deflate,
                DecompressionBudget::default()
            )
            .expect("valid zlib must still decode"),
            payload
        );
    }

    #[test]
    fn src_net_002_cumulative_multimember_gzip_budgets_block_empty_and_block_bombs() {
        let budget = DecompressionBudget::default();
        // 10 members x 10 empty blocks = 100 cumulative empty blocks > 64 cap
        let empty_bomb = craft_multimember_gzip_empty_bomb(10, 10);
        assert!(matches!(
            decompress_body(&empty_bomb, ContentEncoding::Gzip, budget),
            Err(CompressionError::BudgetExceeded(_))
        ));

        // 2 members x 40,000 blocks = 80,000 cumulative blocks > 65,536 cap
        let total_block_bomb = craft_multimember_gzip_block_bomb(2, 40_000);
        assert!(matches!(
            decompress_body(&total_block_bomb, ContentEncoding::Gzip, budget),
            Err(CompressionError::BudgetExceeded(_))
        ));

        // 20 valid small members > max_gzip_members (16)
        let small = encode_gzip(b"ok").expect("gzip");
        let mut too_many = Vec::new();
        for _ in 0..20 {
            too_many.extend_from_slice(&small);
        }
        assert!(matches!(
            decompress_body(&too_many, ContentEncoding::Gzip, budget),
            Err(CompressionError::BudgetExceeded(_))
        ));
    }

    #[test]
    fn roundtrip_all_codecs_and_reject_decompression_bombs() {
        let payload = b"<html><body><main>Athena vNext compression codec test 0123456789</main></body></html>";
        let budget = DecompressionBudget::default();

        for (enc, wire) in [
            (ContentEncoding::Identity, payload.to_vec()),
            (ContentEncoding::Gzip, encode_gzip(payload).unwrap()),
            (ContentEncoding::Deflate, encode_zlib(payload).unwrap()),
            (
                ContentEncoding::Deflate,
                encode_raw_deflate(payload).unwrap(),
            ),
            (ContentEncoding::Brotli, encode_brotli(payload).unwrap()),
            (ContentEncoding::Zstd, encode_zstd(payload).unwrap()),
        ] {
            assert_eq!(decompress_body(&wire, enc, budget).unwrap(), payload);
        }

        // Highly compressible bomb exceeds expansion ratio / output cap on brotli & zstd.
        let zeros = vec![b'A'; 256 * 1024];
        let tight = DecompressionBudget {
            max_output_bytes: 32 * 1024,
            ..DecompressionBudget::default()
        };
        let br_bomb = encode_brotli(&zeros).unwrap();
        assert!(decompress_body(&br_bomb, ContentEncoding::Brotli, tight).is_err());
        let zstd_bomb = encode_zstd(&zeros).unwrap();
        assert!(decompress_body(&zstd_bomb, ContentEncoding::Zstd, tight).is_err());
    }

    #[test]
    fn omega_net_004_enforces_ratio_cap_on_gzip_zlib_deflate_and_multimember() {
        let default_budget = DecompressionBudget::default();

        // Positive: small <64B wire payload expanding <= 64 * 128 = 8192 bytes passes.
        let small = vec![b'Z'; 4_096];
        let small_gz = encode_gzip(&small).unwrap();
        assert!(small_gz.len() < 64);
        assert_eq!(
            decompress_body(&small_gz, ContentEncoding::Gzip, default_budget).unwrap(),
            small
        );

        // Positive: realistic repetitive HTML/JSON well below 128x ratio passes all 3 codecs.
        let html: String = (0..300)
            .map(|i| format!("<div><span>Athena benchmark payload row {i:04}</span></div>"))
            .collect();
        assert_eq!(
            decompress_body(
                &encode_gzip(html.as_bytes()).unwrap(),
                ContentEncoding::Gzip,
                default_budget
            )
            .unwrap(),
            html.as_bytes()
        );
        assert_eq!(
            decompress_body(
                &encode_zlib(html.as_bytes()).unwrap(),
                ContentEncoding::Deflate,
                default_budget
            )
            .unwrap(),
            html.as_bytes()
        );
        assert_eq!(
            decompress_body(
                &encode_raw_deflate(html.as_bytes()).unwrap(),
                ContentEncoding::Deflate,
                default_budget
            )
            .unwrap(),
            html.as_bytes()
        );

        // Negative: 256 KiB of b'A' rejected by ratio_cap (BudgetExceeded) even when max_output_bytes=16 MiB.
        let bomb = vec![b'A'; 256 * 1024];
        for (enc, wire) in [
            (ContentEncoding::Gzip, encode_gzip(&bomb).unwrap()),
            (ContentEncoding::Deflate, encode_zlib(&bomb).unwrap()),
            (ContentEncoding::Deflate, encode_raw_deflate(&bomb).unwrap()),
        ] {
            let err = decompress_body(&wire, enc, default_budget)
                .expect_err("256 KiB b'A' bomb must fail ratio cap");
            assert!(
                matches!(err, CompressionError::BudgetExceeded(_)),
                "expected BudgetExceeded for {enc:?}, got {err:?}"
            );
        }

        // Negative: cumulative multi-member GZIP ratio cap cannot be bypassed by resetting output per member.
        let mut x = 0x1234_5678_9ABC_DEF0u64;
        let mut m1_payload = Vec::with_capacity(20_256);
        for _ in 0..256 {
            x ^= x << 13;
            x ^= x >> 7;
            x ^= x << 17;
            m1_payload.push((x & 0xFF) as u8);
        }
        m1_payload.extend(std::iter::repeat_n(b'A', 20_000));
        let m2_payload = vec![b'B'; 45_000];
        let m1_wire = encode_gzip(&m1_payload).unwrap();
        let m2_wire = encode_gzip(&m2_payload).unwrap();
        let mut combined = Vec::with_capacity(m1_wire.len() + m2_wire.len());
        combined.extend_from_slice(&m1_wire);
        combined.extend_from_slice(&m2_wire);
        let total_cap = effective_ratio_cap(combined.len(), default_budget);
        let m1_cap = effective_ratio_cap(m1_wire.len(), default_budget);
        assert!(
            m1_payload.len() <= m1_cap,
            "member 1 alone must stay within 128x"
        );
        assert!(
            m2_payload.len() <= total_cap,
            "member 2 alone must fit total_cap to test cumulative accounting"
        );
        assert!(
            m1_payload.len() + m2_payload.len() > total_cap,
            "combined output must exceed cumulative total_cap"
        );
        let err = decompress_body(&combined, ContentEncoding::Gzip, default_budget)
            .expect_err("cumulative multi-member GZIP expansion must fail");
        assert!(matches!(err, CompressionError::BudgetExceeded(_)));

        // Negative: mod-31 0x78 0x01 raw-deflate bomb must reject with BudgetExceeded (no fallback bypass).
        let mut mod31_bomb = Vec::with_capacity(bomb.len() + 16);
        mod31_bomb.extend_from_slice(&[0x78, 0x01, 0x00, 0xFE, 0xFF, bomb[0]]);
        mod31_bomb.extend_from_slice(&encode_raw_deflate(&bomb[1..]).unwrap());
        assert!(looks_like_zlib_header(&mod31_bomb));
        let err = decompress_body(&mod31_bomb, ContentEncoding::Deflate, default_budget)
            .expect_err("mod-31 raw-deflate bomb must reject");
        assert!(matches!(err, CompressionError::BudgetExceeded(_)));
    }
}
