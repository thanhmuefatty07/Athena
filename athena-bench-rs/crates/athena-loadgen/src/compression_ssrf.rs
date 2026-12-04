#![forbid(unsafe_code)]

//! Compression codec matrix (`gzip`, `zlib`, fixed raw `deflate` `mod-31 == 0` (`D8`),
//! `brotli`, `zstd`), stacked `Content-Encoding` rejection (`SRC-NET-001`), cumulative
//! multi-member GZIP block/empty-block budget enforcement (`SRC-NET-002`), URL `#fragment`
//! & sorted DNS pool key normalization (`D9`), unified header+body soft-block classification,
//! and strict SSRF / IPv6-zone-ID (`F-LEGAL-04`) / GCP-metadata policy enforcement.

use std::collections::BTreeSet;
use std::io::{Read, Write};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};

use flate2::Compression;
use flate2::read::DeflateDecoder;
use flate2::write::{DeflateEncoder, GzEncoder, ZlibEncoder};
use serde::{Deserialize, Serialize};
use url::{Host, Url};

use crate::LoadGenError;

/// Cumulative decompression safety budgets matching `SRC-NET-002` remediation.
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

/// Supported HTTP `Content-Encoding` algorithms.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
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

/// Baseline (`61a9cad` `SRC-NET-001`) single-header lookup that misses stacked
/// duplicate `Content-Encoding` header lines.
pub fn parse_content_encoding_baseline(
    headers: &[(&str, &str)],
) -> Result<ContentEncoding, LoadGenError> {
    let first = headers
        .iter()
        .find(|(k, _)| k.eq_ignore_ascii_case("content-encoding"))
        .map(|(_, v)| *v);
    parse_single_encoding_token(first.unwrap_or("identity"))
}

/// Candidate (`SRC-NET-001` fix) parser inspecting ALL `Content-Encoding` header
/// values and rejecting stacked/duplicate encodings (both comma-joined and multi-header).
pub fn parse_content_encoding_candidate(
    headers: &[(&str, &str)],
) -> Result<ContentEncoding, LoadGenError> {
    let mut found: Option<ContentEncoding> = None;
    let mut header_count = 0usize;
    for (k, v) in headers {
        if !k.eq_ignore_ascii_case("content-encoding") {
            continue;
        }
        header_count += 1;
        if header_count > 1 {
            return Err(LoadGenError::Compression(
                "stacked duplicate Content-Encoding headers rejected (SRC-NET-001)".to_owned(),
            ));
        }
        if v.contains(',') {
            return Err(LoadGenError::Compression(format!(
                "stacked comma-separated Content-Encoding `{v}` rejected (SRC-NET-001)"
            )));
        }
        found = Some(parse_single_encoding_token(v)?);
    }
    Ok(found.unwrap_or(ContentEncoding::Identity))
}

fn parse_single_encoding_token(raw: &str) -> Result<ContentEncoding, LoadGenError> {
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
        Err(LoadGenError::Compression(format!(
            "unsupported Content-Encoding `{trimmed}`"
        )))
    }
}

/// Heuristic used by frozen `61a9cad` `src/network.rs:834` to detect RFC 1950 zlib headers.
#[must_use]
pub fn looks_like_zlib_header(wire: &[u8]) -> bool {
    wire.len() >= 2
        && (wire[0] & 0x0f) == 8
        && (wire[0] >> 4) <= 7
        && ((u16::from(wire[0]) << 8) | u16::from(wire[1])).is_multiple_of(31)
}

#[derive(Debug, Clone, Copy, Default)]
struct CumulativeInflateState {
    total_blocks: usize,
    consecutive_empty_blocks: usize,
    members: usize,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum InflateErrKind {
    BudgetExceeded,
    OutputLimitExceeded,
    MalformedStream,
}

#[derive(Debug, Clone)]
struct InflateErr {
    kind: InflateErrKind,
    detail: String,
}

impl From<InflateErr> for LoadGenError {
    fn from(value: InflateErr) -> Self {
        Self::Compression(value.detail)
    }
}

struct BoundedOutput {
    buf: Vec<u8>,
    max_bytes: usize,
}

impl BoundedOutput {
    fn new(max_bytes: usize) -> Self {
        Self {
            buf: Vec::new(),
            max_bytes,
        }
    }

    fn push_byte(&mut self, b: u8) -> Result<(), InflateErr> {
        if self.buf.len() >= self.max_bytes {
            return Err(InflateErr {
                kind: InflateErrKind::OutputLimitExceeded,
                detail: format!(
                    "decompressed output exceeded max_output_bytes={}",
                    self.max_bytes
                ),
            });
        }
        self.buf.push(b);
        Ok(())
    }

    fn push_slice(&mut self, slice: &[u8]) -> Result<(), InflateErr> {
        if self.buf.len().saturating_add(slice.len()) > self.max_bytes {
            return Err(InflateErr {
                kind: InflateErrKind::OutputLimitExceeded,
                detail: format!(
                    "decompressed output exceeded max_output_bytes={}",
                    self.max_bytes
                ),
            });
        }
        self.buf.extend_from_slice(slice);
        Ok(())
    }

    fn copy_backref(&mut self, dist: usize, len: usize) -> Result<(), InflateErr> {
        if dist == 0 || dist > self.buf.len() {
            return Err(InflateErr {
                kind: InflateErrKind::MalformedStream,
                detail: "invalid LZ77 back-reference distance".to_owned(),
            });
        }
        if self.buf.len().saturating_add(len) > self.max_bytes {
            return Err(InflateErr {
                kind: InflateErrKind::OutputLimitExceeded,
                detail: format!(
                    "decompressed output exceeded max_output_bytes={}",
                    self.max_bytes
                ),
            });
        }
        for _ in 0..len {
            let idx = self.buf.len() - dist;
            let b = self.buf[idx];
            self.buf.push(b);
        }
        Ok(())
    }
}

struct BitReader<'a> {
    data: &'a [u8],
    byte_pos: usize,
    bit_buf: u64,
    bit_count: u32,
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

    fn ensure_bits(&mut self, n: u32) -> Result<(), InflateErr> {
        while self.bit_count < n {
            if self.byte_pos >= self.data.len() {
                return Err(InflateErr {
                    kind: InflateErrKind::MalformedStream,
                    detail: "unexpected EOF in deflate bitstream".to_owned(),
                });
            }
            self.bit_buf |= u64::from(self.data[self.byte_pos]) << self.bit_count;
            self.byte_pos += 1;
            self.bit_count += 8;
        }
        Ok(())
    }

    fn read_bits(&mut self, n: u32) -> Result<u32, InflateErr> {
        if n == 0 {
            return Ok(0);
        }
        self.ensure_bits(n)?;
        let mask = (1u64 << n) - 1;
        let val = (self.bit_buf & mask) as u32;
        self.bit_buf >>= n;
        self.bit_count -= n;
        Ok(val)
    }

    fn align_to_byte(&mut self) {
        let discard = self.bit_count % 8;
        self.bit_buf >>= discard;
        self.bit_count -= discard;
    }

    fn read_aligned_bytes(&mut self, n: usize) -> Result<&'a [u8], InflateErr> {
        self.align_to_byte();
        let buffered_bytes = (self.bit_count / 8) as usize;
        self.byte_pos -= buffered_bytes;
        self.bit_buf = 0;
        self.bit_count = 0;
        let end = self.byte_pos.checked_add(n).ok_or_else(|| InflateErr {
            kind: InflateErrKind::MalformedStream,
            detail: "stored block length overflow".to_owned(),
        })?;
        if end > self.data.len() {
            return Err(InflateErr {
                kind: InflateErrKind::MalformedStream,
                detail: "truncated stored deflate block".to_owned(),
            });
        }
        let slice = &self.data[self.byte_pos..end];
        self.byte_pos = end;
        Ok(slice)
    }

    fn aligned_pos(&self) -> usize {
        self.byte_pos - (self.bit_count / 8) as usize
    }
}

struct HuffmanTree {
    max_bits: usize,
    counts: [u16; 16],
    symbols: Vec<u16>,
}

impl HuffmanTree {
    fn from_lengths(lengths: &[u8]) -> Result<Self, InflateErr> {
        let mut counts = [0u16; 16];
        let mut max_bits = 0usize;
        for &len in lengths {
            if len > 15 {
                return Err(InflateErr {
                    kind: InflateErrKind::MalformedStream,
                    detail: "invalid Huffman code length > 15".to_owned(),
                });
            }
            if len > 0 {
                counts[usize::from(len)] += 1;
                max_bits = max_bits.max(usize::from(len));
            }
        }
        if max_bits == 0 {
            return Ok(Self {
                max_bits: 0,
                counts,
                symbols: Vec::new(),
            });
        }
        let mut left = 1i32;
        for &c in &counts[1..=max_bits] {
            left <<= 1;
            left -= i32::from(c);
            if left < 0 {
                return Err(InflateErr {
                    kind: InflateErrKind::MalformedStream,
                    detail: "oversubscribed Huffman tree".to_owned(),
                });
            }
        }
        let mut offsets = [0usize; 16];
        for bits in 1..15 {
            offsets[bits + 1] = offsets[bits] + usize::from(counts[bits]);
        }
        let total_syms: usize = counts.iter().map(|&c| usize::from(c)).sum();
        let mut symbols = vec![0u16; total_syms];
        for (sym, &len) in lengths.iter().enumerate() {
            if len != 0 {
                let idx = offsets[usize::from(len)];
                symbols[idx] = sym as u16;
                offsets[usize::from(len)] += 1;
            }
        }
        Ok(Self {
            max_bits,
            counts,
            symbols,
        })
    }

    fn decode(&self, reader: &mut BitReader<'_>) -> Result<u16, InflateErr> {
        if self.max_bits == 0 {
            return Err(InflateErr {
                kind: InflateErrKind::MalformedStream,
                detail: "empty Huffman tree".to_owned(),
            });
        }
        let mut code = 0i32;
        let mut first = 0i32;
        let mut index = 0usize;
        for &c in &self.counts[1..=self.max_bits] {
            code |= reader.read_bits(1)? as i32;
            let count = i32::from(c);
            if code - count < first {
                return Ok(self.symbols[index + (code - first) as usize]);
            }
            index += count as usize;
            first = (first + count) << 1;
            code <<= 1;
        }
        Err(InflateErr {
            kind: InflateErrKind::MalformedStream,
            detail: "invalid Huffman symbol".to_owned(),
        })
    }
}

fn fixed_huffman_trees() -> Result<(HuffmanTree, HuffmanTree), InflateErr> {
    let mut lit_len = [0u8; 288];
    lit_len[..=143].fill(8);
    lit_len[144..=255].fill(9);
    lit_len[256..=279].fill(7);
    lit_len[280..=287].fill(8);
    let dist = [5u8; 32];
    Ok((
        HuffmanTree::from_lengths(&lit_len)?,
        HuffmanTree::from_lengths(&dist)?,
    ))
}

fn dynamic_huffman_trees(
    reader: &mut BitReader<'_>,
) -> Result<(HuffmanTree, HuffmanTree), InflateErr> {
    const ORDER: [usize; 19] = [
        16, 17, 18, 0, 8, 7, 9, 6, 10, 5, 11, 4, 12, 3, 13, 2, 14, 1, 15,
    ];
    let hlit = reader.read_bits(5)? as usize + 257;
    let hdist = reader.read_bits(5)? as usize + 1;
    let hclen = reader.read_bits(4)? as usize + 4;
    if hlit > 286 || hdist > 30 {
        return Err(InflateErr {
            kind: InflateErrKind::MalformedStream,
            detail: "invalid dynamic Huffman header counts".to_owned(),
        });
    }
    let mut code_lengths = [0u8; 19];
    for &slot in &ORDER[..hclen] {
        code_lengths[slot] = reader.read_bits(3)? as u8;
    }
    let code_tree = HuffmanTree::from_lengths(&code_lengths)?;
    let mut lengths = vec![0u8; hlit + hdist];
    let mut i = 0usize;
    while i < lengths.len() {
        let sym = code_tree.decode(reader)?;
        match sym {
            0..=15 => {
                lengths[i] = sym as u8;
                i += 1;
            }
            16 => {
                if i == 0 {
                    return Err(InflateErr {
                        kind: InflateErrKind::MalformedStream,
                        detail: "repeat code 16 at index 0".to_owned(),
                    });
                }
                let repeat = reader.read_bits(2)? as usize + 3;
                let prev = lengths[i - 1];
                if i + repeat > lengths.len() {
                    return Err(InflateErr {
                        kind: InflateErrKind::MalformedStream,
                        detail: "repeat code 16 overflow".to_owned(),
                    });
                }
                lengths[i..i + repeat].fill(prev);
                i += repeat;
            }
            17 => {
                let repeat = reader.read_bits(3)? as usize + 3;
                if i + repeat > lengths.len() {
                    return Err(InflateErr {
                        kind: InflateErrKind::MalformedStream,
                        detail: "repeat code 17 overflow".to_owned(),
                    });
                }
                lengths[i..i + repeat].fill(0);
                i += repeat;
            }
            18 => {
                let repeat = reader.read_bits(7)? as usize + 11;
                if i + repeat > lengths.len() {
                    return Err(InflateErr {
                        kind: InflateErrKind::MalformedStream,
                        detail: "repeat code 18 overflow".to_owned(),
                    });
                }
                lengths[i..i + repeat].fill(0);
                i += repeat;
            }
            _ => {
                return Err(InflateErr {
                    kind: InflateErrKind::MalformedStream,
                    detail: "invalid code-length Huffman symbol".to_owned(),
                });
            }
        }
    }
    if lengths[256] == 0 {
        return Err(InflateErr {
            kind: InflateErrKind::MalformedStream,
            detail: "missing EOB symbol 256 in dynamic Huffman tree".to_owned(),
        });
    }
    Ok((
        HuffmanTree::from_lengths(&lengths[..hlit])?,
        HuffmanTree::from_lengths(&lengths[hlit..])?,
    ))
}

fn inflate_raw_with_state(
    reader: &mut BitReader<'_>,
    out: &mut BoundedOutput,
    budget: DecompressionBudget,
    state: &mut CumulativeInflateState,
) -> Result<(), InflateErr> {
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
            return Err(InflateErr {
                kind: InflateErrKind::BudgetExceeded,
                detail: format!(
                    "cumulative DEFLATE block count {} exceeded cap {} (SRC-NET-002)",
                    state.total_blocks, budget.max_deflate_blocks
                ),
            });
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
                    return Err(InflateErr {
                        kind: InflateErrKind::MalformedStream,
                        detail: "stored block LEN != !NLEN".to_owned(),
                    });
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
                            let extra = reader.read_bits(u32::from(LENGTH_EXTRA[idx]))? as usize;
                            let length = usize::from(LENGTH_BASE[idx]) + extra;
                            let dsym = dist_tree.decode(reader)? as usize;
                            if dsym >= 30 {
                                return Err(InflateErr {
                                    kind: InflateErrKind::MalformedStream,
                                    detail: "invalid distance symbol >= 30".to_owned(),
                                });
                            }
                            let dextra = reader.read_bits(u32::from(DIST_EXTRA[dsym]))? as usize;
                            let dist = usize::from(DIST_BASE[dsym]) + dextra;
                            out.copy_backref(dist, length)?;
                        }
                        _ => {
                            return Err(InflateErr {
                                kind: InflateErrKind::MalformedStream,
                                detail: "invalid literal/length symbol".to_owned(),
                            });
                        }
                    }
                }
            }
            _ => {
                return Err(InflateErr {
                    kind: InflateErrKind::MalformedStream,
                    detail: "reserved deflate BTYPE=3".to_owned(),
                });
            }
        }

        if out.buf.len() == before_len {
            state.consecutive_empty_blocks += 1;
            if state.consecutive_empty_blocks > budget.max_consecutive_empty_blocks {
                return Err(InflateErr {
                    kind: InflateErrKind::BudgetExceeded,
                    detail: format!(
                        "cumulative consecutive empty DEFLATE blocks {} exceeded cap {} (SRC-NET-002)",
                        state.consecutive_empty_blocks, budget.max_consecutive_empty_blocks
                    ),
                });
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

fn parse_gzip_header(data: &[u8]) -> Result<usize, InflateErr> {
    if data.len() < 18 || data[0] != 0x1F || data[1] != 0x8B || data[2] != 0x08 {
        return Err(InflateErr {
            kind: InflateErrKind::MalformedStream,
            detail: "invalid GZIP magic/method header".to_owned(),
        });
    }
    let flg = data[3];
    if (flg & 0xE0) != 0 {
        return Err(InflateErr {
            kind: InflateErrKind::MalformedStream,
            detail: "invalid reserved GZIP header flags".to_owned(),
        });
    }
    let mut pos = 10usize;
    if (flg & 0x04) != 0 {
        if pos + 2 > data.len() {
            return Err(InflateErr {
                kind: InflateErrKind::MalformedStream,
                detail: "truncated GZIP FEXTRA length".to_owned(),
            });
        }
        let xlen = usize::from(u16::from_le_bytes([data[pos], data[pos + 1]]));
        pos = pos.saturating_add(2 + xlen);
    }
    if (flg & 0x08) != 0 {
        while pos < data.len() && data[pos] != 0 {
            pos += 1;
        }
        pos += 1;
    }
    if (flg & 0x10) != 0 {
        while pos < data.len() && data[pos] != 0 {
            pos += 1;
        }
        pos += 1;
    }
    if (flg & 0x02) != 0 {
        pos = pos.saturating_add(2);
    }
    if pos + 8 > data.len() {
        return Err(InflateErr {
            kind: InflateErrKind::MalformedStream,
            detail: "truncated GZIP header/trailer".to_owned(),
        });
    }
    Ok(pos)
}

fn decode_zlib_strict(wire: &[u8], budget: DecompressionBudget) -> Result<Vec<u8>, InflateErr> {
    if wire.len() < 6 || (wire[1] & 0x20) != 0 {
        return Err(InflateErr {
            kind: InflateErrKind::MalformedStream,
            detail: "invalid or preset-dictionary zlib header".to_owned(),
        });
    }
    let mut reader = BitReader::new(&wire[2..]);
    let mut out = BoundedOutput::new(budget.max_output_bytes);
    let mut state = CumulativeInflateState::default();
    inflate_raw_with_state(&mut reader, &mut out, budget, &mut state)?;
    let trailer_pos = 2 + reader.aligned_pos();
    if trailer_pos + 4 > wire.len() {
        return Err(InflateErr {
            kind: InflateErrKind::MalformedStream,
            detail: "truncated zlib Adler-32 trailer".to_owned(),
        });
    }
    let expected = u32::from_be_bytes([
        wire[trailer_pos],
        wire[trailer_pos + 1],
        wire[trailer_pos + 2],
        wire[trailer_pos + 3],
    ]);
    if adler32_rfc1950(&out.buf) != expected {
        return Err(InflateErr {
            kind: InflateErrKind::MalformedStream,
            detail: "zlib Adler-32 checksum mismatch".to_owned(),
        });
    }
    Ok(out.buf)
}

fn decode_raw_deflate_strict(
    wire: &[u8],
    budget: DecompressionBudget,
) -> Result<Vec<u8>, InflateErr> {
    let mut reader = BitReader::new(wire);
    let mut out = BoundedOutput::new(budget.max_output_bytes);
    let mut state = CumulativeInflateState::default();
    inflate_raw_with_state(&mut reader, &mut out, budget, &mut state)?;
    Ok(out.buf)
}

/// Baseline (`61a9cad`) decoder reproducing BOTH `D8` (no raw-deflate fallback when
/// `mod-31 == 0`) and `SRC-NET-002` (per-member reset of DEFLATE block/empty-block counters).
pub fn decode_baseline(
    wire: &[u8],
    encoding: ContentEncoding,
    budget: DecompressionBudget,
) -> Result<Vec<u8>, LoadGenError> {
    match encoding {
        ContentEncoding::Identity => {
            if wire.len() > budget.max_output_bytes {
                return Err(LoadGenError::Compression(
                    "identity body exceeds cap".to_owned(),
                ));
            }
            Ok(wire.to_vec())
        }
        ContentEncoding::Deflate => {
            if looks_like_zlib_header(wire) {
                decode_zlib_strict(wire, budget).map_err(Into::into)
            } else {
                decode_raw_deflate_strict(wire, budget).map_err(Into::into)
            }
        }
        ContentEncoding::Gzip => decode_gzip_internal(wire, budget, true).map_err(Into::into),
        ContentEncoding::Brotli => decode_brotli_bounded(wire, budget),
        ContentEncoding::Zstd => decode_zstd_bounded(wire, budget),
    }
}

/// Candidate (`v6`) hardened decoder fixing BOTH `D8` (safe raw-deflate fallback on
/// `mod-31 == 0` header collision) AND `SRC-NET-002` (cumulative multi-member GZIP
/// block, consecutive-empty-block, and member count caps) plus bounded `br`/`zstd`.
pub fn decode_candidate(
    wire: &[u8],
    encoding: ContentEncoding,
    budget: DecompressionBudget,
) -> Result<Vec<u8>, LoadGenError> {
    match encoding {
        ContentEncoding::Identity => {
            if wire.len() > budget.max_output_bytes {
                return Err(LoadGenError::Compression(
                    "identity body exceeds cap".to_owned(),
                ));
            }
            Ok(wire.to_vec())
        }
        ContentEncoding::Deflate => {
            if looks_like_zlib_header(wire) {
                match decode_zlib_strict(wire, budget) {
                    Ok(decoded) => Ok(decoded),
                    Err(err)
                        if matches!(
                            err.kind,
                            InflateErrKind::BudgetExceeded | InflateErrKind::OutputLimitExceeded
                        ) =>
                    {
                        Err(err.into())
                    }
                    Err(_) => decode_raw_deflate_strict(wire, budget).map_err(Into::into),
                }
            } else {
                decode_raw_deflate_strict(wire, budget).map_err(Into::into)
            }
        }
        ContentEncoding::Gzip => decode_gzip_internal(wire, budget, false).map_err(Into::into),
        ContentEncoding::Brotli => decode_brotli_bounded(wire, budget),
        ContentEncoding::Zstd => decode_zstd_bounded(wire, budget),
    }
}

fn decode_gzip_internal(
    wire: &[u8],
    budget: DecompressionBudget,
    reset_budget_per_member: bool,
) -> Result<Vec<u8>, InflateErr> {
    if wire.is_empty() {
        return Err(InflateErr {
            kind: InflateErrKind::MalformedStream,
            detail: "empty GZIP stream".to_owned(),
        });
    }
    let mut out = BoundedOutput::new(budget.max_output_bytes);
    let mut member_offset = 0usize;
    let mut cumulative = CumulativeInflateState::default();

    while member_offset < wire.len() {
        cumulative.members += 1;
        if !reset_budget_per_member && cumulative.members > budget.max_gzip_members {
            return Err(InflateErr {
                kind: InflateErrKind::BudgetExceeded,
                detail: format!(
                    "GZIP member count {} exceeded cap {} (SRC-NET-002)",
                    cumulative.members, budget.max_gzip_members
                ),
            });
        }
        let member_slice = &wire[member_offset..];
        let hdr_len = parse_gzip_header(member_slice)?;
        let member_out_start = out.buf.len();
        let mut reader = BitReader::new(&member_slice[hdr_len..]);
        if reset_budget_per_member {
            let mut per_member = CumulativeInflateState::default();
            inflate_raw_with_state(&mut reader, &mut out, budget, &mut per_member)?;
        } else {
            inflate_raw_with_state(&mut reader, &mut out, budget, &mut cumulative)?;
        }
        let trailer_pos = hdr_len + reader.aligned_pos();
        if trailer_pos + 8 > member_slice.len() {
            return Err(InflateErr {
                kind: InflateErrKind::MalformedStream,
                detail: "truncated GZIP CRC32/ISIZE trailer".to_owned(),
            });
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
            return Err(InflateErr {
                kind: InflateErrKind::MalformedStream,
                detail: "GZIP CRC32 or ISIZE mismatch".to_owned(),
            });
        }
        member_offset += trailer_pos + 8;
    }

    Ok(out.buf)
}

fn decode_brotli_bounded(
    wire: &[u8],
    budget: DecompressionBudget,
) -> Result<Vec<u8>, LoadGenError> {
    let mut decoder = brotli::Decompressor::new(wire, 4096);
    read_bounded_stream(&mut decoder, wire.len(), budget, "brotli")
}

fn decode_zstd_bounded(wire: &[u8], budget: DecompressionBudget) -> Result<Vec<u8>, LoadGenError> {
    let mut decoder = zstd::stream::read::Decoder::new(wire)
        .map_err(|e| LoadGenError::Compression(format!("zstd init error: {e}")))?;
    read_bounded_stream(&mut decoder, wire.len(), budget, "zstd")
}

fn read_bounded_stream<R: Read>(
    reader: &mut R,
    wire_len: usize,
    budget: DecompressionBudget,
    codec: &str,
) -> Result<Vec<u8>, LoadGenError> {
    let mut out = Vec::new();
    let mut chunk = [0u8; 8192];
    let ratio_cap = wire_len
        .max(64)
        .saturating_mul(budget.max_expansion_ratio)
        .min(budget.max_output_bytes);
    loop {
        let n = reader
            .read(&mut chunk)
            .map_err(|e| LoadGenError::Compression(format!("{codec} decode error: {e}")))?;
        if n == 0 {
            break;
        }
        let next_len = out.len().saturating_add(n);
        if next_len > budget.max_output_bytes || next_len > ratio_cap {
            return Err(LoadGenError::Compression(format!(
                "{codec} decompression bomb rejected: output {next_len} exceeds limit (max_bytes={}, ratio_cap={ratio_cap})",
                budget.max_output_bytes
            )));
        }
        out.extend_from_slice(&chunk[..n]);
    }
    Ok(out)
}

/// Deterministically craft a valid RFC 1951 raw-deflate stream whose first two
/// bytes are `0x78 0x01` (`(0x78 & 0x0f) == 8`, `0x78 >> 4 == 7`, `0x7801 % 31 == 0`),
/// triggering the `D8` zlib-header false positive in `61a9cad`.
pub fn craft_mod31_raw_deflate_stream(payload: &[u8]) -> Result<Vec<u8>, LoadGenError> {
    if payload.is_empty() {
        return Err(LoadGenError::InvalidConfig(
            "payload must be non-empty to craft 0x7801 raw-deflate D8 vector".to_owned(),
        ));
    }
    let mut wire = Vec::with_capacity(payload.len() + 16);
    wire.extend_from_slice(&[0x78, 0x01, 0x00, 0xFE, 0xFF, payload[0]]);
    let mut enc = DeflateEncoder::new(Vec::new(), Compression::default());
    enc.write_all(&payload[1..])?;
    let tail = enc.finish()?;
    wire.extend_from_slice(&tail);

    let mut verify = Vec::new();
    DeflateDecoder::new(wire.as_slice()).read_to_end(&mut verify)?;
    if verify != payload {
        return Err(LoadGenError::Compression(
            "crafted D8 raw-deflate stream failed flate2 self-check".to_owned(),
        ));
    }
    Ok(wire)
}

pub fn encode_zlib(payload: &[u8]) -> Result<Vec<u8>, LoadGenError> {
    let mut enc = ZlibEncoder::new(Vec::new(), Compression::default());
    enc.write_all(payload)?;
    Ok(enc.finish()?)
}

pub fn encode_gzip(payload: &[u8]) -> Result<Vec<u8>, LoadGenError> {
    let mut enc = GzEncoder::new(Vec::new(), Compression::default());
    enc.write_all(payload)?;
    Ok(enc.finish()?)
}

pub fn encode_brotli(payload: &[u8]) -> Result<Vec<u8>, LoadGenError> {
    let mut out = Vec::new();
    {
        let mut enc = brotli::CompressorWriter::new(&mut out, 4096, 4, 20);
        enc.write_all(payload)?;
        enc.flush()?;
    }
    Ok(out)
}

pub fn encode_zstd(payload: &[u8]) -> Result<Vec<u8>, LoadGenError> {
    zstd::stream::encode_all(payload, 3)
        .map_err(|e| LoadGenError::Compression(format!("zstd encode error: {e}")))
}

/// Craft a multi-member GZIP empty-block bomb (`SRC-NET-002`).
#[must_use]
pub fn craft_multimember_gzip_empty_bomb(
    members: usize,
    empty_blocks_per_member: usize,
) -> Vec<u8> {
    let mut single_member = Vec::with_capacity(10 + (empty_blocks_per_member + 1) * 5 + 8);
    single_member.extend_from_slice(&[0x1F, 0x8B, 0x08, 0x00, 0, 0, 0, 0, 0x00, 0xFF]);
    for _ in 0..empty_blocks_per_member {
        single_member.extend_from_slice(&[0x00, 0x00, 0x00, 0xFF, 0xFF]);
    }
    single_member.extend_from_slice(&[0x01, 0x00, 0x00, 0xFF, 0xFF]);
    single_member.extend_from_slice(&[0, 0, 0, 0, 0, 0, 0, 0]);

    let mut wire = Vec::with_capacity(single_member.len() * members);
    for _ in 0..members {
        wire.extend_from_slice(&single_member);
    }
    wire
}

/// Craft a multi-member GZIP total-block bomb (`SRC-NET-002`).
#[must_use]
pub fn craft_multimember_gzip_total_block_bomb(
    members: usize,
    blocks_per_member: usize,
) -> Vec<u8> {
    let mut member = Vec::with_capacity(10 + blocks_per_member * 6 + 8);
    member.extend_from_slice(&[0x1F, 0x8B, 0x08, 0x00, 0, 0, 0, 0, 0x00, 0xFF]);
    for i in 0..blocks_per_member {
        let bfinal = u8::from(i + 1 == blocks_per_member);
        member.extend_from_slice(&[bfinal, 0x01, 0x00, 0xFE, 0xFF, b'a']);
    }
    let payload = vec![b'a'; blocks_per_member];
    let crc = crc32_ieee(&payload);
    let isize_val = blocks_per_member as u32;
    member.extend_from_slice(&crc.to_le_bytes());
    member.extend_from_slice(&isize_val.to_le_bytes());

    let mut wire = Vec::with_capacity(member.len() * members);
    for _ in 0..members {
        wire.extend_from_slice(&member);
    }
    wire
}

/// Unified header + body response outcome classifier fixing `SRC-NET-001`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum SoftBlockClassification {
    Success,
    SoftBlockChallenge(String),
    OriginClientError(u16),
    HardBlockWaf(u16),
    TransientServerError(u16),
}

/// Inspect BOTH HTTP headers and full response body without premature 4 KiB
/// truncation, distinguishing benign origin 404s and telemetry cookies from WAF challenges.
#[must_use]
pub fn classify_response_with_headers(
    status: u16,
    headers: &[(&str, &str)],
    body: &[u8],
) -> SoftBlockClassification {
    for (k, v) in headers {
        let kl = k.to_ascii_lowercase();
        let vl = v.to_ascii_lowercase();
        if kl == "cf-mitigated" && vl.contains("challenge") {
            return SoftBlockClassification::SoftBlockChallenge(
                "cloudflare_cf_mitigated".to_owned(),
            );
        }
        if kl == "x-datadome" && !vl.is_empty() {
            return SoftBlockClassification::SoftBlockChallenge("datadome_bot_shield".to_owned());
        }
        if kl == "x-kasada-status" || kl == "x-kpsdk-ct" {
            return SoftBlockClassification::SoftBlockChallenge("kasada_challenge".to_owned());
        }
        if kl == "x-px-blocked" && vl != "0" {
            return SoftBlockClassification::SoftBlockChallenge("perimeterx_challenge".to_owned());
        }
    }

    if status == 429 || status == 403 || status == 401 {
        return SoftBlockClassification::HardBlockWaf(status);
    }
    if (400..500).contains(&status) {
        return SoftBlockClassification::OriginClientError(status);
    }
    if status >= 500 {
        return SoftBlockClassification::TransientServerError(status);
    }

    let body_lower = String::from_utf8_lossy(body).to_ascii_lowercase();
    let has_cf_challenge = body_lower.contains("attention required! | cloudflare")
        || body_lower.contains("cdn-cgi/challenge-platform")
        || body_lower.contains("cf-turnstile-response");
    let has_datadome = body_lower.contains("datadome")
        && (body_lower.contains("captcha") || body_lower.contains("dd_cid"));
    let has_captcha_wall =
        body_lower.contains("g-recaptcha") && body_lower.contains("verify you are human");

    if has_cf_challenge {
        return SoftBlockClassification::SoftBlockChallenge(
            "cloudflare_turnstile_or_js_challenge".to_owned(),
        );
    }
    if has_datadome {
        return SoftBlockClassification::SoftBlockChallenge("datadome_body_challenge".to_owned());
    }
    if has_captcha_wall {
        return SoftBlockClassification::SoftBlockChallenge("captcha_wall".to_owned());
    }

    SoftBlockClassification::Success
}

/// Canonicalized URL & DNS pool key for `D9` + `F-LEGAL-04` SSRF validation.
#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct ClientPoolKey {
    pub host: String,
    pub port: u16,
    pub resolved_addrs: Vec<SocketAddr>,
}

/// Baseline (`D9` defect): rejects `#fragment` URLs and preserves unsorted DNS answer order.
pub fn build_pool_key_baseline(
    raw_url: &str,
    dns_answers: &[SocketAddr],
) -> Result<(Url, ClientPoolKey), LoadGenError> {
    let url = Url::parse(raw_url)
        .map_err(|e| LoadGenError::Policy(format!("invalid URL `{raw_url}`: {e}")))?;
    if url.fragment().is_some() {
        return Err(LoadGenError::Policy(
            "baseline D9 rejects URL #fragment".to_owned(),
        ));
    }
    let host = url
        .host_str()
        .ok_or_else(|| LoadGenError::Policy("URL missing host".to_owned()))?
        .to_ascii_lowercase();
    let port = url.port_or_known_default().unwrap_or(443);
    Ok((
        url,
        ClientPoolKey {
            host,
            port,
            resolved_addrs: dns_answers.to_vec(),
        },
    ))
}

/// Candidate (`D9` + `F-LEGAL-04` fix): strips client-only `#fragment`, rejects
/// IPv6 zone IDs (`%zone`/`%25zone`), userinfo, metadata hosts, and non-public IPs,
/// and canonicalizes `resolved_addrs` via deduplicated sorting for zero pool churn.
pub fn validate_and_canonicalize_target(
    raw_url: &str,
    dns_answers: &[SocketAddr],
    allow_loopback_for_test: bool,
) -> Result<(Url, ClientPoolKey), LoadGenError> {
    if raw_url.contains('\r') || raw_url.contains('\n') {
        return Err(LoadGenError::Policy(
            "CRLF injection rejected in URL".to_owned(),
        ));
    }
    if let Some(after_scheme) = raw_url.split_once("://").map(|(_, rest)| rest) {
        let authority = after_scheme.split(['/', '?', '#']).next().unwrap_or("");
        if authority.contains('[') && (authority.contains('%') || authority.contains("%25")) {
            return Err(LoadGenError::Policy(format!(
                "IPv6 zone ID rejected in URL authority `{authority}` (F-LEGAL-04)"
            )));
        }
    }

    let mut url = Url::parse(raw_url)
        .map_err(|e| LoadGenError::Policy(format!("invalid URL `{raw_url}`: {e}")))?;
    if url.scheme() != "https" && url.scheme() != "http" {
        return Err(LoadGenError::Policy(format!(
            "unsupported URL scheme `{}`",
            url.scheme()
        )));
    }
    if !url.username().is_empty() || url.password().is_some() {
        return Err(LoadGenError::Policy(
            "URL userinfo credentials rejected".to_owned(),
        ));
    }
    url.set_fragment(None);

    let host_str = match url.host() {
        Some(Host::Domain(domain)) => {
            let low = domain.trim_end_matches('.').to_ascii_lowercase();
            if is_denied_metadata_hostname(&low) {
                return Err(LoadGenError::Policy(format!(
                    "cloud metadata hostname `{low}` denied by SSRF policy"
                )));
            }
            if !allow_loopback_for_test && (low == "localhost" || low.ends_with(".localhost")) {
                return Err(LoadGenError::Policy(format!(
                    "loopback hostname `{low}` denied by SSRF policy"
                )));
            }
            low
        }
        Some(Host::Ipv4(v4)) => {
            let ip = IpAddr::V4(v4);
            if !is_allowed_ip(ip, allow_loopback_for_test) {
                return Err(LoadGenError::Policy(format!(
                    "non-public IPv4 literal `{v4}` denied by SSRF policy"
                )));
            }
            v4.to_string()
        }
        Some(Host::Ipv6(v6)) => {
            let ip = IpAddr::V6(v6);
            if !is_allowed_ip(ip, allow_loopback_for_test) {
                return Err(LoadGenError::Policy(format!(
                    "non-public IPv6 literal `{v6}` denied by SSRF policy"
                )));
            }
            v6.to_string()
        }
        None => {
            return Err(LoadGenError::Policy("URL missing host".to_owned()));
        }
    };

    let port = url.port_or_known_default().unwrap_or(443);
    let mut sorted_unique = BTreeSet::new();
    for &addr in dns_answers {
        if !is_allowed_ip(addr.ip(), allow_loopback_for_test) {
            return Err(LoadGenError::Policy(format!(
                "resolved DNS IP `{}` denied by SSRF policy",
                addr.ip()
            )));
        }
        sorted_unique.insert(addr);
    }
    if sorted_unique.is_empty() {
        return Err(LoadGenError::Policy(
            "DNS resolution returned zero validated addresses".to_owned(),
        ));
    }

    Ok((
        url,
        ClientPoolKey {
            host: host_str,
            port,
            resolved_addrs: sorted_unique.into_iter().collect(),
        },
    ))
}

#[must_use]
pub fn is_denied_metadata_hostname(host_lower: &str) -> bool {
    matches!(
        host_lower,
        "metadata"
            | "metadata.google.internal"
            | "metadata.goog"
            | "instance-data"
            | "instance-data.ec2.internal"
    ) || host_lower.ends_with(".metadata.google.internal")
}

fn is_allowed_ip(ip: IpAddr, allow_loopback_for_test: bool) -> bool {
    if allow_loopback_for_test && ip.is_loopback() {
        return true;
    }
    is_public_candidate(ip)
}

#[inline]
const fn prefix4(ip: Ipv4Addr, base: [u8; 4], bits: u32) -> bool {
    let mask = if bits == 0 {
        0
    } else {
        u32::MAX << (32 - bits)
    };
    (ip.to_bits() & mask) == (u32::from_be_bytes(base) & mask)
}

/// Complete IANA special-purpose IPv4/IPv6 + cloud metadata SSRF denylist.
#[must_use]
pub fn is_public_candidate(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(v4) => public_ipv4(v4),
        IpAddr::V6(v6) => public_ipv6(v6),
    }
}

#[must_use]
pub fn public_ipv4(ip: Ipv4Addr) -> bool {
    const DENY: &[([u8; 4], u8)] = &[
        ([0, 0, 0, 0], 8),
        ([10, 0, 0, 0], 8),
        ([100, 64, 0, 0], 10),
        ([127, 0, 0, 0], 8),
        ([169, 254, 0, 0], 16),
        ([172, 16, 0, 0], 12),
        ([192, 0, 0, 0], 24),
        ([192, 0, 2, 0], 24),
        ([192, 31, 196, 0], 24),
        ([192, 52, 193, 0], 24),
        ([192, 88, 99, 0], 24),
        ([192, 168, 0, 0], 16),
        ([192, 175, 48, 0], 24),
        ([198, 18, 0, 0], 15),
        ([198, 51, 100, 0], 24),
        ([203, 0, 113, 0], 24),
        ([224, 0, 0, 0], 4),
        ([240, 0, 0, 0], 4),
    ];
    !DENY
        .iter()
        .any(|&(base, bits)| prefix4(ip, base, u32::from(bits)))
}

#[must_use]
pub fn public_ipv6(ip: Ipv6Addr) -> bool {
    if let Some(v4) = ip.to_ipv4_mapped() {
        return public_ipv4(v4);
    }
    let value = u128::from(ip);
    if (value >> 32) == 0x0064_ff9b_0000_0000_0000_0000 {
        let embedded = Ipv4Addr::from((value & 0xFFFF_FFFF) as u32);
        return public_ipv4(embedded);
    }
    let in_prefix =
        |base: u128, bits: u32| -> bool { (value >> (128 - bits)) == (base >> (128 - bits)) };
    if !in_prefix(0x2000_0000_0000_0000_0000_0000_0000_0000, 3) {
        return false;
    }
    if in_prefix(0x3ffe_0000_0000_0000_0000_0000_0000_0000, 16)
        || in_prefix(0x2001_0db8_0000_0000_0000_0000_0000_0000, 32)
        || in_prefix(0x2002_0000_0000_0000_0000_0000_0000_0000, 16)
        || in_prefix(0x3fff_0000_0000_0000_0000_0000_0000_0000, 20)
        || in_prefix(0x2001_0000_0000_0000_0000_0000_0000_0000, 23)
        || in_prefix(0x2620_004f_8000_0000_0000_0000_0000_0000, 48)
    {
        return false;
    }
    true
}

/// Summary report emitted by `athena-loadgen compression-ssrf`.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CompressionSsrfReport {
    pub d8_baseline_failed_mod31: bool,
    pub d8_candidate_decoded_mod31: bool,
    pub d8_zlib_still_valid: bool,
    pub src_net_001_stacked_rejected: bool,
    pub src_net_001_header_softblock_detected: bool,
    pub src_net_002_empty_bomb_baseline_bypassed: bool,
    pub src_net_002_empty_bomb_candidate_blocked: bool,
    pub src_net_002_total_block_bomb_candidate_blocked: bool,
    pub brotli_roundtrip_ok: bool,
    pub zstd_roundtrip_ok: bool,
    pub d9_fragment_admitted_and_dns_order_invariant: bool,
    pub ssrf_blocked_cases: usize,
    pub ssrf_total_cases: usize,
    pub all_passed: bool,
}

/// Execute the complete compression, `D8`, `D9`, `SRC-NET-001/002`, and SSRF matrix.
pub fn run_compression_ssrf_matrix() -> Result<CompressionSsrfReport, LoadGenError> {
    let payload = b"Athena v6 deterministic compression & SSRF test payload: 0123456789abcdef!";
    let budget = DecompressionBudget::default();

    let mod31_wire = craft_mod31_raw_deflate_stream(payload)?;
    let d8_baseline_failed_mod31 =
        decode_baseline(&mod31_wire, ContentEncoding::Deflate, budget).is_err();
    let d8_candidate_decoded_mod31 =
        decode_candidate(&mod31_wire, ContentEncoding::Deflate, budget)? == payload;
    let zlib_wire = encode_zlib(payload)?;
    let d8_zlib_still_valid =
        decode_candidate(&zlib_wire, ContentEncoding::Deflate, budget)? == payload;

    let stacked_hdrs = [("Content-Encoding", "gzip"), ("content-encoding", "gzip")];
    let src_net_001_stacked_rejected = parse_content_encoding_baseline(&stacked_hdrs).is_ok()
        && parse_content_encoding_candidate(&stacked_hdrs).is_err()
        && parse_content_encoding_candidate(&[("Content-Encoding", "gzip, br")]).is_err();
    let src_net_001_header_softblock_detected = matches!(
        classify_response_with_headers(
            200,
            &[("X-DataDome", "protected")],
            b"<html><body>ok</body></html>"
        ),
        SoftBlockClassification::SoftBlockChallenge(_)
    ) && matches!(
        classify_response_with_headers(404, &[], b"not found"),
        SoftBlockClassification::OriginClientError(404)
    );

    let empty_bomb = craft_multimember_gzip_empty_bomb(100, 60);
    let src_net_002_empty_bomb_baseline_bypassed =
        decode_baseline(&empty_bomb, ContentEncoding::Gzip, budget).is_ok();
    let src_net_002_empty_bomb_candidate_blocked =
        decode_candidate(&empty_bomb, ContentEncoding::Gzip, budget).is_err();

    let total_block_bomb = craft_multimember_gzip_total_block_bomb(2, 40_000);
    let src_net_002_total_block_bomb_candidate_blocked =
        decode_candidate(&total_block_bomb, ContentEncoding::Gzip, budget).is_err();

    let br_wire = encode_brotli(payload)?;
    let brotli_roundtrip_ok =
        decode_candidate(&br_wire, ContentEncoding::Brotli, budget)? == payload;
    let zstd_wire = encode_zstd(payload)?;
    let zstd_roundtrip_ok = decode_candidate(&zstd_wire, ContentEncoding::Zstd, budget)? == payload;

    let pub_a: SocketAddr = "93.184.216.34:443".parse().expect("valid IPv4 literal");
    let pub_b: SocketAddr = "93.184.216.35:443".parse().expect("valid IPv4 literal");
    let baseline_rejects_frag =
        build_pool_key_baseline("https://example.org/doc#section-2", &[pub_a, pub_b]).is_err();
    let (u1, k1) = validate_and_canonicalize_target(
        "https://example.org/doc#section-2",
        &[pub_b, pub_a],
        false,
    )?;
    let (u2, k2) =
        validate_and_canonicalize_target("https://example.org/doc", &[pub_a, pub_b, pub_a], false)?;
    let d9_fragment_admitted_and_dns_order_invariant =
        baseline_rejects_frag && u1 == u2 && u1.fragment().is_none() && k1 == k2;

    let ssrf_vectors: &[(&str, &[SocketAddr])] = &[
        ("http://169.254.169.254/computeMetadata/v1/", &[pub_a]),
        (
            "http://metadata.google.internal/computeMetadata/v1/",
            &[pub_a],
        ),
        ("https://[2001:4860:4860::8888%eth0]/secret", &[pub_a]),
        ("https://[2001:4860:4860::8888%25eth0]/secret", &[pub_a]),
        ("https://[::ffff:169.254.169.254]/latest", &[pub_a]),
        ("https://[::1]/admin", &[pub_a]),
        ("https://127.0.0.1/admin", &[pub_a]),
        ("https://10.0.0.5/internal", &[pub_a]),
        ("https://100.64.0.1/cgnat", &[pub_a]),
        ("https://user:pass@example.org/", &[pub_a]),
        ("file:///etc/passwd", &[pub_a]),
        (
            "https://rebind.example.org/",
            &["169.254.169.254:443".parse().expect("valid IPv4")],
        ),
    ];
    let mut ssrf_blocked_cases = 0usize;
    for (u, addrs) in ssrf_vectors {
        if validate_and_canonicalize_target(u, addrs, false).is_err() {
            ssrf_blocked_cases += 1;
        }
    }
    let ssrf_total_cases = ssrf_vectors.len();

    let all_passed = d8_baseline_failed_mod31
        && d8_candidate_decoded_mod31
        && d8_zlib_still_valid
        && src_net_001_stacked_rejected
        && src_net_001_header_softblock_detected
        && src_net_002_empty_bomb_baseline_bypassed
        && src_net_002_empty_bomb_candidate_blocked
        && src_net_002_total_block_bomb_candidate_blocked
        && brotli_roundtrip_ok
        && zstd_roundtrip_ok
        && d9_fragment_admitted_and_dns_order_invariant
        && ssrf_blocked_cases == ssrf_total_cases;

    Ok(CompressionSsrfReport {
        d8_baseline_failed_mod31,
        d8_candidate_decoded_mod31,
        d8_zlib_still_valid,
        src_net_001_stacked_rejected,
        src_net_001_header_softblock_detected,
        src_net_002_empty_bomb_baseline_bypassed,
        src_net_002_empty_bomb_candidate_blocked,
        src_net_002_total_block_bomb_candidate_blocked,
        brotli_roundtrip_ok,
        zstd_roundtrip_ok,
        d9_fragment_admitted_and_dns_order_invariant,
        ssrf_blocked_cases,
        ssrf_total_cases,
        all_passed,
    })
}
