//! Locality-sensitive fingerprints and compact stack-allocated text vectors:
//! - Standard 64-bit `SimHash-64`
//! - IDF & numeric-protected 64-bit `SimHash-64` (prevents false dedup of numeric rows)
//! - 128-bit `MinHash-128` (`16 x 8-bit` bands over token 2-shingles)
//! - Zero-heap-allocation 128-D hashed char-trigram + word-token cosine vector for `L05`

use crate::text::{is_common_web_stopword, lowercase_into, words};
use unicode_normalization::UnicodeNormalization;

/// 64-bit FNV-1a hash over raw bytes.
#[inline]
#[must_use]
pub fn fnv1a_64(bytes: &[u8]) -> u64 {
    let mut h = 0xcbf2_9ce4_8422_2325u64;
    for &b in bytes {
        h ^= u64::from(b);
        h = h.wrapping_mul(0x0100_0000_01b3);
    }
    h
}

/// Computes Hamming distance (`0..=64`) between two 64-bit fingerprints.
#[inline]
#[must_use]
pub const fn hamming_distance_64(a: u64, b: u64) -> u32 {
    (a ^ b).count_ones()
}

/// Standard 64-bit SimHash over lowercased word tokens using SplitMix64 bit avalanche.
#[must_use]
pub fn simhash_64(text: &str) -> u64 {
    let mut weights = [0i32; 64];
    let mut scratch = String::new();
    for word in words(text) {
        lowercase_into(word, &mut scratch);
        let mut h = fnv1a_64(scratch.as_bytes());
        h = (h ^ (h >> 30)).wrapping_mul(0xbf58_476d_1ce4_e5b9);
        h = (h ^ (h >> 27)).wrapping_mul(0x94d0_49bb_1331_11eb);
        h ^= h >> 31;
        for (bit, slot) in weights.iter_mut().enumerate() {
            if (h >> bit) & 1 == 1 {
                *slot += 1;
            } else {
                *slot -= 1;
            }
        }
    }
    let mut fingerprint = 0u64;
    for (bit, &w) in weights.iter().enumerate() {
        if w > 0 {
            fingerprint |= 1u64 << bit;
        }
    }
    fingerprint
}

/// IDF & Numeric-Protected 64-bit SimHash.
///
/// Weights numeric/year/version tokens (`8`) and rare long words (`5`) above stopwords (`1`),
/// and adds position-sensitive bigrams so passages differing only in numbers (`2024: 12.4%` vs
/// `2025: 18.9%`) produce distinct signatures while boilerplate near-duplicates still collide.
#[must_use]
pub fn simhash_64_idf_numeric(text: &str) -> u64 {
    let mut acc = [0i32; 64];
    let mut prev_hash = 0u64;
    let mut saw_any = false;
    let mut scratch = String::new();

    for raw_word in words(text) {
        saw_any = true;
        lowercase_into(raw_word, &mut scratch);
        let w_str = scratch.as_str();
        let has_digit = w_str.bytes().any(|b| b.is_ascii_digit());
        let weight: i32 = if has_digit {
            8
        } else if is_common_web_stopword(w_str) {
            1
        } else if w_str.len() >= 8 {
            5
        } else {
            3
        };

        let mut h = fnv1a_64(w_str.as_bytes());
        h ^= h >> 33;
        h = h.wrapping_mul(0xff51_afd7_ed55_8ccd);
        h ^= h >> 33;

        for (bit, slot) in acc.iter_mut().enumerate() {
            if (h >> bit) & 1 == 1 {
                *slot += weight;
            } else {
                *slot -= weight;
            }
        }

        if has_digit || prev_hash != 0 {
            let bigram_h = (h ^ prev_hash.rotate_left(17)).wrapping_mul(0xc4ce_b9fe_1a85_ec53);
            let bi_weight = if has_digit { 6 } else { 2 };
            for (bit, slot) in acc.iter_mut().enumerate() {
                if (bigram_h >> bit) & 1 == 1 {
                    *slot += bi_weight;
                } else {
                    *slot -= bi_weight;
                }
            }
        }
        prev_hash = h;
    }

    if !saw_any {
        return 0;
    }
    let mut sig = 0u64;
    for (bit, &v) in acc.iter().enumerate() {
        if v > 0 {
            sig |= 1u64 << bit;
        }
    }
    sig
}

/// 128-bit MinHash LSH signature (`16 bands x 8 bits`) over lowercased token 2-shingles.
#[must_use]
pub fn minhash_128_signature(text: &str) -> [u64; 2] {
    let mut mins = [u8::MAX; 16];
    let mut prev_h = 0xcbf2_9ce4_8422_2325u64;
    let mut count = 0usize;
    let mut scratch = String::new();

    for raw_word in words(text) {
        lowercase_into(raw_word, &mut scratch);
        let h = fnv1a_64(scratch.as_bytes());
        let shingle = h ^ prev_h.rotate_left(29);
        prev_h = h;
        count += 1;
        for (band, slot) in mins.iter_mut().enumerate() {
            let seed = (band as u64 + 1).wrapping_mul(0x9e37_79b9_7f4a_7c15);
            let mut mh = shingle ^ seed;
            mh ^= mh >> 30;
            mh = mh.wrapping_mul(0xbf58_476d_1ce4_e5b9);
            mh ^= mh >> 27;
            mh = mh.wrapping_mul(0x94d0_49bb_1331_11eb);
            mh ^= mh >> 31;
            let quantized = (mh & 0xFF) as u8;
            if quantized < *slot {
                *slot = quantized;
            }
        }
    }

    if count == 0 {
        return [0, 0];
    }
    let mut lo = 0u64;
    let mut hi = 0u64;
    for i in 0..8 {
        lo |= u64::from(mins[i]) << (i * 8);
        hi |= u64::from(mins[i + 8]) << (i * 8);
    }
    [lo, hi]
}

/// Estimates Jaccard similarity in `[0.0, 1.0]` between two 128-bit (`16 x 8-bit`) MinHash signatures.
#[inline]
#[must_use]
pub fn minhash_128_similarity(a: [u64; 2], b: [u64; 2]) -> f64 {
    let mut matches = 0u32;
    for i in 0..8 {
        if ((a[0] >> (i * 8)) & 0xFF) == ((b[0] >> (i * 8)) & 0xFF) {
            matches += 1;
        }
        if ((a[1] >> (i * 8)) & 0xFF) == ((b[1] >> (i * 8)) & 0xFF) {
            matches += 1;
        }
    }
    f64::from(matches) / 16.0
}

#[inline]
fn accumulate_hashed_features(text: &str, weight_scale: f32, vec: &mut [f32; 128]) {
    // Stream char 3-grams directly on the stack (zero String / Vec<char> allocation).
    // Keep zero-overhead ASCII fast path; NFC-normalize non-ASCII inputs so NFC/NFD inputs
    // hash identically (Wave 3 B2 / L05).
    let mut c0: Option<char> = None;
    let mut c1: Option<char> = None;
    let mut push_char = |c: char| {
        if let (Some(a), Some(b)) = (c0, c1) {
            let mut h = 0x811c_9dc5u32;
            for ch in [a, b, c] {
                h ^= ch as u32;
                h = h.wrapping_mul(0x0100_0193);
            }
            h ^= h >> 16;
            let bucket = (h as usize) & 127;
            let sign = if (h >> 31) == 0 { 1.0f32 } else { -1.0f32 };
            vec[bucket] += sign * weight_scale;
        }
        c0 = c1;
        c1 = Some(c);
    };
    if text.is_ascii() {
        for b in text.bytes() {
            push_char(b.to_ascii_lowercase() as char);
        }
    } else {
        for raw_c in text.nfc() {
            for c in raw_c.to_lowercase() {
                push_char(c);
            }
        }
    }

    // Word-token signed feature hashing (higher weight for content and numeric tokens).
    let mut scratch = String::new();
    for raw_w in words(text) {
        lowercase_into(raw_w, &mut scratch);
        let w = scratch.as_str();
        let mut h = 0x811c_9dc5u32;
        for b in w.bytes() {
            h ^= u32::from(b);
            h = h.wrapping_mul(0x0100_0193);
        }
        h ^= h >> 15;
        let bucket = (h as usize) & 127;
        let sign = if (h >> 31) == 0 { 1.0f32 } else { -1.0f32 };
        let token_w = if w.bytes().any(|b| b.is_ascii_digit()) {
            2.6f32
        } else if is_common_web_stopword(w) {
            0.5f32
        } else {
            2.0f32
        };
        vec[bucket] += sign * token_w * weight_scale;
    }
}

/// Computes an L2-normalized 128-D hashed char-trigram + word-token vector on the stack.
///
/// Optional `heading_path` ancestors are folded in at `0.45x` weight to preserve section context.
#[must_use]
pub fn hashed_trigram_vector_128(text: &str, heading_path: &[String]) -> [f32; 128] {
    let mut vec = [0.0f32; 128];
    accumulate_hashed_features(text, 1.0, &mut vec);
    for heading in heading_path {
        if !heading.is_empty() {
            accumulate_hashed_features(heading, 0.45, &mut vec);
        }
    }
    let norm = vec.iter().map(|v| v * v).sum::<f32>().sqrt();
    if norm > 1e-6 {
        let inv = 1.0 / norm;
        for v in &mut vec {
            *v *= inv;
        }
    }
    vec
}

/// Computes cosine similarity (dot product of L2-normalized 128-D vectors).
#[inline]
#[must_use]
pub fn cosine_128(a: &[f32; 128], b: &[f32; 128]) -> f64 {
    let mut dot = 0.0f64;
    for i in 0..128 {
        dot += f64::from(a[i]) * f64::from(b[i]);
    }
    dot
}
