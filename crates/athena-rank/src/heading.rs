//! Level-aware `H1..H6` hierarchical heading boost stack (`D11`).
//!
//! Replaces the frozen 3-slot blind FIFO shift register (`[f64; 3]`) with a true 6-level
//! hierarchy stack indexed by heading level `1..=6`: encountering `H_k` writes slot `k - 1`
//! and clears deeper slots `k..6`, preventing sibling-section bleed and preserving `H1..H6`
//! ancestors across arbitrary nesting depths.

use crate::text::contains_ascii_case_insensitive;
use athena_core::{Chunk, ChunkRole};

/// Per-level decay weights for `H1..H6` hierarchical heading inheritance (`D11`).
pub const H1_H6_DECAY: [f64; 6] = [1.0, 0.75, 0.55, 0.40, 0.30, 0.20];

/// Scaling factor applied to the decayed active heading sum for descendant chunks.
pub const H1_H6_BOOST_SCALE: f64 = 0.18;

/// Parses a Markdown ATX heading prefix (`# ` through `###### `), returning `1..=6`.
#[inline]
fn parse_atx_heading_level(text: &str) -> Option<u8> {
    let trimmed = text.trim_start();
    let hashes = trimmed.bytes().take_while(|&b| b == b'#').count();
    if (1..=6).contains(&hashes) {
        let rest = &trimmed.as_bytes()[hashes..];
        if rest.first().is_some_and(|b| b.is_ascii_whitespace()) {
            return Some(hashes as u8);
        }
    }
    None
}

/// Infers the 1-based heading level (`1..=6`) for a [`Chunk`], or `None` if not a heading.
///
/// Resolution order for `ChunkRole::Heading`:
/// 1. Explicit Markdown ATX prefix (`# ` .. `###### `) in `chunk.text`.
/// 2. `chunk.heading_path` depth:
///    - Empty `heading_path` -> `H1` (`1`).
///    - Inclusive path (last entry matches `chunk.text.trim()`) -> `heading_path.len().clamp(1, 6)`.
///    - Ancestor-only path (last entry is parent heading) -> `(heading_path.len() + 1).clamp(1, 6)`.
#[must_use]
pub fn infer_heading_level(chunk: &Chunk) -> Option<u8> {
    if chunk.role != ChunkRole::Heading {
        return None;
    }
    if let Some(level) = parse_atx_heading_level(&chunk.text) {
        return Some(level);
    }
    if chunk.heading_path.is_empty() {
        return Some(1);
    }
    let trimmed = chunk.text.trim();
    let last_matches_self = chunk
        .heading_path
        .last()
        .is_some_and(|last| trimmed.is_empty() || last.trim().eq_ignore_ascii_case(trimmed));
    let depth = if last_matches_self {
        chunk.heading_path.len()
    } else {
        chunk.heading_path.len().saturating_add(1)
    };
    Some(depth.clamp(1, 6) as u8)
}

#[inline]
fn is_footer_chrome(text: &str) -> bool {
    contains_ascii_case_insensitive(text, b"all rights reserved")
        || contains_ascii_case_insensitive(text, b"privacy policy")
}

/// Computes level-aware `H1..H6` hierarchical heading boosts (`D11`) for `chunks`.
///
/// Heading levels are inferred from each heading chunk via [`infer_heading_level`].
/// For callers holding explicit `Option<u8>` heading levels (`1..=6`), see
/// [`compute_hierarchical_heading_boosts_with_levels`].
#[must_use]
pub fn compute_hierarchical_heading_boosts(chunks: &[Chunk], base_scores: &[f64]) -> Vec<f64> {
    compute_hierarchical_heading_boosts_with_levels(chunks, base_scores, None)
}

/// Computes level-aware `H1..H6` hierarchical heading boosts (`D11`) with optional explicit
/// per-chunk heading levels (`1..=6`).
#[must_use]
pub fn compute_hierarchical_heading_boosts_with_levels(
    chunks: &[Chunk],
    base_scores: &[f64],
    explicit_levels: Option<&[Option<u8>]>,
) -> Vec<f64> {
    let mut boosts = vec![0.0f64; chunks.len()];
    let mut stack = [0.0f64; 6];

    for (idx, chunk) in chunks.iter().enumerate() {
        let sc = base_scores
            .get(idx)
            .copied()
            .filter(|v| v.is_finite() && *v > 0.0)
            .unwrap_or(0.0);

        let level = explicit_levels
            .and_then(|levels| levels.get(idx).copied().flatten())
            .or_else(|| infer_heading_level(chunk));

        if let Some(lvl) = level {
            let slot = usize::from(lvl.saturating_sub(1)).min(5);
            stack[slot] = sc;
            for deeper in &mut stack[slot + 1..] {
                *deeper = 0.0;
            }
        } else {
            if is_footer_chrome(&chunk.text) {
                stack = [0.0; 6];
            }
            let mut inherited = 0.0f64;
            for lvl in 0..6 {
                inherited += stack[lvl] * H1_H6_DECAY[lvl];
            }
            boosts[idx] = H1_H6_BOOST_SCALE * inherited;
        }
    }

    boosts
}
