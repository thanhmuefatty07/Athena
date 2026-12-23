//! Zero-OOM sparse lexical ranking (`SRC-RANK-001`, `SRC-RANK-002`, `D11`):
//! - Sparse `O(N)` `bm25f_sparse` (`DEFAULT_MAX_QUERY_TERMS = 64`, `ahash::AHashMap`,
//!   zero dense `n_chunks * q_len` allocation, zero `O(Q^2)` query dedup)
//! - `O(W)` two-pointer Minimal Span Length Proximity (`MSLP`)
//! - `BM25`, `BM25F`, `BM25+`, `BM25L`, `QL-Dirichlet`, `RRF`
//! - Overflow-safe highlight/top-K selection (`saturating_mul`, `SRC-RANK-002`)

use crate::heading::compute_hierarchical_heading_boosts;
use crate::prepared::sort_scores_fast;
use crate::sketch::{fnv1a_64, hamming_distance_64, simhash_64, simhash_64_idf_numeric};
use crate::text::{
    DEFAULT_MAX_QUERY_TERMS, QueryFilter, StemPrefixFilter, blended_background_idf,
    contains_ascii_case_insensitive, extract_query_terms, for_each_camel_subtoken, has_ascii_digit,
    has_camel_boundary, lowercase_into, role_weight, saturate_stem_tf, stem_token_guarded, words,
};
use ahash::{AHashMap, AHashSet};
use athena_core::{Chunk, ChunkRole};
use smallvec::SmallVec;

/// Configuration for sparse `O(N)` BM25F scoring ([`bm25f_sparse_with_config`]).
#[derive(Debug, Clone, Copy, PartialEq)]
pub struct Bm25fSparseConfig {
    pub k1: f64,
    pub b: f64,
    pub delta: f64,
    pub max_query_terms: usize,
    pub enable_h1_h6_boosts: bool,
    pub enable_mslp: bool,
    pub enable_heading_path_context: bool,
}

impl Default for Bm25fSparseConfig {
    fn default() -> Self {
        Self {
            k1: 1.2,
            b: 0.75,
            delta: 0.5,
            max_query_terms: DEFAULT_MAX_QUERY_TERMS,
            enable_h1_h6_boosts: true,
            enable_mslp: true,
            enable_heading_path_context: true,
        }
    }
}

/// Computes the exact Minimal Span Length Proximity (`MSLP`) window covering `distinct_terms`
/// distinct query terms in strict `O(W)` time using a two-pointer sliding window.
///
/// `matches` must be ordered by non-decreasing token position `(pos, term_id)`.
/// `window_counts` must be zero-initialized on entry and is restored to all-zeros on return.
#[must_use]
pub fn mslp_min_window_span(
    matches: &[(u32, u16)],
    distinct_terms: usize,
    window_counts: &mut [u32],
) -> Option<u32> {
    if distinct_terms < 2 || matches.len() < distinct_terms {
        return None;
    }

    let mut covered = 0usize;
    let mut left = 0usize;
    let mut best_span = u32::MAX;

    for &(r_pos, r_term_u16) in matches {
        let r_term = usize::from(r_term_u16);
        if r_term >= window_counts.len() {
            continue;
        }
        if window_counts[r_term] == 0 {
            covered += 1;
        }
        window_counts[r_term] = window_counts[r_term].saturating_add(1);

        while covered == distinct_terms && left < matches.len() {
            let (l_pos, l_term_u16) = matches[left];
            let l_term = usize::from(l_term_u16);
            let span = r_pos.saturating_sub(l_pos).saturating_add(1);
            if span < best_span {
                best_span = span;
            }
            if l_term < window_counts.len() {
                window_counts[l_term] = window_counts[l_term].saturating_sub(1);
                if window_counts[l_term] == 0 {
                    covered -= 1;
                }
            }
            left += 1;
        }
    }

    // Restore touched slots in O(W - left) so caller never needs an O(Q) full clear.
    for &(_, term_u16) in &matches[left..] {
        let term = usize::from(term_u16);
        if term < window_counts.len() {
            window_counts[term] = 0;
        }
    }

    (best_span < u32::MAX).then_some(best_span)
}

#[inline]
fn is_link_farm_chunk(chunk: &Chunk, token_len: usize) -> bool {
    let link_count = chunk.links.len();
    link_count >= 3
        && chunk.role == ChunkRole::Paragraph
        && token_len <= link_count.saturating_mul(4)
        && !chunk.text.contains("10.")
        && !contains_ascii_case_insensitive(&chunk.text, b"isbn")
}

/// Internal sparse BM25F scorer producing the dense `raw_scores: Vec<f64>` vector (`O(N)`).
///
/// Guarantees:
/// - `O(Q)` hash-indexed query dedup capped at `config.max_query_terms` (default `64`).
/// - Zero dense `n_chunks * q_len` allocation (uses `q_len` inverted sparse posting lists).
/// - Zero per-token heap allocation in the inner scan loop.
/// - `O(W)` two-pointer MSLP + `D11` level-aware `H1..H6` hierarchical heading boosts.
pub(crate) fn score_bm25f_sparse_raw(
    chunks: &[Chunk],
    query: &str,
    config: &Bm25fSparseConfig,
) -> Vec<f64> {
    let n_chunks = chunks.len();
    if n_chunks == 0 {
        return Vec::new();
    }

    let (exact_terms, exact_map) = extract_query_terms(
        query,
        config
            .max_query_terms
            .min(crate::text::MAX_QUERY_TERMS_HARD),
        true,
    );
    let q_len = exact_terms.len();
    if q_len == 0 {
        return vec![0.0; n_chunks];
    }

    let exact_filter = QueryFilter::new(&exact_terms);

    let mut stem_map = AHashMap::<String, SmallVec<[u16; 2]>>::with_capacity(q_len);
    let mut stem_filter = StemPrefixFilter::default();
    let mut q_stems = Vec::<String>::with_capacity(q_len);
    let mut q_is_numeric = Vec::<bool>::with_capacity(q_len);

    for (qi, term) in exact_terms.iter().enumerate() {
        let st = stem_token_guarded(term).into_owned();
        if st.len() >= 4 {
            stem_filter.insert_stem(&st);
            if let Ok(qi_u16) = u16::try_from(qi) {
                stem_map.entry(st.clone()).or_default().push(qi_u16);
            }
        }
        q_stems.push(st);
        q_is_numeric.push(has_ascii_digit(term));
    }

    // Sparse inverted postings per query term: ONLY matched (doc_idx, exact_tf, stem_tf).
    let mut term_postings: Vec<Vec<(u32, u32, u32)>> = vec![Vec::new(); q_len];
    let mut exact_df = vec![0u32; q_len];
    let mut stem_df = vec![0u32; q_len];

    // O(N) per-chunk scalars.
    let mut lengths = Vec::<u32>::with_capacity(n_chunks);
    let mut min_spans = vec![u32::MAX; n_chunks];
    let mut matched_distinct = vec![0u16; n_chunks];
    let mut heading_path_hits = vec![0u16; n_chunks];

    // O(q_len) reusable scratch (stays in L1 cache; zero per-chunk heap allocation).
    let mut exact_counts = vec![0u32; q_len];
    let mut stem_counts = vec![0u32; q_len];
    let mut touched = Vec::<u16>::with_capacity(q_len.min(64));
    let mut doc_matches = Vec::<(u32, u16)>::new();
    let mut window_counts = vec![0u32; q_len];
    let mut word_buf = String::with_capacity(64);
    let mut camel_buf = String::with_capacity(64);
    let mut hp_seen_extra = AHashSet::<usize>::new();

    for (doc_idx, chunk) in chunks.iter().enumerate() {
        let doc_id = u32::try_from(doc_idx).unwrap_or(u32::MAX);
        doc_matches.clear();
        let mut word_pos = 0u32;

        for raw_w in words(&chunk.text) {
            word_pos = word_pos.saturating_add(1);

            if let Some(qi) = exact_filter.match_term_hashed(raw_w, &exact_map, &mut word_buf) {
                if let Ok(qi_u16) = u16::try_from(qi) {
                    if exact_counts[qi] == 0 && stem_counts[qi] == 0 {
                        touched.push(qi_u16);
                    }
                    exact_counts[qi] = exact_counts[qi].saturating_add(1);
                    if config.enable_mslp {
                        doc_matches.push((word_pos, qi_u16));
                    }
                }
                continue;
            }

            // Guarded stem match (skipped immediately if raw word fails length/prefix mask).
            if stem_filter.may_match_raw(raw_w) {
                lowercase_into(raw_w, &mut word_buf);
                let st = stem_token_guarded(word_buf.as_str());
                if st.len() >= 4
                    && let Some(q_indices) = stem_map.get(st.as_ref())
                {
                    for &qi_u16 in q_indices {
                        let qi = usize::from(qi_u16);
                        if exact_counts[qi] == 0 && stem_counts[qi] == 0 {
                            touched.push(qi_u16);
                        }
                        stem_counts[qi] = stem_counts[qi].saturating_add(1);
                        if config.enable_mslp {
                            doc_matches.push((word_pos, qi_u16));
                        }
                    }
                }
            }

            // Zero-allocation camelCase / PascalCase sub-token matching.
            if has_camel_boundary(raw_w) {
                for_each_camel_subtoken(raw_w, &mut camel_buf, |sub| {
                    if let Some(&qi) = exact_map.get(sub)
                        && let Ok(qi_u16) = u16::try_from(qi)
                    {
                        if exact_counts[qi] == 0 && stem_counts[qi] == 0 {
                            touched.push(qi_u16);
                        }
                        stem_counts[qi] = stem_counts[qi].saturating_add(1);
                        if config.enable_mslp {
                            doc_matches.push((word_pos, qi_u16));
                        }
                    }
                });
            }
        }

        lengths.push(word_pos);
        let distinct = touched.len();
        matched_distinct[doc_idx] = u16::try_from(distinct).unwrap_or(u16::MAX);

        if config.enable_mslp
            && distinct >= 2
            && let Some(span) = mslp_min_window_span(&doc_matches, distinct, &mut window_counts)
        {
            min_spans[doc_idx] = span;
        }

        if config.enable_heading_path_context
            && chunk.role != ChunkRole::Heading
            && !chunk.heading_path.is_empty()
        {
            if q_len <= 64 {
                let mut mask = 0u64;
                for heading in &chunk.heading_path {
                    for hw in words(heading) {
                        if let Some(qi) =
                            exact_filter.match_term_hashed(hw, &exact_map, &mut word_buf)
                        {
                            mask |= 1u64 << qi;
                        }
                    }
                }
                heading_path_hits[doc_idx] = mask.count_ones() as u16;
            } else {
                hp_seen_extra.clear();
                for heading in &chunk.heading_path {
                    for hw in words(heading) {
                        if let Some(qi) =
                            exact_filter.match_term_hashed(hw, &exact_map, &mut word_buf)
                        {
                            hp_seen_extra.insert(qi);
                        }
                    }
                }
                heading_path_hits[doc_idx] = u16::try_from(hp_seen_extra.len()).unwrap_or(u16::MAX);
            }
        }

        for qi_u16 in touched.drain(..) {
            let qi = usize::from(qi_u16);
            let ex = exact_counts[qi];
            let st = stem_counts[qi];
            if ex > 0 {
                exact_df[qi] = exact_df[qi].saturating_add(1);
            }
            if st > 0 {
                stem_df[qi] = stem_df[qi].saturating_add(1);
            }
            term_postings[qi].push((doc_id, ex, st));
            exact_counts[qi] = 0;
            stem_counts[qi] = 0;
        }
    }

    let total_len: f64 = lengths.iter().map(|&l| f64::from(l)).sum();
    let avg_dl = (total_len / n_chunks as f64).max(1.0);
    let n_f = n_chunks as f64;

    let exact_idfs: Vec<f64> = (0..q_len)
        .map(|qi| blended_background_idf(n_f, f64::from(exact_df[qi]), &exact_terms[qi]))
        .collect();
    let stem_idfs: Vec<f64> = (0..q_len)
        .map(|qi| {
            let combined_df = exact_df[qi].max(stem_df[qi]);
            blended_background_idf(n_f, f64::from(combined_df), &q_stems[qi])
        })
        .collect();
    let total_q_idf: f64 = exact_idfs.iter().sum();

    let mut raw_scores = vec![0.0f64; n_chunks];
    let mut numeric_hits = vec![0u16; n_chunks];

    for (qi, postings) in term_postings.iter().enumerate() {
        let ex_idf = exact_idfs[qi];
        let st_idf = stem_idfs[qi];
        let is_num = q_is_numeric[qi];
        for &(doc_id, ex_cnt, st_cnt) in postings {
            let doc_idx = doc_id as usize;
            let dl = f64::from(lengths[doc_idx]);
            let norm = (1.0 - config.b + config.b * dl / avg_dl).max(1e-6);
            let rw = role_weight(chunks[doc_idx].role);
            if ex_cnt > 0 {
                let tf_w = f64::from(ex_cnt) * rw;
                let tf_gain = (tf_w * (config.k1 + 1.0)) / (tf_w + config.k1 * norm);
                raw_scores[doc_idx] += ex_idf * (tf_gain + config.delta.max(0.0));
                if is_num {
                    numeric_hits[doc_idx] = numeric_hits[doc_idx].saturating_add(1);
                }
            } else if st_cnt > 0 {
                let capped = saturate_stem_tf(f64::from(st_cnt) / norm.max(0.25));
                raw_scores[doc_idx] += 0.32 * st_idf * capped;
            }
        }
    }

    for doc_idx in 0..n_chunks {
        let mut s = raw_scores[doc_idx];
        if s <= 0.0 {
            continue;
        }
        let distinct = usize::from(matched_distinct[doc_idx]);
        if config.enable_mslp && distinct >= 2 && min_spans[doc_idx] < u32::MAX {
            let span = f64::from(min_spans[doc_idx]).max(distinct as f64);
            let proximity = (distinct as f64 / span).powf(0.75);
            s += 0.22 * total_q_idf * proximity;
        }
        if numeric_hits[doc_idx] > 0 {
            let num_boost = 1.0 + 0.08 * f64::from(numeric_hits[doc_idx].min(4));
            s *= num_boost;
        }
        if chunks[doc_idx].role == ChunkRole::Heading {
            // Canonical direct heading multiplier ensures direct heading hits outscore identical
            // child paragraphs even at high BM25+ delta.
            s *= 1.35;
        } else if is_link_farm_chunk(&chunks[doc_idx], lengths[doc_idx] as usize) {
            s *= 0.65;
        }
        raw_scores[doc_idx] = s;
    }

    let heading_boosts = if config.enable_h1_h6_boosts {
        compute_hierarchical_heading_boosts(chunks, &raw_scores)
    } else {
        vec![0.0; n_chunks]
    };

    for doc_idx in 0..n_chunks {
        let base = raw_scores[doc_idx];
        if base <= 0.0 || chunks[doc_idx].role == ChunkRole::Heading {
            continue;
        }
        let h1_h6_credit = heading_boosts[doc_idx];
        let hp_credit = if config.enable_heading_path_context && heading_path_hits[doc_idx] > 0 {
            let hp_frac = (f64::from(heading_path_hits[doc_idx]) / q_len as f64).min(1.0);
            base * 0.14 * hp_frac
        } else {
            0.0
        };
        // Avoid double-counting the same parent heading when both D11 stack and heading_path match.
        raw_scores[doc_idx] = base + h1_h6_credit.max(hp_credit);
    }

    raw_scores
}

/// Returns only positive-scoring `(doc_idx, score)` pairs from sparse BM25F, sorted descending.
pub(crate) fn bm25f_sparse_positive(
    chunks: &[Chunk],
    query: &str,
    config: &Bm25fSparseConfig,
) -> Vec<(usize, f64)> {
    let raw = score_bm25f_sparse_raw(chunks, query, config);
    let mut positives: Vec<(usize, f64)> = raw
        .into_iter()
        .enumerate()
        .filter(|&(_, s)| s.is_finite() && s > 0.0)
        .collect();
    positives.sort_unstable_by(|(a, sa), (b, sb)| sb.total_cmp(sa).then_with(|| a.cmp(b)));
    positives
}

/// Hash-indexed sparse `O(N)` BM25F ranker (`SRC-RANK-001`, `D11`) with explicit config.
#[must_use]
pub fn bm25f_sparse_with_config(
    chunks: &[Chunk],
    query: &str,
    config: &Bm25fSparseConfig,
) -> Vec<(usize, f64)> {
    let raw = score_bm25f_sparse_raw(chunks, query, config);
    sort_scores_fast(&raw)
}

/// Hash-indexed sparse `O(N)` BM25F ranker fixing `SRC-RANK-001` (zero dense `n_chunks * q_len`
/// allocation, zero `O(Q^2)` dedup, `DEFAULT_MAX_QUERY_TERMS = 64`, `QueryFilter`, guarded
/// stemming & compound splitting, `O(W)` two-pointer MSLP, and `D11` `H1..H6` heading boosts).
#[must_use]
pub fn bm25f_sparse(
    chunks: &[Chunk],
    query: &str,
    k1: f64,
    b: f64,
    delta: f64,
) -> Vec<(usize, f64)> {
    let cfg = Bm25fSparseConfig {
        k1,
        b,
        delta,
        ..Bm25fSparseConfig::default()
    };
    bm25f_sparse_with_config(chunks, query, &cfg)
}

/// Core BM25F + `O(W)` two-pointer MSLP + `D11` `H1..H6` hierarchical heading boosts.
fn score_chunks_bm25f_with_delta(
    chunks: &[Chunk],
    query: &str,
    k1: f64,
    b: f64,
    delta: f64,
) -> Vec<f64> {
    let n_chunks = chunks.len();
    if n_chunks == 0 {
        return Vec::new();
    }

    let (qterms, qmap) = extract_query_terms(query, DEFAULT_MAX_QUERY_TERMS, false);
    if qterms.is_empty() {
        return vec![0.0; n_chunks];
    }

    let filter = QueryFilter::new(&qterms);
    let q_len = qterms.len();
    let mut postings = vec![Vec::<(u32, u32)>::new(); q_len];
    let mut counts = vec![0u32; q_len];
    let mut window_counts = vec![0u32; q_len];
    let mut touched = Vec::<u16>::with_capacity(q_len);
    let mut doc_matches = Vec::<(u32, u16)>::new();
    let mut lengths = Vec::<u32>::with_capacity(n_chunks);
    let mut min_span = vec![u32::MAX; n_chunks];
    let mut matched_distinct = vec![0u16; n_chunks];
    let mut scratch = String::with_capacity(64);

    for (doc_idx, chunk) in chunks.iter().enumerate() {
        let doc_id = u32::try_from(doc_idx).unwrap_or(u32::MAX);
        let mut length = 0u32;
        doc_matches.clear();
        for word in words(&chunk.text) {
            length = length.saturating_add(1);
            if let Some(term) = filter.match_term_hashed(word, &qmap, &mut scratch)
                && let Ok(term_u16) = u16::try_from(term)
            {
                if counts[term] == 0 {
                    touched.push(term_u16);
                }
                counts[term] = counts[term].saturating_add(1);
                doc_matches.push((length, term_u16));
            }
        }
        lengths.push(length);
        let distinct = touched.len();
        matched_distinct[doc_idx] = u16::try_from(distinct).unwrap_or(u16::MAX);
        if distinct >= 2
            && let Some(span) = mslp_min_window_span(&doc_matches, distinct, &mut window_counts)
        {
            min_span[doc_idx] = span;
        }
        for term_u16 in touched.drain(..) {
            let term = usize::from(term_u16);
            postings[term].push((doc_id, counts[term]));
            counts[term] = 0;
        }
    }

    let total_len: f64 = lengths.iter().map(|&l| f64::from(l)).sum();
    let avg_len = (total_len / n_chunks as f64).max(1.0);
    let n = n_chunks as f64;
    let mut raw_scores = vec![0.0f64; n_chunks];

    for matches in postings {
        if matches.is_empty() {
            continue;
        }
        let df = matches.len() as f64;
        let idf = (1.0 + (n - df + 0.5) / (df + 0.5)).ln();
        for (doc_id, frequency) in matches {
            let doc_idx = doc_id as usize;
            let weight = role_weight(chunks[doc_idx].role);
            let freq = f64::from(frequency) * weight;
            let norm = k1 * (1.0 - b + b * f64::from(lengths[doc_idx]) / avg_len);
            let tf_gain = freq * (k1 + 1.0) / (freq + norm);
            raw_scores[doc_idx] += idf
                * if delta > 0.0 {
                    tf_gain + delta
                } else {
                    tf_gain
                };
        }
    }

    for (doc_idx, score) in raw_scores.iter_mut().enumerate() {
        if *score <= 0.0 {
            continue;
        }
        let distinct = usize::from(matched_distinct[doc_idx]);
        if distinct >= 2 && min_span[doc_idx] < u32::MAX {
            let span = (min_span[doc_idx] as usize).max(distinct);
            let slack = (span - distinct) as f64;
            *score *= 1.0 + 0.20 / (1.0 + slack);
        }
        if chunks[doc_idx].role == ChunkRole::Heading {
            *score *= 1.35;
        } else if is_link_farm_chunk(&chunks[doc_idx], lengths[doc_idx] as usize) {
            *score *= 0.65;
        }
    }

    let heading_boosts = compute_hierarchical_heading_boosts(chunks, &raw_scores);
    for (score, boost) in raw_scores.iter_mut().zip(heading_boosts) {
        if *score > 0.0 {
            *score += boost;
        }
    }

    raw_scores
}

/// Structural BM25F with `O(W)` MSLP and `D11` `H1..H6` heading boosts.
#[must_use]
pub fn bm25f(chunks: &[Chunk], query: &str, k1: f64, b: f64) -> Vec<(usize, f64)> {
    let raw = score_chunks_bm25f_with_delta(chunks, query, k1, b, 0.0);
    sort_scores_fast(&raw)
}

/// Structural BM25F+ with `O(W)` MSLP, `delta` lower-bound floor, and `D11` `H1..H6` boosts.
#[must_use]
pub fn bm25f_plus_mslp(
    chunks: &[Chunk],
    query: &str,
    k1: f64,
    b: f64,
    delta: f64,
) -> Vec<(usize, f64)> {
    let raw = score_chunks_bm25f_with_delta(chunks, query, k1, b, delta);
    sort_scores_fast(&raw)
}

type SparsePostings = (Vec<Vec<(u32, u32)>>, Vec<usize>, Vec<u32>);

fn collect_term_postings(
    chunks: &[Chunk],
    query: &str,
    max_query_terms: usize,
) -> Option<SparsePostings> {
    let (qterms, qmap) = extract_query_terms(query, max_query_terms, false);
    if qterms.is_empty() {
        return None;
    }
    let filter = QueryFilter::new(&qterms);
    let q_len = qterms.len();
    let mut postings = vec![Vec::<(u32, u32)>::new(); q_len];
    let mut cf = vec![0usize; q_len];
    let mut counts = vec![0u32; q_len];
    let mut touched = Vec::<u16>::with_capacity(q_len);
    let mut doc_lengths = Vec::<u32>::with_capacity(chunks.len());
    let mut scratch = String::with_capacity(64);

    for (doc_idx, chunk) in chunks.iter().enumerate() {
        let doc_id = u32::try_from(doc_idx).unwrap_or(u32::MAX);
        let mut doc_len = 0u32;
        for word in words(&chunk.text) {
            doc_len = doc_len.saturating_add(1);
            if let Some(term) = filter.match_term_hashed(word, &qmap, &mut scratch)
                && let Ok(term_u16) = u16::try_from(term)
            {
                if counts[term] == 0 {
                    touched.push(term_u16);
                }
                counts[term] = counts[term].saturating_add(1);
            }
        }
        doc_lengths.push(doc_len);
        for term_u16 in touched.drain(..) {
            let term = usize::from(term_u16);
            let c = counts[term];
            postings[term].push((doc_id, c));
            cf[term] = cf[term].saturating_add(c as usize);
            counts[term] = 0;
        }
    }

    Some((postings, cf, doc_lengths))
}

/// Classic Okapi BM25 over `chunks`.
#[must_use]
pub fn bm25(chunks: &[Chunk], query: &str, k1: f64, b: f64) -> Vec<(usize, f64)> {
    let n_chunks = chunks.len();
    if n_chunks == 0 {
        return Vec::new();
    }
    let Some((postings, _cf, doc_lengths)) =
        collect_term_postings(chunks, query, DEFAULT_MAX_QUERY_TERMS)
    else {
        return (0..n_chunks).map(|i| (i, 0.0)).collect();
    };
    let total_len: f64 = doc_lengths.iter().map(|&l| f64::from(l)).sum();
    let avg_len = (total_len / n_chunks as f64).max(1.0);
    let n = n_chunks as f64;
    let mut scores = vec![0.0f64; n_chunks];

    for matches in postings {
        if matches.is_empty() {
            continue;
        }
        let df = matches.len() as f64;
        let idf = (1.0 + (n - df + 0.5) / (df + 0.5)).ln();
        for (doc_id, frequency) in matches {
            let i = doc_id as usize;
            let freq = f64::from(frequency);
            let norm = k1 * (1.0 - b + b * f64::from(doc_lengths[i]) / avg_len);
            scores[i] += idf * freq * (k1 + 1.0) / (freq + norm);
        }
    }

    sort_scores_fast(&scores)
}

/// BM25+ (Lv & Zhai): adds lower-bounding `delta` for every matched query term so long
/// relevant documents are never over-penalized relative to short partial matches.
#[must_use]
pub fn bm25_plus(chunks: &[Chunk], query: &str, k1: f64, b: f64, delta: f64) -> Vec<(usize, f64)> {
    let n_chunks = chunks.len();
    if n_chunks == 0 {
        return Vec::new();
    }
    let Some((postings, _cf, doc_lengths)) =
        collect_term_postings(chunks, query, DEFAULT_MAX_QUERY_TERMS)
    else {
        return (0..n_chunks).map(|i| (i, 0.0)).collect();
    };
    let total_len: f64 = doc_lengths.iter().map(|&l| f64::from(l)).sum();
    let avg_len = (total_len / n_chunks as f64).max(1.0);
    let n = n_chunks as f64;
    let mut scores = vec![0.0f64; n_chunks];

    for matches in postings {
        if matches.is_empty() {
            continue;
        }
        let df = matches.len() as f64;
        let idf = (1.0 + (n - df + 0.5) / (df + 0.5)).ln();
        for (doc_id, frequency) in matches {
            let i = doc_id as usize;
            let freq = f64::from(frequency);
            let norm = k1 * (1.0 - b + b * f64::from(doc_lengths[i]) / avg_len);
            scores[i] += idf * (freq * (k1 + 1.0) / (freq + norm) + delta);
        }
    }

    sort_scores_fast(&scores)
}

/// BM25L (Lv & Zhai): length-normalized TF shift `c' + delta` preventing over-penalization
/// of long passages.
#[must_use]
pub fn bm25l(chunks: &[Chunk], query: &str, k1: f64, b: f64, delta: f64) -> Vec<(usize, f64)> {
    let n_chunks = chunks.len();
    if n_chunks == 0 {
        return Vec::new();
    }
    let Some((postings, _cf, doc_lengths)) =
        collect_term_postings(chunks, query, DEFAULT_MAX_QUERY_TERMS)
    else {
        return (0..n_chunks).map(|i| (i, 0.0)).collect();
    };
    let total_len: f64 = doc_lengths.iter().map(|&l| f64::from(l)).sum();
    let avg_len = (total_len / n_chunks as f64).max(1.0);
    let n = n_chunks as f64;
    let mut scores = vec![0.0f64; n_chunks];

    for matches in postings {
        if matches.is_empty() {
            continue;
        }
        let df = matches.len() as f64;
        let idf = (1.0 + (n - df + 0.5) / (df + 0.5)).ln();
        for (doc_id, frequency) in matches {
            let i = doc_id as usize;
            let len_norm = (1.0 - b + b * f64::from(doc_lengths[i]) / avg_len).max(1e-9);
            let c_prime = f64::from(frequency) / len_norm;
            if c_prime > 0.0 {
                let shifted = c_prime + delta;
                scores[i] += idf * (k1 + 1.0) * shifted / (k1 + shifted);
            }
        }
    }

    sort_scores_fast(&scores)
}

pub(crate) fn score_ql_dirichlet_raw(
    chunks: &[Chunk],
    query: &str,
    mu: f64,
    max_query_terms: usize,
) -> Vec<f64> {
    let n_chunks = chunks.len();
    if n_chunks == 0 {
        return Vec::new();
    }
    let Some((postings, cf, doc_lengths)) = collect_term_postings(chunks, query, max_query_terms)
    else {
        return vec![0.0; n_chunks];
    };
    let total_tokens = doc_lengths
        .iter()
        .map(|&l| l as usize)
        .sum::<usize>()
        .max(1) as f64;
    let mu_prior = mu.max(1.0);
    let mut scores = vec![0.0f64; n_chunks];

    for (term_idx, matches) in postings.into_iter().enumerate() {
        if cf[term_idx] == 0 {
            continue;
        }
        let p_collection = (cf[term_idx] as f64 / total_tokens).max(1e-12);
        for (doc_id, frequency) in matches {
            let doc_idx = doc_id as usize;
            let weight = role_weight(chunks[doc_idx].role);
            let gain = (1.0 + (f64::from(frequency) * weight) / (mu_prior * p_collection)).ln();
            let len_penalty = 1.0 + (1.0 + f64::from(doc_lengths[doc_idx]) / mu_prior).ln();
            scores[doc_idx] += gain / len_penalty;
        }
    }

    for (doc_idx, score) in scores.iter_mut().enumerate() {
        if *score > 0.0 && chunks[doc_idx].role == ChunkRole::Heading {
            *score *= 1.35;
        }
    }

    scores
}

/// Returns only positive-scoring `(doc_idx, score)` pairs from QL-Dirichlet, sorted descending.
pub(crate) fn ql_dirichlet_positive(
    chunks: &[Chunk],
    query: &str,
    mu: f64,
    max_query_terms: usize,
) -> Vec<(usize, f64)> {
    let raw = score_ql_dirichlet_raw(chunks, query, mu, max_query_terms);
    let mut positives: Vec<(usize, f64)> = raw
        .into_iter()
        .enumerate()
        .filter(|&(_, s)| s.is_finite() && s > 0.0)
        .collect();
    positives.sort_unstable_by(|(a, sa), (b, sb)| sb.total_cmp(sa).then_with(|| a.cmp(b)));
    positives
}

/// Query-Likelihood Language Model with Dirichlet prior smoothing (`mu`).
#[must_use]
pub fn ql_dirichlet(chunks: &[Chunk], query: &str, mu: f64) -> Vec<(usize, f64)> {
    let raw = score_ql_dirichlet_raw(chunks, query, mu, DEFAULT_MAX_QUERY_TERMS);
    sort_scores_fast(&raw)
}

/// Reciprocal Rank Fusion (Cormack, Clarke, & Buttcher):
/// fuses multiple ordered `(doc_idx, score)` rankings scale-invariantly using
/// `sum_r weight_r / (k_rrf + rank_r(d))` over positive-scoring documents.
#[must_use]
pub fn reciprocal_rank_fusion(
    rankings: &[(&[(usize, f64)], f64)],
    doc_count: usize,
    k_rrf: f64,
) -> Vec<(usize, f64)> {
    if doc_count == 0 {
        return Vec::new();
    }
    let k = k_rrf.max(1.0);
    let mut scores = vec![0.0f64; doc_count];
    for &(ranking, weight) in rankings {
        if !weight.is_finite() || weight <= 0.0 {
            continue;
        }
        for (rank_zero_based, &(doc_idx, score)) in ranking.iter().enumerate() {
            if !score.is_finite() || score <= 0.0 || doc_idx >= doc_count {
                continue;
            }
            let r = (rank_zero_based + 1) as f64;
            scores[doc_idx] += weight / (k + r);
        }
    }
    sort_scores_fast(&scores)
}

/// Sparse RRF over only positive-scoring candidates (zero `O(doc_count)` allocation).
pub(crate) fn reciprocal_rank_fusion_sparse(
    rankings: &[(&[(usize, f64)], f64)],
    doc_count: usize,
    k_rrf: f64,
) -> Vec<(usize, f64)> {
    if doc_count == 0 {
        return Vec::new();
    }
    let k = k_rrf.max(1.0);
    let mut fused = AHashMap::<usize, f64>::new();
    for &(ranking, weight) in rankings {
        if !weight.is_finite() || weight <= 0.0 {
            continue;
        }
        for (rank_zero_based, &(doc_idx, score)) in ranking.iter().enumerate() {
            if !score.is_finite() || score <= 0.0 || doc_idx >= doc_count {
                continue;
            }
            let r = (rank_zero_based + 1) as f64;
            *fused.entry(doc_idx).or_insert(0.0) += weight / (k + r);
        }
    }
    let mut out: Vec<(usize, f64)> = fused.into_iter().collect();
    out.sort_unstable_by(|(a, sa), (b, sb)| sb.total_cmp(sa).then_with(|| a.cmp(b)));
    out
}

/// Overflow-safe exact-dedup top-K selector (`SRC-RANK-002`: `limit.saturating_mul(4)`).
fn select_exact_from_raw(chunks: &[Chunk], raw: Vec<f64>, limit: usize) -> Vec<usize> {
    if limit == 0 || chunks.is_empty() {
        return Vec::new();
    }
    let mut ranked: Vec<(usize, f64)> = raw
        .into_iter()
        .enumerate()
        .filter(|&(_, score)| score.is_finite() && score > 0.0)
        .collect();
    if ranked.is_empty() {
        return Vec::new();
    }
    let cmp =
        |(a, sa): &(usize, f64), (b, sb): &(usize, f64)| sb.total_cmp(sa).then_with(|| a.cmp(b));
    let cap = limit.saturating_mul(4).max(16).min(ranked.len());
    if ranked.len() > cap {
        ranked.select_nth_unstable_by(cap - 1, cmp);
    }
    ranked[..cap].sort_unstable_by(cmp);

    let effective_limit = limit.min(ranked.len());
    let mut selected = Vec::with_capacity(effective_limit);
    let mut seen = AHashSet::<String>::new();

    for &(index, _) in &ranked[..cap] {
        if selected.len() >= effective_limit {
            return selected;
        }
        let fingerprint = chunks[index].text.to_lowercase();
        if seen.insert(fingerprint) {
            selected.push(index);
        }
    }
    if ranked.len() > cap {
        ranked[cap..].sort_unstable_by(cmp);
        for &(index, _) in &ranked[cap..] {
            if selected.len() >= effective_limit {
                break;
            }
            let fingerprint = chunks[index].text.to_lowercase();
            if seen.insert(fingerprint) {
                selected.push(index);
            }
        }
    }
    selected
}

/// Overflow-safe SimHash-64 top-K selector (`SRC-RANK-002`: `limit.saturating_mul(8)`).
fn select_simhash_from_ranked(
    chunks: &[Chunk],
    mut ranked: Vec<(usize, f64)>,
    limit: usize,
    max_hamming: u32,
    use_idf_numeric_simhash: bool,
) -> Vec<usize> {
    if limit == 0 || chunks.is_empty() {
        return Vec::new();
    }
    ranked.retain(|(_, score)| score.is_finite() && *score > 0.0);
    if ranked.is_empty() {
        return Vec::new();
    }
    let cmp =
        |(a, sa): &(usize, f64), (b, sb): &(usize, f64)| sb.total_cmp(sa).then_with(|| a.cmp(b));
    let cap = limit.saturating_mul(8).max(32).min(ranked.len());
    if ranked.len() > cap {
        ranked.select_nth_unstable_by(cap - 1, cmp);
    }
    ranked[..cap].sort_unstable_by(cmp);

    let effective_limit = limit.min(ranked.len());
    let mut selected = Vec::with_capacity(effective_limit);
    let mut seen_exact = AHashSet::<String>::new();
    let mut seen_sketches = Vec::<u64>::new();

    let mut try_select = |index: usize, selected: &mut Vec<usize>| -> bool {
        let exact = chunks[index].text.to_lowercase();
        if !seen_exact.insert(exact) {
            return false;
        }
        let sketch = if use_idf_numeric_simhash {
            simhash_64_idf_numeric(&chunks[index].text)
        } else {
            simhash_64(&chunks[index].text)
        };
        if sketch != 0
            && seen_sketches
                .iter()
                .any(|&prev| hamming_distance_64(prev, sketch) <= max_hamming)
        {
            return false;
        }
        if sketch != 0 {
            seen_sketches.push(sketch);
        }
        selected.push(index);
        selected.len() >= effective_limit
    };

    for &(index, _) in &ranked[..cap] {
        if try_select(index, &mut selected) {
            return selected;
        }
    }
    if ranked.len() > cap {
        ranked[cap..].sort_unstable_by(cmp);
        for &(index, _) in &ranked[cap..] {
            if try_select(index, &mut selected) {
                break;
            }
        }
    }
    selected
}

/// Classic BM25 highlight selector with exact lowercase deduplication (overflow-safe `limit`).
#[must_use]
pub fn highlight_indices(chunks: &[Chunk], query: &str, limit: usize) -> Vec<usize> {
    if limit == 0 || chunks.is_empty() {
        return Vec::new();
    }
    let scores = bm25(chunks, query, 1.2, 0.75);
    let effective_limit = limit.min(scores.len());
    let mut selected = Vec::with_capacity(effective_limit);
    let mut seen = AHashSet::<String>::new();
    for (index, score) in scores {
        if selected.len() >= effective_limit || score <= 0.0 {
            break;
        }
        let fingerprint = chunks[index].text.to_lowercase();
        if seen.insert(fingerprint) {
            selected.push(index);
        }
    }
    selected
}

/// BM25F highlight selector with exact deduplication (`SRC-RANK-002`: `saturating_mul(4)`).
#[must_use]
pub fn bm25f_highlight_indices(chunks: &[Chunk], query: &str, limit: usize) -> Vec<usize> {
    if limit == 0 || chunks.is_empty() {
        return Vec::new();
    }
    let raw = score_chunks_bm25f_with_delta(chunks, query, 1.2, 0.75, 0.0);
    select_exact_from_raw(chunks, raw, limit)
}

/// BM25F highlight selector with 64-bit SimHash deduplication (`SRC-RANK-002`: `saturating_mul(8)`).
#[must_use]
pub fn bm25f_simhash_highlight_indices(
    chunks: &[Chunk],
    query: &str,
    limit: usize,
    max_hamming: u32,
) -> Vec<usize> {
    if limit == 0 || chunks.is_empty() {
        return Vec::new();
    }
    let ranked: Vec<(usize, f64)> = score_chunks_bm25f_with_delta(chunks, query, 1.2, 0.75, 0.0)
        .into_iter()
        .enumerate()
        .collect();
    select_simhash_from_ranked(chunks, ranked, limit, max_hamming, false)
}

/// BM25F+MSLP highlight selector with 64-bit SimHash deduplication (`SRC-RANK-002`).
#[must_use]
pub fn bm25f_plus_mslp_simhash_highlight_indices(
    chunks: &[Chunk],
    query: &str,
    limit: usize,
    delta: f64,
    max_hamming: u32,
) -> Vec<usize> {
    if limit == 0 || chunks.is_empty() {
        return Vec::new();
    }
    let ranked: Vec<(usize, f64)> = score_chunks_bm25f_with_delta(chunks, query, 1.2, 0.75, delta)
        .into_iter()
        .enumerate()
        .collect();
    select_simhash_from_ranked(chunks, ranked, limit, max_hamming, false)
}

/// Fuses `BM25F+MSLP+delta` (`2.5`), `BM25L` (`1.0`), and `QL-Dirichlet` (`1.0`) via RRF
/// (`k = 12.0`) with role priors and 64-bit SimHash deduplication.
#[must_use]
pub fn hybrid_rrf_simhash_highlight_indices(
    chunks: &[Chunk],
    query: &str,
    limit: usize,
    max_hamming: u32,
) -> Vec<usize> {
    if limit == 0 || chunks.is_empty() {
        return Vec::new();
    }
    let r_bm25f_plus = bm25f_plus_mslp(chunks, query, 1.2, 0.75, 1.0);
    let r_bm25l = bm25l(chunks, query, 1.2, 0.75, 0.5);
    let r_qld = ql_dirichlet(chunks, query, 1000.0);
    let mut fused = reciprocal_rank_fusion(
        &[(&r_bm25f_plus, 2.5), (&r_bm25l, 1.0), (&r_qld, 1.0)],
        chunks.len(),
        12.0,
    );
    for (doc_idx, score) in &mut fused {
        if *score > 0.0 {
            let ch = &chunks[*doc_idx];
            let rw = 1.0 + 0.35 * (role_weight(ch.role) - 1.0).max(0.0);
            let link_pen = if ch.links.len() >= 3 && ch.role == ChunkRole::Paragraph {
                0.65
            } else {
                1.0
            };
            *score *= rw * link_pen;
        }
    }
    fused.sort_unstable_by(|(a, sa), (b, sb)| sb.total_cmp(sa).then_with(|| a.cmp(b)));
    select_simhash_from_ranked(chunks, fused, limit, max_hamming, false)
}

/// Multi-query Reciprocal Rank Fusion over sub-queries using `BM25F+MSLP` + SimHash-64 dedup.
#[must_use]
pub fn multi_query_rrf_simhash_highlight_indices(
    chunks: &[Chunk],
    queries: &[&str],
    limit: usize,
    delta: f64,
    k_rrf: f64,
    max_hamming: u32,
) -> Vec<usize> {
    if limit == 0 || chunks.is_empty() || queries.is_empty() {
        return Vec::new();
    }
    let per_query: Vec<Vec<(usize, f64)>> = queries
        .iter()
        .map(|&q| bm25f_plus_mslp(chunks, q, 1.2, 0.75, delta))
        .collect();
    let refs: Vec<(&[(usize, f64)], f64)> = per_query.iter().map(|v| (v.as_slice(), 1.0)).collect();
    let mut fused = reciprocal_rank_fusion(&refs, chunks.len(), k_rrf);
    for (doc_idx, score) in &mut fused {
        if *score > 0.0 {
            let ch = &chunks[*doc_idx];
            let rw = 1.0 + 0.35 * (role_weight(ch.role) - 1.0).max(0.0);
            let link_pen = if ch.links.len() >= 3 && ch.role == ChunkRole::Paragraph {
                0.65
            } else {
                1.0
            };
            *score *= rw * link_pen;
        }
    }
    fused.sort_unstable_by(|(a, sa), (b, sb)| sb.total_cmp(sa).then_with(|| a.cmp(b)));
    select_simhash_from_ranked(chunks, fused, limit, max_hamming, false)
}

/// Sparse BM25F dual-channel (`exact_hash64` + IDF/numeric `simhash_64_idf_numeric`) top-K selector.
#[must_use]
pub fn bm25f_guarded_dual_channel_highlight_indices(
    chunks: &[Chunk],
    query: &str,
    limit: usize,
    delta: f64,
    max_hamming: u32,
) -> Vec<usize> {
    if limit == 0 || chunks.is_empty() {
        return Vec::new();
    }
    let cfg = Bm25fSparseConfig {
        delta,
        ..Bm25fSparseConfig::default()
    };
    let ranked = bm25f_sparse_positive(chunks, query, &cfg);
    let effective_limit = limit.min(ranked.len());
    let mut selected = Vec::with_capacity(effective_limit);
    let mut seen_exact = AHashSet::<u64>::with_capacity(effective_limit);
    let mut seen_simhashes = Vec::<u64>::with_capacity(effective_limit);

    for (index, score) in ranked {
        if score <= 0.0 {
            break;
        }
        let text = &chunks[index].text;
        let ex_h = fnv1a_64(text.as_bytes());
        if !seen_exact.insert(ex_h) {
            continue;
        }
        let sh = simhash_64_idf_numeric(text);
        if sh != 0
            && seen_simhashes
                .iter()
                .any(|&prev| hamming_distance_64(sh, prev) <= max_hamming)
        {
            continue;
        }
        if sh != 0 {
            seen_simhashes.push(sh);
        }
        selected.push(index);
        if selected.len() >= effective_limit {
            break;
        }
    }
    selected
}
