//! Stage-1 + Stage-2 `L05` Local Passage Reranker (`GAP-NQ-RERANK-ROUTING` fix) and
//! canonical `"\n\n"` Markdown passage formatter.

use crate::heading::infer_heading_level;
use crate::lexical::{
    Bm25fSparseConfig, bm25f_sparse_positive, ql_dirichlet_positive, reciprocal_rank_fusion_sparse,
};
use crate::sketch::{
    cosine_128, fnv1a_64, hamming_distance_64, hashed_trigram_vector_128, simhash_64_idf_numeric,
};
use crate::text::{
    DEFAULT_MAX_QUERY_TERMS, QueryFilter, blended_background_idf, extract_query_terms,
    has_ascii_digit, lowercase, words,
};
use ahash::AHashSet;
use athena_core::{Chunk, ChunkRole, CoreResult, QueryMode};
use serde::{Deserialize, Serialize};

/// Canonical Markdown block separator between reranked passages.
///
/// Explicitly fixes the single-newline `.join("\n")` bug in `rankers.rs:782` that collapsed
/// top-5 passages into a single 512-token block instead of unlocking the full 5-block
/// `1,024`-token span.
pub const PASSAGE_MARKDOWN_DELIMITER: &str = "\n\n";

/// Scored passage reference pointing into the input `Chunk` slice (compatible with AAE JSONL).
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct RankedPassage {
    pub chunk_index: usize,
    pub score: f64,
    pub lexical_score: Option<f64>,
    pub neural_score: Option<f64>,
}

/// Typed input to a [`PassageReranker`].
#[derive(Debug, Clone, Copy)]
pub struct RerankRequest<'a> {
    pub query: &'a str,
    pub chunks: &'a [Chunk],
    pub top_k: usize,
    pub mode: QueryMode,
}

/// Pluggable lexical or neural passage reranker (addresses `GAP-NQ-RERANK-ROUTING`).
pub trait PassageReranker: Send + Sync {
    fn name(&self) -> &'static str;

    fn rerank(&self, request: &RerankRequest<'_>) -> CoreResult<Vec<RankedPassage>>;
}

/// Dual-output bundle containing structured [`RankedPassage`] rows (for AAE JSONL) alongside
/// `"\n\n"`-delimited Markdown passages (for LLM / NQ consumption).
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct RerankOutcome {
    pub passages: Vec<RankedPassage>,
    pub markdown: String,
    pub backend: String,
    pub stage1_candidates: usize,
}

/// Formats up to `max_passages` reranked passages from `chunks` into Markdown blocks joined
/// strictly by [`PASSAGE_MARKDOWN_DELIMITER`] (`"\n\n"`).
///
/// Out-of-bounds indices and empty/whitespace-only passages are skipped cleanly without
/// emitting consecutive blank delimiters.
#[must_use]
pub fn format_reranked_passages_markdown(
    chunks: &[Chunk],
    passages: &[RankedPassage],
    max_passages: usize,
) -> String {
    if max_passages == 0 || passages.is_empty() || chunks.is_empty() {
        return String::new();
    }
    let cap = max_passages.min(passages.len());
    let mut blocks = Vec::<&str>::with_capacity(cap);
    for passage in passages {
        if blocks.len() >= cap {
            break;
        }
        if let Some(chunk) = chunks.get(passage.chunk_index) {
            let trimmed = chunk.text.trim();
            if !trimmed.is_empty() {
                blocks.push(trimmed);
            }
        }
    }
    blocks.join(PASSAGE_MARKDOWN_DELIMITER)
}

/// Formats up to `max_passages` reranked passages as `"\n\n"`-delimited Markdown, adding
/// ATX `#..#` prefixes to `ChunkRole::Heading` chunks that do not already carry one.
#[must_use]
pub fn format_reranked_passages_markdown_with_headings(
    chunks: &[Chunk],
    passages: &[RankedPassage],
    max_passages: usize,
) -> String {
    if max_passages == 0 || passages.is_empty() || chunks.is_empty() {
        return String::new();
    }
    let cap = max_passages.min(passages.len());
    let mut blocks = Vec::<String>::with_capacity(cap);
    for passage in passages {
        if blocks.len() >= cap {
            break;
        }
        if let Some(chunk) = chunks.get(passage.chunk_index) {
            let trimmed = chunk.text.trim();
            if trimmed.is_empty() {
                continue;
            }
            if chunk.role == ChunkRole::Heading && !trimmed.starts_with('#') {
                let lvl = usize::from(infer_heading_level(chunk).unwrap_or(1)).clamp(1, 6);
                let mut line = String::with_capacity(lvl + 1 + trimmed.len());
                for _ in 0..lvl {
                    line.push('#');
                }
                line.push(' ');
                line.push_str(trimmed);
                blocks.push(line);
            } else {
                blocks.push(trimmed.to_owned());
            }
        }
    }
    blocks.join(PASSAGE_MARKDOWN_DELIMITER)
}

/// Configuration for [`L05HybridReranker`] (Pure-Rust, `< 1 ms` CPU, `0` external weights).
#[derive(Debug, Clone, Copy, PartialEq)]
pub struct L05HybridConfig {
    /// Number of Stage-1 RRF candidates forwarded into Stage-2 reranking (default: `32`).
    pub stage1_top_n: usize,
    /// Maximum unique query terms retained in Stage-1 sparse rankers (default: `64`).
    pub max_query_terms: usize,
    /// BM25F `k1` term-frequency saturation parameter.
    pub bm25_k1: f64,
    /// BM25F `b` length normalization parameter.
    pub bm25_b: f64,
    /// BM25F+ `delta` lower-bound floor.
    pub bm25_delta: f64,
    /// QL-Dirichlet smoothing parameter `mu`.
    pub ql_mu: f64,
    /// RRF smoothing constant `k`.
    pub rrf_k: f64,
    /// Weight of sparse BM25F inside Stage-1 RRF.
    pub bm25f_rrf_weight: f64,
    /// Weight of QL-Dirichlet inside Stage-1 RRF.
    pub ql_rrf_weight: f64,
    /// SimHash-64 Hamming distance threshold for Stage-2 diversity deduplication.
    pub max_simhash_hamming: u32,
    /// Whether Stage-2 applies SimHash-64 diversity deduplication.
    pub enable_simhash_dedup: bool,
}

impl Default for L05HybridConfig {
    fn default() -> Self {
        Self {
            stage1_top_n: 32,
            max_query_terms: DEFAULT_MAX_QUERY_TERMS,
            bm25_k1: 1.2,
            bm25_b: 0.75,
            bm25_delta: 0.5,
            ql_mu: 500.0,
            rrf_k: 20.0,
            bm25f_rrf_weight: 1.6,
            ql_rrf_weight: 1.0,
            max_simhash_hamming: 3,
            enable_simhash_dedup: true,
        }
    }
}

/// Default Pure-Rust Stage-1 + Stage-2 `L05` local passage reranker (`< 1 ms` CPU, `0` weights).
///
/// - **Stage-1**: Sparse `O(N)` BM25F (with `D11` `H1..H6` heading boosts, `heading_path` context,
///   `O(W)` MSLP, and numeric salience) + Sparse QL-Dirichlet + RRF candidate generation
///   (`top_n = 32`).
/// - **Stage-2**: 128-D stack-allocated hashed char-trigram + word-token cosine similarity +
///   IDF-weighted query coverage + exact-phrase / ordered-bigram / heading / numeric anchor bonus +
///   IDF/numeric-protected SimHash-64 diversity deduplication.
#[derive(Debug, Clone, Default)]
pub struct L05HybridReranker {
    config: L05HybridConfig,
}

impl L05HybridReranker {
    /// Creates an [`L05HybridReranker`] with the provided configuration.
    #[must_use]
    pub const fn new(config: L05HybridConfig) -> Self {
        Self { config }
    }

    /// Returns the active reranker configuration.
    #[must_use]
    pub const fn config(&self) -> &L05HybridConfig {
        &self.config
    }

    /// Runs Stage-1 sparse BM25F + QL-Dirichlet + RRF candidate generation, returning up to
    /// `top_n` positive-scoring `(chunk_index, rrf_score)` candidates.
    #[must_use]
    pub fn stage1_candidates(
        &self,
        chunks: &[Chunk],
        query: &str,
        top_n: usize,
    ) -> Vec<(usize, f64)> {
        if chunks.is_empty() || top_n == 0 {
            return Vec::new();
        }
        let bm25_cfg = Bm25fSparseConfig {
            k1: self.config.bm25_k1,
            b: self.config.bm25_b,
            delta: self.config.bm25_delta,
            max_query_terms: self.config.max_query_terms,
            enable_h1_h6_boosts: true,
            enable_mslp: true,
            enable_heading_path_context: true,
        };
        let r_bm25f = bm25f_sparse_positive(chunks, query, &bm25_cfg);
        let r_ql = ql_dirichlet_positive(
            chunks,
            query,
            self.config.ql_mu,
            self.config.max_query_terms,
        );
        if r_bm25f.is_empty() && r_ql.is_empty() {
            return Vec::new();
        }
        let mut fused = reciprocal_rank_fusion_sparse(
            &[
                (&r_bm25f, self.config.bm25f_rrf_weight),
                (&r_ql, self.config.ql_rrf_weight),
            ],
            chunks.len(),
            self.config.rrf_k,
        );
        fused.truncate(top_n.min(chunks.len()));
        fused
    }

    /// Reranks passages and returns both structured [`RankedPassage`] records (for AAE JSONL)
    /// and `"\n\n"`-delimited Markdown passages (fixing `rankers.rs:782`).
    pub fn rerank_with_markdown(&self, request: &RerankRequest<'_>) -> CoreResult<RerankOutcome> {
        let pool_cap = self
            .config
            .stage1_top_n
            .max(request.top_k.min(256))
            .min(request.chunks.len());
        let candidates = self.stage1_candidates(request.chunks, request.query, pool_cap);
        let stage1_count = candidates.len();
        let passages = self.stage2_rerank(request, &candidates);
        let markdown = format_reranked_passages_markdown(request.chunks, &passages, request.top_k);
        Ok(RerankOutcome {
            passages,
            markdown,
            backend: self.name().to_owned(),
            stage1_candidates: stage1_count,
        })
    }

    /// Stage-2 pure-Rust semantic/lexical hybrid scoring and SimHash-64 diversity selection.
    fn stage2_rerank(
        &self,
        request: &RerankRequest<'_>,
        candidates: &[(usize, f64)],
    ) -> Vec<RankedPassage> {
        if request.chunks.is_empty() || request.top_k == 0 || candidates.is_empty() {
            return Vec::new();
        }

        let (q_terms, q_map) = extract_query_terms(
            request.query,
            self.config
                .max_query_terms
                .min(crate::text::MAX_QUERY_TERMS_HARD),
            false,
        );
        if q_terms.is_empty() {
            return Vec::new();
        }

        let q_filter = QueryFilter::new(&q_terms);
        let q_vec = hashed_trigram_vector_128(request.query, &[]);
        let q_phrase = normalize_whitespace_lower(request.query);
        let q_bigrams = build_ordered_bigrams(&q_terms);

        let n_f = request.chunks.len().max(1) as f64;
        let q_weights: Vec<f64> = q_terms
            .iter()
            .map(|t| blended_background_idf(n_f, 1.0, t).max(0.25))
            .collect();
        let total_q_weight: f64 = q_weights.iter().sum::<f64>().max(1e-6);

        let q_numeric_indices: Vec<usize> = q_terms
            .iter()
            .enumerate()
            .filter_map(|(idx, t)| has_ascii_digit(t).then_some(idx))
            .collect();

        let max_stage1 = candidates
            .iter()
            .map(|&(_, s)| s)
            .fold(0.0f64, f64::max)
            .max(1e-9);

        let mut word_buf = String::with_capacity(64);
        let mut hit_text = vec![false; q_terms.len()];
        let mut hit_heading = vec![false; q_terms.len()];
        let mut scored = Vec::<RankedPassage>::with_capacity(candidates.len());

        for &(chunk_idx, stage1_score) in candidates {
            let chunk = &request.chunks[chunk_idx];
            let d_vec = hashed_trigram_vector_128(&chunk.text, &chunk.heading_path);
            let cos = cosine_128(&q_vec, &d_vec).clamp(0.0, 1.0);

            hit_text.fill(false);
            hit_heading.fill(false);

            // Scan chunk text tokens for IDF-weighted coverage + ordered bigram matches.
            let mut prev_qi: Option<usize> = None;
            let mut matched_bigrams = 0usize;
            for w in words(&chunk.text) {
                if let Some(qi) = q_filter.match_term_hashed(w, &q_map, &mut word_buf) {
                    hit_text[qi] = true;
                    if let Some(prev) = prev_qi
                        && q_bigrams.contains(&(prev, qi))
                    {
                        matched_bigrams += 1;
                    }
                    prev_qi = Some(qi);
                } else {
                    prev_qi = None;
                }
            }

            // Scan chunk heading lineage for section-context coverage.
            for h in &chunk.heading_path {
                for hw in words(h) {
                    if let Some(qi) = q_filter.match_term_hashed(hw, &q_map, &mut word_buf) {
                        hit_heading[qi] = true;
                    }
                }
            }

            let mut cov_weight = 0.0f64;
            let mut heading_only_hits = 0usize;
            for qi in 0..q_terms.len() {
                if hit_text[qi] {
                    cov_weight += q_weights[qi];
                } else if hit_heading[qi] {
                    cov_weight += 0.45 * q_weights[qi];
                    heading_only_hits += 1;
                }
            }
            let coverage = (cov_weight / total_q_weight).clamp(0.0, 1.0);

            // Exact-phrase and ordered-bigram proximity bonus.
            let text_norm = normalize_whitespace_lower(&chunk.text);
            let phrase_bonus =
                if q_terms.len() >= 2 && !q_phrase.is_empty() && text_norm.contains(&q_phrase) {
                    0.30
                } else if !q_bigrams.is_empty() && matched_bigrams > 0 {
                    let frac = (matched_bigrams as f64 / q_bigrams.len() as f64).min(1.0);
                    0.15 * frac
                } else {
                    0.0
                };

            // Numeric salience bonus (important for factoid/financial/version QA).
            let numeric_bonus = if q_numeric_indices.is_empty() {
                0.0
            } else {
                let matched_num = q_numeric_indices
                    .iter()
                    .filter(|&&qi| hit_text[qi] || hit_heading[qi])
                    .count();
                0.14 * (matched_num as f64 / q_numeric_indices.len() as f64)
            };

            // Structural anchor & heading-context bonus.
            let anchor_bonus = match chunk.role {
                ChunkRole::Heading => 0.08,
                ChunkRole::TableHeader => 0.05,
                ChunkRole::Preformatted | ChunkRole::MathAnnotation => 0.03,
                _ => {
                    if heading_only_hits > 0 {
                        0.06 * (heading_only_hits as f64 / q_terms.len() as f64).min(1.0)
                    } else {
                        0.0
                    }
                }
            };

            let norm_stage1 = (stage1_score / max_stage1).clamp(0.0, 1.0);
            let fused = 0.42 * norm_stage1
                + 0.28 * cos
                + 0.22 * coverage
                + phrase_bonus
                + numeric_bonus
                + anchor_bonus;

            scored.push(RankedPassage {
                chunk_index: chunk_idx,
                score: fused,
                lexical_score: Some(stage1_score),
                neural_score: None,
            });
        }

        scored.sort_unstable_by(|a, b| {
            b.score
                .total_cmp(&a.score)
                .then_with(|| a.chunk_index.cmp(&b.chunk_index))
        });

        let effective_top_k = request.top_k.min(scored.len());
        if !self.config.enable_simhash_dedup {
            scored.truncate(effective_top_k);
            return scored;
        }

        let mut selected = Vec::<RankedPassage>::with_capacity(effective_top_k);
        let mut seen_exact = AHashSet::<u64>::with_capacity(effective_top_k);
        let mut seen_sketches = Vec::<u64>::with_capacity(effective_top_k);

        for passage in scored {
            if selected.len() >= effective_top_k {
                break;
            }
            let text = &request.chunks[passage.chunk_index].text;
            crate::text::lowercase_into(text.trim(), &mut word_buf);
            let exact_hash = fnv1a_64(word_buf.as_bytes());
            if !seen_exact.insert(exact_hash) {
                continue;
            }
            let sketch = simhash_64_idf_numeric(text);
            if sketch != 0
                && seen_sketches.iter().any(|&prev| {
                    hamming_distance_64(prev, sketch) <= self.config.max_simhash_hamming
                })
            {
                continue;
            }
            if sketch != 0 {
                seen_sketches.push(sketch);
            }
            selected.push(passage);
        }

        selected
    }
}

impl PassageReranker for L05HybridReranker {
    fn name(&self) -> &'static str {
        "l05-hybrid-reranker"
    }

    fn rerank(&self, request: &RerankRequest<'_>) -> CoreResult<Vec<RankedPassage>> {
        if request.chunks.is_empty() || request.top_k == 0 {
            return Ok(Vec::new());
        }
        let pool_cap = self
            .config
            .stage1_top_n
            .max(request.top_k.min(256))
            .min(request.chunks.len());
        let candidates = self.stage1_candidates(request.chunks, request.query, pool_cap);
        Ok(self.stage2_rerank(request, &candidates))
    }
}

fn normalize_whitespace_lower(text: &str) -> String {
    let mut out = String::with_capacity(text.len().min(256));
    let mut first = true;
    for w in words(text) {
        if !first {
            out.push(' ');
        }
        first = false;
        out.push_str(lowercase(w).as_ref());
    }
    out
}

fn build_ordered_bigrams(q_terms: &[String]) -> Vec<(usize, usize)> {
    if q_terms.len() < 2 {
        return Vec::new();
    }
    let mut bigrams = Vec::with_capacity(q_terms.len() - 1);
    for i in 0..(q_terms.len() - 1) {
        bigrams.push((i, i + 1));
    }
    bigrams
}
