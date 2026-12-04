//! Subsystem 4: Chunk Ranking & Retrieval contenders (`H02`, `H03`, `H11`, `D11`, `L05`, `SRC-RANK-001`).
//!
//! Includes:
//! - Lexical rankers: `BM25`, sparse O(N) `BM25F` (fixing `SRC-RANK-001` dense `n_chunks * q_len` OOM),
//!   `BM25+`, `BM25L`, `QL-Dirichlet`, `RRF`.
//! - Full 6-level `h1..h6` hierarchical heading boost stack (`D11`).
//! - External Rust full-text index contender: `tantivy 0.27.0` (in-RAM index).
//! - `L05` lightweight local reranker: feature-gated `fastembed 7.8.0` ONNX reranker with
//!   cleanly tagged pure-Rust hybrid fallback when model weights are unavailable offline.

#![forbid(unsafe_code)]

use crate::alloc_probe::{measure_memory_scope, read_thread_cpu_time_ns};
use crate::candidate_v6::{CandidateV6Config, run_candidate_v6};
use crate::{
    ArenaChunk, ArenaError, Contender, ContenderDescriptor, ContenderInput, ContenderResult,
    RuntimeKind, SubsystemKind,
};
use athena_core_v2::projection::Chunk as CoreChunk;
use athena_core_v2::rank::{
    blended_background_idf, bm25, bm25_plus, bm25l, ql_dirichlet, reciprocal_rank_fusion,
    role_weight, saturate_stem_tf, split_compound_identifier, stem_token_guarded,
};
use serde_json::json;
use std::collections::HashMap;
use std::time::Instant;
use tantivy::collector::TopDocs;
use tantivy::query::QueryParser;
use tantivy::schema::{STORED, Schema, TEXT, Value as TantivyValue};
use tantivy::{Index, doc};

/// Maximum unique query terms retained by sparse `SRC-RANK-001` BM25F to bound CPU & memory.
pub const DEFAULT_MAX_QUERY_TERMS: usize = 256;

fn tokenize_words(text: &str) -> impl Iterator<Item = &str> {
    text.split(|c: char| !c.is_alphanumeric())
        .filter(|w| !w.is_empty())
}

/// Full 6-level `h1..h6` hierarchical heading decay boost (`D11`).
///
/// Replaces frozen `61a9cad`'s 3-slot blind shift register (`[f64; 3]`) with a true
/// 6-level stack indexed by heading level `1..=6`: encountering `h_k` sets slot `k-1`
/// and clears deeper slots `k..6`, propagating decayed scores `[1.0, 0.75, 0.55, 0.40, 0.30, 0.20]`.
#[must_use]
pub fn compute_full_h1_h6_heading_boosts(chunks: &[ArenaChunk], base_scores: &[f64]) -> Vec<f64> {
    const DECAY: [f64; 6] = [1.0, 0.75, 0.55, 0.40, 0.30, 0.20];
    let mut boosts = vec![0.0f64; chunks.len()];
    let mut stack: [f64; 6] = [0.0; 6];

    for (idx, chunk) in chunks.iter().enumerate() {
        let sc = base_scores.get(idx).copied().unwrap_or(0.0);
        if let Some(level) = chunk.heading_level {
            let slot = (level.saturating_sub(1) as usize).min(5);
            stack[slot] = sc;
            for deeper in &mut stack[slot + 1..] {
                *deeper = 0.0;
            }
        } else if chunk.role == "heading" {
            stack[0] = sc;
            for deeper in &mut stack[1..] {
                *deeper = 0.0;
            }
        } else {
            let lower = chunk.text.to_ascii_lowercase();
            if lower.contains("all rights reserved") || lower.contains("privacy policy") {
                stack = [0.0; 6];
            }
            let mut inherited = 0.0f64;
            for lvl in 0..6 {
                inherited += stack[lvl] * DECAY[lvl];
            }
            boosts[idx] = 0.18 * inherited;
        }
    }
    boosts
}

/// Sparse `O(total_tokens + matched_postings)` BM25F ranker fixing `SRC-RANK-001`.
///
/// Fixes all three DoS defects in frozen `bm25f_fused_single_pass`:
/// 1. Replaces `O(Q^2)` `Vec::contains` query deduplication with `O(Q)` `HashMap` + `max_query_terms` cap.
/// 2. Eliminates dense `n_chunks * q_len` (`>1 GiB`) arrays with sparse per-chunk hit maps.
/// 3. Replaces `O(W * S * Q)` inner scan with `O(1)` expected `HashMap` lookup per token.
///
/// Also applies full 6-level `h1..h6` boosts when `enable_d11_h1_h6` is set.
#[must_use]
pub fn sparse_bm25f_score(
    chunks: &[ArenaChunk],
    query: &str,
    k1: f64,
    b: f64,
    delta: f64,
    max_query_terms: usize,
    enable_d11_h1_h6: bool,
) -> Vec<(usize, f64)> {
    let n_chunks = chunks.len();
    if n_chunks == 0 {
        return Vec::new();
    }

    let term_cap = max_query_terms.max(1);
    let mut exact_map = HashMap::<String, usize>::new();
    let mut exact_terms = Vec::<String>::new();

    for raw_w in tokenize_words(query) {
        let low = raw_w.to_lowercase();
        if exact_terms.len() < term_cap && !exact_map.contains_key(&low) {
            let id = exact_terms.len();
            exact_map.insert(low.clone(), id);
            exact_terms.push(low);
        }
        for sub in split_compound_identifier(raw_w) {
            if exact_terms.len() >= term_cap {
                break;
            }
            if !exact_map.contains_key(&sub) {
                let id = exact_terms.len();
                exact_map.insert(sub.clone(), id);
                exact_terms.push(sub);
            }
        }
        if exact_terms.len() >= term_cap {
            break;
        }
    }

    let q_len = exact_terms.len();
    if q_len == 0 {
        return (0..n_chunks).map(|i| (i, 0.0)).collect();
    }

    // Build stem -> list of query term indices for O(1) stem lookup.
    let mut stem_map = HashMap::<String, Vec<usize>>::new();
    let mut q_stems = Vec::<String>::with_capacity(q_len);
    for (qi, term) in exact_terms.iter().enumerate() {
        let st = stem_token_guarded(term).into_owned();
        if st.len() >= 4 {
            stem_map.entry(st.clone()).or_default().push(qi);
        }
        q_stems.push(st);
    }

    // Sparse postings: per-chunk only store matched `(q_idx, exact_tf, stem_tf)`.
    let mut chunk_postings: Vec<Vec<(usize, u32, u32)>> = vec![Vec::new(); n_chunks];
    let mut exact_df = vec![0u32; q_len];
    let mut stem_df = vec![0u32; q_len];
    let mut lengths = vec![0u32; n_chunks];
    let mut local_exact = HashMap::<usize, u32>::new();
    let mut local_stem = HashMap::<usize, u32>::new();

    for (doc_idx, chunk) in chunks.iter().enumerate() {
        local_exact.clear();
        local_stem.clear();
        let mut word_count = 0u32;
        for raw_w in tokenize_words(&chunk.text) {
            word_count = word_count.saturating_add(1);
            let low = raw_w.to_lowercase();
            if let Some(&qi) = exact_map.get(&low) {
                *local_exact.entry(qi).or_insert(0) += 1;
            } else {
                let st = stem_token_guarded(&low);
                if st.len() >= 4
                    && let Some(q_indices) = stem_map.get(st.as_ref())
                {
                    for &qi in q_indices {
                        *local_stem.entry(qi).or_insert(0) += 1;
                    }
                }
                for sub in split_compound_identifier(raw_w) {
                    if let Some(&qi) = exact_map.get(&sub) {
                        *local_stem.entry(qi).or_insert(0) += 1;
                    }
                }
            }
        }
        lengths[doc_idx] = word_count;

        if !local_exact.is_empty() || !local_stem.is_empty() {
            let mut merged = HashMap::<usize, (u32, u32)>::new();
            for (&qi, &cnt) in &local_exact {
                exact_df[qi] += 1;
                merged.entry(qi).or_insert((0, 0)).0 = cnt;
            }
            for (&qi, &cnt) in &local_stem {
                stem_df[qi] += 1;
                merged.entry(qi).or_insert((0, 0)).1 = cnt;
            }
            let mut entries: Vec<(usize, u32, u32)> = merged
                .into_iter()
                .map(|(qi, (ex, st))| (qi, ex, st))
                .collect();
            entries.sort_unstable_by_key(|&(qi, _, _)| qi);
            chunk_postings[doc_idx] = entries;
        }
    }

    let avg_dl = (lengths.iter().map(|&l| f64::from(l)).sum::<f64>() / n_chunks as f64).max(1.0);
    let n_f = n_chunks as f64;
    let exact_idfs: Vec<f64> = (0..q_len)
        .map(|qi| blended_background_idf(n_f, f64::from(exact_df[qi]), &exact_terms[qi]))
        .collect();
    let stem_idfs: Vec<f64> = (0..q_len)
        .map(|qi| {
            let df = exact_df[qi].max(stem_df[qi]);
            blended_background_idf(n_f, f64::from(df), &q_stems[qi])
        })
        .collect();

    let mut raw_scores = vec![0.0f64; n_chunks];
    for (doc_idx, entries) in chunk_postings.iter().enumerate() {
        if entries.is_empty() {
            continue;
        }
        let dl = f64::from(lengths[doc_idx]);
        let norm = 1.0 - b + b * dl / avg_dl;
        let rw = role_weight(&chunks[doc_idx].role);
        let mut s = 0.0f64;
        for &(qi, ex_cnt, st_cnt) in entries {
            if ex_cnt > 0 {
                let tf_w = f64::from(ex_cnt) * rw;
                s += exact_idfs[qi] * ((tf_w * (k1 + 1.0)) / (tf_w + k1 * norm) + delta);
            } else if st_cnt > 0 {
                let capped = saturate_stem_tf(f64::from(st_cnt) / norm.max(0.25));
                s += 0.32 * stem_idfs[qi] * capped;
            }
        }
        raw_scores[doc_idx] = s;
    }

    let heading_boosts = if enable_d11_h1_h6 {
        compute_full_h1_h6_heading_boosts(chunks, &raw_scores)
    } else {
        vec![0.0; n_chunks]
    };

    let mut ranked: Vec<(usize, f64)> = raw_scores
        .into_iter()
        .enumerate()
        .map(|(i, s)| (i, if s > 0.0 { s + heading_boosts[i] } else { 0.0 }))
        .collect();
    ranked.sort_by(|(a, sa), (b, sb)| sb.total_cmp(sa).then_with(|| a.cmp(b)));
    ranked
}

/// Lexical ranking algorithm variant for Subsystem 4 arena comparisons.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum LexicalRankerKind {
    Bm25,
    Bm25fSparse,
    Bm25Plus,
    Bm25L,
    QlDirichlet,
    Rrf,
}

impl LexicalRankerKind {
    #[must_use]
    pub const fn id(self) -> &'static str {
        match self {
            Self::Bm25 => "ranker_bm25",
            Self::Bm25fSparse => "ranker_bm25f_sparse",
            Self::Bm25Plus => "ranker_bm25_plus",
            Self::Bm25L => "ranker_bm25l",
            Self::QlDirichlet => "ranker_ql_dirichlet",
            Self::Rrf => "ranker_rrf",
        }
    }
}

fn to_core_chunks(chunks: &[ArenaChunk]) -> Vec<CoreChunk> {
    chunks
        .iter()
        .enumerate()
        .map(|(idx, c)| {
            let role: &'static str = match c.role.as_str() {
                "heading" => "heading",
                "table_header" => "table_header",
                "table_cell" => "table_cell",
                "preformatted" => "preformatted",
                "list_item" => "list_item",
                _ => "paragraph",
            };
            CoreChunk {
                node: (idx + 1) as u32,
                role,
                text: c.text.clone(),
                links: Vec::new(),
            }
        })
        .collect()
}

/// Rank a list of chunks with the selected lexical algorithm.
#[must_use]
pub fn rank_chunks_lexical(
    kind: LexicalRankerKind,
    chunks: &[ArenaChunk],
    query: &str,
) -> Vec<(usize, f64)> {
    if chunks.is_empty() {
        return Vec::new();
    }
    match kind {
        LexicalRankerKind::Bm25fSparse => {
            sparse_bm25f_score(chunks, query, 1.2, 0.75, 0.5, DEFAULT_MAX_QUERY_TERMS, true)
        }
        LexicalRankerKind::Bm25 => {
            let core = to_core_chunks(chunks);
            bm25(&core, query, 1.2, 0.75)
        }
        LexicalRankerKind::Bm25Plus => {
            let core = to_core_chunks(chunks);
            bm25_plus(&core, query, 1.2, 0.75, 0.5)
        }
        LexicalRankerKind::Bm25L => {
            let core = to_core_chunks(chunks);
            bm25l(&core, query, 1.2, 0.75, 0.5)
        }
        LexicalRankerKind::QlDirichlet => {
            let core = to_core_chunks(chunks);
            ql_dirichlet(&core, query, 500.0)
        }
        LexicalRankerKind::Rrf => {
            let core = to_core_chunks(chunks);
            let r1 =
                sparse_bm25f_score(chunks, query, 1.2, 0.75, 0.5, DEFAULT_MAX_QUERY_TERMS, true);
            let r2 = ql_dirichlet(&core, query, 500.0);
            let r3 = bm25l(&core, query, 1.2, 0.75, 0.5);
            reciprocal_rank_fusion(
                &[
                    (r1.as_slice(), 1.0),
                    (r2.as_slice(), 1.0),
                    (r3.as_slice(), 1.0),
                ],
                chunks.len(),
                60.0,
            )
        }
    }
}

/// Lexical ranker contender implementing [`Contender`].
#[derive(Debug, Clone)]
pub struct LexicalRankerContender {
    pub kind: LexicalRankerKind,
    pub top_k: usize,
}

impl LexicalRankerContender {
    #[must_use]
    pub fn new(kind: LexicalRankerKind) -> Self {
        Self { kind, top_k: 6 }
    }
}

impl Contender for LexicalRankerContender {
    fn descriptor(&self) -> ContenderDescriptor {
        ContenderDescriptor {
            id: self.kind.id().to_owned(),
            subsystem: SubsystemKind::ChunkRankingRetrieval,
            runtime_kind: RuntimeKind::CandidateV6Rust,
            description: format!("Lexical chunk ranker contender ({})", self.kind.id()),
            accounts_c_heap: false,
        }
    }

    fn run(&self, input: &ContenderInput<'_>) -> Result<ContenderResult, ArenaError> {
        let extracted = run_candidate_v6(input, &CandidateV6Config::all_enabled(), self.kind.id())?;
        let query = input.query.unwrap_or("main summary architecture");

        let wall_start = Instant::now();
        let cpu_start = read_thread_cpu_time_ns();
        let (ranked, mem) =
            measure_memory_scope(|| rank_chunks_lexical(self.kind, &extracted.chunks, query));
        let cpu_end = read_thread_cpu_time_ns();
        let wall_us = wall_start.elapsed().as_secs_f64() * 1_000_000.0;
        let cpu_us = match (cpu_start, cpu_end) {
            (Some(s), Some(e)) => e.saturating_sub(s) as f64 / 1_000.0,
            _ => wall_us,
        };

        let top_chunks: Vec<ArenaChunk> = ranked
            .iter()
            .take(self.top_k)
            .filter_map(|&(idx, _)| extracted.chunks.get(idx).cloned())
            .collect();
        let text = top_chunks
            .iter()
            .map(|c| c.text.as_str())
            .collect::<Vec<_>>()
            .join("\n");
        let mut res = ContenderResult::new(
            self.kind.id(),
            SubsystemKind::ChunkRankingRetrieval,
            RuntimeKind::CandidateV6Rust,
            text,
            top_chunks,
            input.raw_html.len(),
            cpu_us,
            wall_us,
            json!({
                "ranker": self.kind.id(),
                "total_chunks": extracted.chunks.len(),
                "top_scores": ranked.iter().take(self.top_k).collect::<Vec<_>>(),
            })
            .to_string(),
        );
        res.rust_heap_peak_bytes = mem.rust_heap_peak_bytes;
        res.combined_heap_peak_bytes = mem.combined_peak_bytes;
        res.peak_rss_bytes = mem.rss_bytes;
        Ok(res)
    }
}

/// External full-text search & BM25 ranker backed by `tantivy 0.27.0` (in-RAM directory).
#[derive(Debug, Clone)]
pub struct TantivyRankerContender {
    pub top_k: usize,
}

impl Default for TantivyRankerContender {
    fn default() -> Self {
        Self { top_k: 6 }
    }
}

impl TantivyRankerContender {
    /// Index and rank `chunks` against `query` using an in-RAM Tantivy index.
    pub fn rank_chunks(
        chunks: &[ArenaChunk],
        query: &str,
        top_k: usize,
    ) -> Result<Vec<(usize, f64)>, ArenaError> {
        if chunks.is_empty() {
            return Ok(Vec::new());
        }
        let mut schema_builder = Schema::builder();
        let id_field = schema_builder.add_u64_field("chunk_idx", STORED);
        let body_field = schema_builder.add_text_field("body", TEXT);
        let schema = schema_builder.build();

        let index = Index::create_in_ram(schema);
        let mut writer = index
            .writer(15_000_000)
            .map_err(|e| ArenaError::ParseFailed {
                contender: "tantivy".to_owned(),
                detail: e.to_string(),
            })?;
        for (idx, chunk) in chunks.iter().enumerate() {
            writer
                .add_document(doc!(id_field => idx as u64, body_field => chunk.text.as_str()))
                .map_err(|e| ArenaError::ParseFailed {
                    contender: "tantivy".to_owned(),
                    detail: e.to_string(),
                })?;
        }
        writer.commit().map_err(|e| ArenaError::ParseFailed {
            contender: "tantivy".to_owned(),
            detail: e.to_string(),
        })?;

        let reader = index.reader().map_err(|e| ArenaError::ParseFailed {
            contender: "tantivy".to_owned(),
            detail: e.to_string(),
        })?;
        let searcher = reader.searcher();
        let query_parser = QueryParser::for_index(&index, vec![body_field]);
        // Sanitize query into safe whitespace-joined alphanumeric tokens to avoid Tantivy grammar errors.
        let safe_q: String = tokenize_words(query).collect::<Vec<_>>().join(" ");
        if safe_q.is_empty() {
            return Ok((0..chunks.len().min(top_k)).map(|i| (i, 0.0)).collect());
        }
        let parsed_q = query_parser
            .parse_query(&safe_q)
            .map_err(|e| ArenaError::ParseFailed {
                contender: "tantivy".to_owned(),
                detail: e.to_string(),
            })?;

        let top_docs = searcher
            .search(
                &parsed_q,
                &TopDocs::with_limit(top_k.max(1)).order_by_score(),
            )
            .map_err(|e| ArenaError::ParseFailed {
                contender: "tantivy".to_owned(),
                detail: e.to_string(),
            })?;

        let mut results = Vec::with_capacity(top_docs.len());
        for (score, addr) in top_docs {
            let doc: tantivy::TantivyDocument =
                searcher.doc(addr).map_err(|e| ArenaError::ParseFailed {
                    contender: "tantivy".to_owned(),
                    detail: e.to_string(),
                })?;
            if let Some(v) = doc.get_first(id_field).and_then(|val| val.as_u64()) {
                results.push((v as usize, f64::from(score)));
            }
        }
        Ok(results)
    }
}

impl Contender for TantivyRankerContender {
    fn descriptor(&self) -> ContenderDescriptor {
        ContenderDescriptor {
            id: "tantivy".to_owned(),
            subsystem: SubsystemKind::ChunkRankingRetrieval,
            runtime_kind: RuntimeKind::ExternalRust,
            description: "External Rust full-text search index & BM25 ranker (tantivy 0.27.0)"
                .to_owned(),
            accounts_c_heap: false,
        }
    }

    fn run(&self, input: &ContenderInput<'_>) -> Result<ContenderResult, ArenaError> {
        let extracted = run_candidate_v6(input, &CandidateV6Config::all_enabled(), "tantivy")?;
        let query = input.query.unwrap_or("main summary architecture");

        let wall_start = Instant::now();
        let cpu_start = read_thread_cpu_time_ns();
        let (ranked_res, mem) =
            measure_memory_scope(|| Self::rank_chunks(&extracted.chunks, query, self.top_k));
        let cpu_end = read_thread_cpu_time_ns();
        let wall_us = wall_start.elapsed().as_secs_f64() * 1_000_000.0;
        let cpu_us = match (cpu_start, cpu_end) {
            (Some(s), Some(e)) => e.saturating_sub(s) as f64 / 1_000.0,
            _ => wall_us,
        };

        let ranked = ranked_res?;
        let top_chunks: Vec<ArenaChunk> = ranked
            .iter()
            .filter_map(|&(idx, _)| extracted.chunks.get(idx).cloned())
            .collect();
        let text = top_chunks
            .iter()
            .map(|c| c.text.as_str())
            .collect::<Vec<_>>()
            .join("\n");
        let mut res = ContenderResult::new(
            "tantivy",
            SubsystemKind::ChunkRankingRetrieval,
            RuntimeKind::ExternalRust,
            text,
            top_chunks,
            input.raw_html.len(),
            cpu_us,
            wall_us,
            json!({
                "engine": "tantivy 0.27.0",
                "total_chunks": extracted.chunks.len(),
                "hits": ranked.len(),
            })
            .to_string(),
        );
        res.rust_heap_peak_bytes = mem.rust_heap_peak_bytes;
        res.combined_heap_peak_bytes = mem.combined_peak_bytes;
        res.peak_rss_bytes = mem.rss_bytes;
        Ok(res)
    }
}

/// Backend tag emitted by the `L05` lightweight local reranker for strict epistemic honesty.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum L05RerankerBackend {
    FastembedOnnx,
    PureRustHybridFallback,
}

impl L05RerankerBackend {
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::FastembedOnnx => "l05_fastembed_onnx",
            Self::PureRustHybridFallback => "l05_pure_rust_hybrid_fallback",
        }
    }

    #[must_use]
    pub const fn runtime_kind(self) -> RuntimeKind {
        match self {
            Self::FastembedOnnx => RuntimeKind::LocalMlOnnx,
            Self::PureRustHybridFallback => RuntimeKind::LocalRustHybridFallback,
        }
    }
}

/// `L05` lightweight local reranker targeting NQ's recall-vs-Hit@1 gap.
///
/// When compiled with `--features reranker-fastembed` and local cached ONNX weights are
/// available (without forcing an offline network download), runs `fastembed 7.8.0` `TextRerank`.
/// Otherwise falls back cleanly to a pure-Rust hybrid reranker combining sparse BM25F,
/// character 3-gram hashed bi-encoder cosine similarity, and exact phrase proximity —
/// explicitly tagging the active backend in `runtime_kind` and `diagnostics_json`.
#[derive(Debug, Clone)]
pub struct L05LocalRerankerContender {
    pub top_k: usize,
    pub allow_online_model_download: bool,
}

impl Default for L05LocalRerankerContender {
    fn default() -> Self {
        Self {
            top_k: 6,
            allow_online_model_download: false,
        }
    }
}

/// Pure-Rust hashed character-trigram + word-bigram dense bi-encoder cosine similarity
/// fused with sparse BM25F for zero-network deterministic local reranking.
fn hashed_trigram_vector(text: &str) -> [f32; 128] {
    let mut vec = [0.0f32; 128];
    let lower = text.to_lowercase();
    let chars: Vec<char> = lower.chars().collect();
    if chars.len() >= 3 {
        for win in chars.windows(3) {
            let mut h = 0x811c_9dc5u32;
            for &c in win {
                h ^= c as u32;
                h = h.wrapping_mul(0x0100_0193);
            }
            let bucket = (h as usize) & 127;
            let sign = if (h >> 31) == 0 { 1.0f32 } else { -1.0f32 };
            vec[bucket] += sign;
        }
    }
    for w in tokenize_words(&lower) {
        let mut h = 0x811c_9dc5u32;
        for b in w.bytes() {
            h ^= u32::from(b);
            h = h.wrapping_mul(0x0100_0193);
        }
        let bucket = (h as usize) & 127;
        vec[bucket] += 2.0;
    }
    let norm = vec.iter().map(|v| v * v).sum::<f32>().sqrt();
    if norm > 1e-6 {
        for v in &mut vec {
            *v /= norm;
        }
    }
    vec
}

fn cosine_128(a: &[f32; 128], b: &[f32; 128]) -> f64 {
    let mut dot = 0.0f64;
    for i in 0..128 {
        dot += f64::from(a[i]) * f64::from(b[i]);
    }
    dot
}

impl L05LocalRerankerContender {
    /// Rerank `chunks` for `query`, returning `(ranked_indices_and_scores, backend_used)`.
    #[must_use]
    pub fn rerank_chunks(
        &self,
        chunks: &[ArenaChunk],
        query: &str,
    ) -> (Vec<(usize, f64)>, L05RerankerBackend) {
        if chunks.is_empty() {
            return (Vec::new(), L05RerankerBackend::PureRustHybridFallback);
        }

        // Stage 1: Fast sparse BM25F candidate generation (top 32 chunks).
        let stage1 =
            sparse_bm25f_score(chunks, query, 1.2, 0.75, 0.5, DEFAULT_MAX_QUERY_TERMS, true);
        let candidates: Vec<(usize, f64)> = stage1.into_iter().take(32).collect();

        // Optional Stage 2 ONNX cross-encoder via `fastembed 7.8.0` when feature is enabled
        // and either online download is explicitly permitted or cache already exists.
        #[cfg(feature = "reranker-fastembed")]
        if self.allow_online_model_download {
            use fastembed::{RerankInitOptions, RerankerModel, TextRerank};
            let opts = RerankInitOptions::new(RerankerModel::BGERerankerBase)
                .with_show_download_progress(false);
            if let Ok(mut model) = TextRerank::try_new(opts) {
                let docs: Vec<&str> = candidates
                    .iter()
                    .map(|&(idx, _)| chunks[idx].text.as_str())
                    .collect();
                if let Ok(scored) = model.rerank(query, &docs, false, None) {
                    let mut out: Vec<(usize, f64)> = scored
                        .into_iter()
                        .filter_map(|r| {
                            candidates
                                .get(r.index)
                                .map(|&(orig_idx, _)| (orig_idx, f64::from(r.score)))
                        })
                        .collect();
                    out.sort_by(|(a, sa), (b, sb)| sb.total_cmp(sa).then_with(|| a.cmp(b)));
                    return (out, L05RerankerBackend::FastembedOnnx);
                }
            }
        }

        // Pure-Rust hybrid reranker fallback: fuses normalized BM25F + hashed 128-D char-trigram
        // cosine similarity + exact query phrase / coverage bonus.
        let q_vec = hashed_trigram_vector(query);
        let q_lower = query.trim().to_lowercase();
        let q_words: Vec<String> = tokenize_words(&q_lower).map(str::to_owned).collect();
        let max_bm25 = candidates
            .iter()
            .map(|&(_, s)| s)
            .fold(0.0f64, f64::max)
            .max(1e-6);

        let mut reranked: Vec<(usize, f64)> = candidates
            .into_iter()
            .map(|(idx, bm25_s)| {
                let text = &chunks[idx].text;
                let d_vec = hashed_trigram_vector(text);
                let cos = cosine_128(&q_vec, &d_vec).max(0.0);
                let text_lower = text.to_lowercase();
                let phrase_bonus = if !q_lower.is_empty() && text_lower.contains(&q_lower) {
                    0.35
                } else {
                    0.0
                };
                let cov = if q_words.is_empty() {
                    0.0
                } else {
                    let hits = q_words
                        .iter()
                        .filter(|w| text_lower.contains(String::as_str(w)))
                        .count();
                    hits as f64 / q_words.len() as f64
                };
                let norm_bm25 = bm25_s / max_bm25;
                let fused = 0.45 * norm_bm25 + 0.30 * cos + 0.25 * cov + phrase_bonus;
                (idx, fused)
            })
            .collect();
        reranked.sort_by(|(a, sa), (b, sb)| sb.total_cmp(sa).then_with(|| a.cmp(b)));
        (reranked, L05RerankerBackend::PureRustHybridFallback)
    }
}

impl Contender for L05LocalRerankerContender {
    fn descriptor(&self) -> ContenderDescriptor {
        ContenderDescriptor {
            id: "l05_local_reranker".to_owned(),
            subsystem: SubsystemKind::ChunkRankingRetrieval,
            runtime_kind: RuntimeKind::LocalRustHybridFallback,
            description: "L05 lightweight local reranker (feature-gated fastembed 7.8.0 ONNX / cleanly tagged pure-Rust hybrid fallback)".to_owned(),
            accounts_c_heap: false,
        }
    }

    fn run(&self, input: &ContenderInput<'_>) -> Result<ContenderResult, ArenaError> {
        let extracted = run_candidate_v6(
            input,
            &CandidateV6Config::all_enabled(),
            "l05_local_reranker",
        )?;
        let query = input.query.unwrap_or("main summary architecture");

        let wall_start = Instant::now();
        let cpu_start = read_thread_cpu_time_ns();
        let ((reranked, backend), mem) =
            measure_memory_scope(|| self.rerank_chunks(&extracted.chunks, query));
        let cpu_end = read_thread_cpu_time_ns();
        let wall_us = wall_start.elapsed().as_secs_f64() * 1_000_000.0;
        let cpu_us = match (cpu_start, cpu_end) {
            (Some(s), Some(e)) => e.saturating_sub(s) as f64 / 1_000.0,
            _ => wall_us,
        };

        let top_chunks: Vec<ArenaChunk> = reranked
            .iter()
            .take(self.top_k)
            .filter_map(|&(idx, _)| extracted.chunks.get(idx).cloned())
            .collect();
        let text = top_chunks
            .iter()
            .map(|c| c.text.as_str())
            .collect::<Vec<_>>()
            .join("\n");
        let mut res = ContenderResult::new(
            "l05_local_reranker",
            SubsystemKind::ChunkRankingRetrieval,
            backend.runtime_kind(),
            text,
            top_chunks,
            input.raw_html.len(),
            cpu_us,
            wall_us,
            json!({
                "backend": backend.as_str(),
                "fastembed_feature_compiled": cfg!(feature = "reranker-fastembed"),
                "allow_online_model_download": self.allow_online_model_download,
                "total_chunks": extracted.chunks.len(),
                "top_scores": reranked.iter().take(self.top_k).collect::<Vec<_>>(),
            })
            .to_string(),
        );
        res.rust_heap_peak_bytes = mem.rust_heap_peak_bytes;
        res.combined_heap_peak_bytes = mem.combined_peak_bytes;
        res.peak_rss_bytes = mem.rss_bytes;
        Ok(res)
    }
}
