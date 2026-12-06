#![forbid(unsafe_code)]
//! Zero-OOM sparse lexical ranking (`BM25F`, `BM25+`, `BM25L`, `QL-Dirichlet`, `RRF`, `MSLP`),
//! `D11` level-aware `H1..H6` heading inheritance, `PreparedRank` retained-byte accounting,
//! Stage-1 + Stage-2 Pure-Rust `L05HybridReranker`, and optional `ort` + `tokenizers` ONNX reranking.

pub mod heading;
pub mod lexical;
#[cfg(feature = "reranker-onnx")]
pub mod onnx;
pub mod prepared;
pub mod reranker;
pub mod sketch;
pub mod text;

pub use heading::{
    H1_H6_BOOST_SCALE, H1_H6_DECAY, compute_hierarchical_heading_boosts,
    compute_hierarchical_heading_boosts_with_levels, infer_heading_level,
};
pub use lexical::{
    Bm25fSparseConfig, bm25, bm25_plus, bm25f, bm25f_guarded_dual_channel_highlight_indices,
    bm25f_highlight_indices, bm25f_plus_mslp, bm25f_plus_mslp_simhash_highlight_indices,
    bm25f_simhash_highlight_indices, bm25f_sparse, bm25f_sparse_with_config, bm25l,
    highlight_indices, hybrid_rrf_simhash_highlight_indices, mslp_min_window_span,
    multi_query_rrf_simhash_highlight_indices, ql_dirichlet, reciprocal_rank_fusion,
};
pub use prepared::PreparedRank;
pub use reranker::{
    L05HybridConfig, L05HybridReranker, PASSAGE_MARKDOWN_DELIMITER, PassageReranker, RankedPassage,
    RerankOutcome, RerankRequest, format_reranked_passages_markdown,
    format_reranked_passages_markdown_with_headings,
};
pub use sketch::{
    cosine_128, fnv1a_64, hamming_distance_64, hashed_trigram_vector_128, minhash_128_signature,
    minhash_128_similarity, simhash_64, simhash_64_idf_numeric,
};
pub use text::{
    DEFAULT_MAX_QUERY_TERMS, QueryFilter, blended_background_idf, extract_query_terms,
    is_combining_mark_char, is_common_web_stopword, lowercase, lowercase_into, role_weight,
    role_weight_str, saturate_stem_tf, split_compound_identifier, stem_token_guarded, words,
};

/// Returns whether the optional ONNX (`ort` + `tokenizers`) reranker feature is compiled in.
pub const fn onnx_reranker_compiled() -> bool {
    cfg!(feature = "reranker-onnx")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn passage_reranker_trait_is_dyn_compatible() {
        fn _assert_dyn_safe(_: &dyn PassageReranker) {}
        let hybrid = L05HybridReranker::default();
        _assert_dyn_safe(&hybrid);
        assert_eq!(hybrid.name(), "l05-hybrid-reranker");
        assert_eq!(onnx_reranker_compiled(), cfg!(feature = "reranker-onnx"));
    }
}
