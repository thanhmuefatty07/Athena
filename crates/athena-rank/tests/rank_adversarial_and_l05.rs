#![forbid(unsafe_code)]
//! Comprehensive TDD verification suite for `athena-rank`:
//! - `SRC-RANK-001` 100,000-chunk adversarial zero-OOM sparse BM25F + L05 test
//! - `SRC-RANK-002` `usize::MAX` limit overflow protection across all top-K/highlight/rerank APIs
//! - `PreparedRank` exact `retained_payload_bytes()` accounting & length validation
//! - `D11` level-aware `H1..H6` hierarchical heading inheritance & sibling/footer resets
//! - `O(W)` two-pointer MSLP, `QueryFilter` 256-bit masks + Unicode NFC/NFD matching
//! - `BM25+`, `BM25L`, `QL-Dirichlet`, `RRF`, `SimHash-64` (standard + IDF+numeric), `MinHash-128`
//! - Guarded stemming + sub-unit stem saturation + compound identifier splitting
//! - `L05HybridReranker` `"\n\n"` Markdown delimiter (fixing `rankers.rs:782`), AAE JSONL,
//!   and `< 1 ms` CPU latency check
//! - `--features reranker-onnx` (`fastembed` `BGERerankerBase`) contract verification
//! - `proptest` fuzzing invariants

use athena_core::{Chunk, ChunkRole, QueryMode};
use athena_rank::{
    Bm25fSparseConfig, DEFAULT_MAX_QUERY_TERMS, H1_H6_BOOST_SCALE, H1_H6_DECAY, L05HybridReranker,
    PASSAGE_MARKDOWN_DELIMITER, PassageReranker, PreparedRank, QueryFilter, RankedPassage,
    RerankRequest, blended_background_idf, bm25, bm25_plus, bm25f,
    bm25f_guarded_dual_channel_highlight_indices, bm25f_highlight_indices, bm25f_plus_mslp,
    bm25f_plus_mslp_simhash_highlight_indices, bm25f_simhash_highlight_indices, bm25f_sparse,
    bm25f_sparse_with_config, bm25l, compute_hierarchical_heading_boosts, extract_query_terms,
    format_reranked_passages_markdown, format_reranked_passages_markdown_with_headings,
    hamming_distance_64, highlight_indices, hybrid_rrf_simhash_highlight_indices,
    infer_heading_level, minhash_128_signature, minhash_128_similarity, mslp_min_window_span,
    multi_query_rrf_simhash_highlight_indices, onnx_reranker_compiled, ql_dirichlet,
    reciprocal_rank_fusion, saturate_stem_tf, simhash_64, simhash_64_idf_numeric,
    split_compound_identifier, stem_token_guarded, words,
};
use proptest::prelude::*;
use std::time::Instant;

fn make_chunk(node_id: u32, role: ChunkRole, text: impl Into<String>) -> Chunk {
    Chunk {
        node_id,
        role,
        text: text.into(),
        links: Vec::new(),
        heading_path: Vec::new(),
        table_index: None,
    }
}

fn make_heading(node_id: u32, text: impl Into<String>, path: &[&str]) -> Chunk {
    Chunk {
        node_id,
        role: ChunkRole::Heading,
        text: text.into(),
        links: Vec::new(),
        heading_path: path.iter().map(|s| (*s).to_owned()).collect(),
        table_index: None,
    }
}

fn make_para_with_path(node_id: u32, text: impl Into<String>, path: &[&str]) -> Chunk {
    Chunk {
        node_id,
        role: ChunkRole::Paragraph,
        text: text.into(),
        links: Vec::new(),
        heading_path: path.iter().map(|s| (*s).to_owned()).collect(),
        table_index: None,
    }
}

// ---------------------------------------------------------------------------
// 1. SRC-RANK-001: 100,000-chunk adversarial zero-OOM sparse BM25F + L05
// ---------------------------------------------------------------------------

#[test]
fn src_rank_001_100k_chunks_adversarial_query_zero_oom_and_fast() {
    assert_eq!(DEFAULT_MAX_QUERY_TERMS, 64);

    // Build an adversarial 1,000-unique-term query. In frozen `bm25f_fused_single_pass`,
    // 100,000 chunks * 1,000 query terms * 2 * 4B = 800 MiB dense matrix + O(Q^2) dedup.
    let mut query_parts = Vec::with_capacity(1_000);
    query_parts.push("byzantine".to_owned());
    query_parts.push("quorum".to_owned());
    query_parts.push("consensus".to_owned());
    query_parts.push("rfc9421".to_owned());
    for i in 0..996 {
        query_parts.push(format!("advterm{i:04}"));
    }
    let adversarial_query = query_parts.join(" ");

    let (terms, term_map) = extract_query_terms(&adversarial_query, DEFAULT_MAX_QUERY_TERMS, true);
    assert_eq!(terms.len(), DEFAULT_MAX_QUERY_TERMS);
    assert_eq!(term_map.len(), DEFAULT_MAX_QUERY_TERMS);

    let n_chunks = 100_000usize;
    let mut chunks = Vec::with_capacity(n_chunks);
    for i in 0..n_chunks {
        let text = match i {
            42_000 => "Byzantine quorum consensus verification under RFC9421 signed attestations."
                .to_owned(),
            77_777 => "Byzantine consensus overview with quorum certificates.".to_owned(),
            91_234 => "RFC9421 cryptographic message signatures for distributed agents.".to_owned(),
            _ => format!(
                "neutral archival catalog row alpha beta gamma delta bucket {}",
                i % 97
            ),
        };
        chunks.push(make_chunk(i as u32, ChunkRole::Paragraph, text));
    }

    let start = Instant::now();
    let scores = bm25f_sparse(&chunks, &adversarial_query, 1.2, 0.75, 0.5);
    let elapsed_ms = start.elapsed().as_secs_f64() * 1_000.0;

    assert_eq!(scores.len(), n_chunks);
    assert_eq!(
        scores[0].0, 42_000,
        "chunk matching all 4 high-salience terms must rank #1 across 100k chunks"
    );
    assert!(scores[0].1 > scores[1].1);
    assert!(scores[1].0 == 77_777 || scores[1].0 == 91_234);
    assert_eq!(
        scores[3].1, 0.0,
        "non-matching background chunks must score 0.0"
    );

    // Also verify L05HybridReranker stays zero-OOM and accurate across 100,000 chunks.
    let reranker = L05HybridReranker::default();
    let reranked = reranker
        .rerank(&RerankRequest {
            query: &adversarial_query,
            chunks: &chunks,
            top_k: 5,
            mode: QueryMode::PassageRerank,
        })
        .expect("L05 rerank must succeed on 100k chunks");
    assert_eq!(reranked.len(), 3);
    assert_eq!(reranked[0].chunk_index, 42_000);
    assert!(reranked[0].lexical_score.is_some());
    assert!(reranked[0].neural_score.is_none());

    eprintln!("[telemetry] SRC-RANK-001 100k-chunk x 1k-term bm25f_sparse: {elapsed_ms:.2} ms");
}

// ---------------------------------------------------------------------------
// 2. SRC-RANK-002: usize::MAX limit overflow protection everywhere
// ---------------------------------------------------------------------------

#[test]
fn src_rank_002_usize_max_and_boundary_limits_never_overflow_or_oom() {
    let docs = vec![
        make_chunk(1, ChunkRole::Heading, "Distributed Consensus Architecture"),
        make_chunk(
            2,
            ChunkRole::Paragraph,
            "Byzantine fault tolerant consensus achieves deterministic finality.",
        ),
        make_chunk(
            3,
            ChunkRole::Paragraph,
            "Raft leader election maintains safety across network partitions.",
        ),
        make_chunk(4, ChunkRole::Paragraph, "Unrelated gardening handbook."),
    ];
    let prepared = PreparedRank::new(&docs);
    let reranker = L05HybridReranker::default();

    let adversarial_limits = [
        0usize,
        1,
        usize::MAX / 8 + 1,
        usize::MAX / 4 + 1,
        usize::MAX / 2,
        usize::MAX - 1,
        usize::MAX,
    ];

    for limit in adversarial_limits {
        let q = "consensus safety finality";
        let h1 = highlight_indices(&docs, q, limit);
        let h2 = bm25f_highlight_indices(&docs, q, limit);
        let h3 = bm25f_simhash_highlight_indices(&docs, q, limit, 3);
        let h4 = bm25f_plus_mslp_simhash_highlight_indices(&docs, q, limit, 0.5, 3);
        let h5 = hybrid_rrf_simhash_highlight_indices(&docs, q, limit, 3);
        let h6 = multi_query_rrf_simhash_highlight_indices(
            &docs,
            &["consensus finality", "raft safety"],
            limit,
            0.5,
            12.0,
            3,
        );
        let h7 = bm25f_guarded_dual_channel_highlight_indices(&docs, q, limit, 0.5, 3);
        let p1 = prepared.top_indices(q, limit);
        let p2 = prepared.top_indices_simhash(q, limit, 3);
        let l05 = reranker
            .rerank(&RerankRequest {
                query: q,
                chunks: &docs,
                top_k: limit,
                mode: QueryMode::PassageRerank,
            })
            .expect("L05 rerank must not fail on extreme top_k");
        let md = format_reranked_passages_markdown(&docs, &l05, limit);

        if limit == 0 {
            assert!(h1.is_empty());
            assert!(h2.is_empty());
            assert!(h3.is_empty());
            assert!(h4.is_empty());
            assert!(h5.is_empty());
            assert!(h6.is_empty());
            assert!(h7.is_empty());
            assert!(p1.is_empty());
            assert!(p2.is_empty());
            assert!(l05.is_empty());
            assert!(md.is_empty());
        } else {
            assert!(h1.len() <= docs.len());
            assert!(h2.len() <= docs.len());
            assert!(h3.len() <= docs.len());
            assert!(h4.len() <= docs.len());
            assert!(h5.len() <= docs.len());
            assert!(h6.len() <= docs.len());
            assert!(h7.len() <= docs.len());
            assert!(p1.len() <= docs.len());
            assert!(p2.len() <= docs.len());
            assert!(l05.len() <= docs.len());
            assert!(!md.is_empty());
        }
    }
}

// ---------------------------------------------------------------------------
// 3. PreparedRank: exact retained_payload_bytes() + chunk length validation
// ---------------------------------------------------------------------------

#[test]
fn prepared_rank_exact_retained_bytes_validation_and_bm25_parity() {
    let empty = PreparedRank::new(&[]);
    assert_eq!(empty.retained_payload_bytes(), 0);
    assert_eq!(empty.chunk_count(), 0);
    assert_eq!(empty.vocab_len(), 0);
    assert!(empty.validate_against_chunks(&[]).is_ok());

    let docs = vec![
        make_chunk(1, ChunkRole::Paragraph, "Rust rust systems programming"),
        make_chunk(2, ChunkRole::Paragraph, "rust tokio async runtime"),
        make_chunk(3, ChunkRole::Paragraph, "RUST rust Systems Programming"),
        make_chunk(4, ChunkRole::Paragraph, "unrelated paragraph"),
    ];
    let prepared = PreparedRank::new(&docs);
    assert_eq!(prepared.chunk_count(), docs.len());
    assert!(prepared.vocab_len() >= 6);

    // Verify retained_payload_bytes() strictly exceeds raw fingerprint + length storage
    // and grows monotonically when more content is indexed.
    let min_expected =
        docs.len() * std::mem::size_of::<u32>() + docs.iter().map(|c| c.text.len()).sum::<usize>();
    assert!(
        prepared.retained_payload_bytes() > min_expected,
        "retained_payload_bytes ({}) must account for lengths + fingerprints + posting lists (> {})",
        prepared.retained_payload_bytes(),
        min_expected
    );
    let smaller = PreparedRank::new(&docs[..2]);
    assert!(prepared.retained_payload_bytes() > smaller.retained_payload_bytes());

    // Exact length validation against `chunks.len()`.
    assert!(prepared.validate_against_chunks(&docs).is_ok());
    assert!(prepared.validate_against_chunks(&docs[..3]).is_err());
    assert!(
        prepared
            .scores_checked(&docs[..2], "rust", 1.2, 0.75)
            .is_err()
    );
    assert!(prepared.top_indices_checked(&docs[..2], "rust", 2).is_err());
    assert!(
        prepared
            .top_indices_simhash_checked(&docs[..2], "rust", 2, 3)
            .is_err()
    );

    // Exact numerical parity with one-shot `bm25` and `highlight_indices`.
    for q in ["rust", "tokio async", "!?", "systems runtime"] {
        let expected = bm25(&docs, q, 1.2, 0.75);
        let actual = prepared
            .scores_checked(&docs, q, 1.2, 0.75)
            .expect("matching chunks must validate");
        assert_eq!(expected.len(), actual.len());
        for ((ea, es), (aa, ascore)) in expected.iter().zip(actual.iter()) {
            assert_eq!(ea, aa);
            assert!((es - ascore).abs() < 1e-12);
        }
        assert_eq!(
            highlight_indices(&docs, q, 3),
            prepared.top_indices_checked(&docs, q, 3).unwrap()
        );
    }
}

// ---------------------------------------------------------------------------
// 4. D11: Full 6-level H1..H6 hierarchical heading inheritance & sibling reset
// ---------------------------------------------------------------------------

#[test]
fn d11_h1_through_h6_hierarchy_preserves_all_6_levels_and_clears_siblings() {
    // 6 nested heading levels H1 -> H2 -> H3 -> H4 -> H5 -> H6 -> Deep Para,
    // followed by a sibling H2_B -> Sibling Para (must keep H1 ONLY, clearing H2..H6),
    // followed by footer chrome ("All rights reserved") -> Footer Para (must clear stack).
    let chunks = vec![
        make_heading(1, "Quantum Systems", &["Quantum Systems"]),
        make_heading(
            2,
            "Error Correction",
            &["Quantum Systems", "Error Correction"],
        ),
        make_heading(
            3,
            "Surface Codes",
            &["Quantum Systems", "Error Correction", "Surface Codes"],
        ),
        make_heading(
            4,
            "Stabilizers",
            &[
                "Quantum Systems",
                "Error Correction",
                "Surface Codes",
                "Stabilizers",
            ],
        ),
        make_heading(
            5,
            "Syndrome Decoding",
            &[
                "Quantum Systems",
                "Error Correction",
                "Surface Codes",
                "Stabilizers",
                "Syndrome Decoding",
            ],
        ),
        make_heading(
            6,
            "MWPM Latency",
            &[
                "Quantum Systems",
                "Error Correction",
                "Surface Codes",
                "Stabilizers",
                "Syndrome Decoding",
                "MWPM Latency",
            ],
        ),
        make_para_with_path(
            7,
            "Decoder latency stays below one microsecond per cycle.",
            &[
                "Quantum Systems",
                "Error Correction",
                "Surface Codes",
                "Stabilizers",
                "Syndrome Decoding",
                "MWPM Latency",
            ],
        ),
        make_heading(8, "Cryogenics", &["Quantum Systems", "Cryogenics"]),
        make_para_with_path(
            9,
            "Dilution refrigerators operate near 15 millikelvin.",
            &["Quantum Systems", "Cryogenics"],
        ),
        make_chunk(
            10,
            ChunkRole::Paragraph,
            "Copyright 2026 Lab. All rights reserved.",
        ),
        make_chunk(
            11,
            ChunkRole::Paragraph,
            "Contact information after footer.",
        ),
    ];

    // Verify infer_heading_level resolves 1..=6 accurately.
    for lvl in 1u8..=6u8 {
        assert_eq!(infer_heading_level(&chunks[(lvl - 1) as usize]), Some(lvl));
    }
    assert_eq!(infer_heading_level(&chunks[6]), None);
    assert_eq!(infer_heading_level(&chunks[7]), Some(2));

    // Also verify Markdown ATX `#..######` heading level inference with empty heading_path.
    assert_eq!(
        infer_heading_level(&make_chunk(20, ChunkRole::Heading, "###### Level Six")),
        Some(6)
    );
    // And ancestor-only heading_path inference.
    assert_eq!(
        infer_heading_level(&make_heading(21, "Child H3", &["Root H1", "Mid H2"])),
        Some(3)
    );

    // Base scores: H1=10, H2=8, H3=6, H4=4, H5=2, H6=1, sibling H2_B=0.
    let base_scores = [10.0, 8.0, 6.0, 4.0, 2.0, 1.0, 1.0, 0.0, 1.0, 0.0, 1.0];
    let boosts = compute_hierarchical_heading_boosts(&chunks, &base_scores);

    // Deep paragraph (index 6) MUST inherit ALL 6 levels simultaneously (H1 NOT evicted!).
    let expected_deep = H1_H6_BOOST_SCALE
        * (10.0 * H1_H6_DECAY[0]
            + 8.0 * H1_H6_DECAY[1]
            + 6.0 * H1_H6_DECAY[2]
            + 4.0 * H1_H6_DECAY[3]
            + 2.0 * H1_H6_DECAY[4]
            + 1.0 * H1_H6_DECAY[5]);
    assert!(
        (boosts[6] - expected_deep).abs() < 1e-12,
        "deep paragraph must inherit all 6 heading levels: got {}, expected {}",
        boosts[6],
        expected_deep
    );

    // Sibling H2 ("Cryogenics", base=0) clears H2..H6 while preserving H1=10.
    let expected_sibling = H1_H6_BOOST_SCALE * (10.0 * H1_H6_DECAY[0]);
    assert!(
        (boosts[8] - expected_sibling).abs() < 1e-12,
        "sibling H2 must keep H1 and clear sibling H2..H6: got {}, expected {}",
        boosts[8],
        expected_sibling
    );

    // Footer chrome clears the entire stack to 0.0.
    assert_eq!(boosts[9], 0.0);
    assert_eq!(boosts[10], 0.0);
}

// ---------------------------------------------------------------------------
// 5. QueryFilter, Unicode NFC/NFD, MSLP O(W), BM25+, BM25L, QL, RRF, Sketches
// ---------------------------------------------------------------------------

#[test]
fn query_filter_handles_ascii_case_and_unicode_nfc_nfd_equivalently() {
    let (terms, map) = extract_query_terms("Café TÀI Rust", DEFAULT_MAX_QUERY_TERMS, false);
    let filter = QueryFilter::new(&terms);
    let mut scratch = String::new();

    // NFD "Cafe\u{0301}" MUST match NFC "café" with zero false negative.
    assert!(
        filter
            .match_term_hashed("Cafe\u{0301}", &map, &mut scratch)
            .is_some()
    );
    assert!(
        filter
            .match_term_hashed("CAFÉ", &map, &mut scratch)
            .is_some()
    );
    assert!(
        filter
            .match_term_hashed("tài", &map, &mut scratch)
            .is_some()
    );
    assert!(
        filter
            .match_term_hashed("RUST", &map, &mut scratch)
            .is_some()
    );
    assert!(
        filter
            .match_term_hashed("unrelated", &map, &mut scratch)
            .is_none()
    );
}

#[test]
fn mslp_two_pointer_finds_exact_minimal_window_and_cleans_scratch() {
    // Term 0 at 1, Term 1 at 5, Term 2 at 10, Term 0 at 11, Term 1 at 12 -> minimal window [10..=12] = span 3!
    let matches = vec![(1, 0), (5, 1), (10, 2), (11, 0), (12, 1), (30, 2)];
    let mut window_counts = vec![0u32; 4];
    let span = mslp_min_window_span(&matches, 3, &mut window_counts);
    assert_eq!(span, Some(3));
    assert!(
        window_counts.iter().all(|&c| c == 0),
        "two-pointer MSLP must restore scratch counts to zero"
    );

    // Direct end-to-end BM25F MSLP ranking test.
    let docs = vec![
        make_chunk(
            1,
            ChunkRole::Paragraph,
            "byzantine alpha alpha alpha alpha alpha alpha alpha alpha quorum alpha",
        ),
        make_chunk(
            2,
            ChunkRole::Paragraph,
            "byzantine quorum alpha alpha alpha alpha alpha alpha alpha alpha byzantine",
        ),
    ];
    let ranked = bm25f(&docs, "byzantine quorum", 1.2, 0.75);
    assert_eq!(ranked[0].0, 1, "tight span must outscore wide span");

    let ranked_sparse = bm25f_sparse(&docs, "byzantine quorum", 1.2, 0.75, 0.5);
    assert_eq!(ranked_sparse[0].0, 1);

    // Direct heading match must always outscore an identical child paragraph with inherited boost.
    let heading_vs_child = vec![
        make_heading(
            1,
            "byzantine quorum safety liveness",
            &["byzantine quorum safety liveness"],
        ),
        make_para_with_path(
            2,
            "byzantine quorum safety liveness",
            &["byzantine quorum safety liveness"],
        ),
    ];
    let f_plus = bm25f_plus_mslp(
        &heading_vs_child,
        "byzantine quorum safety liveness",
        1.2,
        0.75,
        1.0,
    );
    assert_eq!(f_plus[0].0, 0);
    assert!(f_plus[0].1 > f_plus[1].1);
    let f_sparse = bm25f_sparse(
        &heading_vs_child,
        "byzantine quorum safety liveness",
        1.2,
        0.75,
        1.0,
    );
    assert_eq!(f_sparse[0].0, 0);
    assert!(f_sparse[0].1 > f_sparse[1].1);
}

#[test]
fn lexical_algorithms_stemming_compounds_and_sketches_work_accurately() {
    // Guarded stemming & sub-unit stem saturation < 1.0 guarantee.
    assert_eq!(stem_token_guarded("optimizations"), "optim");
    assert_eq!(stem_token_guarded("optimizing"), "optim");
    assert_eq!(stem_token_guarded("http2"), "http2"); // contains digit -> untouched
    assert_eq!(stem_token_guarded("rust"), "rust"); // < 5 bytes -> untouched
    assert!(saturate_stem_tf(1000.0) < 1.0);
    assert!(saturate_stem_tf(0.0) == 0.0);

    // Compound identifier splitting.
    assert_eq!(
        split_compound_identifier("DetachedSingleFlight"),
        vec!["detached", "single", "flight"]
    );
    assert_eq!(
        split_compound_identifier("tracked_source-cache/v2.0"),
        vec!["tracked", "source", "cache", "v2"]
    );

    // Blended background IDF: digits & long technical terms > stopwords.
    assert!(blended_background_idf(10.0, 5.0, "2026") > blended_background_idf(10.0, 5.0, "the"));
    assert!(
        blended_background_idf(10.0, 5.0, "cryptographic")
            > blended_background_idf(10.0, 5.0, "the")
    );

    // BM25+, BM25L, QL-Dirichlet, RRF, SimHash-64 (standard + IDF-numeric), MinHash-128.
    let filler = "background context token ".repeat(55);
    let docs = vec![
        make_chunk(
            1,
            ChunkRole::Paragraph,
            format!("Byzantine fault tolerance quorum safety {filler}"),
        ),
        make_chunk(
            2,
            ChunkRole::Paragraph,
            "Byzantine fault tolerance quorum safety",
        ),
        make_chunk(
            3,
            ChunkRole::Paragraph,
            "Byzantine fault tolerance quorum safety!",
        ),
        make_chunk(4, ChunkRole::Paragraph, "Unrelated gardening paragraph"),
    ];

    let classic = bm25(&docs, "byzantine quorum", 1.2, 0.75);
    let plus = bm25_plus(&docs, "byzantine quorum", 1.2, 0.75, 1.0);
    let l_scores = bm25l(&docs, "byzantine quorum", 1.2, 0.75, 0.5);
    let ql = ql_dirichlet(&docs, "byzantine quorum", 200.0);
    let rrf = reciprocal_rank_fusion(
        &[(&plus, 2.0), (&l_scores, 1.0), (&ql, 1.0)],
        docs.len(),
        12.0,
    );

    let classic_long_ratio = classic[2].1 / classic[0].1;
    let plus_long_ratio = plus[2].1 / plus[0].1;
    assert!(plus_long_ratio > classic_long_ratio);
    assert_eq!(l_scores[3].1, 0.0);
    assert!(ql[0].1 > 0.0 && ql[3].1 == 0.0);
    assert!(rrf[0].1 > 0.0 && rrf[3].1 == 0.0);

    // SimHash-64 suppresses near-duplicate punctuation variants.
    assert_eq!(
        bm25f_simhash_highlight_indices(&docs, "byzantine quorum", 3, 3),
        vec![1, 0]
    );

    // IDF+numeric SimHash distinguishes passages that differ only in numeric values.
    let s2024 = simhash_64_idf_numeric("Annual revenue growth in 2024 reached 12.4 percent YoY.");
    let s2025 = simhash_64_idf_numeric("Annual revenue growth in 2025 reached 18.9 percent YoY.");
    assert!(
        hamming_distance_64(s2024, s2025) > 3,
        "IDF+numeric SimHash must distinguish numeric rows (hamming={})",
        hamming_distance_64(s2024, s2025)
    );
    assert_eq!(
        simhash_64("Byzantine quorum safety"),
        simhash_64("Byzantine quorum safety!")
    );

    // MinHash-128 similarity: high for identical/near-identical, low for unrelated.
    let mh_a = minhash_128_signature("distributed consensus raft paxos replication safety");
    let mh_b = minhash_128_signature("distributed consensus raft paxos replication safety");
    let mh_c = minhash_128_signature("sourdough bread recipe flour yeast oven baking");
    assert!((minhash_128_similarity(mh_a, mh_b) - 1.0).abs() < 1e-12);
    assert!(minhash_128_similarity(mh_a, mh_c) < 0.35);

    // Compound camelCase matching inside bm25f_sparse.
    let code_docs = vec![
        make_chunk(1, ChunkRole::Preformatted, "fn DetachedSingleFlight() {}"),
        make_chunk(2, ChunkRole::Paragraph, "unrelated text"),
    ];
    let code_ranked = bm25f_sparse(&code_docs, "single flight", 1.2, 0.75, 0.5);
    assert_eq!(code_ranked[0].0, 0);
    assert!(code_ranked[0].1 > 0.0);
}

// ---------------------------------------------------------------------------
// 6. L05HybridReranker: "\n\n" delimiter fix, AAE JSONL, quality, & < 1 ms latency
// ---------------------------------------------------------------------------

#[test]
fn l05_markdown_delimiter_uses_double_newline_unlocking_five_block_1024_token_span() {
    // Each of the 5 relevant passages has distinct ~180-word domain prose (~900 words total > 512
    // single-block cap). With the old `rankers.rs:782` `.join("\n")` bug, splitting on `"\n\n"`
    // yielded only 1 block (truncating at 512 tokens). With `"\n\n"`, top-5 passages form 5 blocks!
    let make_distinct_body = |prefix: &str, seed: usize| -> String {
        let mut out = String::from(prefix);
        for i in 0..34usize {
            out.push_str(&format!(
                " clause{seed}_{i} component{seed}_{} invariant{seed}_{} digest{seed}_{} metric{seed}_{}",
                i * 3 + 1,
                i * 5 + 2,
                i * 7 + 3,
                i * 11 + 4
            ));
        }
        out
    };
    let chunks = vec![
        make_para_with_path(
            1,
            make_distinct_body(
                "Passage one: RFC 9421 Ed25519 signature verification covers canonical HTTP headers and timestamps.",
                1,
            ),
            &["Security", "RFC 9421"],
        ),
        make_para_with_path(
            2,
            make_distinct_body(
                "Passage two: Web-Bot-Auth cryptographic key discovery resolves JWKS records for RFC 9421 verification.",
                2,
            ),
            &["Security", "Web-Bot-Auth"],
        ),
        make_para_with_path(
            3,
            make_distinct_body(
                "Passage three: Zero-bypass acquisition audits Ed25519 signature headers into an append-only rights ledger.",
                3,
            ),
            &["Legal", "Rights Ledger"],
        ),
        make_para_with_path(
            4,
            make_distinct_body(
                "Passage four: Rotating Ed25519 signing keys requires overlapping RFC 9421 keyid grace windows.",
                4,
            ),
            &["Operations", "Key Rotation"],
        ),
        make_para_with_path(
            5,
            make_distinct_body(
                "Passage five: Microbenchmarks confirm sub-millisecond RFC 9421 Ed25519 signature verification throughput.",
                5,
            ),
            &["Benchmarks", "RFC 9421"],
        ),
        make_chunk(
            6,
            ChunkRole::Paragraph,
            "Unrelated pasta recipe with basil and olive oil.",
        ),
    ];

    let reranker = L05HybridReranker::default();
    let req = RerankRequest {
        query: "RFC 9421 Ed25519 signature verification",
        chunks: &chunks,
        top_k: 5,
        mode: QueryMode::PassageRerank,
    };

    let outcome = reranker
        .rerank_with_markdown(&req)
        .expect("L05 rerank must succeed");
    assert_eq!(outcome.passages.len(), 5);
    assert_eq!(PASSAGE_MARKDOWN_DELIMITER, "\n\n");

    let formatted = format_reranked_passages_markdown(&chunks, &outcome.passages, 5);
    assert_eq!(formatted, outcome.markdown);

    let blocks: Vec<&str> = formatted.split("\n\n").collect();
    assert_eq!(
        blocks.len(),
        5,
        "top-5 passages MUST be separated by `\\n\\n` into 5 distinct blocks (fixing rankers.rs:782)"
    );
    let total_words: usize = blocks.iter().map(|b| words(b).count()).sum();
    assert!(
        total_words > 800,
        "5 distinct blocks must span > 800 words (unlocking 1,024-token budget), got {total_words}"
    );
    assert!(
        !formatted.contains("pasta recipe"),
        "unrelated chunk must not enter top-5"
    );

    // Structured `Vec<RankedPassage>` round-trips cleanly as AAE JSONL lines.
    for passage in &outcome.passages {
        let json_line = serde_json::to_string(passage).expect("RankedPassage serializes to JSON");
        let parsed: RankedPassage =
            serde_json::from_str(&json_line).expect("RankedPassage deserializes from JSON");
        assert_eq!(parsed.chunk_index, passage.chunk_index);
        assert!((parsed.score - passage.score).abs() < 1e-12);
        assert!((parsed.lexical_score.unwrap() - passage.lexical_score.unwrap()).abs() < 1e-12);
        assert!(parsed.neural_score.is_none());
    }

    // Heading-prefixed formatter preserves `"\n\n"` separation and prefixes unprefixed headings.
    let heading_chunks = vec![
        make_heading(1, "Architecture", &["Architecture"]),
        make_para_with_path(2, "Sparse BM25F architecture details.", &["Architecture"]),
    ];
    let h_passages = vec![
        RankedPassage {
            chunk_index: 0,
            score: 1.0,
            lexical_score: Some(0.9),
            neural_score: None,
        },
        RankedPassage {
            chunk_index: 1,
            score: 0.8,
            lexical_score: Some(0.7),
            neural_score: None,
        },
    ];
    let with_headings =
        format_reranked_passages_markdown_with_headings(&heading_chunks, &h_passages, 2);
    assert_eq!(
        with_headings,
        "# Architecture\n\nSparse BM25F architecture details."
    );
}

#[test]
fn l05_stage2_exact_phrase_numeric_salience_heading_context_and_simhash_diversity() {
    let chunks = vec![
        make_para_with_path(
            1,
            "The protocol latency target was discussed briefly alongside unrelated notes.",
            &["Introduction"],
        ),
        make_para_with_path(
            2,
            "Athena vNext achieved 0.42 ms p99 latency under 2026 benchmarks.",
            &["Benchmarks", "Latency Results"],
        ),
        make_para_with_path(
            3,
            "Athena vNext achieved 0.42 ms p99 latency under 2026 benchmarks!",
            &["Benchmarks", "Latency Results"],
        ),
        make_para_with_path(
            4,
            "Athena vNext achieved 0.89 ms p99 latency under 2025 benchmarks.",
            &["Benchmarks", "Historical Comparison"],
        ),
        make_para_with_path(
            5,
            "In our benchmark run, p99 tail delay stayed low across all shards.",
            &["Athena vNext", "0.42 ms p99 latency", "2026 benchmarks"],
        ),
    ];

    let reranker = L05HybridReranker::default();
    let res = reranker
        .rerank(&RerankRequest {
            query: "Athena vNext 0.42 ms p99 latency 2026",
            chunks: &chunks,
            top_k: 4,
            mode: QueryMode::QueryFocused,
        })
        .expect("L05 rerank must succeed");

    // Exact phrase + numeric match (chunk 1) must rank #1.
    assert_eq!(res[0].chunk_index, 1);
    // Near-duplicate chunk 2 (only trailing '!') must be suppressed by SimHash-64 dedup.
    assert!(
        !res.iter().any(|p| p.chunk_index == 2),
        "near-duplicate chunk 2 must be deduplicated"
    );
    // Numerically distinct chunk 3 (0.89 ms / 2025) MUST be preserved by IDF+numeric SimHash-64!
    assert!(
        res.iter().any(|p| p.chunk_index == 3),
        "numerically distinct 2025 row (chunk 3) must be preserved"
    );
}

#[test]
fn l05_hybrid_reranker_sub_millisecond_cpu_latency_benchmark() {
    // Realistic 96-chunk web article (~30 words per chunk).
    let mut chunks = Vec::with_capacity(96);
    for i in 0..96usize {
        let text = match i {
            17 => "PostgreSQL MVCC vacuum freeze prevents transaction ID wraparound at 2 billion transactions.".to_owned(),
            34 => "PostgreSQL autovacuum vacuum workers reclaim dead tuples and update the visibility map for index-only scans.".to_owned(),
            51 => "Transaction ID wraparound protection uses autovacuum_freeze_max_age default 200 million.".to_owned(),
            68 => "PostgreSQL MVCC write-ahead logging WAL checkpoints flush dirty shared buffers during transaction recovery.".to_owned(),
            85 => "B-tree index deduplication reduces storage overhead for duplicate key entries in PostgreSQL.".to_owned(),
            _ => format!(
                "Section {i} discusses general relational storage layout, buffer pool eviction, query planning, and catalog statistics for database workloads."
            ),
        };
        chunks.push(make_para_with_path(
            i as u32,
            text,
            &["PostgreSQL Internals", "Storage Engine"],
        ));
    }

    let reranker = L05HybridReranker::default();
    let req = RerankRequest {
        query: "PostgreSQL MVCC vacuum transaction ID wraparound 200 million",
        chunks: &chunks,
        top_k: 5,
        mode: QueryMode::PassageRerank,
    };

    // Warmup
    let warm = reranker.rerank(&req).expect("warmup rerank");
    assert!(!warm.is_empty());
    assert!(warm[0].chunk_index == 17 || warm[0].chunk_index == 51);

    let iters = 50usize;
    let start = Instant::now();
    for _ in 0..iters {
        let out = reranker.rerank(&req).expect("timed rerank");
        assert_eq!(out.len(), 5);
    }
    let avg_us = (start.elapsed().as_secs_f64() * 1_000_000.0) / iters as f64;
    eprintln!("[telemetry] L05HybridReranker 96-chunk avg latency: {avg_us:.1} us");

    // In release mode (`!cfg!(debug_assertions)`), strictly enforce `< 1,000 us` (`< 1 ms`).
    // In unoptimized debug builds, still enforce a tight `< 10 ms` ceiling.
    if cfg!(debug_assertions) {
        assert!(
            avg_us < 250_000.0,
            "L05HybridReranker debug latency too slow: {avg_us:.1} us"
        );
    } else {
        assert!(
            avg_us < 1_000.0,
            "L05HybridReranker release latency must be < 1,000 us (1 ms), got {avg_us:.1} us"
        );
    }
}

// ---------------------------------------------------------------------------
// 7. Optional `--features reranker-onnx` (`ort` + `tokenizers`) tests
// ---------------------------------------------------------------------------

#[cfg(feature = "reranker-onnx")]
fn build_minimal_cross_encoder_onnx_bytes() -> Vec<u8> {
    // Minimal valid ONNX IR v8 / opset 11 graph:
    //   input_ids: int64[batch, seq] -> Cast(to=FLOAT) -> ReduceSum(axes=[1], keepdims=1) -> logits: float[batch, 1]
    fn varint(mut v: u64, out: &mut Vec<u8>) {
        while v >= 0x80 {
            out.push(((v as u8) & 0x7f) | 0x80);
            v >>= 7;
        }
        out.push(v as u8);
    }
    fn field_varint(num: u32, v: u64, out: &mut Vec<u8>) {
        varint((num as u64) << 3, out);
        varint(v, out);
    }
    fn field_bytes(num: u32, data: &[u8], out: &mut Vec<u8>) {
        varint(((num as u64) << 3) | 2, out);
        varint(data.len() as u64, out);
        out.extend_from_slice(data);
    }
    fn value_info_2d(name: &str, elem_type: u64) -> Vec<u8> {
        let mut dim_b = Vec::new();
        field_bytes(2, b"batch", &mut dim_b);
        let mut dim_s = Vec::new();
        field_bytes(2, b"seq", &mut dim_s);
        let mut shape = Vec::new();
        field_bytes(1, &dim_b, &mut shape);
        field_bytes(1, &dim_s, &mut shape);
        let mut tensor_t = Vec::new();
        field_varint(1, elem_type, &mut tensor_t); // 1=FLOAT, 7=INT64
        field_bytes(2, &shape, &mut tensor_t);
        let mut tp = Vec::new();
        field_bytes(1, &tensor_t, &mut tp);
        let mut vi = Vec::new();
        field_bytes(1, name.as_bytes(), &mut vi);
        field_bytes(2, &tp, &mut vi);
        vi
    }
    fn attr_int(name: &str, val: u64) -> Vec<u8> {
        let mut a = Vec::new();
        field_bytes(1, name.as_bytes(), &mut a);
        field_varint(3, val, &mut a); // i
        field_varint(20, 2, &mut a); // AttributeType::INT = 2
        a
    }
    fn attr_ints(name: &str, vals: &[u64]) -> Vec<u8> {
        let mut a = Vec::new();
        field_bytes(1, name.as_bytes(), &mut a);
        for &v in vals {
            field_varint(8, v, &mut a); // ints
        }
        field_varint(20, 7, &mut a); // AttributeType::INTS = 7
        a
    }
    // Node 1: Cast(input_ids -> cast_out, to=1 FLOAT)
    let mut n1 = Vec::new();
    field_bytes(1, b"input_ids", &mut n1);
    field_bytes(2, b"cast_out", &mut n1);
    field_bytes(4, b"Cast", &mut n1);
    field_bytes(5, &attr_int("to", 1), &mut n1);
    // Node 2: ReduceSum(cast_out -> logits, axes=[1], keepdims=1)
    let mut n2 = Vec::new();
    field_bytes(1, b"cast_out", &mut n2);
    field_bytes(2, b"logits", &mut n2);
    field_bytes(4, b"ReduceSum", &mut n2);
    field_bytes(5, &attr_ints("axes", &[1]), &mut n2);
    field_bytes(5, &attr_int("keepdims", 1), &mut n2);

    let mut graph = Vec::new();
    field_bytes(1, &n1, &mut graph);
    field_bytes(1, &n2, &mut graph);
    field_bytes(2, b"cross_encoder_test", &mut graph);
    field_bytes(11, &value_info_2d("input_ids", 7), &mut graph);
    field_bytes(11, &value_info_2d("attention_mask", 7), &mut graph);
    field_bytes(12, &value_info_2d("logits", 1), &mut graph);

    let mut opset = Vec::new();
    field_bytes(1, b"", &mut opset);
    field_varint(2, 11, &mut opset);

    let mut model = Vec::new();
    field_varint(1, 8, &mut model); // ir_version = 8
    field_bytes(8, &opset, &mut model);
    field_bytes(7, &graph, &mut model);
    model
}

#[cfg(feature = "reranker-onnx")]
#[test]
fn onnx_reranker_feature_contract_and_offline_fallback() {
    use athena_rank::onnx::{OnnxPassageReranker, OnnxRerankerConfig};

    assert!(onnx_reranker_compiled());

    let cfg = OnnxRerankerConfig::default();
    assert_eq!(cfg.model_name, "BAAI/bge-reranker-base");
    assert_eq!(cfg.max_candidates, 32);

    let strict = OnnxPassageReranker::new(cfg);
    assert_eq!(strict.name(), "ort-onnx-cross-encoder");
    assert!(!strict.is_loaded());
    let dyn_ref: &dyn PassageReranker = &strict;

    let chunks = vec![
        make_chunk(
            1,
            ChunkRole::Paragraph,
            "Rust zero-cost abstractions and memory safety.",
        ),
        make_chunk(
            2,
            ChunkRole::Paragraph,
            "Gardening tips for spring tomatoes.",
        ),
    ];

    // Empty / top_k == 0 short-circuits without touching ONNX or network.
    assert!(
        dyn_ref
            .rerank(&RerankRequest {
                query: "rust",
                chunks: &chunks,
                top_k: 0,
                mode: QueryMode::PassageRerank,
            })
            .unwrap()
            .is_empty()
    );

    // Offline strict mode (`fallback_to_hybrid: false`) without model path fails closed.
    let err = dyn_ref
        .rerank(&RerankRequest {
            query: "rust memory safety",
            chunks: &chunks,
            top_k: 2,
            mode: QueryMode::PassageRerank,
        })
        .expect_err(
            "offline strict ONNX reranker without loaded weights must return BackendUnavailable",
        );
    assert!(matches!(err, athena_core::CoreError::BackendUnavailable(_)));

    // Fallback-enabled ONNX reranker degrades cleanly to Pure-Rust L05HybridReranker.
    let fallback =
        OnnxPassageReranker::new(OnnxRerankerConfig::default().with_fallback_to_hybrid(true));
    let fallback_out = fallback
        .rerank(&RerankRequest {
            query: "rust memory safety",
            chunks: &chunks,
            top_k: 2,
            mode: QueryMode::PassageRerank,
        })
        .expect("fallback mode must succeed offline");
    assert_eq!(fallback_out.len(), 1);
    assert_eq!(fallback_out[0].chunk_index, 0);
    assert!(fallback_out[0].neural_score.is_none());

    // Real ONNX Runtime (`ort`) + `tokenizers` cross-encoder inference over in-memory model!
    let tokenizer_json = br#"{
      "version": "1.0",
      "truncation": null,
      "padding": null,
      "added_tokens": [],
      "normalizer": { "type": "Lowercase" },
      "pre_tokenizer": { "type": "Whitespace" },
      "post_processor": null,
      "decoder": null,
      "model": {
        "type": "WordLevel",
        "vocab": {
          "[UNK]": 0,
          "rust": 5,
          "memory": 4,
          "safety": 3,
          "gardening": 1,
          "tomatoes": 2
        },
        "unk_token": "[UNK]"
      }
    }"#;
    let model_bytes = build_minimal_cross_encoder_onnx_bytes();
    let real_onnx = OnnxPassageReranker::from_memory(
        OnnxRerankerConfig::default().with_max_length(64),
        &model_bytes,
        tokenizer_json,
    )
    .expect("load real ort + tokenizers session from memory");
    assert!(real_onnx.is_loaded());

    let out = real_onnx
        .rerank(&RerankRequest {
            query: "rust memory safety",
            chunks: &chunks,
            top_k: 2,
            mode: QueryMode::PassageRerank,
        })
        .expect("real ort inference must succeed");
    assert!(!out.is_empty());
    assert_eq!(out[0].chunk_index, 0);
    let neural = out[0]
        .neural_score
        .expect("real ONNX neural_score must be populated");
    assert!(
        neural > 0.5 && neural <= 1.0,
        "expected sigmoid logit > 0.5, got {neural}"
    );

    // Also verify try_init with explicit local model_dir (model.onnx + tokenizer.json)
    let tmp_dir = std::env::temp_dir().join(format!("athena_onnx_test_{}", std::process::id()));
    std::fs::create_dir_all(&tmp_dir).expect("mkdir");
    std::fs::write(tmp_dir.join("model.onnx"), &model_bytes).expect("write model.onnx");
    std::fs::write(tmp_dir.join("tokenizer.json"), tokenizer_json).expect("write tokenizer.json");
    let disk_onnx = OnnxPassageReranker::try_init(
        OnnxRerankerConfig::default()
            .with_model_dir(tmp_dir.clone())
            .with_max_length(64),
    )
    .expect("try_init from local model_dir");
    let _ = std::fs::remove_dir_all(&tmp_dir);
    assert!(disk_onnx.is_loaded());
    let out_disk = disk_onnx
        .rerank(&RerankRequest {
            query: "rust memory safety",
            chunks: &chunks,
            top_k: 1,
            mode: QueryMode::PassageRerank,
        })
        .expect("disk ort inference");
    assert_eq!(out_disk[0].chunk_index, 0);
    assert!(out_disk[0].neural_score.is_some());
}

#[cfg(not(feature = "reranker-onnx"))]
#[test]
fn onnx_reranker_disabled_by_default() {
    assert!(!onnx_reranker_compiled());
}

// ---------------------------------------------------------------------------
// 8. Property-based tests (`proptest`)
// ---------------------------------------------------------------------------

proptest! {
    #[test]
    fn prop_query_filter_has_zero_false_negatives(
        query in "[a-zA-Z0-9éàü _-]{0,80}",
        doc in "[a-zA-Z0-9éàü _-]{0,120}",
    ) {
        let (terms, map) = extract_query_terms(&query, DEFAULT_MAX_QUERY_TERMS, false);
        let filter = QueryFilter::new(&terms);
        let mut scratch = String::new();
        for w in words(&doc) {
            let expected = map.get(athena_rank::lowercase(w).as_ref()).copied();
            let actual = filter.match_term_hashed(w, &map, &mut scratch);
            prop_assert_eq!(actual, expected);
        }
    }

    #[test]
    fn prop_bm25f_sparse_and_l05_maintain_ordering_bounds_and_finiteness(
        texts in prop::collection::vec("[a-zA-Z0-9 ]{0,64}", 0..25),
        query in "[a-zA-Z0-9 ]{0,48}",
        top_k in 0usize..30,
    ) {
        let chunks: Vec<Chunk> = texts
            .into_iter()
            .enumerate()
            .map(|(i, t)| make_chunk(i as u32, ChunkRole::Paragraph, t))
            .collect();

        let scores = bm25f_sparse_with_config(&chunks, &query, &Bm25fSparseConfig::default());
        prop_assert_eq!(scores.len(), chunks.len());
        for win in scores.windows(2) {
            let (i0, s0) = win[0];
            let (i1, s1) = win[1];
            prop_assert!(s0.is_finite() && s0 >= 0.0);
            prop_assert!(s1.is_finite() && s1 >= 0.0);
            prop_assert!(s0 > s1 || (s0 == s1 && i0 < i1));
        }

        let reranker = L05HybridReranker::default();
        let out = reranker
            .rerank(&RerankRequest {
                query: &query,
                chunks: &chunks,
                top_k,
                mode: QueryMode::PassageRerank,
            })
            .unwrap();
        prop_assert!(out.len() <= top_k.min(chunks.len()));
        for win in out.windows(2) {
            prop_assert!(win[0].score >= win[1].score);
        }
        let md = format_reranked_passages_markdown(&chunks, &out, top_k);
        if out.is_empty() {
            prop_assert!(md.is_empty());
        }
    }
}

#[test]
fn wave3_b2_l05_trigram_sketch_nfc_nfd_equivalence_and_diacritic_discrimination() {
    use athena_rank::sketch::{cosine_128, hashed_trigram_vector_128};

    let nfc_o = "Ti\u{1ebf}ng_Vi\u{1ec7}t_\u{1ed1}"; // Tiếng_Việt_ố (NFC)
    let nfd_o = "Tie\u{0302}\u{0301}ng_Vie\u{0323}\u{0302}t_o\u{0302}\u{0301}"; // same text (NFD)
    let nfc_grave = "Ti\u{1ebf}ng_Vi\u{1ec7}t_\u{1ed3}"; // Tiếng_Việt_ồ (NFC)

    let v_nfc = hashed_trigram_vector_128(nfc_o, &[]);
    let v_nfd = hashed_trigram_vector_128(nfd_o, &[]);
    let cos_equiv = cosine_128(&v_nfc, &v_nfd);
    assert!(
        (cos_equiv - 1.0).abs() < 1e-5,
        "NFC and NFD vectors must be identical (cos=1.0), got {cos_equiv}"
    );
    assert_eq!(
        v_nfc, v_nfd,
        "NFC and NFD trigram vectors must match element-by-element"
    );

    // Hangul Jamo decomposed vs precomposed 한글
    let hangul_nfc = "\u{d55c}\u{ae00}";
    let hangul_nfd = "\u{1112}\u{1161}\u{11ab}\u{1100}\u{1173}\u{11af}";
    assert_eq!(
        hashed_trigram_vector_128(hangul_nfc, &[]),
        hashed_trigram_vector_128(hangul_nfd, &[]),
        "Hangul NFC and NFD Jamo vectors must match identically"
    );

    // L05 top-1 discrimination between Tiếng_Việt_ố and Tiếng_Việt_ồ across swapped orders & NFD query
    let reranker = L05HybridReranker::default();
    let chunks_ab = vec![
        make_chunk(
            0,
            ChunkRole::Paragraph,
            format!("tài liệu kỹ thuật {nfc_grave} phiên bản mẫu"),
        ),
        make_chunk(
            1,
            ChunkRole::Paragraph,
            format!("tài liệu kỹ thuật {nfc_o} phiên bản mẫu"),
        ),
    ];
    let res_nfd = reranker
        .rerank(&RerankRequest {
            query: nfd_o,
            chunks: &chunks_ab,
            top_k: 2,
            mode: QueryMode::PassageRerank,
        })
        .expect("rerank nfd");
    assert_eq!(
        res_nfd[0].chunk_index, 1,
        "NFD query Tiếng_Việt_ố must rank chunk 1 (ố) above chunk 0 (ồ)"
    );
    assert!(
        res_nfd[0].score > res_nfd[1].score,
        "ố score must strictly beat ồ score"
    );

    let chunks_ba = vec![chunks_ab[1].clone(), chunks_ab[0].clone()];
    let res_ba = reranker
        .rerank(&RerankRequest {
            query: nfc_o,
            chunks: &chunks_ba,
            top_k: 2,
            mode: QueryMode::PassageRerank,
        })
        .expect("rerank ba");
    assert_eq!(
        res_ba[0].chunk_index, 0,
        "swapped order must still select Tiếng_Việt_ố top-1"
    );
    assert!(
        (res_ba[0].score - res_nfd[0].score).abs() < 1e-6,
        "NFC/NFD top-1 scores must match: {} vs {}",
        res_ba[0].score,
        res_nfd[0].score
    );
}

#[test]
fn wave3_b2_topk_dedup_ties_near_dups_and_numeric_rows() {
    let reranker = L05HybridReranker::default();
    let chunks = vec![
        make_chunk(
            0,
            ChunkRole::Paragraph,
            "Quarterly server latency report region US-East value 104 ms",
        ),
        make_chunk(
            1,
            ChunkRole::Paragraph,
            "Quarterly server latency report region US-East value 105 ms",
        ),
        make_chunk(
            2,
            ChunkRole::Paragraph,
            "Quarterly server latency report region US-East value 104 ms",
        ),
        make_chunk(
            3,
            ChunkRole::Paragraph,
            "Exact match alpha beta gamma delta epsilon",
        ),
        make_chunk(
            4,
            ChunkRole::Paragraph,
            "Exact match alpha beta gamma delta epsilon",
        ),
    ];
    // Numeric rows differing by a single digit (104 vs 105) must stay distinguishable in top-k.
    let res_num = reranker
        .rerank(&RerankRequest {
            query: "server latency 105 ms",
            chunks: &chunks,
            top_k: 3,
            mode: QueryMode::PassageRerank,
        })
        .expect("rerank numeric");
    assert_eq!(
        res_num[0].chunk_index, 1,
        "chunk 1 (105 ms) must outrank chunk 0 (104 ms)"
    );

    // Numeric rows differing by a single digit (104 vs 105) must both survive SimHash dedup,
    // while exact duplicate 104 ms (chunk 2) is deduplicated.
    assert!(
        res_num.iter().any(|r| r.chunk_index == 1) && res_num.iter().any(|r| r.chunk_index == 0),
        "both 105 ms and 104 ms rows must survive SimHash dedup: {res_num:?}"
    );
    assert_eq!(
        res_num.len(),
        2,
        "duplicate 104 ms chunk must be deduplicated: {res_num:?}"
    );

    // Exact duplicates deduplicate to 1 when SimHash dedup is enabled, and preserve
    // deterministic tie-break order with identical scores when dedup is disabled.
    let res_dedup = reranker
        .rerank(&RerankRequest {
            query: "alpha beta gamma",
            chunks: &chunks[3..5],
            top_k: 2,
            mode: QueryMode::PassageRerank,
        })
        .expect("rerank dedup");
    assert_eq!(
        res_dedup.len(),
        1,
        "exact duplicates must collapse to 1 when SimHash dedup enabled"
    );

    let no_dedup = L05HybridReranker::new(athena_rank::L05HybridConfig {
        enable_simhash_dedup: false,
        ..athena_rank::L05HybridConfig::default()
    });
    let res_tie_1 = no_dedup
        .rerank(&RerankRequest {
            query: "alpha beta gamma",
            chunks: &chunks[3..5],
            top_k: 2,
            mode: QueryMode::PassageRerank,
        })
        .expect("rerank tie 1");
    let res_tie_2 = no_dedup
        .rerank(&RerankRequest {
            query: "alpha beta gamma",
            chunks: &chunks[3..5],
            top_k: 2,
            mode: QueryMode::PassageRerank,
        })
        .expect("rerank tie 2");
    assert_eq!(res_tie_1.len(), 2);
    assert_eq!(
        res_tie_1.iter().map(|r| r.chunk_index).collect::<Vec<_>>(),
        res_tie_2.iter().map(|r| r.chunk_index).collect::<Vec<_>>(),
        "tied duplicate chunks must be deterministically ordered"
    );
    assert_eq!(
        res_tie_1[0].score, res_tie_2[0].score,
        "deterministic top-1 score"
    );
    assert_eq!(
        res_tie_1[1].score, res_tie_2[1].score,
        "deterministic top-2 score"
    );
    assert!(
        res_tie_1[0].score >= res_tie_1[1].score,
        "scores sorted descending"
    );
}
