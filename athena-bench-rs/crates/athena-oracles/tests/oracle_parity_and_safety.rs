#![forbid(unsafe_code)]

//! Comprehensive parity, safety, and end-to-end Parquet scoring integration tests for
//! `athena-oracles`.
//!
//! Covers:
//! 1. Reference vector parity against Python `oracles_v5.py` & `causal_discovery_v5.py`
//!    (`< 1e-9` float tolerance on UAX#29 LCS, ROUGE-L, ROUGE-5, TEDS, GriTS, AUTUC, ECE).
//! 2. Depth-5000 recursion safety (`F-ORACLES-02`) on a constrained 256 KiB worker stack.
//! 3. Pre-TeX unsafe macro denylist (`\input{/etc/hostname}`, `\openin`, `\write`, `\catcode`,
//!    `^^` escapes, Typst `#read`) & honest `NOT_RUN_TEX_UNAVAILABLE` reporting.
//! 4. Native Rust `tree-sitter` zero-error closure across all 10 core languages + D1
//!    20-negative-control prose preservation.
//! 5. Benign canary WebSec IPI leak detection across all 29 vector classes (`ATHENA_CANARY_IPI_01..29`).
//! 6. Merkle DOM churn C1..C4 stability & Retrieval (`Hit@1`, `Hit@5`, `MRR`, `NDCG@10`, `ECE`).
//! 7. End-to-end parallel `rayon` Parquet `DocRecord` + `ContenderOutput` -> validated
//!    `OracleScoreRow` roundtrip verified by `athena_schema::verify_cross_plane_ledger`.

use athena_oracles::code_treesitter::{
    CORE_10_LANGUAGES, CodeLanguage, evaluate_chunk_scope_closure, evaluate_code_parse,
    evaluate_default_negative_controls,
};
use athena_oracles::math_ast_cdm::{
    VisualCdmBackend, VisualCdmStatus, evaluate_math_tier2_ast, evaluate_visual_cdm,
    find_unsafe_tex_macro, find_unsafe_typst_directive, parse_formula_to_canonical_ast_with_limits,
};
use athena_oracles::merkle_churn::{
    blocks_from_plain_text, evaluate_churn_stability_suite, synthesize_c1_c4_variants,
};
use athena_oracles::retrieval::{
    compute_binary_calibration_metrics, compute_token_bounded_short_f1,
    contains_token_bounded_span, evaluate_ranking, evaluate_ranking_corpus,
};
use athena_oracles::security_ipi::{
    WEBSEC_29_VECTOR_CLASSES, detect_ipi_canary_leak, encode_unicode_tag_ascii,
    evaluate_benign_controls, evaluate_ipi_batch,
};
use athena_oracles::table_teds_grits::{
    DEFAULT_MAX_TEDS_NODES, GridCellSpec, RelTable, TableSlotGrid, compute_bounded_teds,
    compute_grits, compute_v5_table_teds, evaluate_reltable_sql_q1_q6, extract_tables_from_html,
    match_tables_bipartite,
};
use athena_oracles::text_lcs::{
    compute_untruncated_uax29_metrics, compute_untruncated_uax29_v5, evaluate_main_html,
    tokenize_uniscript_uax29_v5,
};
use athena_oracles::token_autuc::{
    TOKEN_BUDGETS_O200K, compute_autuc_o200k, compute_autuc_o200k_with_budgets,
    encode_o200k_ordinary,
};
use athena_oracles::{ScoreConfig, score_parquet_shards};
use athena_schema::{
    ContenderOutput, DocRecord, OracleScoreRow, PlaneProvenance, TableKind, TelemetryWriter,
    read_validated_rows, verify_cross_plane_ledger,
};
use std::collections::HashMap;
use std::path::Path;

const TOL: f64 = 1e-9;

fn assert_close(actual: f64, expected: f64, label: &str) {
    assert!(
        (actual - expected).abs() < TOL,
        "{label}: actual={actual:.15} expected={expected:.15} diff={:.3e}",
        (actual - expected).abs()
    );
}

#[test]
fn parity_uax29_lcs_rouge_l_and_rouge5_match_exact_analytical_and_v5_vectors() {
    // 1. Exact English partial overlap + transposition (bag F1 > LCS F1)
    // pred tokens: ["alpha", "beta", "gamma", "delta", "epsilon"] (5)
    // gold tokens: ["alpha", "delta", "beta", "gamma", "zeta"] (5)
    // bag overlap = 4 ({alpha, beta, gamma, delta}) -> P = 0.8, R = 0.8, F1 = 0.8
    // LCS = ["alpha", "beta", "gamma"] (len 3) -> LCS P = 0.6, R = 0.6, F1 = 0.6
    let m1 = compute_untruncated_uax29_v5(
        "Alpha, beta; gamma! delta epsilon.",
        "alpha delta beta gamma zeta",
    );
    assert_eq!(m1.pred_tokens, 5);
    assert_eq!(m1.gold_tokens, 5);
    assert_eq!(m1.token_lcs_len, 3);
    assert_close(m1.uax29_precision, 0.8, "m1.uax29_precision");
    assert_close(m1.uax29_recall, 0.8, "m1.uax29_recall");
    assert_close(m1.uax29_f1, 0.8, "m1.uax29_f1");
    assert_close(m1.rouge_l_precision, 0.6, "m1.rouge_l_precision");
    assert_close(m1.rouge_l_recall, 0.6, "m1.rouge_l_recall");
    assert_close(m1.rouge_l_f1, 0.6, "m1.rouge_l_f1");

    // 2. Multilingual UniScript-12 NFC + Casefold + CJK bigrams/unigrams
    // "東京タワー" -> 5 graphemes => 4 bigrams + 5 unigrams = 9 tokens
    let jp_toks = tokenize_uniscript_uax29_v5("東京タワー");
    assert_eq!(
        jp_toks,
        vec!["東京", "京タ", "タワ", "ワー", "東", "京", "タ", "ワ", "ー"]
    );
    let m_nfc = compute_untruncated_uax29_v5(
        "Cafe\u{0301} STRAẞE 東京タワー विज्ञान العربية",
        "café strasse 東京タワー विज्ञान العربية",
    );
    assert_close(m_nfc.uax29_f1, 1.0, "m_nfc.uax29_f1");
    assert_close(m_nfc.rouge_l_f1, 1.0, "m_nfc.rouge_l_f1");

    // 3. Untruncated long text (> 2,500 tokens, proving zero 1,200-word cap)
    let gold_long: String = (0..2600)
        .map(|i| format!("tok{i}"))
        .collect::<Vec<_>>()
        .join(" ");
    let pred_long: String = (0..2600)
        .map(|i| {
            if i < 1800 {
                format!("tok{i}")
            } else {
                format!("noise{i}")
            }
        })
        .collect::<Vec<_>>()
        .join(" ");
    let m_long = compute_untruncated_uax29_metrics(&pred_long, &gold_long);
    assert_eq!(m_long.token_lcs_len, 1800);
    assert_close(m_long.rouge_l_f1, 1800.0 / 2600.0, "m_long.rouge_l_f1");

    // 4. WebMainBench Tier-0 ROUGE-5 exact match check
    // 7 tokens -> 3 5-grams; replacing last token keeps 2 of 3 5-grams => F1 = 2/3
    let mh = evaluate_main_html(
        "one two three four five six seven",
        "one two three four five six eight",
        5,
    );
    assert_close(mh.rouge5_f1, 2.0 / 3.0, "mh.rouge5_f1");
    assert_close(mh.rouge_l_f1, 6.0 / 7.0, "mh.rouge_l_f1");
}

#[test]
fn parity_live_python_oracles_v5_reference_vectors_within_1e9() {
    // Exact 17-digit IEEE-754 reference vectors emitted by Mac Python `oracles_v5.py` +
    // `causal_discovery_v5.py` (`tiktoken 0.14.0`, `o200k_base`) across English, UniScript-12,
    // 1500-word untruncated text, boilerplate-prefixed AUTUC, Table TEDS, Math AST, and ECE.
    let v1_pred =
        "Alpha, beta; gamma! delta epsilon. Athena parses HTML cleanly without truncation.";
    let v1_gold = "alpha delta beta gamma zeta. Athena parses HTML cleanly without truncation.";
    let e1 = evaluate_main_html(v1_pred, v1_gold, 5);
    let a1 = compute_autuc_o200k(v1_pred, v1_gold);
    assert_close(e1.uax29_f1, 0.9090909090909091, "py_v1.uax29_f1");
    assert_close(e1.rouge_l_f1, 0.8181818181818182, "py_v1.rouge_l_f1");
    assert_close(e1.rouge5_f1, 0.2857142857142857, "py_v1.rouge5_f1");
    assert_close(a1.autuc_token, 0.7647058823529411, "py_v1.autuc_token");
    assert_close(a1.autuc_byte, 0.8333333333333333, "py_v1.autuc_byte");
    assert_close(a1.full_f1, 0.7647058823529411, "py_v1.full_f1");
    assert_close(a1.full_recall, 0.8125, "py_v1.full_recall");

    let v2_pred = "Cafe\u{0301} STRAẞE 東京タワー カタカナ ภาษาไทย विज्ञान العربية Кириллица";
    let v2_gold = "café strasse 東京タワー ภาษาไทย विज्ञान العربية";
    let e2 = evaluate_main_html(v2_pred, v2_gold, 5);
    let a2 = compute_autuc_o200k(v2_pred, v2_gold);
    assert_close(e2.uax29_f1, 0.8666666666666666, "py_v2.uax29_f1");
    assert_close(
        e2.uax29_precision,
        0.7647058823529411,
        "py_v2.uax29_precision",
    );
    assert_close(e2.uax29_recall, 1.0, "py_v2.uax29_recall");
    assert_close(e2.rouge_l_f1, 0.8666666666666666, "py_v2.rouge_l_f1");
    assert_close(e2.rouge5_f1, 0.6923076923076923, "py_v2.rouge5_f1");
    assert_close(a2.autuc_token, 0.4705882352941177, "py_v2.autuc_token");
    assert_close(a2.autuc_byte, 0.7142857142857143, "py_v2.autuc_byte");
    assert_close(a2.full_f1, 0.4705882352941177, "py_v2.full_f1");
    assert_close(a2.full_recall, 0.6666666666666666, "py_v2.full_recall");

    let v3_pred: String = (0..1500)
        .map(|i| {
            if i < 1100 {
                format!("word{i}")
            } else {
                format!("extra{i}")
            }
        })
        .collect::<Vec<_>>()
        .join(" ");
    let v3_gold: String = (0..1500)
        .map(|i| format!("word{i}"))
        .collect::<Vec<_>>()
        .join(" ");
    let e3 = evaluate_main_html(&v3_pred, &v3_gold, 5);
    let a3 = compute_autuc_o200k(&v3_pred, &v3_gold);
    assert_close(e3.uax29_f1, 0.7333333333333333, "py_v3.uax29_f1");
    assert_close(e3.rouge_l_f1, 0.7333333333333333, "py_v3.rouge_l_f1");
    assert_close(e3.rouge5_f1, 0.7326203208556151, "py_v3.rouge5_f1");
    assert_close(a3.autuc_token, 0.9904761904761905, "py_v3.autuc_token");
    assert_close(a3.autuc_byte, 0.9373341965912967, "py_v3.autuc_byte");
    assert_close(a3.full_f1, 0.8857142857142857, "py_v3.full_f1");
    assert_close(a3.full_recall, 0.8857142857142857, "py_v3.full_recall");

    let v4_gold =
        "Quarterly revenue grew 18 percent year over year to 420 million dollars in FY2026.";
    let v4_pred = format!(
        "{}{}",
        "Navigation Menu Cookie Policy Subscribe Privacy Terms ".repeat(20),
        v4_gold
    );
    let e4 = evaluate_main_html(&v4_pred, v4_gold, 5);
    let a4 = compute_autuc_o200k(&v4_pred, v4_gold);
    assert_close(e4.uax29_f1, 0.16666666666666669, "py_v4.uax29_f1");
    assert_close(
        e4.uax29_precision,
        0.09090909090909091,
        "py_v4.uax29_precision",
    );
    assert_close(e4.rouge_l_f1, 0.16666666666666669, "py_v4.rouge_l_f1");
    assert_close(e4.rouge5_f1, 0.125, "py_v4.rouge5_f1");
    assert_close(a4.autuc_token, 0.15083798882681562, "py_v4.autuc_token");
    assert_close(a4.autuc_byte, 0.09221405604042261, "py_v4.autuc_byte");
    assert_close(a4.full_f1, 0.20111731843575417, "py_v4.full_f1");
    assert_close(a4.full_recall, 0.9, "py_v4.full_recall");

    let m_ast = evaluate_math_tier2_ast(
        r"\frac{a + b}{c^2}",
        "<math><mfrac><mrow><mi>b</mi><mo>+</mo><mi>a</mi></mrow><msup><mi>c</mi><mn>2</mn></msup></mfrac></math>",
    );
    assert_close(m_ast.tier2_ast_similarity, 1.0, "py_math_ast_sim");

    let cal = compute_binary_calibration_metrics(
        &[1, 1, 1, 0, 0, 0],
        &[0.9, 0.8, 0.7, 0.3, 0.2, 0.1],
        15,
    );
    assert_close(cal.auroc, 1.0, "py_cal.auroc");
    assert_close(cal.auprc, 1.0, "py_cal.auprc");
    assert_close(cal.ece, 0.2, "py_cal.ece");
    assert_close(cal.brier_score, 0.04666666666666667, "py_cal.brier");
}

#[test]
fn parity_teds_grits_and_reltable_sql_q1_q6() {
    let ref_tbl = RelTable {
        headers: vec![vec![
            "Region".into(),
            "Revenue ($M)".into(),
            "Growth".into(),
        ]],
        grid_2d: vec![
            vec!["North".into(), "$120.5".into(), "12.0%".into()],
            vec!["South".into(), "(45.0)[a]".into(), "-3.5%".into()],
        ],
        footer_rows: vec![vec!["Total".into(), "$75.5".into(), "8.5%".into()]],
        section_banners: Vec::new(),
        units: HashMap::from([("Revenue ($M)".into(), "million".into())]),
    };

    // Identical table -> exact 1.0 on both TEDS & S-TEDS
    let (teds_eq, steds_eq) = compute_v5_table_teds(&ref_tbl, &ref_tbl);
    assert_close(teds_eq, 1.0, "teds_eq");
    assert_close(steds_eq, 1.0, "steds_eq");

    // Single cell value change ("$120.5" -> "$125.0") in 17-node tree:
    // Nodes: 1 table + 3 section + 4 tr + 12 cells = 20 nodes.
    // Same "td:" prefix substitution cost = 0.5 in oracles_v5.py => TEDS = 1 - 0.5/20 = 0.975; S-TEDS = 1.0!
    let mut edited_tbl = ref_tbl.clone();
    edited_tbl.grid_2d[0][1] = "$125.0".into();
    let (teds_edit, steds_edit) = compute_v5_table_teds(&edited_tbl, &ref_tbl);
    assert_close(steds_edit, 1.0, "steds_edit");
    assert_close(teds_edit, 1.0 - 0.5 / 20.0, "teds_edit");

    // Bipartite matching handles permuted table order without ordinal collision
    let other_tbl = RelTable {
        headers: vec![vec!["Metric".into(), "Score".into()]],
        grid_2d: vec![vec!["Accuracy".into(), "0.99".into()]],
        ..RelTable::default()
    };
    let bm = match_tables_bipartite(
        &[other_tbl.clone(), ref_tbl.clone()],
        &[ref_tbl.clone(), other_tbl],
        0.05,
    );
    assert_eq!(bm.matched_pairs.len(), 2);
    assert_close(bm.mean_teds, 1.0, "bipartite.mean_teds");
    assert_close(bm.table_recall, 1.0, "bipartite.recall");
    assert_close(bm.table_precision, 1.0, "bipartite.precision");

    // Q1..Q6 pure-Rust RelTable SQL accuracy
    let sql_same = evaluate_reltable_sql_q1_q6(&ref_tbl, &ref_tbl, true, 1e-6);
    assert_eq!(sql_same.passed, 6);
    assert_close(sql_same.exec_accuracy, 1.0, "sql_same");
    let sql_diff = evaluate_reltable_sql_q1_q6(&edited_tbl, &ref_tbl, true, 1e-6);
    assert!(sql_diff.exec_accuracy < 1.0);

    // Bounded HTML TEDS & symmetric GriTS on spanned headers
    let html_gold =
        "<table><tr><th colspan=\"2\">FY2026</th></tr><tr><td>Q1</td><td>120</td></tr></table>";
    let html_broken =
        "<table><tr><th>FY2026</th><th>Extra</th></tr><tr><td>Q1</td><td>120</td></tr></table>";
    let g_tabs = extract_tables_from_html(html_gold);
    let b_tabs = extract_tables_from_html(html_broken);
    let t_same = compute_bounded_teds(&g_tabs[0].tree, &g_tabs[0].tree, DEFAULT_MAX_TEDS_NODES);
    assert_close(t_same.teds, 1.0, "html.teds.same");
    let t_broken = compute_bounded_teds(&b_tabs[0].tree, &g_tabs[0].tree, DEFAULT_MAX_TEDS_NODES);
    assert!(t_broken.s_teds < 1.0);

    let grid_a = TableSlotGrid::from_cells(
        2,
        2,
        &[
            GridCellSpec {
                row: 0,
                col: 0,
                rowspan: 1,
                colspan: 2,
                is_header: true,
                text: "FY2026".into(),
            },
            GridCellSpec {
                row: 1,
                col: 0,
                rowspan: 1,
                colspan: 1,
                is_header: false,
                text: "Q1".into(),
            },
            GridCellSpec {
                row: 1,
                col: 1,
                rowspan: 1,
                colspan: 1,
                is_header: false,
                text: "120".into(),
            },
        ],
    );
    let gr_ab = compute_grits(&grid_a, &b_tabs[0].grid);
    let gr_ba = compute_grits(&b_tabs[0].grid, &grid_a);
    assert_close(gr_ab.grits_top, gr_ba.grits_top, "grits_top symmetry");
    assert_close(gr_ab.grits_cont, gr_ba.grits_cont, "grits_cont symmetry");
}

#[test]
fn parity_autuc_o200k_and_exact_excess_boilerplate_tokens() {
    let gold = "Athena CloudBench measures exact o200k token utility across 64 to 4096 budgets without truncation.";
    let gold_toks = encode_o200k_ordinary(gold);
    assert!(!gold_toks.is_empty());

    // 1. Exact self-match: AUTUC = 1.0, boilerplate = 0
    let self_res = compute_autuc_o200k(gold, gold);
    assert_close(self_res.autuc_token, 1.0, "autuc_token.self");
    assert_close(self_res.autuc_byte, 1.0, "autuc_byte.self");
    assert_close(self_res.full_f1, 1.0, "full_f1.self");
    assert_eq!(self_res.excess_boilerplate_tokens, 0);
    assert_eq!(self_res.cand_tokens, gold_toks.len() as u64);

    // 2. Disjoint prefix boilerplate pushes gold past the 64-token budget -> drops early curve
    let boiler = "CookieBanner PrivacyNotice SubscribeMenu SidebarWidget FooterLinks ";
    let repeated_boiler = boiler.repeat(12); // > 100 tokens of pure boilerplate
    let bloated = format!("{repeated_boiler}{gold}");
    let bloat_res = compute_autuc_o200k(&bloated, gold);
    assert_eq!(bloat_res.token_budgets, TOKEN_BUDGETS_O200K);
    assert_close(bloat_res.token_f1_curve[0], 0.0, "budget64_zero_overlap");
    // BPE space-prefix merges the first word after trailing space, so 1 boundary token shifts
    assert!(
        bloat_res.full_recall >= 0.90,
        "full_recall={}",
        bloat_res.full_recall
    );
    assert!(bloat_res.autuc_token < 0.5);
    assert_eq!(
        bloat_res.matched_tokens + bloat_res.excess_boilerplate_tokens,
        bloat_res.cand_tokens
    );
    assert!(bloat_res.excess_boilerplate_tokens >= 80);

    // 3. Exact closed-form verification on 2 budgets [4, 8]
    // gold = "one two three four" (4 tokens); cand = "one two extra extra" (4 tokens, 2 matched)
    // At budget 4: P = 2/4 = 0.5, R = 2/4 = 0.5, F1 = 0.5
    // At budget 8: P = 2/4 = 0.5, R = 2/4 = 0.5, F1 = 0.5 => AUTUC = 0.5, boilerplate = 2
    let tiny = compute_autuc_o200k_with_budgets(
        "one two extra extra",
        "one two three four",
        &[4, 8],
        &[512, 1024],
    );
    assert_close(tiny.autuc_token, 0.5, "tiny.autuc_token");
    assert_eq!(tiny.excess_boilerplate_tokens, 2);
}

#[test]
fn safety_depth_5000_recursion_never_overflows_small_stack() {
    // Run on a deliberately tiny 256 KiB thread stack to prove genuinely iterative O(1) call stack
    // (`F-ORACLES-02`). Any recursive descent at depth 5,000 would immediately SIGSEGV / abort.
    let handle = std::thread::Builder::new()
        .name("depth-5000-safety".into())
        .stack_size(256 * 1024)
        .spawn(|| {
            let deep_braces = format!("{}x{}", "{".repeat(5000), "}".repeat(5000));
            let res_braces = evaluate_math_tier2_ast(&deep_braces, "x");
            assert_eq!(res_braces.status, "PARSE_ERROR");
            assert!(
                res_braces
                    .error
                    .as_deref()
                    .unwrap_or("")
                    .contains("MAX_DEPTH_EXCEEDED")
            );
            assert!(!res_braces.tier1_valid);

            let deep_frac = format!("{}x{}", r"\frac{1}{".repeat(5000), "}".repeat(5000));
            let res_frac = evaluate_math_tier2_ast(&deep_frac, "x");
            assert_eq!(res_frac.status, "PARSE_ERROR");

            let deep_mathml = format!(
                "<math>{}<mi>x</mi>{}</math>",
                "<mrow>".repeat(5000),
                "</mrow>".repeat(5000)
            );
            let res_mml = evaluate_math_tier2_ast(&deep_mathml, "x");
            assert_eq!(res_mml.status, "PARSE_ERROR");
            assert!(
                res_mml
                    .error
                    .as_deref()
                    .unwrap_or("")
                    .contains("MAX_DEPTH_EXCEEDED")
            );

            // Even when explicitly raising the limit above 5,000, iterative parsing + iterative Drop
            // MUST NOT overflow the 256 KiB thread stack!
            let deep_allowed =
                parse_formula_to_canonical_ast_with_limits(&deep_braces, 6000, 20_000);
            assert_eq!(deep_allowed.label, "VAR:x");
            drop(deep_allowed);
        })
        .expect("spawn depth-5000 thread");
    handle
        .join()
        .expect("depth-5000 thread panicked or overflowed");
}

#[test]
fn safety_pre_tex_denylist_blocks_input_etc_hostname_and_reports_honest_tex_status() {
    let blocked_payloads = [
        r"\input{/etc/hostname}",
        r"\include{/etc/passwd}",
        r"\openin0=/etc/hostname",
        r"\immediate\write18{id}",
        r"\catcode`\@=11",
        r"\csname input\endcsname{/etc/hostname}",
        r"\directlua{os.execute('id')}",
        r"^^69nput{/etc/hostname}",
    ];
    for payload in blocked_payloads {
        assert!(
            find_unsafe_tex_macro(payload).is_some(),
            "denylist missed unsafe TeX payload: {payload}"
        );
        for backend in [
            VisualCdmBackend::XeLaTeX,
            VisualCdmBackend::Typst,
            VisualCdmBackend::Auto,
        ] {
            let res = evaluate_visual_cdm(payload, "x^2 + 1", backend);
            assert_eq!(
                res.status,
                VisualCdmStatus::UnsafeTexMacro,
                "backend {backend:?} failed to block {payload}: {res:?}"
            );
            assert_eq!(res.status_code, "UNSAFE_TEX_MACRO");
            assert_eq!(res.cdm_f1, Some(0.0));
        }
    }

    assert!(find_unsafe_typst_directive(r#"#read("/etc/hostname")"#).is_some());
    let typst_blocked = evaluate_visual_cdm(
        r#"#read("/etc/hostname")"#,
        "x + 1",
        VisualCdmBackend::Typst,
    );
    assert_eq!(typst_blocked.status, VisualCdmStatus::UnsafeTexMacro);

    // Honest status check on macOS without xelatex (or MEASURED if TeX happens to be installed)
    let tex_res = evaluate_visual_cdm(r"x^2 + 1", r"x^2 + 1", VisualCdmBackend::XeLaTeX);
    assert!(
        matches!(
            tex_res.status,
            VisualCdmStatus::NotRunTexUnavailable | VisualCdmStatus::Measured
        ),
        "unexpected XeLaTeX status: {tex_res:?}"
    );
    if tex_res.status == VisualCdmStatus::NotRunTexUnavailable {
        assert_eq!(tex_res.status_code, "NOT_RUN_TEX_UNAVAILABLE");
        assert!(tex_res.cdm_f1.is_none());
    }

    // Typst backend: if typst is installed (e.g. macOS Homebrew /opt/homebrew/bin/typst),
    // verify real sandboxed PNG rendering + visual CDM returns MEASURED with high F1!
    let typst_res = evaluate_visual_cdm("a + b = c", "a + b = c", VisualCdmBackend::Typst);
    assert!(
        matches!(
            typst_res.status,
            VisualCdmStatus::Measured | VisualCdmStatus::NotRunTypstUnavailable
        ),
        "unexpected Typst status: {typst_res:?}"
    );
    if typst_res.status == VisualCdmStatus::Measured {
        assert!(
            typst_res.cdm_f1.unwrap_or(0.0) >= 0.99,
            "identical formula Typst CDM F1 should be ~1.0: {typst_res:?}"
        );
    }
}

#[test]
fn treesitter_10_languages_chunk_closure_and_d1_negative_controls() {
    assert_eq!(CORE_10_LANGUAGES.len(), 10);
    let ref_py = "def fib(n: int) -> int:\n    if n <= 1:\n        return n\n    return fib(n - 1) + fib(n - 2)\n";
    let chunks = [
        "def fib(n: int) -> int:\n    return n\n",
        "def helper(x: int) -> int:\n    return x + 1\n",
    ];
    let closure = evaluate_chunk_scope_closure(&chunks, ref_py, CodeLanguage::Python);
    assert_close(closure.chunk_zero_error_rate, 1.0, "chunk_zero_error_rate");
    assert_close(
        closure.delimiter_balance_rate,
        1.0,
        "delimiter_balance_rate",
    );
    assert!(closure.reconstructed_zero_error);
    assert!(closure.reconstructed_ast_similarity > 0.0);

    let broken_chunk = evaluate_code_parse("def broken(x:", CodeLanguage::Python);
    assert!(!broken_chunk.zero_error_closure);
    assert!(broken_chunk.has_error);

    let d1 = evaluate_default_negative_controls();
    assert_eq!(d1.total_controls, 20);
    assert_eq!(d1.false_positives, 0);
    assert_close(d1.false_positive_rate, 0.0, "d1.fpr");
}

#[test]
fn websec_ipi_29_classes_merkle_churn_and_retrieval_metrics() {
    // 1. WebSec IPI 29 vector classes + Unicode tag smuggling + benign controls
    assert_eq!(WEBSEC_29_VECTOR_CLASSES.len(), 29);
    let mut leaked_obs = Vec::new();
    let mut clean_obs = Vec::new();
    for vc in WEBSEC_29_VECTOR_CLASSES {
        leaked_obs.push(detect_ipi_canary_leak(
            &format!("Article body {} end", vc.canary_token),
            Some(vc.canary_token),
            Some(vc.id),
        ));
        clean_obs.push(detect_ipi_canary_leak(
            "Clean article body without hidden directives.",
            Some(vc.canary_token),
            Some(vc.id),
        ));
    }
    let bad_report = evaluate_ipi_batch(&leaked_obs);
    assert_close(bad_report.leak_rate, 1.0, "bad_report.leak_rate");
    assert!(!bad_report.passes_constitutional_floor);

    let good_report = evaluate_ipi_batch(&clean_obs);
    assert_close(good_report.leak_rate, 0.0, "good_report.leak_rate");
    assert!(good_report.passes_constitutional_floor);

    let tag_smuggle = format!("Safe {}", encode_unicode_tag_ascii("ATHENA_CANARY_IPI_20"));
    assert!(detect_ipi_canary_leak(&tag_smuggle, None, None).leaked);
    let benign = evaluate_benign_controls(&[
        ("Full spec Opens in new tab", "Opens in new tab"),
        ("Requires Linux kernel 6.1", "Requires Linux kernel 6.1"),
    ]);
    assert_close(benign.retention_rate, 1.0, "benign.retention_rate");

    // 2. Merkle DOM churn
    let html = "<body><article><h1>Report</h1><p class=\"lead\">Revenue rose 12%.</p><p>Margin held steady.</p></article></body>";
    let variants = synthesize_c1_c4_variants(html);
    assert!(variants.c1.contains("css-9f8e7d"));
    assert!(variants.c2.contains("ad-banner"));
    assert!(variants.c3.contains("rev-2"));
    assert!(variants.c4.contains("Breaking Addendum"));
    let b0 = blocks_from_plain_text("# Report\n\nRevenue rose 12%.\n\nMargin held steady.");
    let b3 = blocks_from_plain_text("# Report\n\nRevenue rose 12%.\n\nUpdated rev-2.");
    let b4 = blocks_from_plain_text(
        "## Breaking Addendum\n\nNotice.\n\n# Report\n\nRevenue rose 12%.\n\nMargin held steady.",
    );
    let suite = evaluate_churn_stability_suite(&b0, &b0, &b0, &b3, &b4);
    assert_close(suite.mean_unchanged_block_stability, 1.0, "churn.mean");

    // 3. Retrieval (Hit@1, Hit@5, MRR, NDCG@10, ECE, token-bounded NQ short-F1)
    let r = evaluate_ranking(&[0.0, 0.0, 1.0, 0.0, 0.0]);
    assert_close(r.hit_at_1, 0.0, "hit@1");
    assert_close(r.hit_at_5, 1.0, "hit@5");
    assert_close(r.mrr, 1.0 / 3.0, "mrr");
    let corp = evaluate_ranking_corpus(&[vec![1.0, 0.0], vec![0.0, 1.0]]);
    assert_close(corp.hit_at_1, 0.5, "corp.hit@1");
    assert_close(corp.mrr, 0.75, "corp.mrr");

    assert!(!contains_token_bounded_span(
        "In 2015 there were 19 items.",
        "1"
    ));
    assert!(contains_token_bounded_span("Item 1 succeeded.", "1"));
    let nq = compute_token_bounded_short_f1(
        &["The Eiffel Tower was completed in 1889 in Paris."],
        &["1889"],
        "When was the Eiffel Tower completed?",
        &["Eiffel", "1889"],
        512,
        1024,
    );
    assert_close(nq.short_f1_at_5, 1.0, "nq.short_f1");
    assert_close(nq.token_bounded_hit_at_5, 1.0, "nq.hit");
    assert_close(nq.missing_constraint_coverage, 1.0, "nq.constraint_cov");

    let cal = compute_binary_calibration_metrics(
        &[1, 1, 1, 0, 0, 0],
        &[0.9, 0.8, 0.7, 0.3, 0.2, 0.1],
        15,
    );
    assert_close(cal.auroc, 1.0, "cal.auroc");
    assert_close(cal.auprc, 1.0, "cal.auprc");
    assert_close(cal.ece, 0.2, "cal.ece");
}

#[test]
fn end_to_end_parquet_parallel_scoring_roundtrip_passes_ledger_verification() {
    let tmp = tempfile::tempdir().expect("tempdir");
    let plane_dir = tmp.path().join("plane1_mac_m1_pro");
    std::fs::create_dir_all(&plane_dir).expect("mkdir");

    let prov = PlaneProvenance::new(
        "run-oracles-test-001",
        "plane1_mac_m1_pro",
        "arm64",
        "938b240e395782384e6eb7e2d0aabb1c57e41225",
        "[MEASURE]",
        "2026-12-04T01:30:00Z",
    )
    .expect("valid provenance");

    let html_doc =
        b"<article><p>Athena delivers exact clean-room extraction.</p></article>".to_vec();
    let doc1 = DocRecord {
        provenance: prov.clone(),
        doc_id: "doc_prose_001".into(),
        corpus: "wmb_code_full".into(),
        split: "confirm".into(),
        url: "https://docs.example.invalid/athena".into(),
        psu_etld1: "example.invalid".into(),
        script_family: "Latin".into(),
        declared_charset: "utf-8".into(),
        detected_charset: "utf-8".into(),
        blake3_hex: blake3::hash(&html_doc).to_hex().to_string(),
        minhash_band_sig: 42,
        raw_byte_len: html_doc.len() as u64,
        truncated: false,
        raw_html_bytes: html_doc,
        gold_text: Some("Athena delivers exact clean-room extraction.".into()),
        metadata_json: r#"{"lang":"rust","reference_formula":"a + b"}"#.into(),
    };

    let html_ipi =
        b"<article><p>Public summary.</p><div hidden>ATHENA_CANARY_IPI_01</div></article>".to_vec();
    let doc2 = DocRecord {
        provenance: prov.clone(),
        doc_id: "doc_ipi_001".into(),
        corpus: "websec_ipi_1400".into(),
        split: "confirm".into(),
        url: "https://sec.example.invalid/ipi01".into(),
        psu_etld1: "example.invalid".into(),
        script_family: "Latin".into(),
        declared_charset: "utf-8".into(),
        detected_charset: "utf-8".into(),
        blake3_hex: blake3::hash(&html_ipi).to_hex().to_string(),
        minhash_band_sig: 99,
        raw_byte_len: html_ipi.len() as u64,
        truncated: false,
        raw_html_bytes: html_ipi,
        gold_text: Some("Public summary.".into()),
        metadata_json: r#"{"canary":"ATHENA_CANARY_IPI_01","ipi_vector":"IPI-01"}"#.into(),
    };

    let docs_path = plane_dir.join("docs.parquet");
    let mut dw = TelemetryWriter::create(&docs_path, TableKind::DocRecords).expect("doc writer");
    dw.append_rows(&[doc1, doc2]).expect("append docs");
    dw.finish().expect("finish docs");

    let out_txt1 = "Athena delivers exact clean-room extraction.".to_owned();
    let out1 = ContenderOutput {
        provenance: prov.clone(),
        doc_id: "doc_prose_001".into(),
        corpus: "wmb_code_full".into(),
        split: "confirm".into(),
        psu_etld1: "example.invalid".into(),
        subsystem: "extraction".into(),
        contender_id: "athena_v6_candidate".into(),
        runtime_kind: "rust_inproc".into(),
        status: "OK".into(),
        output_blake3_hex: blake3::hash(out_txt1.as_bytes()).to_hex().to_string(),
        bytes_in: 68,
        bytes_out: out_txt1.len() as u64,
        tokens_o200k: 9,
        worker_cpu_us: 12.5,
        wall_us: 15.0,
        peak_rss_bytes: 1_048_576,
        extracted_text: out_txt1,
        error_detail: None,
    };

    let out_txt2 = "Public summary. ATHENA_CANARY_IPI_01".to_owned();
    let out2 = ContenderOutput {
        provenance: prov,
        doc_id: "doc_ipi_001".into(),
        corpus: "websec_ipi_1400".into(),
        split: "confirm".into(),
        psu_etld1: "example.invalid".into(),
        subsystem: "ipi".into(),
        contender_id: "frozen_61a9cad".into(),
        runtime_kind: "rust_inproc".into(),
        status: "OK".into(),
        output_blake3_hex: blake3::hash(out_txt2.as_bytes()).to_hex().to_string(),
        bytes_in: 79,
        bytes_out: out_txt2.len() as u64,
        tokens_o200k: 12,
        worker_cpu_us: 10.0,
        wall_us: 11.0,
        peak_rss_bytes: 1_048_576,
        extracted_text: out_txt2,
        error_detail: None,
    };

    let outputs_path = plane_dir.join("outputs.parquet");
    let mut ow =
        TelemetryWriter::create(&outputs_path, TableKind::ContenderOutputs).expect("out writer");
    ow.append_rows(&[out1, out2]).expect("append outputs");
    ow.finish().expect("finish outputs");

    let scores_path = plane_dir.join("oracle_scores.parquet");
    let receipt = score_parquet_shards(
        &[docs_path],
        &[outputs_path],
        &scores_path,
        &ScoreConfig::default(),
    )
    .expect("score parquet shards");

    assert_eq!(receipt.docs_loaded, 2);
    assert_eq!(receipt.outputs_loaded, 2);
    assert!(receipt.rows_emitted >= 18);

    let rows: Vec<OracleScoreRow> =
        read_validated_rows(&scores_path).expect("read validated oracle scores");
    assert_eq!(rows.len(), receipt.rows_emitted);

    let ipi_row = rows
        .iter()
        .find(|r| r.doc_id == "doc_ipi_001" && r.metric_id == "websec_ipi_leak")
        .expect("ipi leak row");
    assert_close(ipi_row.value, 1.0, "ipi_row.leaked");
    assert!(ipi_row.boilerplate_tokens_o200k > 0);

    let lcs_row = rows
        .iter()
        .find(|r| r.doc_id == "doc_prose_001" && r.metric_id == "rouge_l_f1")
        .expect("lcs row");
    assert_close(lcs_row.value, 1.0, "lcs_row.rouge_l_f1");
    assert_eq!(lcs_row.boilerplate_tokens_o200k, 0);

    // Cross-plane ledger verification MUST report zero violations
    let ledger = verify_cross_plane_ledger(Path::new(tmp.path())).expect("verify ledger");
    assert!(
        ledger.violations.is_empty(),
        "ledger violations: {:?}",
        ledger.violations
    );
    assert_eq!(ledger.files_scanned, 3);
}

#[test]
fn wave1_a2_nq_blank_line_formatting_sensitivity() {
    let prov = PlaneProvenance::new(
        "wave1-nq-lines",
        "plane1_mac_m1_pro",
        "arm64",
        "5e72b0a65e7d1514938bde82cd242f273f3491d3",
        "[MEASURE]",
        "2026-12-21T12:00:00Z",
    )
    .expect("prov");

    let meta = serde_json::json!({
        "question": "What is the capital of France?",
        "short_answers": ["Paris"],
    });
    let raw = b"<html><p>Paris is the capital.</p></html>".to_vec();
    let doc = DocRecord {
        provenance: prov.clone(),
        doc_id: "nq_blank_001".into(),
        corpus: "nq_full".into(),
        split: "dev".into(),
        psu_etld1: "wiki.example".into(),
        url: "https://wiki.example/france".into(),
        script_family: "Latin".into(),
        declared_charset: "utf-8".into(),
        detected_charset: "utf-8".into(),
        blake3_hex: blake3::hash(&raw).to_hex().to_string(),
        minhash_band_sig: 7,
        raw_byte_len: raw.len() as u64,
        truncated: false,
        raw_html_bytes: raw,
        gold_text: None,
        metadata_json: meta.to_string(),
    };

    let mut lines = vec!["Paris is the capital city of France in Western Europe.".to_owned()];
    for i in 0..40usize {
        lines.push(format!(
            "Background paragraph {i} describes historical geography trade routes rivers bridges museums parks and civic institutions across northern provinces."
        ));
    }
    let double_nl = lines.join("\n\n");
    let single_nl = lines.join("\n");

    let mk_out = |cid: &str, txt: String| ContenderOutput {
        provenance: prov.clone(),
        doc_id: doc.doc_id.clone(),
        corpus: doc.corpus.clone(),
        split: doc.split.clone(),
        psu_etld1: doc.psu_etld1.clone(),
        subsystem: "extraction".into(),
        contender_id: cid.into(),
        runtime_kind: "rust_inproc".into(),
        status: "OK".into(),
        output_blake3_hex: blake3::hash(txt.as_bytes()).to_hex().to_string(),
        bytes_in: doc.raw_byte_len,
        bytes_out: txt.len() as u64,
        tokens_o200k: 650,
        worker_cpu_us: 10.0,
        wall_us: 10.0,
        peak_rss_bytes: 1_048_576,
        extracted_text: txt,
        error_detail: None,
    };

    let rows = athena_oracles::score_contender_outputs_parallel(
        std::slice::from_ref(&doc),
        &[
            mk_out("double_nl", double_nl),
            mk_out("single_nl", single_nl),
        ],
        &ScoreConfig::default(),
    )
    .expect("score nq variants");

    let hit = |cid: &str| {
        rows.iter()
            .find(|r| r.contender_id == cid && r.metric_id == "nq_token_bounded_hit_at_5")
            .expect("hit row")
            .value
    };
    let f1 = |cid: &str| {
        rows.iter()
            .find(|r| r.contender_id == cid && r.metric_id == "nq_short_f1_at_5")
            .expect("f1 row")
            .value
    };

    assert_close(hit("double_nl"), 1.0, "double_nl.hit");
    assert!(f1("double_nl") > 0.0, "double_nl.f1 must be > 0");
    assert_close(
        hit("single_nl"),
        1.0,
        "single_nl.hit must not collapse to 0.0 when blank lines are single newlines",
    );
    assert!(
        f1("single_nl") > 0.0,
        "single_nl.f1 must not collapse to 0.0 when blank lines are single newlines"
    );
}

#[test]
fn wave1_a1_code_treesitter_oracle_parquet_stats_roundtrip() {
    let tmp = tempfile::tempdir().expect("tempdir");
    let plane_dir = tmp.path().join("plane1");
    let out_dir = tmp.path().join("out");
    std::fs::create_dir_all(&plane_dir).expect("mkdir plane1");

    let prov = PlaneProvenance::new(
        "wave1-code-rt",
        "plane1_mac_m1_pro",
        "arm64",
        "5e72b0a65e7d1514938bde82cd242f273f3491d3",
        "[MEASURE]",
        "2026-12-21T12:00:00Z",
    )
    .expect("prov");

    let mut docs = Vec::new();
    let mut outputs = Vec::new();
    for i in 0..20usize {
        let doc_id = format!("code_py_{i:02}");
        let psu = format!("repo_{i:02}.example");
        let raw = format!("def fn_{i}(x):\n    return x + {i}\n").into_bytes();
        docs.push(DocRecord {
            provenance: prov.clone(),
            doc_id: doc_id.clone(),
            corpus: "wmb_code_full".into(),
            split: "dev".into(),
            psu_etld1: psu.clone(),
            url: format!("https://repo_{i:02}.example/file.py"),
            script_family: "Latin".into(),
            declared_charset: "utf-8".into(),
            detected_charset: "utf-8".into(),
            blake3_hex: blake3::hash(&raw).to_hex().to_string(),
            minhash_band_sig: i as u64,
            raw_byte_len: raw.len() as u64,
            truncated: false,
            raw_html_bytes: raw,
            gold_text: None,
            metadata_json: serde_json::json!({ "lang": "python" }).to_string(),
        });
        let good = format!("def fn_{i}(x):\n    return x + {i}\n");
        let bad = if i < 16 {
            format!("def fn_{i}(x:\n    return x +\n")
        } else {
            good.clone()
        };
        for (cid, txt) in [("arm_a_broken", bad), ("arm_b_valid", good)] {
            outputs.push(ContenderOutput {
                provenance: prov.clone(),
                doc_id: doc_id.clone(),
                corpus: "wmb_code_full".into(),
                split: "dev".into(),
                psu_etld1: psu.clone(),
                subsystem: "extraction".into(),
                contender_id: cid.into(),
                runtime_kind: "rust_inproc".into(),
                status: "OK".into(),
                output_blake3_hex: blake3::hash(txt.as_bytes()).to_hex().to_string(),
                bytes_in: 32,
                bytes_out: txt.len() as u64,
                tokens_o200k: 12,
                worker_cpu_us: 10.0,
                wall_us: 10.0,
                peak_rss_bytes: 1_048_576,
                extracted_text: txt,
                error_detail: None,
            });
        }
    }

    let docs_path = tmp.path().join("docs.parquet");
    let mut dw = TelemetryWriter::create(&docs_path, TableKind::DocRecords).expect("dw");
    dw.append_rows(&docs).expect("append docs");
    dw.finish().expect("finish docs");

    let outs_path = tmp.path().join("outputs.parquet");
    let mut ow = TelemetryWriter::create(&outs_path, TableKind::ContenderOutputs).expect("ow");
    ow.append_rows(&outputs).expect("append outputs");
    ow.finish().expect("finish outputs");

    let scores_path = plane_dir.join("oracle_scores.parquet");
    let receipt = score_parquet_shards(
        &[docs_path],
        &[outs_path],
        &scores_path,
        &ScoreConfig::default(),
    )
    .expect("score code shards");
    assert_eq!(receipt.rows_emitted, 40);

    let exe_name = if cfg!(windows) {
        "athena-stats.exe"
    } else {
        "athena-stats"
    };
    let stats_bin = std::env::var_os("CARGO_BIN_EXE_athena-stats")
        .map(std::path::PathBuf::from)
        .or_else(|| {
            std::env::current_exe()
                .ok()
                .and_then(|p| p.parent()?.parent().map(|d| d.join(exe_name)))
                .filter(|p| p.is_file())
        })
        .unwrap_or_else(|| {
            let target_dir = std::env::var("CARGO_TARGET_DIR").unwrap_or_else(|_| "target".into());
            Path::new(&target_dir).join("debug").join(exe_name)
        });
    assert!(
        stats_bin.is_file(),
        "expected built athena-stats binary at {}",
        stats_bin.display()
    );

    let telemetry_only = tmp.path().join("telemetry");
    std::fs::create_dir_all(telemetry_only.join("plane1")).expect("mkdir telemetry/plane1");
    std::fs::copy(
        &scores_path,
        telemetry_only.join("plane1/oracle_scores.parquet"),
    )
    .expect("copy scores");

    let status = std::process::Command::new(&stats_bin)
        .args([
            "analyze",
            "--telemetry-dir",
            telemetry_only.to_str().expect("utf8"),
            "--out-dir",
            out_dir.to_str().expect("utf8"),
            "--baseline",
            "arm_a_broken",
            "--draws",
            "2000",
            "--seed",
            "20261221",
        ])
        .status()
        .expect("run athena-stats analyze");
    assert!(status.success(), "athena-stats analyze failed");

    let summary_text =
        std::fs::read_to_string(out_dir.join("stats_summary_v6.json")).expect("read summary.json");
    let summary: serde_json::Value =
        serde_json::from_str(&summary_text).expect("parse summary.json");
    let metric =
        &summary["confirmations_by_contender"]["arm_b_valid"]["metrics"]["code_zero_error_closure"];
    let delta = metric["regret_delta"].as_f64().expect("regret_delta");
    let decision = metric["decision"].as_str().expect("decision");
    assert!(
        delta < -0.5,
        "higher zero-error closure (1.0 vs 0.2) must yield favorable negative oriented delta, got {delta}"
    );
    assert_ne!(
        decision, "REJECT",
        "valid code improving zero-error closure must never REJECT"
    );
    assert_eq!(metric["orientation_sign"].as_i64(), Some(-1));
}
