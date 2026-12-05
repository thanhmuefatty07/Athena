#![forbid(unsafe_code)]

use athena_oracles::{
    code_treesitter::{
        CodeLanguage, check_delimiter_balance, evaluate_code_parse,
        evaluate_default_negative_controls, extract_fenced_code_blocks,
    },
    math_ast_cdm::evaluate_math_tier2_ast,
    table_teds_grits::{
        DEFAULT_MAX_TEDS_NODES, compute_bounded_teds, compute_grits, extract_tables_from_html,
        extract_tables_from_html_or_markdown,
    },
};
use athena_schema::{ContenderOutput, DocRecord, read_validated_rows};
use rayon::prelude::*;
use regex::Regex;
use serde_json::{Value, json};
use std::collections::{BTreeMap, HashMap};
use std::path::{Path, PathBuf};
use std::time::Instant;

fn collect_parquets(dir: &Path) -> Vec<PathBuf> {
    if dir.is_file() {
        return vec![dir.to_path_buf()];
    }
    let mut out = Vec::new();
    if let Ok(entries) = std::fs::read_dir(dir) {
        for e in entries.flatten() {
            let p = e.path();
            if p.extension().and_then(|s| s.to_str()) == Some("parquet") {
                out.push(p);
            }
        }
    }
    out.sort();
    out
}

fn load_docs(dir: &Path) -> Vec<DocRecord> {
    let mut all = Vec::new();
    for p in collect_parquets(dir) {
        let recs: Vec<DocRecord> = read_validated_rows(&p).expect("read doc parquet");
        all.extend(recs);
    }
    all
}

fn load_outputs(path: &Path) -> Vec<ContenderOutput> {
    let mut all = Vec::new();
    for p in collect_parquets(path) {
        let recs: Vec<ContenderOutput> = read_validated_rows(&p).expect("read outputs parquet");
        all.extend(recs);
    }
    all
}

fn html_unescape_basic(s: &str) -> String {
    s.replace("&lt;", "<")
        .replace("&gt;", ">")
        .replace("&amp;", "&")
        .replace("&quot;", "\"")
        .replace("&#39;", "'")
        .replace("&#x27;", "'")
}

fn extract_ref_tex_formulas(raw_html: &str, annot_re: &Regex) -> Vec<String> {
    let mut out = Vec::new();
    for cap in annot_re.captures_iter(raw_html) {
        if let Some(m) = cap.get(1) {
            let tex = html_unescape_basic(m.as_str()).trim().to_owned();
            if !tex.is_empty() {
                out.push(tex);
            }
        }
    }
    out
}

fn extract_candidate_formulas(text: &str, dollar_re: &Regex) -> Vec<String> {
    let mut out = Vec::new();
    for cap in dollar_re.captures_iter(text) {
        let raw = cap
            .get(1)
            .or_else(|| cap.get(2))
            .map(|m| m.as_str().trim())
            .unwrap_or("");
        if !raw.is_empty() {
            out.push(raw.to_owned());
        }
    }
    out
}

#[derive(Default)]
struct MathAgg {
    n_math_docs: usize,
    n_with_extracted_math: usize,
    n_tier1_valid: usize,
    sum_tier2_ast: f64,
    n_exact_ast: usize,
}

#[derive(Default)]
struct TableAgg {
    n_table_docs: usize,
    n_with_extracted_table: usize,
    sum_teds: f64,
    sum_s_teds: f64,
    sum_grits_top: f64,
    sum_grits_cont: f64,
}

#[derive(Default)]
struct CodeAgg {
    n_code_docs: usize,
    n_with_fenced_blocks: usize,
    n_blocks_parsed: usize,
    n_blocks_zero_error: usize,
    n_blocks_delim_balanced: usize,
    n_zero_error_docs: usize,
    n_delim_balanced_docs: usize,
    n_raw_fallback_zero_error_docs: usize,
    n_neg_ctrl_docs: usize,
    n_neg_ctrl_preserved: usize,
    sum_neg_ctrl_recall: f64,
}

fn main() {
    let t0 = Instant::now();
    let args: Vec<String> = std::env::args().collect();
    if args.len() < 4 {
        eprintln!("usage: eval_structured_vnext <curated_dir> <telem_dir> <out_json>");
        std::process::exit(2);
    }
    let curated_dir = PathBuf::from(&args[1]);
    let telem_dir = PathBuf::from(&args[2]);
    let out_json = PathBuf::from(&args[3]);

    let annot_re = Regex::new(
        r#"(?is)<annotation[^>]*encoding\s*=\s*["']application/x-tex["'][^>]*>(.*?)</annotation>"#,
    )
    .expect("annot regex");
    let dollar_re = Regex::new(r#"(?s)\$\$([^$]+?)\$\$|\$([^\n$]+?)\$"#).expect("dollar regex");

    // 1. Wikimedia confirm docs (Math & Spanned Tables)
    let wiki_docs = load_docs(&curated_dir.join("wikimedia_full"));
    let wiki_outputs = load_outputs(&telem_dir.join("wikimedia_full/contender_outputs.parquet"));

    struct WikiDocMeta {
        ref_formulas: Vec<String>,
        gold_tables: Vec<athena_oracles::table_teds_grits::ExtractedHtmlTable>,
        has_math: bool,
        has_spanned_table: bool,
    }

    let wiki_confirm_meta: HashMap<String, WikiDocMeta> = wiki_docs
        .par_iter()
        .filter(|d| d.split == "confirm")
        .filter_map(|d| {
            let meta: Value = serde_json::from_str(&d.metadata_json).ok()?;
            let has_math = meta
                .get("has_math")
                .and_then(Value::as_bool)
                .unwrap_or(false);
            let has_tbl = meta
                .get("has_spanned_table")
                .and_then(Value::as_bool)
                .unwrap_or(false);
            if !has_math && !has_tbl {
                return None;
            }
            let html = String::from_utf8_lossy(&d.raw_html_bytes);
            let ref_formulas = if has_math {
                extract_ref_tex_formulas(&html, &annot_re)
            } else {
                Vec::new()
            };
            let gold_tables = if has_tbl {
                extract_tables_from_html(&html)
                    .into_iter()
                    .filter(|t| t.grid.rows >= 2 && t.grid.cols >= 2)
                    .collect()
            } else {
                Vec::new()
            };
            Some((
                d.doc_id.clone(),
                WikiDocMeta {
                    ref_formulas,
                    gold_tables,
                    has_math,
                    has_spanned_table: has_tbl,
                },
            ))
        })
        .collect();

    let n_math_docs_ref = wiki_confirm_meta
        .values()
        .filter(|m| m.has_math && !m.ref_formulas.is_empty())
        .count();
    let n_tbl_docs_ref = wiki_confirm_meta
        .values()
        .filter(|m| m.has_spanned_table && !m.gold_tables.is_empty())
        .count();

    type MathObs = (bool, bool, f64, bool);
    type TableObs = (bool, f64, f64, f64, f64);
    type WikiEvalRow = (String, Option<MathObs>, Option<TableObs>, Option<TableObs>);

    let wiki_eval_rows: Vec<WikiEvalRow> = wiki_outputs
        .par_iter()
        .filter(|o| o.split == "confirm")
        .filter_map(|o| {
            let wm = wiki_confirm_meta.get(&o.doc_id)?;

            // Math evaluation
            let math_obs = if wm.has_math && !wm.ref_formulas.is_empty() {
                let cands = extract_candidate_formulas(&o.extracted_text, &dollar_re);
                // Fallback: if no $...$ delimiters, check raw extracted text for reference formulas directly (like 61a9cad/html5gum plaintext TeX)
                let ref_f = &wm.ref_formulas[0];
                if !cands.is_empty() {
                    // Best match against first reference formula among up to 32 extracted formulas
                    let mut best = evaluate_math_tier2_ast(&cands[0], ref_f);
                    for c in cands.iter().take(32) {
                        let m = evaluate_math_tier2_ast(c, ref_f);
                        if m.tier2_ast_similarity > best.tier2_ast_similarity {
                            best = m;
                            if best.exact_ast_match {
                                break;
                            }
                        }
                    }
                    Some((
                        true,
                        best.tier1_valid,
                        best.tier2_ast_similarity,
                        best.exact_ast_match,
                    ))
                } else {
                    // Check if exact raw TeX substring appears in extracted_text (plain text math dump)
                    let trimmed_ref = ref_f.trim();
                    if !trimmed_ref.is_empty() && o.extracted_text.contains(trimmed_ref) {
                        let m = evaluate_math_tier2_ast(trimmed_ref, ref_f);
                        Some((
                            true,
                            m.tier1_valid,
                            m.tier2_ast_similarity,
                            m.exact_ast_match,
                        ))
                    } else {
                        Some((false, false, 0.0, false))
                    }
                }
            } else {
                None
            };

            // Table evaluation: both first-table AND best-matched spanned table
            let (tbl_first_obs, tbl_best_obs) = if wm.has_spanned_table
                && !wm.gold_tables.is_empty()
            {
                let pred_tables = extract_tables_from_html_or_markdown(&o.extracted_text);
                if pred_tables.is_empty() {
                    (
                        Some((false, 0.0, 0.0, 0.0, 0.0)),
                        Some((false, 0.0, 0.0, 0.0, 0.0)),
                    )
                } else {
                    let gt0 = &wm.gold_tables[0];
                    let pt0 = &pred_tables[0];
                    let teds0 = compute_bounded_teds(&pt0.tree, &gt0.tree, DEFAULT_MAX_TEDS_NODES);
                    let grits0 = compute_grits(&pt0.grid, &gt0.grid);
                    let first_res = (
                        true,
                        teds0.teds,
                        teds0.s_teds,
                        grits0.grits_top,
                        grits0.grits_cont,
                    );

                    // Best match across first 4 gold tables x first 8 pred tables (Wikipedia pages often have an infobox/navbox before the target data table)
                    let mut best_res = first_res;
                    for gt in wm.gold_tables.iter().take(4) {
                        for pt in pred_tables.iter().take(8) {
                            let teds =
                                compute_bounded_teds(&pt.tree, &gt.tree, DEFAULT_MAX_TEDS_NODES);
                            let grits = compute_grits(&pt.grid, &gt.grid);
                            if teds.teds > best_res.1 {
                                best_res = (
                                    true,
                                    teds.teds,
                                    teds.s_teds,
                                    grits.grits_top,
                                    grits.grits_cont,
                                );
                            }
                        }
                    }
                    (Some(first_res), Some(best_res))
                }
            } else {
                (None, None)
            };

            Some((
                o.contender_id.clone(),
                math_obs,
                tbl_first_obs,
                tbl_best_obs,
            ))
        })
        .collect();

    let mut math_by_c: BTreeMap<String, MathAgg> = BTreeMap::new();
    let mut tbl_first_by_c: BTreeMap<String, TableAgg> = BTreeMap::new();
    let mut tbl_best_by_c: BTreeMap<String, TableAgg> = BTreeMap::new();

    for (cid, mo, tf, tb) in wiki_eval_rows {
        if let Some((has, t1, t2, exact)) = mo {
            let e = math_by_c.entry(cid.clone()).or_default();
            e.n_math_docs += 1;
            if has {
                e.n_with_extracted_math += 1;
            }
            if t1 {
                e.n_tier1_valid += 1;
            }
            e.sum_tier2_ast += t2;
            if exact {
                e.n_exact_ast += 1;
            }
        }
        if let Some((has, teds, steds, gtop, gcont)) = tf {
            let e = tbl_first_by_c.entry(cid.clone()).or_default();
            e.n_table_docs += 1;
            if has {
                e.n_with_extracted_table += 1;
            }
            e.sum_teds += teds;
            e.sum_s_teds += steds;
            e.sum_grits_top += gtop;
            e.sum_grits_cont += gcont;
        }
        if let Some((has, teds, steds, gtop, gcont)) = tb {
            let e = tbl_best_by_c.entry(cid).or_default();
            e.n_table_docs += 1;
            if has {
                e.n_with_extracted_table += 1;
            }
            e.sum_teds += teds;
            e.sum_s_teds += steds;
            e.sum_grits_top += gtop;
            e.sum_grits_cont += gcont;
        }
    }

    // 2. WMB Code confirm docs (n=420 code + n=117 neg ctrl)
    let wmb_docs = load_docs(&curated_dir.join("wmb_code_full"));
    let wmb_outputs = load_outputs(&telem_dir.join("wmb_code_full/contender_outputs.parquet"));

    struct WmbDocMeta {
        is_code: Option<bool>,
        code_lang: Option<String>,
        gold_text: Option<String>,
    }

    let wmb_confirm_meta: HashMap<String, WmbDocMeta> = wmb_docs
        .iter()
        .filter(|d| d.split == "confirm")
        .filter_map(|d| {
            let meta: Value = serde_json::from_str(&d.metadata_json).ok()?;
            let is_code = meta.get("is_code").and_then(Value::as_bool);
            let code_lang = meta
                .get("code_lang")
                .and_then(Value::as_str)
                .map(str::to_owned);
            is_code.map(|ic| {
                (
                    d.doc_id.clone(),
                    WmbDocMeta {
                        is_code: Some(ic),
                        code_lang,
                        gold_text: d.gold_text.clone(),
                    },
                )
            })
        })
        .collect();

    struct WmbEvalRow {
        cid: String,
        is_code: bool,
        has_fenced: bool,
        n_blocks: usize,
        n_blocks_zec: usize,
        n_blocks_bal: usize,
        doc_zec: bool,
        doc_bal: bool,
        raw_zec: bool,
        neg_preserved: bool,
        neg_recall: f64,
    }

    let wmb_eval_rows: Vec<WmbEvalRow> = wmb_outputs
        .par_iter()
        .filter(|o| o.split == "confirm")
        .filter_map(|o| {
            let wm = wmb_confirm_meta.get(&o.doc_id)?;
            match wm.is_code {
                Some(true) => {
                    let lang = wm
                        .code_lang
                        .as_deref()
                        .and_then(CodeLanguage::from_hint)
                        .unwrap_or(CodeLanguage::Python);
                    let fenced = extract_fenced_code_blocks(&o.extracted_text);
                    if fenced.is_empty() {
                        let raw_parse = evaluate_code_parse(&o.extracted_text, lang);
                        Some(WmbEvalRow {
                            cid: o.contender_id.clone(),
                            is_code: true,
                            has_fenced: false,
                            n_blocks: 0,
                            n_blocks_zec: 0,
                            n_blocks_bal: 0,
                            doc_zec: false,
                            doc_bal: false,
                            raw_zec: raw_parse.zero_error_closure,
                            neg_preserved: false,
                            neg_recall: 0.0,
                        })
                    } else {
                        let mut any_zec = false;
                        let mut any_bal = false;
                        let mut n_zec = 0usize;
                        let mut n_bal = 0usize;
                        for (fence_lang, body) in &fenced {
                            let use_lang = CodeLanguage::from_hint(fence_lang).unwrap_or(lang);
                            if check_delimiter_balance(body) {
                                any_bal = true;
                                n_bal += 1;
                            }
                            let p = evaluate_code_parse(body, use_lang);
                            if p.zero_error_closure {
                                any_zec = true;
                                n_zec += 1;
                            }
                        }
                        Some(WmbEvalRow {
                            cid: o.contender_id.clone(),
                            is_code: true,
                            has_fenced: true,
                            n_blocks: fenced.len(),
                            n_blocks_zec: n_zec,
                            n_blocks_bal: n_bal,
                            doc_zec: any_zec,
                            doc_bal: any_bal,
                            raw_zec: any_zec,
                            neg_preserved: false,
                            neg_recall: 0.0,
                        })
                    }
                }
                Some(false) => {
                    let recall = wm
                        .gold_text
                        .as_deref()
                        .map(|g| {
                            let mut gold_counts: HashMap<String, usize> = HashMap::new();
                            let mut g_total = 0usize;
                            for w in g
                                .split(|c: char| !c.is_alphanumeric())
                                .filter(|s| !s.is_empty())
                            {
                                *gold_counts.entry(w.to_lowercase()).or_insert(0) += 1;
                                g_total += 1;
                            }
                            if g_total == 0 {
                                return 1.0;
                            }
                            let mut pred_counts: HashMap<String, usize> = HashMap::new();
                            for w in o
                                .extracted_text
                                .split(|c: char| !c.is_alphanumeric())
                                .filter(|s| !s.is_empty())
                            {
                                *pred_counts.entry(w.to_lowercase()).or_insert(0) += 1;
                            }
                            let matched: usize = gold_counts
                                .iter()
                                .map(|(k, &gc)| gc.min(*pred_counts.get(k).unwrap_or(&0)))
                                .sum();
                            matched as f64 / g_total as f64
                        })
                        .unwrap_or(if o.extracted_text.trim().is_empty() {
                            0.0
                        } else {
                            1.0
                        });
                    Some(WmbEvalRow {
                        cid: o.contender_id.clone(),
                        is_code: false,
                        has_fenced: false,
                        n_blocks: 0,
                        n_blocks_zec: 0,
                        n_blocks_bal: 0,
                        doc_zec: false,
                        doc_bal: false,
                        raw_zec: false,
                        neg_preserved: recall >= 0.85,
                        neg_recall: recall,
                    })
                }
                None => None,
            }
        })
        .collect();

    let mut code_by_c: BTreeMap<String, CodeAgg> = BTreeMap::new();
    for r in wmb_eval_rows {
        let e = code_by_c.entry(r.cid).or_default();
        if r.is_code {
            e.n_code_docs += 1;
            if r.has_fenced {
                e.n_with_fenced_blocks += 1;
            }
            e.n_blocks_parsed += r.n_blocks;
            e.n_blocks_zero_error += r.n_blocks_zec;
            e.n_blocks_delim_balanced += r.n_blocks_bal;
            if r.doc_zec {
                e.n_zero_error_docs += 1;
            }
            if r.doc_bal {
                e.n_delim_balanced_docs += 1;
            }
            if r.raw_zec {
                e.n_raw_fallback_zero_error_docs += 1;
            }
        } else {
            e.n_neg_ctrl_docs += 1;
            if r.neg_preserved {
                e.n_neg_ctrl_preserved += 1;
            }
            e.sum_neg_ctrl_recall += r.neg_recall;
        }
    }

    let neg_rep = evaluate_default_negative_controls();

    let math_json: BTreeMap<String, Value> = math_by_c
        .into_iter()
        .map(|(k, v)| {
            let d = v.n_math_docs.max(1) as f64;
            (
                k,
                json!({
                    "n_math_docs": v.n_math_docs,
                    "n_with_extracted_math": v.n_with_extracted_math,
                    "formula_coverage_rate": v.n_with_extracted_math as f64 / d,
                    "tier1_valid_rate": v.n_tier1_valid as f64 / d,
                    "mean_tier2_ast_sim": v.sum_tier2_ast / d,
                    "exact_ast_match_rate": v.n_exact_ast as f64 / d,
                }),
            )
        })
        .collect();

    let tbl_to_json = |m: BTreeMap<String, TableAgg>| -> BTreeMap<String, Value> {
        m.into_iter()
            .map(|(k, v)| {
                let d = v.n_table_docs.max(1) as f64;
                (
                    k,
                    json!({
                        "n_table_docs": v.n_table_docs,
                        "n_with_extracted_table": v.n_with_extracted_table,
                        "table_recall_rate": v.n_with_extracted_table as f64 / d,
                        "mean_teds": v.sum_teds / d,
                        "mean_s_teds": v.sum_s_teds / d,
                        "mean_grits_top": v.sum_grits_top / d,
                        "mean_grits_cont": v.sum_grits_cont / d,
                    }),
                )
            })
            .collect()
    };

    let code_json: BTreeMap<String, Value> = code_by_c
        .into_iter()
        .map(|(k, v)| {
            let dc = v.n_code_docs.max(1) as f64;
            let df = v.n_with_fenced_blocks.max(1) as f64;
            let db = v.n_blocks_parsed.max(1) as f64;
            let dn = v.n_neg_ctrl_docs.max(1) as f64;
            (
                k,
                json!({
                    "n_code_docs": v.n_code_docs,
                    "n_with_fenced_blocks": v.n_with_fenced_blocks,
                    "fenced_coverage_rate": v.n_with_fenced_blocks as f64 / dc,
                    "n_blocks_parsed": v.n_blocks_parsed,
                    "per_block_zero_error_closure_rate": if v.n_blocks_parsed > 0 { v.n_blocks_zero_error as f64 / db } else { 0.0 },
                    "per_block_delimiter_balanced_rate": if v.n_blocks_parsed > 0 { v.n_blocks_delim_balanced as f64 / db } else { 0.0 },
                    "fenced_doc_zero_error_closure_rate": if v.n_with_fenced_blocks > 0 { v.n_zero_error_docs as f64 / df } else { 0.0 },
                    "zero_error_closure_rate": v.n_zero_error_docs as f64 / dc,
                    "delimiter_balanced_rate": v.n_delim_balanced_docs as f64 / dc,
                    "raw_or_fenced_zero_error_rate": v.n_raw_fallback_zero_error_docs as f64 / dc,
                    "n_neg_ctrl_docs": v.n_neg_ctrl_docs,
                    "neg_ctrl_preservation_rate": v.n_neg_ctrl_preserved as f64 / dn,
                    "neg_ctrl_mean_full_token_recall": v.sum_neg_ctrl_recall / dn,
                }),
            )
        })
        .collect();

    let report = json!({
        "schema_version": "athena_structured_oracles_vnext_1",
        "elapsed_s": t0.elapsed().as_secs_f64(),
        "wikimedia_confirm_math_docs": n_math_docs_ref,
        "wikimedia_confirm_table_docs": n_tbl_docs_ref,
        "default_d1_neg_ctrl_passed": neg_rep.total_controls.saturating_sub(neg_rep.false_positives),
        "default_d1_neg_ctrl_total": neg_rep.total_controls,
        "wikimedia_math_confirm": math_json,
        "wikimedia_table_confirm_first": tbl_to_json(tbl_first_by_c),
        "wikimedia_table_confirm_best_matched": tbl_to_json(tbl_best_by_c),
        "wmb_code_confirm": code_json,
    });

    if let Some(parent) = out_json.parent() {
        let _ = std::fs::create_dir_all(parent);
    }
    std::fs::write(
        &out_json,
        serde_json::to_string_pretty(&report).expect("serialize"),
    )
    .expect("write out_json");
    println!("{}", serde_json::to_string_pretty(&report).expect("pretty"));
}
