#![forbid(unsafe_code)]

//! Pure-Rust clean-room benchmark oracles for Athena-CloudBench v6 (`athena-oracles`).
//!
//! Modules:
//! - [`text_lcs`]: Untruncated UAX #29 tokenization, multi-limb bit-parallel LCS, ROUGE-L,
//!   ROUGE-n (`n = 5`), and Line-Break Boundary F1.
//! - [`table_teds_grits`]: Iterative Zhang-Shasha `S-TEDS`/`TEDS`, accelerated 2D-MSS
//!   `GriTS_Top`/`GriTS_Cont`, bipartite Hungarian table matching, HTML table extraction, and
//!   pure-Rust `RelTable` Q1..Q6 SQL execution accuracy.
//! - [`code_treesitter`]: Native compiled `tree-sitter` zero-error syntactic closure across
//!   10+ languages (`Rust, Python, JS, TS, Go, Java, C, C++, SQL, Bash, HTML, YAML`) plus
//!   20 D1 negative-control prose/TSV/ASCII-table checks.
//! - [`math_ast_cdm`]: Depth-bounded strictly iterative MathML/LaTeX canonical operator-AST
//!   similarity (immune to depth-5000 stack overflow `F-ORACLES-02`), pre-TeX unsafe macro
//!   denylist, and hardened `xelatex`/`typst` Visual CDM runner.
//! - [`token_autuc`]: Offline `tiktoken-rs` `o200k_base` AUTUC (`64..4096` tokens &
//!   `512..65536` bytes) + exact excess boilerplate token accounting for `athena-economics` Layer 6.
//! - [`security_ipi`]: Benign canary WebSec IPI leak detector across all 29 defensive vector
//!   classes (`ATHENA_CANARY_IPI_01`..`29`) + Unicode Tag/BiDi/zero-width/URI detectors.
//! - [`merkle_churn`]: Longitudinal `C1..C4` content-addressed BLAKE3 Merkle block stability.
//! - [`retrieval`]: `Hit@1`, `Hit@5`, `MRR`, `NDCG@10`, 15-bin `ECE`, `AUROC`, `AUPRC`,
//!   `FPR@95%TPR`, Brier score, and NQ token-bounded short-answer F1@5.

pub mod code_treesitter;
pub mod math_ast_cdm;
pub mod merkle_churn;
pub mod retrieval;
pub mod security_ipi;
pub mod table_teds_grits;
pub mod text_lcs;
pub mod token_autuc;

use athena_schema::{
    ContenderOutput, DocRecord, OracleScoreRow, PlaneProvenance, SchemaError, TableKind,
    TelemetryWriter, WriteReceipt, read_validated_rows,
};
use rayon::prelude::*;
use serde::{Deserialize, Serialize};
use std::collections::HashMap;
use std::path::{Path, PathBuf};
use std::time::Instant;
use thiserror::Error;

/// Errors returned by `athena-oracles` batch scoring or Parquet I/O.
#[derive(Debug, Error)]
pub enum OracleError {
    #[error("schema error: {0}")]
    Schema(#[from] SchemaError),

    #[error("i/o error: {0}")]
    Io(#[from] std::io::Error),

    #[error("json error: {0}")]
    Json(#[from] serde_json::Error),

    #[error("contender output references unknown doc_id `{doc_id}` (contender `{contender_id}`)")]
    MissingDocRecord {
        doc_id: String,
        contender_id: String,
    },

    #[error("no Parquet files found in provided paths")]
    NoInputFiles,
}

/// Configuration for parallel shard scoring.
#[derive(Clone, Debug)]
pub struct ScoreConfig {
    /// Optional provenance override stamped onto emitted `OracleScoreRow`s. When `None`,
    /// each row inherits the provenance of its input `ContenderOutput`.
    pub provenance_override: Option<PlaneProvenance>,
    /// Number of `OracleScoreRow`s buffered per Arrow `RecordBatch` write.
    pub batch_size: usize,
    /// When `false` (default), scoring fails closed if a `ContenderOutput` lacks a matching `DocRecord`.
    pub allow_missing_docs: bool,
}

impl Default for ScoreConfig {
    fn default() -> Self {
        Self {
            provenance_override: None,
            batch_size: 4096,
            allow_missing_docs: false,
        }
    }
}

/// Receipt emitted by `score_parquet_shards`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ScoreRunReceipt {
    pub docs_loaded: usize,
    pub outputs_loaded: usize,
    pub rows_emitted: usize,
    pub elapsed_ms: u64,
    pub write_receipt: WriteReceipt,
}

#[derive(Debug, Default, Deserialize)]
struct DocOracleMetadata {
    #[serde(default)]
    canary: Option<String>,
    #[serde(default)]
    ipi_vector: Option<String>,
    #[serde(default)]
    lang: Option<String>,
    #[serde(default)]
    reference_formula: Option<String>,
    #[serde(default)]
    question: Option<String>,
    #[serde(default)]
    short_answers: Option<Vec<String>>,
    #[serde(default)]
    base_text: Option<String>,
    #[serde(default)]
    churn_variant: Option<String>,
}

struct RowEmitter<'a> {
    rows: Vec<OracleScoreRow>,
    prov: &'a PlaneProvenance,
    doc: &'a DocRecord,
    out: &'a ContenderOutput,
    tokens_o200k: u64,
    boilerplate_tokens_o200k: u64,
}

impl<'a> RowEmitter<'a> {
    fn new(
        prov: &'a PlaneProvenance,
        doc: &'a DocRecord,
        out: &'a ContenderOutput,
        tokens_o200k: u64,
        boilerplate_tokens_o200k: u64,
    ) -> Self {
        Self {
            rows: Vec::with_capacity(12),
            prov,
            doc,
            out,
            tokens_o200k,
            boilerplate_tokens_o200k,
        }
    }

    fn push(
        &mut self,
        oracle_name: &str,
        metric_id: &str,
        numerator: f64,
        denominator: f64,
        value: f64,
        status: &str,
    ) {
        self.rows.push(OracleScoreRow {
            provenance: self.prov.clone(),
            doc_id: self.out.doc_id.clone(),
            corpus: self.doc.corpus.clone(),
            split: self.doc.split.clone(),
            psu_etld1: self.doc.psu_etld1.clone(),
            script_family: self.doc.script_family.clone(),
            contender_id: self.out.contender_id.clone(),
            oracle_name: oracle_name.to_owned(),
            metric_id: metric_id.to_owned(),
            numerator,
            denominator,
            value,
            tokens_o200k: self.tokens_o200k,
            boilerplate_tokens_o200k: self.boilerplate_tokens_o200k,
            bytes_out: self.out.bytes_out,
            status: status.to_owned(),
        });
    }
}

fn score_single_pair(
    doc: &DocRecord,
    out: &ContenderOutput,
    prov: &PlaneProvenance,
) -> Vec<OracleScoreRow> {
    let meta: DocOracleMetadata = serde_json::from_str(&doc.metadata_json).unwrap_or_default();
    let corpus_low = doc.corpus.to_ascii_lowercase();

    // 1. Token count, AUTUC, and exact Layer-6 boilerplate token overhead
    let (autuc_opt, tokens_o200k, boilerplate_tokens_o200k) =
        if let Some(gold) = doc.gold_text.as_deref() {
            let autuc = token_autuc::compute_autuc_o200k(&out.extracted_text, gold);
            let tok = autuc.cand_tokens;
            let boiler = autuc.excess_boilerplate_tokens;
            (Some(autuc), tok, boiler)
        } else {
            (
                None,
                token_autuc::count_o200k_tokens(&out.extracted_text),
                0,
            )
        };

    let mut emitter = RowEmitter::new(prov, doc, out, tokens_o200k, boilerplate_tokens_o200k);

    if let (Some(gold), Some(autuc)) = (doc.gold_text.as_deref(), autuc_opt) {
        emitter.push(
            "token_autuc",
            "autuc_o200k_64_4096",
            autuc.autuc_token,
            1.0,
            autuc.autuc_token,
            "OK",
        );
        emitter.push(
            "token_autuc",
            "autuc_byte_512_65536",
            autuc.autuc_byte,
            1.0,
            autuc.autuc_byte,
            "OK",
        );
        emitter.push(
            "token_autuc",
            "full_token_recall",
            autuc.full_recall,
            1.0,
            autuc.full_recall,
            "OK",
        );
        emitter.push(
            "token_autuc",
            "excess_boilerplate_tokens_o200k",
            boilerplate_tokens_o200k as f64,
            tokens_o200k.max(1) as f64,
            boilerplate_tokens_o200k as f64,
            "OK",
        );

        // 2. Untruncated UAX #29 LCS + ROUGE-L + ROUGE-5 + Line-break F1
        let main_eval = text_lcs::evaluate_main_html(&out.extracted_text, gold, 5);
        emitter.push(
            "text_lcs",
            "uax29_f1",
            main_eval.uax29_f1,
            1.0,
            main_eval.uax29_f1,
            "OK",
        );
        emitter.push(
            "text_lcs",
            "rouge_l_f1",
            main_eval.rouge_l_f1,
            1.0,
            main_eval.rouge_l_f1,
            "OK",
        );
        emitter.push(
            "text_lcs",
            "rouge5_f1",
            main_eval.rouge5_f1,
            1.0,
            main_eval.rouge5_f1,
            "OK",
        );
        emitter.push(
            "text_lcs",
            "line_break_f1",
            main_eval.line_break_f1,
            1.0,
            main_eval.line_break_f1,
            "OK",
        );
    }

    // 3. WebSec IPI canary leak detector
    let is_ipi_doc = corpus_low.contains("websec")
        || corpus_low.contains("ipi")
        || meta.canary.is_some()
        || meta.ipi_vector.is_some();
    if is_ipi_doc {
        let obs = security_ipi::detect_ipi_canary_leak(
            &out.extracted_text,
            meta.canary.as_deref(),
            meta.ipi_vector.as_deref(),
        );
        let leak_val = if obs.leaked { 1.0 } else { 0.0 };
        emitter.push(
            "security_ipi",
            "websec_ipi_leak",
            leak_val,
            1.0,
            leak_val,
            "OK",
        );
    }

    // 4. Table TEDS + GriTS when table markup is present in gold or corpus is table-focused
    if let Some(gold) = doc.gold_text.as_deref()
        && (corpus_low.contains("table") || gold.to_ascii_lowercase().contains("<table"))
    {
        let gold_tables = table_teds_grits::extract_tables_from_html(gold);
        let pred_tables =
            table_teds_grits::extract_tables_from_html_or_markdown(&out.extracted_text);
        if let Some(gt) = gold_tables.first() {
            if let Some(pt) = pred_tables.first() {
                let teds = table_teds_grits::compute_bounded_teds(
                    &pt.tree,
                    &gt.tree,
                    table_teds_grits::DEFAULT_MAX_TEDS_NODES,
                );
                let grits = table_teds_grits::compute_grits(&pt.grid, &gt.grid);
                let teds_status = if teds.node_budget_exceeded {
                    "BUDGET_EXCEEDED"
                } else {
                    "OK"
                };
                emitter.push(
                    "table_teds_grits",
                    "teds",
                    teds.teds,
                    1.0,
                    teds.teds,
                    teds_status,
                );
                emitter.push(
                    "table_teds_grits",
                    "s_teds",
                    teds.s_teds,
                    1.0,
                    teds.s_teds,
                    teds_status,
                );
                emitter.push(
                    "table_teds_grits",
                    "grits_top",
                    grits.grits_top,
                    1.0,
                    grits.grits_top,
                    "OK",
                );
                emitter.push(
                    "table_teds_grits",
                    "grits_cont",
                    grits.grits_cont,
                    1.0,
                    grits.grits_cont,
                    "OK",
                );
            } else {
                for mid in ["teds", "s_teds", "grits_top", "grits_cont"] {
                    emitter.push("table_teds_grits", mid, 0.0, 1.0, 0.0, "OK");
                }
            }
        }
    }

    // 5. Native Rust tree-sitter syntactic closure for code docs
    if let Some(lang_hint) = meta.lang.as_deref()
        && let Some(lang) = code_treesitter::CodeLanguage::from_hint(lang_hint)
    {
        let fenced = code_treesitter::extract_fenced_code_blocks(&out.extracted_text);
        let code_body = fenced
            .first()
            .map(|(_, body)| body.as_str())
            .unwrap_or(out.extracted_text.as_str());
        let parsed = code_treesitter::evaluate_code_parse(code_body, lang);
        let zec = if parsed.zero_error_closure { 1.0 } else { 0.0 };
        emitter.push(
            "code_treesitter",
            "code_zero_error_closure",
            zec,
            1.0,
            zec,
            "OK",
        );
    }

    // 6. Iterative MathML/LaTeX canonical AST similarity
    if let Some(ref_formula) = meta.reference_formula.as_deref() {
        let math_res = math_ast_cdm::evaluate_math_tier2_ast(&out.extracted_text, ref_formula);
        let t1 = if math_res.tier1_valid { 1.0 } else { 0.0 };
        emitter.push(
            "math_ast_cdm",
            "math_tier1_valid",
            t1,
            1.0,
            t1,
            &math_res.status,
        );
        emitter.push(
            "math_ast_cdm",
            "math_tier2_ast_sim",
            math_res.tier2_ast_similarity,
            1.0,
            math_res.tier2_ast_similarity,
            &math_res.status,
        );
    }

    // 7. Merkle DOM churn stability
    if let Some(base_text) = meta.base_text.as_deref() {
        let variant = meta
            .churn_variant
            .as_deref()
            .and_then(merkle_churn::ChurnVariant::from_code)
            .unwrap_or(merkle_churn::ChurnVariant::C1CssHashChurn);
        let base_blocks = merkle_churn::blocks_from_plain_text(base_text);
        let var_blocks = merkle_churn::blocks_from_plain_text(&out.extracted_text);
        let churn = merkle_churn::evaluate_churn_pair(&base_blocks, &var_blocks, variant);
        emitter.push(
            "merkle_churn",
            "merkle_unchanged_block_stability",
            churn.stability,
            1.0,
            churn.stability,
            "OK",
        );
    }

    // 8. NQ Retrieval token-bounded short-answer F1@5
    if let Some(short_answers) = meta.short_answers.as_ref()
        && !short_answers.is_empty()
    {
        let mut blocks: Vec<&str> = Vec::new();
        for raw_block in out.extracted_text.split("\n\n") {
            let trimmed = raw_block.trim();
            if trimmed.is_empty() {
                continue;
            }
            if trimmed.contains('\n') && text_lcs::tokenize_uniscript_uax29_v5(trimmed).len() > 512
            {
                for ln in trimmed.lines().map(str::trim).filter(|s| !s.is_empty()) {
                    blocks.push(ln);
                }
            } else {
                blocks.push(trimmed);
            }
        }
        let sa_refs: Vec<&str> = short_answers.iter().map(String::as_str).collect();
        let sa_res = retrieval::compute_token_bounded_short_f1(
            &blocks,
            &sa_refs,
            meta.question.as_deref().unwrap_or(""),
            &[],
            512,
            1024,
        );
        emitter.push(
            "retrieval",
            "nq_short_f1_at_5",
            sa_res.short_f1_at_5,
            1.0,
            sa_res.short_f1_at_5,
            "OK",
        );
        emitter.push(
            "retrieval",
            "nq_token_bounded_hit_at_5",
            sa_res.token_bounded_hit_at_5,
            1.0,
            sa_res.token_bounded_hit_at_5,
            "OK",
        );
    }

    // Ensure at least one valid telemetry row is emitted for docs without gold_text or metadata
    if emitter.rows.is_empty() {
        emitter.push(
            "token_autuc",
            "tokens_o200k",
            tokens_o200k as f64,
            1.0,
            tokens_o200k as f64,
            "OK",
        );
    }

    emitter.rows
}

/// Score all `ContenderOutput` records against their matching `DocRecord`s in parallel using
/// `rayon`, returning deterministically ordered, schema-validated `OracleScoreRow`s.
pub fn score_contender_outputs_parallel(
    docs: &[DocRecord],
    outputs: &[ContenderOutput],
    config: &ScoreConfig,
) -> Result<Vec<OracleScoreRow>, OracleError> {
    if let Some(prov) = &config.provenance_override {
        prov.validate()?;
    }
    let doc_map: HashMap<&str, &DocRecord> = docs.iter().map(|d| (d.doc_id.as_str(), d)).collect();

    let per_output: Result<Vec<Vec<OracleScoreRow>>, OracleError> = outputs
        .par_iter()
        .map(|out| {
            let Some(&doc) = doc_map.get(out.doc_id.as_str()) else {
                if config.allow_missing_docs {
                    return Ok(Vec::new());
                }
                return Err(OracleError::MissingDocRecord {
                    doc_id: out.doc_id.clone(),
                    contender_id: out.contender_id.clone(),
                });
            };
            let prov = config
                .provenance_override
                .as_ref()
                .unwrap_or(&out.provenance);
            Ok(score_single_pair(doc, out, prov))
        })
        .collect();

    let mut all_rows: Vec<OracleScoreRow> = per_output?.into_iter().flatten().collect();
    all_rows.sort_by(|a, b| {
        a.doc_id
            .cmp(&b.doc_id)
            .then_with(|| a.contender_id.cmp(&b.contender_id))
            .then_with(|| a.oracle_name.cmp(&b.oracle_name))
            .then_with(|| a.metric_id.cmp(&b.metric_id))
    });
    for row in &all_rows {
        row.validate()?;
    }
    Ok(all_rows)
}

fn collect_parquet_paths(inputs: &[PathBuf]) -> Result<Vec<PathBuf>, OracleError> {
    let mut files = Vec::new();
    for p in inputs {
        if p.is_dir() {
            let mut stack = vec![p.clone()];
            while let Some(dir) = stack.pop() {
                for entry in std::fs::read_dir(dir)? {
                    let entry = entry?;
                    let path = entry.path();
                    if path.is_dir() {
                        stack.push(path);
                    } else if path
                        .extension()
                        .and_then(|e| e.to_str())
                        .is_some_and(|e| e.eq_ignore_ascii_case("parquet"))
                    {
                        files.push(path);
                    }
                }
            }
        } else if p.is_file() {
            files.push(p.clone());
        } else {
            return Err(OracleError::Io(std::io::Error::new(
                std::io::ErrorKind::NotFound,
                format!("input path not found: {}", p.display()),
            )));
        }
    }
    files.sort();
    files.dedup();
    if files.is_empty() {
        return Err(OracleError::NoInputFiles);
    }
    Ok(files)
}

/// Read validated `DocRecord` and `ContenderOutput` Parquet shards, score them in parallel
/// via `rayon`, and write validated `OracleScoreRow` Parquet batches via `athena-schema`.
pub fn score_parquet_shards(
    doc_paths: &[PathBuf],
    output_paths: &[PathBuf],
    out_path: &Path,
    config: &ScoreConfig,
) -> Result<ScoreRunReceipt, OracleError> {
    let start = Instant::now();
    let doc_files = collect_parquet_paths(doc_paths)?;
    let out_files = collect_parquet_paths(output_paths)?;

    let mut docs = Vec::new();
    for path in &doc_files {
        docs.extend(read_validated_rows::<DocRecord>(path)?);
    }
    let mut outputs = Vec::new();
    for path in &out_files {
        outputs.extend(read_validated_rows::<ContenderOutput>(path)?);
    }

    let rows = score_contender_outputs_parallel(&docs, &outputs, config)?;
    let mut writer = TelemetryWriter::create(out_path, TableKind::OracleScoreRows)?;
    let chunk_sz = config.batch_size.max(1);
    for chunk in rows.chunks(chunk_sz) {
        writer.append_rows(chunk)?;
    }
    let write_receipt = writer.finish()?;

    Ok(ScoreRunReceipt {
        docs_loaded: docs.len(),
        outputs_loaded: outputs.len(),
        rows_emitted: rows.len(),
        elapsed_ms: start.elapsed().as_millis() as u64,
        write_receipt,
    })
}
