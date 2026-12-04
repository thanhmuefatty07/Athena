#![forbid(unsafe_code)]

//! CLI binary `athena-oracles` for parallel Parquet shard scoring and batch oracle benchmarking.

use athena_oracles::{
    ScoreConfig, code_treesitter, math_ast_cdm, score_parquet_shards, table_teds_grits, text_lcs,
    token_autuc,
};
use athena_schema::PlaneProvenance;
use clap::{Parser, Subcommand};
use rayon::prelude::*;
use serde::{Deserialize, Serialize};
use std::path::PathBuf;
use std::process::ExitCode;
use std::time::Instant;

#[derive(Debug, Parser)]
#[command(
    name = "athena-oracles",
    about = "Pure-Rust clean-room benchmark oracles for Athena-CloudBench v6"
)]
struct Cli {
    #[command(subcommand)]
    command: Commands,
}

#[derive(Debug, Subcommand)]
enum Commands {
    /// Read Parquet DocRecord + ContenderOutput shards and emit validated OracleScoreRow Parquet batches.
    Score {
        /// One or more DocRecord Parquet files or directories.
        #[arg(long = "docs", required = true)]
        docs: Vec<PathBuf>,

        /// One or more ContenderOutput Parquet files or directories.
        #[arg(long = "outputs", required = true)]
        outputs: Vec<PathBuf>,

        /// Output path for the validated OracleScoreRow Parquet file.
        #[arg(long = "out")]
        out: PathBuf,

        /// Rows per Parquet RecordBatch.
        #[arg(long = "batch-size", default_value_t = 4096)]
        batch_size: usize,

        /// Skip ContenderOutput rows whose doc_id is absent from the DocRecord shards.
        #[arg(long = "allow-missing-docs", default_value_t = false)]
        allow_missing_docs: bool,

        /// Optional provenance overrides (all 6 must be supplied together to override).
        #[arg(long = "run-id")]
        run_id: Option<String>,
        #[arg(long = "plane-id")]
        plane_id: Option<String>,
        #[arg(long = "host-arch")]
        host_arch: Option<String>,
        #[arg(long = "git-sha")]
        git_sha: Option<String>,
        #[arg(long = "epistemic-tag")]
        epistemic_tag: Option<String>,
        #[arg(long = "recorded-at-utc")]
        recorded_at_utc: Option<String>,
    },

    /// Execute an in-memory JSONL oracle benchmark batch (used for hyperfine parity & speedup tests).
    BenchBatch {
        /// Input JSONL file containing `{pred, gold, table_pred_html, table_gold_html, code, lang, math_pred, math_gold}` records.
        #[arg(long = "input")]
        input: PathBuf,

        /// Run sequentially (`--sequential`) instead of parallel rayon (for 1-core vs multi-core comparison).
        #[arg(long = "sequential", default_value_t = false)]
        sequential: bool,
    },
}

#[derive(Debug, Deserialize)]
struct BenchRecord {
    pred: String,
    gold: String,
    #[serde(default)]
    table_pred_html: Option<String>,
    #[serde(default)]
    table_gold_html: Option<String>,
    #[serde(default)]
    code: Option<String>,
    #[serde(default)]
    lang: Option<String>,
    #[serde(default)]
    math_pred: Option<String>,
    #[serde(default)]
    math_gold: Option<String>,
}

#[derive(Debug, Serialize)]
struct BenchSummary {
    records: usize,
    mean_uax29_f1: f64,
    mean_rouge_l_f1: f64,
    mean_autuc_token: f64,
    mean_teds: f64,
    mean_math_ast_sim: f64,
    code_zero_error_count: usize,
    total_boilerplate_tokens: u64,
    elapsed_ms: f64,
}

fn eval_bench_record(rec: &BenchRecord) -> (f64, f64, f64, f64, f64, usize, u64) {
    let lcs = text_lcs::compute_untruncated_uax29_v5(&rec.pred, &rec.gold);
    let autuc = token_autuc::compute_autuc_o200k(&rec.pred, &rec.gold);

    let teds = match (
        rec.table_pred_html.as_deref(),
        rec.table_gold_html.as_deref(),
    ) {
        (Some(tp), Some(tg)) => {
            let pt = table_teds_grits::extract_tables_from_html(tp);
            let gt = table_teds_grits::extract_tables_from_html(tg);
            match (pt.first(), gt.first()) {
                (Some(p), Some(g)) => {
                    table_teds_grits::compute_v5_table_teds(&p.rel_table, &g.rel_table).0
                }
                _ => 0.0,
            }
        }
        _ => 1.0,
    };

    let math_sim = match (rec.math_pred.as_deref(), rec.math_gold.as_deref()) {
        (Some(mp), Some(mg)) => math_ast_cdm::evaluate_math_tier2_ast(mp, mg).tier2_ast_similarity,
        _ => 1.0,
    };

    let code_ok = match (rec.code.as_deref(), rec.lang.as_deref()) {
        (Some(c), Some(l)) => code_treesitter::CodeLanguage::from_hint(l).map_or(0, |lang| {
            usize::from(code_treesitter::evaluate_code_parse(c, lang).zero_error_closure)
        }),
        _ => 0,
    };

    (
        lcs.uax29_f1,
        lcs.rouge_l_f1,
        autuc.autuc_token,
        teds,
        math_sim,
        code_ok,
        autuc.excess_boilerplate_tokens,
    )
}

fn run() -> Result<(), Box<dyn std::error::Error>> {
    let cli = Cli::parse();
    match cli.command {
        Commands::Score {
            docs,
            outputs,
            out,
            batch_size,
            allow_missing_docs,
            run_id,
            plane_id,
            host_arch,
            git_sha,
            epistemic_tag,
            recorded_at_utc,
        } => {
            let provenance_override = match (
                run_id,
                plane_id,
                host_arch,
                git_sha,
                epistemic_tag,
                recorded_at_utc,
            ) {
                (Some(r), Some(p), Some(a), Some(g), Some(e), Some(t)) => {
                    Some(PlaneProvenance::new(r, p, a, g, e, t)?)
                }
                (None, None, None, None, None, None) => None,
                _ => {
                    return Err(
                        "either provide all 6 provenance flags (--run-id, --plane-id, --host-arch, --git-sha, --epistemic-tag, --recorded-at-utc) or none"
                            .into(),
                    );
                }
            };
            let config = ScoreConfig {
                provenance_override,
                batch_size,
                allow_missing_docs,
            };
            let receipt = score_parquet_shards(&docs, &outputs, &out, &config)?;
            println!("{}", serde_json::to_string_pretty(&receipt)?);
        }
        Commands::BenchBatch { input, sequential } => {
            let raw = std::fs::read_to_string(&input)?;
            let records: Vec<BenchRecord> = raw
                .lines()
                .filter(|ln| !ln.trim().is_empty())
                .map(serde_json::from_str)
                .collect::<Result<_, _>>()?;
            let start = Instant::now();
            let results: Vec<_> = if sequential {
                records.iter().map(eval_bench_record).collect()
            } else {
                records.par_iter().map(eval_bench_record).collect()
            };
            let elapsed_ms = start.elapsed().as_secs_f64() * 1000.0;
            let n = results.len().max(1) as f64;
            let summary = BenchSummary {
                records: results.len(),
                mean_uax29_f1: results.iter().map(|r| r.0).sum::<f64>() / n,
                mean_rouge_l_f1: results.iter().map(|r| r.1).sum::<f64>() / n,
                mean_autuc_token: results.iter().map(|r| r.2).sum::<f64>() / n,
                mean_teds: results.iter().map(|r| r.3).sum::<f64>() / n,
                mean_math_ast_sim: results.iter().map(|r| r.4).sum::<f64>() / n,
                code_zero_error_count: results.iter().map(|r| r.5).sum(),
                total_boilerplate_tokens: results.iter().map(|r| r.6).sum(),
                elapsed_ms,
            };
            println!("{}", serde_json::to_string(&summary)?);
        }
    }
    Ok(())
}

fn main() -> ExitCode {
    match run() {
        Ok(()) => ExitCode::SUCCESS,
        Err(err) => {
            eprintln!("athena-oracles error: {err}");
            ExitCode::FAILURE
        }
    }
}
