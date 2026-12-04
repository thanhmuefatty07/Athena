//! `athena-harness` CLI entrypoint (`mode_cpu`, `mode_mem`, `mode_quality`, `ablation-matrix`).

#![forbid(unsafe_code)]

use athena_arena::alloc_probe::MeteredAllocator;
use athena_harness::mode_cpu::{ModeCpuConfig, run_mode_cpu};
use athena_harness::mode_mem::{ModeMemConfig, run_mode_mem};
use athena_harness::mode_quality::{ModeQualityConfig, run_ablation_matrix, run_mode_quality};
use athena_harness::{
    HarnessError, HarnessProvenanceConfig, build_registry, default_plane_id, detect_host_arch,
    load_doc_records,
};
use clap::{Args, Parser, Subcommand};
use std::path::PathBuf;

// Wire the compile-time allocator (`system`, `jemalloc`, `mimalloc`, `snmalloc`) through
// `MeteredAllocator` with zero `unsafe` in `athena-harness`.
#[global_allocator]
static GLOBAL_ALLOCATOR: MeteredAllocator = MeteredAllocator;

#[derive(Debug, Parser)]
#[command(
    name = "athena-harness",
    version,
    about = "Athena-CloudBench v6 unified Track A + Track B benchmark harness"
)]
struct Cli {
    #[command(subcommand)]
    command: Commands,
}

#[derive(Debug, Args)]
struct CommonIoArgs {
    /// Input Parquet file or directory of `DocRecord` Parquet shards.
    #[arg(long)]
    input: PathBuf,

    /// Output directory where validated Parquet telemetry batches will be written.
    #[arg(long)]
    out_dir: PathBuf,

    /// Provenance run identifier.
    #[arg(long, default_value = "v6-harness-run")]
    run_id: String,

    /// Provenance plane identifier (auto-detected if omitted).
    #[arg(long)]
    plane_id: Option<String>,

    /// Provenance git SHA (7..=40 lowercase hex chars).
    #[arg(long, default_value = "938b240e395782384e6eb7e2d0aabb1c57e41225")]
    git_sha: String,

    /// Optional cap on number of documents loaded from input shards.
    #[arg(long)]
    max_docs: Option<usize>,

    /// Optional query string passed to ranking contenders.
    #[arg(long)]
    query: Option<String>,

    /// Spawn persistent Python SOTA Unix-socket worker pool for Python contenders.
    #[arg(long, default_value_t = false)]
    enable_python_ipc: bool,

    /// Number of persistent Python SOTA workers when `--enable-python-ipc` is set.
    #[arg(long, default_value_t = 1)]
    python_pool_size: usize,
}

impl CommonIoArgs {
    fn provenance(&self) -> Result<athena_schema::PlaneProvenance, HarnessError> {
        let mut cfg = HarnessProvenanceConfig::detect_default(&self.run_id, &self.git_sha);
        if let Some(ref pid) = self.plane_id {
            cfg.plane_id = pid.clone();
        } else {
            cfg.plane_id = default_plane_id(detect_host_arch()).to_owned();
        }
        cfg.build()
    }
}

#[derive(Debug, Subcommand)]
enum Commands {
    /// Paired interleaved ABBA/BAAB macroblock CPU & wall-clock benchmark mode.
    #[command(alias = "mode_cpu")]
    ModeCpu {
        #[command(flatten)]
        common: CommonIoArgs,

        /// Baseline contender ID (`arm A`).
        #[arg(long, default_value = "athena_breakthrough_61a9cad")]
        baseline: String,

        /// Comma-separated contender IDs (`arm B`) to compare against baseline.
        #[arg(long, value_delimiter = ',', default_value = "candidate_v6_full")]
        contenders: Vec<String>,

        /// Number of measured ABBA/BAAB macroblocks.
        #[arg(long, default_value_t = 4)]
        macroblocks: usize,

        /// Number of warmup macroblocks excluded from histograms.
        #[arg(long, default_value_t = 1)]
        warmup_blocks: usize,

        /// Logical cohort identifier.
        #[arg(long, default_value = "default_cohort")]
        cohort_id: String,
    },

    /// Single-thread exact memory twin (Rust heap + Lexbor C-heap + OS RSS/PSS + FAF_end).
    #[command(alias = "mode_mem")]
    ModeMem {
        #[command(flatten)]
        common: CommonIoArgs,

        /// Comma-separated contender IDs to profile.
        #[arg(
            long,
            value_delimiter = ',',
            default_value = "athena_breakthrough_61a9cad,candidate_v6_full,lexbor_pure"
        )]
        contenders: Vec<String>,

        /// Logical workload identifier.
        #[arg(long, default_value = "default_mem_workload")]
        workload_id: String,
    },

    /// Full-corpus quality extraction mode writing validated `ContenderOutput` Parquet batches.
    #[command(alias = "mode_quality")]
    ModeQuality {
        #[command(flatten)]
        common: CommonIoArgs,

        /// Comma-separated contender IDs to execute.
        #[arg(
            long,
            value_delimiter = ',',
            default_value = "athena_legacy_61a9cad,athena_breakthrough_61a9cad,candidate_v6_full,lol_html,html5gum,dom_smoothie,lexbor_pure"
        )]
        contenders: Vec<String>,
    },

    /// Run frozen Phase-A baselines + full v6 candidate + all 12 leave-one-out candidate ablations.
    #[command(alias = "ablation_matrix")]
    AblationMatrix {
        #[command(flatten)]
        common: CommonIoArgs,

        /// Measured macroblocks per ablation contender.
        #[arg(long, default_value_t = 2)]
        macroblocks: usize,

        /// Warmup macroblocks per ablation contender.
        #[arg(long, default_value_t = 1)]
        warmup_blocks: usize,
    },

    /// List all registered contenders in the 10-subsystem matrix as JSON.
    #[command(alias = "list_contenders")]
    ListContenders {
        /// Also attach persistent Python SOTA worker pool to report live Python contenders.
        #[arg(long, default_value_t = false)]
        enable_python_ipc: bool,
    },
}

fn run_cli() -> Result<(), HarnessError> {
    let cli = Cli::parse();
    match cli.command {
        Commands::ModeCpu {
            common,
            baseline,
            contenders,
            macroblocks,
            warmup_blocks,
            cohort_id,
        } => {
            let prov = common.provenance()?;
            let docs = load_doc_records(&common.input, common.max_docs)?;
            let (reg, _pool) = build_registry(common.enable_python_ipc, common.python_pool_size)?;
            let summary = run_mode_cpu(
                &reg,
                &docs,
                &prov,
                &ModeCpuConfig {
                    baseline_id: baseline,
                    contenders,
                    macroblocks,
                    warmup_blocks,
                    cohort_id,
                    query: common.query,
                },
                &common.out_dir,
            )?;
            println!(
                "{}",
                serde_json::to_string_pretty(&summary)
                    .map_err(|e| HarnessError::InvalidConfig(e.to_string()))?
            );
        }
        Commands::ModeMem {
            common,
            contenders,
            workload_id,
        } => {
            let prov = common.provenance()?;
            let docs = load_doc_records(&common.input, common.max_docs)?;
            let (reg, _pool) = build_registry(common.enable_python_ipc, common.python_pool_size)?;
            let summary = run_mode_mem(
                &reg,
                &docs,
                &prov,
                &ModeMemConfig {
                    contenders,
                    workload_id,
                    query: common.query,
                },
                &common.out_dir,
            )?;
            println!(
                "{}",
                serde_json::to_string_pretty(&summary)
                    .map_err(|e| HarnessError::InvalidConfig(e.to_string()))?
            );
        }
        Commands::ModeQuality { common, contenders } => {
            let prov = common.provenance()?;
            let docs = load_doc_records(&common.input, common.max_docs)?;
            let (reg, _pool) = build_registry(common.enable_python_ipc, common.python_pool_size)?;
            let summary = run_mode_quality(
                &reg,
                &docs,
                &prov,
                &ModeQualityConfig {
                    contenders,
                    query: common.query,
                },
                &common.out_dir,
            )?;
            println!(
                "{}",
                serde_json::to_string_pretty(&summary)
                    .map_err(|e| HarnessError::InvalidConfig(e.to_string()))?
            );
        }
        Commands::AblationMatrix {
            common,
            macroblocks,
            warmup_blocks,
        } => {
            let prov = common.provenance()?;
            let docs = load_doc_records(&common.input, common.max_docs)?;
            let (reg, _pool) = build_registry(common.enable_python_ipc, common.python_pool_size)?;
            let summary = run_ablation_matrix(
                &reg,
                &docs,
                &prov,
                macroblocks,
                warmup_blocks,
                common.query,
                &common.out_dir,
            )?;
            println!(
                "{}",
                serde_json::to_string_pretty(&summary)
                    .map_err(|e| HarnessError::InvalidConfig(e.to_string()))?
            );
        }
        Commands::ListContenders { enable_python_ipc } => {
            let (reg, _pool) = build_registry(enable_python_ipc, 1)?;
            let payload = serde_json::json!({
                "allocator": athena_arena::alloc_probe::active_allocator_name(),
                "count": reg.descriptors().len(),
                "contenders": reg.descriptors(),
            });
            println!(
                "{}",
                serde_json::to_string_pretty(&payload)
                    .map_err(|e| HarnessError::InvalidConfig(e.to_string()))?
            );
        }
    }
    Ok(())
}

fn main() {
    if let Err(err) = run_cli() {
        eprintln!("athena-harness error: {err}");
        std::process::exit(1);
    }
}
