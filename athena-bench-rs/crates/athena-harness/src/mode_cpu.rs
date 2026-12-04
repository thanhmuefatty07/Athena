//! `mode_cpu`: Paired interleaved ABBA / BAAB macroblock CPU & wall-clock benchmark mode.
//!
//! Reads `DocRecord` Parquet shards and writes validated `TimingSample` (and `ContenderOutput`)
//! Parquet batches via `athena-schema::TelemetryWriter`.

#![forbid(unsafe_code)]

use crate::{HarnessError, doc_to_contender_input};
use athena_arena::registry::ContenderRegistry;
use athena_schema::{
    ContenderOutput, DocRecord, PlaneProvenance, TableKind, TelemetryWriter, TimingSample,
};
use hdrhistogram::Histogram;
use serde::{Deserialize, Serialize};
use std::path::{Path, PathBuf};

/// Configuration for `mode_cpu` paired macroblock benchmarking.
#[derive(Debug, Clone)]
pub struct ModeCpuConfig {
    pub baseline_id: String,
    pub contenders: Vec<String>,
    pub macroblocks: usize,
    pub warmup_blocks: usize,
    pub cohort_id: String,
    pub query: Option<String>,
}

impl Default for ModeCpuConfig {
    fn default() -> Self {
        Self {
            baseline_id: "athena_breakthrough_61a9cad".to_owned(),
            contenders: vec!["candidate_v6_full".to_owned()],
            macroblocks: 4,
            warmup_blocks: 1,
            cohort_id: "default_cohort".to_owned(),
            query: None,
        }
    }
}

/// Summary receipt returned by [`run_mode_cpu`].
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ModeCpuSummary {
    pub timing_parquet_path: PathBuf,
    pub outputs_parquet_path: PathBuf,
    pub total_timing_rows: usize,
    pub total_output_rows: usize,
    pub p50_wall_us: u64,
    pub p95_wall_us: u64,
    pub p99_wall_us: u64,
}

/// Execute paired interleaved ABBA/BAAB macroblocks across `docs` and emit validated Parquet files.
pub fn run_mode_cpu(
    registry: &ContenderRegistry,
    docs: &[DocRecord],
    provenance: &PlaneProvenance,
    config: &ModeCpuConfig,
    out_dir: &Path,
) -> Result<ModeCpuSummary, HarnessError> {
    if docs.is_empty() {
        return Err(HarnessError::InvalidConfig(
            "mode_cpu requires at least one DocRecord".to_owned(),
        ));
    }
    std::fs::create_dir_all(out_dir)?;

    let baseline = registry.get(&config.baseline_id).ok_or_else(|| {
        HarnessError::InvalidConfig(format!(
            "unknown baseline contender `{}`",
            config.baseline_id
        ))
    })?;

    let mut timing_rows = Vec::<TimingSample>::new();
    let mut output_rows = Vec::<ContenderOutput>::new();
    let mut wall_hist = Histogram::<u64>::new(3)
        .map_err(|e| HarnessError::InvalidConfig(format!("hdrhistogram init failed: {e}")))?;

    let total_blocks = config
        .warmup_blocks
        .saturating_add(config.macroblocks)
        .max(1);
    let total_doc_bytes: u64 = docs.iter().map(|d| d.raw_byte_len).sum::<u64>().max(1);
    let total_kib = (total_doc_bytes as f64) / 1024.0;

    for contender_id in &config.contenders {
        let contender = registry.get(contender_id).ok_or_else(|| {
            HarnessError::InvalidConfig(format!("unknown contender `{contender_id}`"))
        })?;

        let mut captured_outputs = false;

        for mb in 0..total_blocks {
            let is_warmup = mb < config.warmup_blocks;
            let (block_order, sequence): (&str, [bool; 4]) = if mb % 2 == 0 {
                // false = baseline (A), true = candidate (B): ABBA
                ("ABBA", [false, true, true, false])
            } else {
                // BAAB
                ("BAAB", [true, false, false, true])
            };

            let mut arm_a_cpu = 0.0f64;
            let mut arm_a_wall = 0.0f64;
            let mut arm_b_cpu = 0.0f64;
            let mut arm_b_wall = 0.0f64;
            let mut arm_a_runs = 0u64;
            let mut arm_b_runs = 0u64;

            for is_candidate in sequence {
                let runner = if is_candidate { &contender } else { &baseline };
                let mut pass_cpu = 0.0f64;
                let mut pass_wall = 0.0f64;

                for doc in docs {
                    let input = doc_to_contender_input(doc, config.query.as_deref());
                    let res = runner.run(&input)?;
                    pass_cpu += res.worker_cpu_us;
                    pass_wall += res.wall_us;

                    if !is_warmup && !captured_outputs && is_candidate {
                        let out_row: ContenderOutput =
                            res.to_schema_output(provenance.clone(), doc);
                        output_rows.push(out_row);
                    }
                }

                if !is_warmup && is_candidate {
                    captured_outputs = true;
                }

                if is_candidate {
                    arm_b_cpu += pass_cpu;
                    arm_b_wall += pass_wall;
                    arm_b_runs += 1;
                } else {
                    arm_a_cpu += pass_cpu;
                    arm_a_wall += pass_wall;
                    arm_a_runs += 1;
                }
            }

            let mean_a_cpu = arm_a_cpu / (arm_a_runs.max(1) as f64);
            let mean_a_wall = arm_a_wall / (arm_a_runs.max(1) as f64);
            let mean_b_cpu = arm_b_cpu / (arm_b_runs.max(1) as f64);
            let mean_b_wall = arm_b_wall / (arm_b_runs.max(1) as f64);

            if !is_warmup {
                let _ = wall_hist.record((mean_b_wall.round() as u64).max(1));
            }

            timing_rows.push(TimingSample {
                provenance: provenance.clone(),
                mode: "mode_cpu".to_owned(),
                cohort_id: config.cohort_id.clone(),
                block_idx: mb as u64,
                block_order: block_order.to_owned(),
                is_warmup,
                contender_id: config.baseline_id.clone(),
                baseline_id: config.baseline_id.clone(),
                metric_id: "mode_cpu_macroblock".to_owned(),
                bytes_processed: total_doc_bytes,
                worker_cpu_us: mean_a_cpu,
                wall_us: mean_a_wall,
                scheduled_latency_us: mean_a_wall,
                service_latency_us: mean_a_cpu,
                us_per_kib: mean_a_cpu / total_kib.max(1e-6),
            });

            timing_rows.push(TimingSample {
                provenance: provenance.clone(),
                mode: "mode_cpu".to_owned(),
                cohort_id: config.cohort_id.clone(),
                block_idx: mb as u64,
                block_order: block_order.to_owned(),
                is_warmup,
                contender_id: contender_id.clone(),
                baseline_id: config.baseline_id.clone(),
                metric_id: "mode_cpu_macroblock".to_owned(),
                bytes_processed: total_doc_bytes,
                worker_cpu_us: mean_b_cpu,
                wall_us: mean_b_wall,
                scheduled_latency_us: mean_b_wall,
                service_latency_us: mean_b_cpu,
                us_per_kib: mean_b_cpu / total_kib.max(1e-6),
            });
        }
    }

    let timing_path = out_dir.join("timing_samples.parquet");
    let mut timing_writer = TelemetryWriter::create(&timing_path, TableKind::TimingSamples)?;
    timing_writer.append_rows(&timing_rows)?;
    let timing_receipt = timing_writer.finish()?;

    let outputs_path = out_dir.join("contender_outputs_cpu.parquet");
    let mut out_writer = TelemetryWriter::create(&outputs_path, TableKind::ContenderOutputs)?;
    if !output_rows.is_empty() {
        out_writer.append_rows(&output_rows)?;
    }
    let out_receipt = out_writer.finish()?;

    let (p50, p95, p99) = if wall_hist.is_empty() {
        (0, 0, 0)
    } else {
        (
            wall_hist.value_at_quantile(0.50),
            wall_hist.value_at_quantile(0.95),
            wall_hist.value_at_quantile(0.99),
        )
    };

    Ok(ModeCpuSummary {
        timing_parquet_path: timing_receipt.path,
        outputs_parquet_path: out_receipt.path,
        total_timing_rows: timing_receipt.rows_written,
        total_output_rows: out_receipt.rows_written,
        p50_wall_us: p50,
        p95_wall_us: p95,
        p99_wall_us: p99,
    })
}
