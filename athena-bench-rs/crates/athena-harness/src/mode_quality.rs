//! `mode_quality` & `ablation_matrix`: Full-corpus contender execution (in-process Rust/C/ML
//! via `rayon` + warm persistent Python SOTA worker pool) emitting validated `ContenderOutput`,
//! `TimingSample`, and `MemorySample` Parquet batches.

#![forbid(unsafe_code)]

use crate::mode_cpu::{ModeCpuConfig, ModeCpuSummary, run_mode_cpu};
use crate::mode_mem::{ModeMemConfig, ModeMemSummary, run_mode_mem};
use crate::{HarnessError, doc_to_contender_input, error_contender_output};
use athena_arena::RuntimeKind;
use athena_arena::candidate_v6::CandidateV6Flags;
use athena_arena::registry::ContenderRegistry;
use athena_schema::{ContenderOutput, DocRecord, PlaneProvenance, TableKind, TelemetryWriter};
use rayon::prelude::*;
use serde::{Deserialize, Serialize};
use std::path::{Path, PathBuf};
use std::time::Instant;

/// Configuration for `mode_quality`.
#[derive(Debug, Clone)]
pub struct ModeQualityConfig {
    pub contenders: Vec<String>,
    pub query: Option<String>,
}

/// Summary receipt returned by [`run_mode_quality`].
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ModeQualitySummary {
    pub outputs_parquet_path: PathBuf,
    pub total_rows: usize,
    pub ok_rows: usize,
    pub error_rows: usize,
}

/// Extracts the input user `question` field from `doc.metadata_json` (e.g. `nq_full`) when no
/// global CLI `--query` override was supplied. Never reads gold answers or target labels.
fn extract_doc_query(doc: &DocRecord, global_query: Option<&str>) -> Option<String> {
    if let Some(q) = global_query
        && !q.trim().is_empty()
    {
        return Some(q.to_owned());
    }
    if doc.metadata_json.is_empty() || !doc.metadata_json.contains("\"question\"") {
        return None;
    }
    let val: serde_json::Value = serde_json::from_str(&doc.metadata_json).ok()?;
    let q = val.get("question")?.as_str()?.trim();
    if q.is_empty() {
        None
    } else {
        Some(q.to_owned())
    }
}

/// Execute `config.contenders` over every `DocRecord` and write validated `ContenderOutput` Parquet.
pub fn run_mode_quality(
    registry: &ContenderRegistry,
    docs: &[DocRecord],
    provenance: &PlaneProvenance,
    config: &ModeQualityConfig,
    out_dir: &Path,
) -> Result<ModeQualitySummary, HarnessError> {
    if docs.is_empty() {
        return Err(HarnessError::InvalidConfig(
            "mode_quality requires at least one DocRecord".to_owned(),
        ));
    }
    std::fs::create_dir_all(out_dir)?;

    let mut all_rows = Vec::<ContenderOutput>::with_capacity(config.contenders.len() * docs.len());
    let mut ok_rows = 0usize;
    let mut error_rows = 0usize;

    for contender_id in &config.contenders {
        let contender = registry.get(contender_id).ok_or_else(|| {
            HarnessError::InvalidConfig(format!("unknown contender `{contender_id}`"))
        })?;
        let desc = contender.descriptor();

        // Contenders that use process-global C-heap hooks (`Lexbor`) or Unix-socket worker slots
        // run sequentially per contender for deterministic memory/IPC accounting; pure-Rust
        // contenders fan out across cores via `rayon`.
        let rows_for_contender: Vec<(bool, ContenderOutput)> =
            if desc.accounts_c_heap || desc.runtime_kind == RuntimeKind::PythonPersistentIpc {
                docs.iter()
                    .map(|doc| {
                        let start = Instant::now();
                        let doc_q = extract_doc_query(doc, config.query.as_deref());
                        let input = doc_to_contender_input(doc, doc_q.as_deref());
                        match contender.run(&input) {
                            Ok(res) => (true, res.to_schema_output(provenance.clone(), doc)),
                            Err(err) => (
                                false,
                                error_contender_output(
                                    provenance.clone(),
                                    doc,
                                    desc.subsystem.as_str(),
                                    &desc.id,
                                    desc.runtime_kind.as_str(),
                                    err.to_string(),
                                    start.elapsed().as_secs_f64() * 1_000_000.0,
                                ),
                            ),
                        }
                    })
                    .collect()
            } else {
                docs.par_iter()
                    .map(|doc| {
                        let start = Instant::now();
                        let doc_q = extract_doc_query(doc, config.query.as_deref());
                        let input = doc_to_contender_input(doc, doc_q.as_deref());
                        match contender.run(&input) {
                            Ok(res) => (true, res.to_schema_output(provenance.clone(), doc)),
                            Err(err) => (
                                false,
                                error_contender_output(
                                    provenance.clone(),
                                    doc,
                                    desc.subsystem.as_str(),
                                    &desc.id,
                                    desc.runtime_kind.as_str(),
                                    err.to_string(),
                                    start.elapsed().as_secs_f64() * 1_000_000.0,
                                ),
                            ),
                        }
                    })
                    .collect()
            };

        for (is_ok, row) in rows_for_contender {
            if is_ok {
                ok_rows += 1;
            } else {
                error_rows += 1;
            }
            all_rows.push(row);
        }
    }

    let outputs_path = out_dir.join("contender_outputs.parquet");
    let mut writer = TelemetryWriter::create(&outputs_path, TableKind::ContenderOutputs)?;
    writer.append_rows(&all_rows)?;
    let receipt = writer.finish()?;

    Ok(ModeQualitySummary {
        outputs_parquet_path: receipt.path,
        total_rows: receipt.rows_written,
        ok_rows,
        error_rows,
    })
}

/// Summary receipt returned by [`run_ablation_matrix`].
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AblationMatrixSummary {
    pub quality: ModeQualitySummary,
    pub cpu: ModeCpuSummary,
    pub mem: ModeMemSummary,
    pub contenders_evaluated: Vec<String>,
}

/// Execute the full v6 ablation matrix: frozen `61a9cad` baselines + `candidate_v6_full`
/// + all 12 leave-one-out candidate ablations across quality, paired CPU, and memory modes.
pub fn run_ablation_matrix(
    registry: &ContenderRegistry,
    docs: &[DocRecord],
    provenance: &PlaneProvenance,
    macroblocks: usize,
    warmup_blocks: usize,
    query: Option<String>,
    out_dir: &Path,
) -> Result<AblationMatrixSummary, HarnessError> {
    let mut contenders = vec![
        "athena_legacy_61a9cad".to_owned(),
        "athena_breakthrough_61a9cad".to_owned(),
    ];
    for (ablation_id, _) in CandidateV6Flags::leave_one_out_suite() {
        contenders.push(ablation_id.to_owned());
    }

    let quality = run_mode_quality(
        registry,
        docs,
        provenance,
        &ModeQualityConfig {
            contenders: contenders.clone(),
            query: query.clone(),
        },
        out_dir,
    )?;

    let cpu_contenders: Vec<String> = contenders
        .iter()
        .filter(|id| id.as_str() != "athena_breakthrough_61a9cad")
        .cloned()
        .collect();
    let cpu = run_mode_cpu(
        registry,
        docs,
        provenance,
        &ModeCpuConfig {
            baseline_id: "athena_breakthrough_61a9cad".to_owned(),
            contenders: cpu_contenders,
            macroblocks,
            warmup_blocks,
            cohort_id: "ablation_matrix".to_owned(),
            query: query.clone(),
        },
        out_dir,
    )?;

    let mem = run_mode_mem(
        registry,
        docs,
        provenance,
        &ModeMemConfig {
            contenders: contenders.clone(),
            workload_id: "ablation_matrix".to_owned(),
            query,
        },
        out_dir,
    )?;

    Ok(AblationMatrixSummary {
        quality,
        cpu,
        mem,
        contenders_evaluated: contenders,
    })
}
