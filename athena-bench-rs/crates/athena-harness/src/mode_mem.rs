//! `mode_mem`: Single-thread exact memory twin capturing unified Rust heap, Lexbor C-heap,
//! simultaneous `sup_t (R(t) + C(t))`, OS RSS/PSS, Linux `cgroups v2` peak/PSI, and `FAF_end`.

#![forbid(unsafe_code)]

use crate::{HarnessError, doc_to_contender_input};
use athena_arena::alloc_probe::measure_memory_scope;
use athena_arena::registry::ContenderRegistry;
use athena_schema::{DocRecord, MemorySample, PlaneProvenance, TableKind, TelemetryWriter};
use serde::{Deserialize, Serialize};
use std::path::{Path, PathBuf};

/// Configuration for `mode_mem`.
#[derive(Debug, Clone)]
pub struct ModeMemConfig {
    pub contenders: Vec<String>,
    pub workload_id: String,
    pub query: Option<String>,
}

impl Default for ModeMemConfig {
    fn default() -> Self {
        Self {
            contenders: vec![
                "athena_breakthrough_61a9cad".to_owned(),
                "candidate_v6_full".to_owned(),
                "lexbor_pure".to_owned(),
            ],
            workload_id: "default_mem_workload".to_owned(),
            query: None,
        }
    }
}

/// Summary receipt returned by [`run_mode_mem`].
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ModeMemSummary {
    pub memory_parquet_path: PathBuf,
    pub total_memory_rows: usize,
    pub active_allocator: String,
}

/// Execute single-thread memory twin across `contenders` and emit validated `MemorySample` Parquet.
pub fn run_mode_mem(
    registry: &ContenderRegistry,
    docs: &[DocRecord],
    provenance: &PlaneProvenance,
    config: &ModeMemConfig,
    out_dir: &Path,
) -> Result<ModeMemSummary, HarnessError> {
    if docs.is_empty() {
        return Err(HarnessError::InvalidConfig(
            "mode_mem requires at least one DocRecord".to_owned(),
        ));
    }
    std::fs::create_dir_all(out_dir)?;

    let mut rows = Vec::<MemorySample>::with_capacity(config.contenders.len() * docs.len());

    for contender_id in &config.contenders {
        let contender = registry.get(contender_id).ok_or_else(|| {
            HarnessError::InvalidConfig(format!("unknown contender `{contender_id}`"))
        })?;

        for doc in docs {
            let input = doc_to_contender_input(doc, config.query.as_deref());
            let (run_res, mem) = measure_memory_scope(|| contender.run(&input));
            let res = run_res?;

            let rust_peak = mem.rust_heap_peak_bytes.max(res.rust_heap_peak_bytes);
            let c_peak = mem.c_heap_peak_bytes.max(res.c_heap_peak_bytes);
            let rss = mem.rss_bytes.max(res.peak_rss_bytes);
            let pss = if mem.pss_bytes > 0 {
                mem.pss_bytes
            } else {
                rss
            };

            // Strict cross-plane provenance guard: never claim Linux PSI/cgroup on macOS.
            let is_macos = cfg!(target_os = "macos") || provenance.plane_id.contains("mac_m1");
            let (cgroup_limit, cgroup_peak, psi_avail, psi_some, psi_full) = if is_macos {
                (0, 0, false, 0.0, 0.0)
            } else {
                (
                    mem.cgroup_limit_bytes,
                    mem.cgroup_memory_peak_bytes,
                    mem.psi_available,
                    if mem.psi_available {
                        mem.psi_some_avg10
                    } else {
                        0.0
                    },
                    if mem.psi_available {
                        mem.psi_full_avg10
                    } else {
                        0.0
                    },
                )
            };

            rows.push(MemorySample {
                provenance: provenance.clone(),
                contender_id: contender_id.clone(),
                allocator: mem.allocator,
                workload_id: format!("{}::{}", config.workload_id, doc.doc_id),
                cgroup_limit_bytes: cgroup_limit,
                rust_heap_live_bytes: mem.rust_heap_live_bytes,
                rust_heap_peak_bytes: rust_peak,
                c_heap_peak_bytes: c_peak,
                rss_bytes: rss,
                pss_bytes: pss,
                cgroup_memory_peak_bytes: cgroup_peak,
                psi_some_avg10: psi_some,
                psi_full_avg10: psi_full,
                psi_available: psi_avail,
                faf_end: mem.faf_end,
                oom_events: mem.oom_events,
            });
        }
    }

    let mem_path = out_dir.join("memory_samples.parquet");
    let mut writer = TelemetryWriter::create(&mem_path, TableKind::MemorySamples)?;
    writer.append_rows(&rows)?;
    let receipt = writer.finish()?;

    Ok(ModeMemSummary {
        memory_parquet_path: receipt.path,
        total_memory_rows: receipt.rows_written,
        active_allocator: athena_arena::alloc_probe::active_allocator_name().to_owned(),
    })
}
