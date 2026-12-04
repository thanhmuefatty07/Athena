//! Unified Track A + Track B benchmark harness for Athena-CloudBench v6.
//!
//! Reads validated Parquet `DocRecord` shards via `athena-schema`, drives `athena-arena`
//! contenders (in-process Rust/C/ML + warm persistent Python SOTA Unix-socket workers),
//! and emits validated `ContenderOutput`, `TimingSample`, and `MemorySample` Parquet batches.

#![forbid(unsafe_code)]

pub mod mode_cpu;
pub mod mode_mem;
pub mod mode_quality;

use athena_arena::ipc_bridge::{PySotaWorkerPool, PyWorkerPoolConfig};
use athena_arena::registry::ContenderRegistry;
use athena_arena::{ArenaError, ContenderInput};
use athena_schema::{DocRecord, PlaneProvenance, SchemaError, read_validated_rows};
use serde::{Deserialize, Serialize};
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::{SystemTime, UNIX_EPOCH};
use thiserror::Error;

/// Errors returned by `athena-harness` execution modes.
#[derive(Debug, Error)]
pub enum HarnessError {
    #[error("schema error: {0}")]
    Schema(#[from] SchemaError),

    #[error("arena error: {0}")]
    Arena(#[from] ArenaError),

    #[error("i/o error: {0}")]
    Io(#[from] std::io::Error),

    #[error("invalid configuration: {0}")]
    InvalidConfig(String),
}

/// Shared provenance configuration stamped on every emitted Parquet row.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct HarnessProvenanceConfig {
    pub run_id: String,
    pub plane_id: String,
    pub host_arch: String,
    pub git_sha: String,
    pub epistemic_tag: String,
    pub recorded_at_utc: String,
}

impl HarnessProvenanceConfig {
    /// Detect sensible host defaults (Plane 1 Mac ARM64 or Linux host).
    #[must_use]
    pub fn detect_default(run_id: impl Into<String>, git_sha: impl Into<String>) -> Self {
        let host_arch = detect_host_arch().to_owned();
        let plane_id = default_plane_id(&host_arch).to_owned();
        Self {
            run_id: run_id.into(),
            plane_id,
            host_arch,
            git_sha: git_sha.into(),
            epistemic_tag: "[MEASURE]".to_owned(),
            recorded_at_utc: utc_now_iso8601(),
        }
    }

    pub fn build(&self) -> Result<PlaneProvenance, HarnessError> {
        Ok(PlaneProvenance::new(
            self.run_id.clone(),
            self.plane_id.clone(),
            self.host_arch.clone(),
            self.git_sha.clone(),
            self.epistemic_tag.clone(),
            self.recorded_at_utc.clone(),
        )?)
    }
}

/// Detect canonical host architecture (`arm64` or `x86_64`).
#[must_use]
pub const fn detect_host_arch() -> &'static str {
    if cfg!(target_arch = "aarch64") {
        "arm64"
    } else {
        "x86_64"
    }
}

/// Choose a coherent default `plane_id` matching the current OS and ISA.
#[must_use]
pub fn default_plane_id(host_arch: &str) -> &'static str {
    if cfg!(target_os = "macos") {
        "plane1_mac_m1_pro"
    } else if host_arch == "arm64" || host_arch == "aarch64" {
        "plane1_orbstack_linux_arm64"
    } else {
        "plane2_gha_linux_x86_64"
    }
}

/// Format current UTC wall-clock timestamp as strict ISO-8601 `YYYY-MM-DDTHH:MM:SSZ`.
#[must_use]
pub fn utc_now_iso8601() -> String {
    let secs = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs();
    format_unix_secs_iso8601(secs)
}

fn format_unix_secs_iso8601(secs: u64) -> String {
    // Howard Hinnant's civil-from-days algorithm (exact proleptic Gregorian calendar).
    let days = (secs / 86_400) as i64;
    let rem = secs % 86_400;
    let hour = rem / 3_600;
    let minute = (rem % 3_600) / 60;
    let second = rem % 60;

    let z = days + 719_468;
    let era = if z >= 0 { z } else { z - 146_096 } / 146_097;
    let doe = (z - era * 146_097) as u64;
    let yoe = (doe - doe / 1460 + doe / 36524 - doe / 146_096) / 365;
    let y = yoe as i64 + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let day = doy - (153 * mp + 2) / 5 + 1;
    let month = if mp < 10 { mp + 3 } else { mp - 9 };
    let year = y + i64::from(month <= 2);
    format!("{year:04}-{month:02}-{day:02}T{hour:02}:{minute:02}:{second:02}Z")
}

/// Load validated `DocRecord` rows from a Parquet file or directory of `*.parquet` shards.
pub fn load_doc_records(
    input_path: &Path,
    max_docs: Option<usize>,
) -> Result<Vec<DocRecord>, HarnessError> {
    let mut files = Vec::<PathBuf>::new();
    if input_path.is_file() {
        files.push(input_path.to_path_buf());
    } else if input_path.is_dir() {
        for entry in std::fs::read_dir(input_path)? {
            let p = entry?.path();
            if p.is_file() && p.extension().is_some_and(|e| e == "parquet") {
                files.push(p);
            }
        }
        files.sort();
    } else {
        return Err(HarnessError::InvalidConfig(format!(
            "input path does not exist: {}",
            input_path.display()
        )));
    }

    if files.is_empty() {
        return Err(HarnessError::InvalidConfig(format!(
            "no .parquet files found at {}",
            input_path.display()
        )));
    }

    let mut docs = Vec::<DocRecord>::new();
    for file in files {
        let batch_docs: Vec<DocRecord> = read_validated_rows(&file)?;
        for doc in batch_docs {
            docs.push(doc);
            if let Some(cap) = max_docs
                && docs.len() >= cap
            {
                return Ok(docs);
            }
        }
    }
    Ok(docs)
}

/// Build a [`ContenderRegistry`], optionally spawning a warm persistent Python SOTA worker pool.
pub fn build_registry(
    enable_python_ipc: bool,
    python_pool_size: usize,
) -> Result<(ContenderRegistry, Option<Arc<PySotaWorkerPool>>), HarnessError> {
    let mut reg = ContenderRegistry::with_builtin_contenders();
    if enable_python_ipc {
        let mut cfg = PyWorkerPoolConfig::discover_default();
        cfg.pool_size = python_pool_size.max(1);
        let pool = Arc::new(PySotaWorkerPool::start(cfg)?);
        reg.attach_python_sota_pool(Arc::clone(&pool));
        Ok((reg, Some(pool)))
    } else {
        Ok((reg, None))
    }
}

/// Helper converting a validated [`DocRecord`] into a zero-copy [`ContenderInput`].
#[must_use]
pub fn doc_to_contender_input<'a>(
    doc: &'a DocRecord,
    query: Option<&'a str>,
) -> ContenderInput<'a> {
    ContenderInput {
        doc_id: &doc.doc_id,
        url: &doc.url,
        raw_html: &doc.raw_html_bytes,
        content_type: None,
        declared_charset: &doc.declared_charset,
        query,
    }
}

/// Build an error `ContenderOutput` row with valid BLAKE3 digest on empty text when a contender fails.
#[must_use]
pub fn error_contender_output(
    provenance: PlaneProvenance,
    doc: &DocRecord,
    subsystem: &str,
    contender_id: &str,
    runtime_kind: &str,
    err_msg: String,
    wall_us: f64,
) -> athena_schema::ContenderOutput {
    let empty_hash = blake3::hash(b"").to_hex().to_string();
    athena_schema::ContenderOutput {
        provenance,
        doc_id: doc.doc_id.clone(),
        corpus: doc.corpus.clone(),
        split: doc.split.clone(),
        psu_etld1: doc.psu_etld1.clone(),
        subsystem: subsystem.to_owned(),
        contender_id: contender_id.to_owned(),
        runtime_kind: runtime_kind.to_owned(),
        status: "FAILED_ERROR".to_owned(),
        extracted_text: String::new(),
        output_blake3_hex: empty_hash,
        bytes_in: doc.raw_byte_len,
        bytes_out: 0,
        tokens_o200k: 0,
        worker_cpu_us: 0.0,
        wall_us: if wall_us.is_finite() && wall_us >= 0.0 {
            wall_us
        } else {
            0.0
        },
        peak_rss_bytes: 0,
        error_detail: Some(err_msg),
    }
}
