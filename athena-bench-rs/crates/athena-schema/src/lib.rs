#![forbid(unsafe_code)]

//! Unified multi-plane telemetry schema, Arrow/Parquet I/O, and cross-plane
//! anti-fabrication ledger for Athena-CloudBench v6.

pub mod ledger;
pub mod parquet_io;

use rust_decimal::Decimal;
use serde::{Deserialize, Serialize};
use thiserror::Error;

pub use ledger::{
    LedgerFileEntry, LedgerReport, LedgerViolation, ViolationCode, verify_cross_plane_ledger,
};
pub use parquet_io::{
    TableKind, TelemetryRow, TelemetryWriter, WriteReceipt, batch_to_contender_outputs,
    batch_to_cost_projection_rows, batch_to_doc_records, batch_to_memory_samples,
    batch_to_network_samples, batch_to_oracle_score_rows, batch_to_timing_samples,
    contender_outputs_to_batch, cost_projection_rows_to_batch, doc_records_to_batch,
    memory_samples_to_batch, network_samples_to_batch, oracle_score_rows_to_batch,
    read_validated_batches, read_validated_rows, timing_samples_to_batch, validate_record_batch,
};

/// Canonical schema version stamped into Parquet footer metadata.
pub const SCHEMA_VERSION: &str = "6.0.0";

/// Canonical epistemic tags aligned with `cloud_experiments/render_plan_section.py`.
pub const VALID_EPISTEMIC_TAGS: [&str; 5] = [
    "[STD]",
    "[DERIVED]",
    "[IMPLEMENTED]",
    "[MEASURE]",
    "[PROPOSED]",
];

/// Required provenance columns present on every telemetry table.
pub const REQUIRED_PROVENANCE_COLUMNS: [&str; 6] = [
    "run_id",
    "plane_id",
    "host_arch",
    "git_sha",
    "epistemic_tag",
    "recorded_at_utc",
];

/// Logical execution plane tier in Athena-CloudBench v6.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub enum PlaneTier {
    /// Plane 1: SSH Mac M1 Pro + OrbStack Linux ARM64.
    Plane1,
    /// Plane 2: GitHub Actions CI runners (x86_64 / ARM64).
    Plane2,
    /// Plane 3: Google Cloud Platform (C4 / C4A / N4 / Cloud Run).
    Plane3,
}

impl PlaneTier {
    /// Canonical lowercase directory/prefix label for this plane tier.
    #[must_use]
    pub const fn as_prefix(self) -> &'static str {
        match self {
            Self::Plane1 => "plane1",
            Self::Plane2 => "plane2",
            Self::Plane3 => "plane3",
        }
    }

    /// Infer a plane tier from a canonical `plane_id` string.
    pub fn from_plane_id(plane_id: &str) -> Option<Self> {
        if plane_id == "plane1"
            || plane_id.starts_with("plane1_")
            || plane_id.starts_with("plane1-")
        {
            Some(Self::Plane1)
        } else if plane_id == "plane2"
            || plane_id.starts_with("plane2_")
            || plane_id.starts_with("plane2-")
        {
            Some(Self::Plane2)
        } else if plane_id == "plane3"
            || plane_id.starts_with("plane3_")
            || plane_id.starts_with("plane3-")
        {
            Some(Self::Plane3)
        } else {
            None
        }
    }
}

/// Errors produced during schema validation, Arrow/Parquet I/O, or ledger checks.
#[derive(Debug, Error)]
pub enum SchemaError {
    #[error("missing required column `{column}`")]
    MissingColumn { column: String },

    #[error("column `{column}` has invalid type: expected {expected}, found {actual}")]
    InvalidColumnType {
        column: String,
        expected: String,
        actual: String,
    },

    #[error("required column `{column}` contains {null_count} null value(s)")]
    NullInRequiredColumn { column: String, null_count: usize },

    #[error("required provenance field `{field}` is empty or blank at row {row}")]
    EmptyProvenanceField { field: &'static str, row: usize },

    #[error("required text field `{field}` is empty or blank at row {row}")]
    EmptyRequiredField { field: &'static str, row: usize },

    #[error("invalid plane_id `{plane_id}` at row {row} (must start with plane1/plane2/plane3)")]
    InvalidPlaneId { plane_id: String, row: usize },

    #[error("invalid host_arch `{host_arch}` at row {row} (expected arm64, aarch64, or x86_64)")]
    InvalidHostArch { host_arch: String, row: usize },

    #[error(
        "plane_id `{plane_id}` is physically incompatible with host_arch `{host_arch}` at row {row}"
    )]
    PlaneArchMismatch {
        plane_id: String,
        host_arch: String,
        row: usize,
    },

    #[error("invalid git_sha `{git_sha}` at row {row} (expected 7..=40 lowercase hex chars)")]
    InvalidGitSha { git_sha: String, row: usize },

    #[error("invalid epistemic_tag `{tag}` at row {row}")]
    InvalidEpistemicTag { tag: String, row: usize },

    #[error("invalid UTC ISO-8601 timestamp `{value}` at row {row}")]
    InvalidTimestamp { value: String, row: usize },

    #[error("non-finite float `{value}` (NaN/Inf) in column `{column}` at row {row}")]
    NonFiniteFloat {
        column: String,
        row: usize,
        value: f64,
    },

    #[error("negative value `{value}` in non-negative field `{field}` at row {row}")]
    NegativeValue {
        field: &'static str,
        row: usize,
        value: f64,
    },

    #[error(
        "out-of-range value `{value}` in field `{field}` at row {row} (expected {min}..={max})"
    )]
    OutOfRangeValue {
        field: &'static str,
        row: usize,
        value: f64,
        min: f64,
        max: f64,
    },

    #[error(
        "cross-plane mixing detected: expected `{expected_plane}`, found `{actual_plane}` at row {row}"
    )]
    CrossPlaneMixing {
        expected_plane: String,
        actual_plane: String,
        row: usize,
    },

    #[error(
        "cross-ISA mixing detected: expected `{expected_arch}`, found `{actual_arch}` at row {row}"
    )]
    CrossArchMixing {
        expected_arch: String,
        actual_arch: String,
        row: usize,
    },

    #[error("schema mismatch: expected {expected}, actual {actual}")]
    SchemaMismatch { expected: String, actual: String },

    #[error("validation failed: {detail}")]
    ValidationFailed { detail: String },

    #[error("arrow error: {0}")]
    Arrow(#[from] arrow::error::ArrowError),

    #[error("parquet error: {0}")]
    Parquet(#[from] parquet::errors::ParquetError),

    #[error("i/o error: {0}")]
    Io(#[from] std::io::Error),

    #[error("json error: {0}")]
    Json(#[from] serde_json::Error),
}

/// Mandatory provenance metadata attached to every telemetry record across all planes.
#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct PlaneProvenance {
    pub run_id: String,
    pub plane_id: String,
    pub host_arch: String,
    pub git_sha: String,
    pub epistemic_tag: String,
    pub recorded_at_utc: String,
}

impl PlaneProvenance {
    /// Construct and validate a `PlaneProvenance`.
    pub fn new(
        run_id: impl Into<String>,
        plane_id: impl Into<String>,
        host_arch: impl Into<String>,
        git_sha: impl Into<String>,
        epistemic_tag: impl Into<String>,
        recorded_at_utc: impl Into<String>,
    ) -> Result<Self, SchemaError> {
        let prov = Self {
            run_id: run_id.into(),
            plane_id: plane_id.into(),
            host_arch: host_arch.into(),
            git_sha: git_sha.into(),
            epistemic_tag: epistemic_tag.into(),
            recorded_at_utc: recorded_at_utc.into(),
        };
        prov.validate_at_row(0)?;
        Ok(prov)
    }

    /// Validate all provenance invariants for a standalone record.
    pub fn validate(&self) -> Result<(), SchemaError> {
        self.validate_at_row(0)
    }

    /// Validate all provenance invariants while attributing any failure to `row`.
    pub fn validate_at_row(&self, row: usize) -> Result<(), SchemaError> {
        validate_provenance_fields(
            &self.run_id,
            &self.plane_id,
            &self.host_arch,
            &self.git_sha,
            &self.epistemic_tag,
            &self.recorded_at_utc,
            row,
        )
    }

    /// Return the logical plane tier (`Plane1`, `Plane2`, `Plane3`).
    pub fn plane_tier(&self) -> Result<PlaneTier, SchemaError> {
        PlaneTier::from_plane_id(&self.plane_id).ok_or_else(|| SchemaError::InvalidPlaneId {
            plane_id: self.plane_id.clone(),
            row: 0,
        })
    }

    /// Normalize `host_arch` (`aarch64`/`arm64` -> `"arm64"`, `x86_64` -> `"x86_64"`).
    pub fn normalized_arch(&self) -> Result<&'static str, SchemaError> {
        normalize_host_arch(&self.host_arch, 0)
    }
}

/// Curated document shard record produced by `athena-corpus` and consumed by `athena-harness`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DocRecord {
    pub provenance: PlaneProvenance,
    pub doc_id: String,
    pub corpus: String,
    pub split: String,
    pub url: String,
    pub psu_etld1: String,
    pub script_family: String,
    pub declared_charset: String,
    pub detected_charset: String,
    pub blake3_hex: String,
    pub minhash_band_sig: u64,
    pub raw_byte_len: u64,
    pub truncated: bool,
    pub raw_html_bytes: Vec<u8>,
    pub gold_text: Option<String>,
    pub metadata_json: String,
}

impl DocRecord {
    /// Validate provenance, zero-truncation, BLAKE3 digest integrity, and JSON metadata.
    pub fn validate(&self) -> Result<(), SchemaError> {
        self.validate_at_row(0)
    }

    pub(crate) fn validate_at_row(&self, row: usize) -> Result<(), SchemaError> {
        self.provenance.validate_at_row(row)?;
        require_non_empty("doc_id", &self.doc_id, row)?;
        require_non_empty("corpus", &self.corpus, row)?;
        require_non_empty("split", &self.split, row)?;
        require_non_empty("url", &self.url, row)?;
        require_non_empty("psu_etld1", &self.psu_etld1, row)?;
        require_non_empty("script_family", &self.script_family, row)?;
        require_non_empty("declared_charset", &self.declared_charset, row)?;
        require_non_empty("detected_charset", &self.detected_charset, row)?;
        require_non_empty("metadata_json", &self.metadata_json, row)?;
        validate_blake3_hex("blake3_hex", &self.blake3_hex, row)?;

        if self.truncated {
            return Err(SchemaError::ValidationFailed {
                detail: format!(
                    "row {row} doc_id `{}` violates zero-truncation invariant (truncated=true)",
                    self.doc_id
                ),
            });
        }
        let actual_len = self.raw_html_bytes.len() as u64;
        if self.raw_byte_len != actual_len {
            return Err(SchemaError::ValidationFailed {
                detail: format!(
                    "row {row} doc_id `{}` raw_byte_len={} != raw_html_bytes.len()={}",
                    self.doc_id, self.raw_byte_len, actual_len
                ),
            });
        }
        let actual_hash = blake3::hash(&self.raw_html_bytes).to_hex();
        if actual_hash.as_str() != self.blake3_hex {
            return Err(SchemaError::ValidationFailed {
                detail: format!(
                    "row {row} doc_id `{}` blake3 mismatch: declared {}, computed {}",
                    self.doc_id, self.blake3_hex, actual_hash
                ),
            });
        }
        serde_json::from_str::<serde_json::Value>(&self.metadata_json)?;
        Ok(())
    }
}

/// Output emitted by any in-process Rust/C contender or persistent Python IPC worker.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct ContenderOutput {
    pub provenance: PlaneProvenance,
    pub doc_id: String,
    pub corpus: String,
    pub split: String,
    pub psu_etld1: String,
    pub subsystem: String,
    pub contender_id: String,
    pub runtime_kind: String,
    pub status: String,
    pub extracted_text: String,
    pub output_blake3_hex: String,
    pub bytes_in: u64,
    pub bytes_out: u64,
    pub tokens_o200k: u64,
    pub worker_cpu_us: f64,
    pub wall_us: f64,
    pub peak_rss_bytes: u64,
    pub error_detail: Option<String>,
}

impl ContenderOutput {
    pub fn validate(&self) -> Result<(), SchemaError> {
        self.validate_at_row(0)
    }

    pub(crate) fn validate_at_row(&self, row: usize) -> Result<(), SchemaError> {
        self.provenance.validate_at_row(row)?;
        require_non_empty("doc_id", &self.doc_id, row)?;
        require_non_empty("corpus", &self.corpus, row)?;
        require_non_empty("split", &self.split, row)?;
        require_non_empty("psu_etld1", &self.psu_etld1, row)?;
        require_non_empty("subsystem", &self.subsystem, row)?;
        require_non_empty("contender_id", &self.contender_id, row)?;
        require_non_empty("runtime_kind", &self.runtime_kind, row)?;
        require_non_empty("status", &self.status, row)?;
        validate_blake3_hex("output_blake3_hex", &self.output_blake3_hex, row)?;

        let actual_hash = blake3::hash(self.extracted_text.as_bytes()).to_hex();
        if actual_hash.as_str() != self.output_blake3_hex {
            return Err(SchemaError::ValidationFailed {
                detail: format!(
                    "row {row} contender `{}` doc `{}` output_blake3_hex mismatch",
                    self.contender_id, self.doc_id
                ),
            });
        }
        validate_non_negative_finite("worker_cpu_us", self.worker_cpu_us, row)?;
        validate_non_negative_finite("wall_us", self.wall_us, row)?;
        Ok(())
    }
}

/// Clean-room oracle score emitted by `athena-oracles` and consumed by `athena-stats`.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct OracleScoreRow {
    pub provenance: PlaneProvenance,
    pub doc_id: String,
    pub corpus: String,
    pub split: String,
    pub psu_etld1: String,
    pub script_family: String,
    pub contender_id: String,
    pub oracle_name: String,
    pub metric_id: String,
    pub numerator: f64,
    pub denominator: f64,
    pub value: f64,
    pub tokens_o200k: u64,
    pub boilerplate_tokens_o200k: u64,
    pub bytes_out: u64,
    pub status: String,
}

impl OracleScoreRow {
    pub fn validate(&self) -> Result<(), SchemaError> {
        self.validate_at_row(0)
    }

    pub(crate) fn validate_at_row(&self, row: usize) -> Result<(), SchemaError> {
        self.provenance.validate_at_row(row)?;
        require_non_empty("doc_id", &self.doc_id, row)?;
        require_non_empty("corpus", &self.corpus, row)?;
        require_non_empty("split", &self.split, row)?;
        require_non_empty("psu_etld1", &self.psu_etld1, row)?;
        require_non_empty("script_family", &self.script_family, row)?;
        require_non_empty("contender_id", &self.contender_id, row)?;
        require_non_empty("oracle_name", &self.oracle_name, row)?;
        require_non_empty("metric_id", &self.metric_id, row)?;
        require_non_empty("status", &self.status, row)?;
        validate_finite("numerator", self.numerator, row)?;
        validate_finite("denominator", self.denominator, row)?;
        validate_finite("value", self.value, row)?;
        Ok(())
    }
}

/// Paired macroblock or open-loop timing sample capturing both service and scheduled latency.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct TimingSample {
    pub provenance: PlaneProvenance,
    pub mode: String,
    pub cohort_id: String,
    pub block_idx: u64,
    pub block_order: String,
    pub is_warmup: bool,
    pub contender_id: String,
    pub baseline_id: String,
    pub metric_id: String,
    pub bytes_processed: u64,
    pub worker_cpu_us: f64,
    pub wall_us: f64,
    pub scheduled_latency_us: f64,
    pub service_latency_us: f64,
    pub us_per_kib: f64,
}

impl TimingSample {
    pub fn validate(&self) -> Result<(), SchemaError> {
        self.validate_at_row(0)
    }

    pub(crate) fn validate_at_row(&self, row: usize) -> Result<(), SchemaError> {
        self.provenance.validate_at_row(row)?;
        require_non_empty("mode", &self.mode, row)?;
        require_non_empty("cohort_id", &self.cohort_id, row)?;
        require_non_empty("block_order", &self.block_order, row)?;
        require_non_empty("contender_id", &self.contender_id, row)?;
        require_non_empty("baseline_id", &self.baseline_id, row)?;
        require_non_empty("metric_id", &self.metric_id, row)?;
        validate_non_negative_finite("worker_cpu_us", self.worker_cpu_us, row)?;
        validate_non_negative_finite("wall_us", self.wall_us, row)?;
        validate_non_negative_finite("scheduled_latency_us", self.scheduled_latency_us, row)?;
        validate_non_negative_finite("service_latency_us", self.service_latency_us, row)?;
        validate_non_negative_finite("us_per_kib", self.us_per_kib, row)?;
        Ok(())
    }
}

/// Unified Rust + C + RSS/PSS + Linux `cgroups v2` memory & allocator fragmentation sample.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct MemorySample {
    pub provenance: PlaneProvenance,
    pub contender_id: String,
    pub allocator: String,
    pub workload_id: String,
    pub cgroup_limit_bytes: u64,
    pub rust_heap_live_bytes: u64,
    pub rust_heap_peak_bytes: u64,
    pub c_heap_peak_bytes: u64,
    pub rss_bytes: u64,
    pub pss_bytes: u64,
    pub cgroup_memory_peak_bytes: u64,
    pub psi_some_avg10: f64,
    pub psi_full_avg10: f64,
    pub psi_available: bool,
    pub faf_end: f64,
    pub oom_events: u64,
}

impl MemorySample {
    pub fn validate(&self) -> Result<(), SchemaError> {
        self.validate_at_row(0)
    }

    pub(crate) fn validate_at_row(&self, row: usize) -> Result<(), SchemaError> {
        self.provenance.validate_at_row(row)?;
        require_non_empty("contender_id", &self.contender_id, row)?;
        require_non_empty("allocator", &self.allocator, row)?;
        require_non_empty("workload_id", &self.workload_id, row)?;
        validate_non_negative_finite("psi_some_avg10", self.psi_some_avg10, row)?;
        validate_non_negative_finite("psi_full_avg10", self.psi_full_avg10, row)?;
        validate_non_negative_finite("faf_end", self.faf_end, row)?;
        if !self.psi_available && (self.psi_some_avg10 != 0.0 || self.psi_full_avg10 != 0.0) {
            return Err(SchemaError::ValidationFailed {
                detail: format!(
                    "row {row} has psi_available=false but non-zero PSI metrics ({}, {})",
                    self.psi_some_avg10, self.psi_full_avg10
                ),
            });
        }
        Ok(())
    }
}

/// Open-loop network, WAN `tc-netem`, MCP C7, SingleFlight C2, and legal C9 telemetry row.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct NetworkSample {
    pub provenance: PlaneProvenance,
    pub suite_id: String,
    pub contender_id: String,
    pub protocol: String,
    pub tls_backend: String,
    pub netem_profile: String,
    pub target_rps: f64,
    pub achieved_rps: f64,
    pub total_requests: u64,
    pub error_count: u64,
    pub p50_us: f64,
    pub p95_us: f64,
    pub p99_us: f64,
    pub p999_us: f64,
    pub bytes_rx: u64,
    pub bytes_tx: u64,
    pub gated_host_packet_count: u64,
    pub ssrf_egress_count: u64,
    pub follower_survival_rate: f64,
}

impl NetworkSample {
    /// Extract monotonic `(p50_us, p95_us, p99_us, p999_us)` latency percentiles from
    /// an `hdrhistogram::Histogram<u64>` storing microsecond observations.
    #[must_use]
    pub fn percentiles_from_histogram(hist: &hdrhistogram::Histogram<u64>) -> (f64, f64, f64, f64) {
        if hist.is_empty() {
            return (0.0, 0.0, 0.0, 0.0);
        }
        let p50 = hist.value_at_quantile(0.50) as f64;
        let p95 = (hist.value_at_quantile(0.95) as f64).max(p50);
        let p99 = (hist.value_at_quantile(0.99) as f64).max(p95);
        let p999 = (hist.value_at_quantile(0.999) as f64).max(p99);
        (p50, p95, p99, p999)
    }

    pub fn validate(&self) -> Result<(), SchemaError> {
        self.validate_at_row(0)
    }

    pub(crate) fn validate_at_row(&self, row: usize) -> Result<(), SchemaError> {
        self.provenance.validate_at_row(row)?;
        require_non_empty("suite_id", &self.suite_id, row)?;
        require_non_empty("contender_id", &self.contender_id, row)?;
        require_non_empty("protocol", &self.protocol, row)?;
        require_non_empty("tls_backend", &self.tls_backend, row)?;
        require_non_empty("netem_profile", &self.netem_profile, row)?;
        validate_non_negative_finite("target_rps", self.target_rps, row)?;
        validate_non_negative_finite("achieved_rps", self.achieved_rps, row)?;
        validate_non_negative_finite("p50_us", self.p50_us, row)?;
        validate_non_negative_finite("p95_us", self.p95_us, row)?;
        validate_non_negative_finite("p99_us", self.p99_us, row)?;
        validate_non_negative_finite("p999_us", self.p999_us, row)?;
        validate_unit_interval("follower_survival_rate", self.follower_survival_rate, row)?;

        if self.p50_us > self.p95_us + 1e-9
            || self.p95_us > self.p99_us + 1e-9
            || self.p99_us > self.p999_us + 1e-9
        {
            return Err(SchemaError::ValidationFailed {
                detail: format!(
                    "row {row} latency percentiles not monotonic: p50={}, p95={}, p99={}, p999={}",
                    self.p50_us, self.p95_us, self.p99_us, self.p999_us
                ),
            });
        }
        Ok(())
    }
}

/// Seven-layer GCP TCO & downstream LLM boilerplate token cost projection row.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct CostProjectionRow {
    pub provenance: PlaneProvenance,
    pub scenario_id: String,
    pub contender_id: String,
    pub topology: String,
    pub region: String,
    pub pricing_tier: String,
    pub monthly_requests: u64,
    pub llm_price_usd_per_1m_tokens: f64,
    pub layer1_compute_usd: f64,
    pub layer2_network_usd: f64,
    pub layer3_acquisition_usd: f64,
    pub layer4_storage_cache_usd: f64,
    pub layer5_observability_sec_usd: f64,
    pub layer6_llm_token_tax_usd: f64,
    pub layer7_reliability_tax_usd: f64,
    pub total_monthly_usd: f64,
    pub usd_per_1k_requests: f64,
    pub usd_per_verified_grounded_answer: f64,
    pub sku_snapshot_blake3: String,
}

impl CostProjectionRow {
    /// Compute exact decimal sum across layers 1..=7 using `rust_decimal`.
    pub fn layer_sum_decimal(&self) -> Result<Decimal, SchemaError> {
        let layers = [
            self.layer1_compute_usd,
            self.layer2_network_usd,
            self.layer3_acquisition_usd,
            self.layer4_storage_cache_usd,
            self.layer5_observability_sec_usd,
            self.layer6_llm_token_tax_usd,
            self.layer7_reliability_tax_usd,
        ];
        let mut sum = Decimal::ZERO;
        for (idx, val) in layers.into_iter().enumerate() {
            let dec = Decimal::try_from(val).map_err(|e| SchemaError::ValidationFailed {
                detail: format!("layer {} decimal conversion failed: {e}", idx + 1),
            })?;
            sum += dec;
        }
        Ok(sum)
    }

    pub fn validate(&self) -> Result<(), SchemaError> {
        self.validate_at_row(0)
    }

    pub(crate) fn validate_at_row(&self, row: usize) -> Result<(), SchemaError> {
        self.provenance.validate_at_row(row)?;
        require_non_empty("scenario_id", &self.scenario_id, row)?;
        require_non_empty("contender_id", &self.contender_id, row)?;
        require_non_empty("topology", &self.topology, row)?;
        require_non_empty("region", &self.region, row)?;
        require_non_empty("pricing_tier", &self.pricing_tier, row)?;
        validate_blake3_hex("sku_snapshot_blake3", &self.sku_snapshot_blake3, row)?;

        if self.monthly_requests == 0 {
            return Err(SchemaError::ValidationFailed {
                detail: format!("row {row} monthly_requests must be > 0"),
            });
        }

        validate_non_negative_finite(
            "llm_price_usd_per_1m_tokens",
            self.llm_price_usd_per_1m_tokens,
            row,
        )?;
        validate_non_negative_finite("layer1_compute_usd", self.layer1_compute_usd, row)?;
        validate_non_negative_finite("layer2_network_usd", self.layer2_network_usd, row)?;
        validate_non_negative_finite("layer3_acquisition_usd", self.layer3_acquisition_usd, row)?;
        validate_non_negative_finite(
            "layer4_storage_cache_usd",
            self.layer4_storage_cache_usd,
            row,
        )?;
        validate_non_negative_finite(
            "layer5_observability_sec_usd",
            self.layer5_observability_sec_usd,
            row,
        )?;
        validate_non_negative_finite(
            "layer6_llm_token_tax_usd",
            self.layer6_llm_token_tax_usd,
            row,
        )?;
        validate_non_negative_finite(
            "layer7_reliability_tax_usd",
            self.layer7_reliability_tax_usd,
            row,
        )?;
        validate_non_negative_finite("total_monthly_usd", self.total_monthly_usd, row)?;
        validate_non_negative_finite("usd_per_1k_requests", self.usd_per_1k_requests, row)?;
        validate_non_negative_finite(
            "usd_per_verified_grounded_answer",
            self.usd_per_verified_grounded_answer,
            row,
        )?;

        let layer_sum = self.layer1_compute_usd
            + self.layer2_network_usd
            + self.layer3_acquisition_usd
            + self.layer4_storage_cache_usd
            + self.layer5_observability_sec_usd
            + self.layer6_llm_token_tax_usd
            + self.layer7_reliability_tax_usd;
        let tol = 1e-4 * self.total_monthly_usd.abs().max(1.0);
        if (layer_sum - self.total_monthly_usd).abs() > tol {
            return Err(SchemaError::ValidationFailed {
                detail: format!(
                    "row {row} TCO layer sum ({layer_sum:.6}) != total_monthly_usd ({:.6})",
                    self.total_monthly_usd
                ),
            });
        }

        let expected_per_1k = self.total_monthly_usd / (self.monthly_requests as f64 / 1000.0);
        let tol_1k = 1e-4 * expected_per_1k.abs().max(1.0);
        if (expected_per_1k - self.usd_per_1k_requests).abs() > tol_1k {
            return Err(SchemaError::ValidationFailed {
                detail: format!(
                    "row {row} unit conservation failure: expected usd_per_1k_requests={expected_per_1k:.6}, got {:.6}",
                    self.usd_per_1k_requests
                ),
            });
        }

        let _ = self.layer_sum_decimal()?;
        Ok(())
    }
}

pub(crate) fn validate_provenance_fields(
    run_id: &str,
    plane_id: &str,
    host_arch: &str,
    git_sha: &str,
    epistemic_tag: &str,
    recorded_at_utc: &str,
    row: usize,
) -> Result<(), SchemaError> {
    if run_id.trim().is_empty() || run_id.chars().any(char::is_control) {
        return Err(SchemaError::EmptyProvenanceField {
            field: "run_id",
            row,
        });
    }
    if plane_id.trim().is_empty() {
        return Err(SchemaError::EmptyProvenanceField {
            field: "plane_id",
            row,
        });
    }
    if host_arch.trim().is_empty() {
        return Err(SchemaError::EmptyProvenanceField {
            field: "host_arch",
            row,
        });
    }
    if git_sha.trim().is_empty() {
        return Err(SchemaError::EmptyProvenanceField {
            field: "git_sha",
            row,
        });
    }
    if epistemic_tag.trim().is_empty() {
        return Err(SchemaError::EmptyProvenanceField {
            field: "epistemic_tag",
            row,
        });
    }
    if recorded_at_utc.trim().is_empty() {
        return Err(SchemaError::EmptyProvenanceField {
            field: "recorded_at_utc",
            row,
        });
    }

    if PlaneTier::from_plane_id(plane_id).is_none()
        || !plane_id
            .bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'_' || b == b'-')
    {
        return Err(SchemaError::InvalidPlaneId {
            plane_id: plane_id.to_owned(),
            row,
        });
    }

    let norm_arch = normalize_host_arch(host_arch, row)?;
    check_plane_arch_coherence(plane_id, norm_arch, row)?;

    if !(7..=40).contains(&git_sha.len())
        || !git_sha
            .bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
    {
        return Err(SchemaError::InvalidGitSha {
            git_sha: git_sha.to_owned(),
            row,
        });
    }

    if !VALID_EPISTEMIC_TAGS.contains(&epistemic_tag) {
        return Err(SchemaError::InvalidEpistemicTag {
            tag: epistemic_tag.to_owned(),
            row,
        });
    }

    if !is_valid_utc_iso8601(recorded_at_utc) {
        return Err(SchemaError::InvalidTimestamp {
            value: recorded_at_utc.to_owned(),
            row,
        });
    }

    Ok(())
}

pub(crate) fn normalize_host_arch(
    host_arch: &str,
    row: usize,
) -> Result<&'static str, SchemaError> {
    match host_arch {
        "arm64" | "aarch64" => Ok("arm64"),
        "x86_64" | "amd64" => Ok("x86_64"),
        _ => Err(SchemaError::InvalidHostArch {
            host_arch: host_arch.to_owned(),
            row,
        }),
    }
}

pub(crate) fn check_plane_arch_coherence(
    plane_id: &str,
    norm_arch: &str,
    row: usize,
) -> Result<(), SchemaError> {
    let expects_arm64 = plane_id.contains("mac_m1")
        || plane_id.contains("orbstack_linux_arm64")
        || plane_id.contains("arm64")
        || plane_id.contains("aarch64")
        || plane_id.contains("c4a");
    let expects_x86_64 = plane_id.contains("x86_64")
        || plane_id.contains("amd64")
        || (plane_id.contains("gcp_c4_") && !plane_id.contains("c4a"))
        || plane_id.ends_with("gcp_c4")
        || plane_id.contains("gcp_n4");

    if expects_arm64 && norm_arch != "arm64" {
        return Err(SchemaError::PlaneArchMismatch {
            plane_id: plane_id.to_owned(),
            host_arch: norm_arch.to_owned(),
            row,
        });
    }
    if expects_x86_64 && norm_arch != "x86_64" {
        return Err(SchemaError::PlaneArchMismatch {
            plane_id: plane_id.to_owned(),
            host_arch: norm_arch.to_owned(),
            row,
        });
    }
    Ok(())
}

fn require_non_empty(field: &'static str, value: &str, row: usize) -> Result<(), SchemaError> {
    if value.trim().is_empty() {
        return Err(SchemaError::EmptyRequiredField { field, row });
    }
    Ok(())
}

fn validate_blake3_hex(field: &'static str, hex: &str, row: usize) -> Result<(), SchemaError> {
    if hex.len() != 64
        || !hex
            .bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
    {
        return Err(SchemaError::ValidationFailed {
            detail: format!(
                "row {row} field `{field}` must be 64 lowercase hex chars, got `{hex}`"
            ),
        });
    }
    Ok(())
}

fn validate_finite(column: &str, value: f64, row: usize) -> Result<(), SchemaError> {
    if !value.is_finite() {
        return Err(SchemaError::NonFiniteFloat {
            column: column.to_owned(),
            row,
            value,
        });
    }
    Ok(())
}

fn validate_non_negative_finite(
    field: &'static str,
    value: f64,
    row: usize,
) -> Result<(), SchemaError> {
    validate_finite(field, value, row)?;
    if value < 0.0 {
        return Err(SchemaError::NegativeValue { field, row, value });
    }
    Ok(())
}

fn validate_unit_interval(field: &'static str, value: f64, row: usize) -> Result<(), SchemaError> {
    validate_finite(field, value, row)?;
    if !(0.0..=1.0).contains(&value) {
        return Err(SchemaError::OutOfRangeValue {
            field,
            row,
            value,
            min: 0.0,
            max: 1.0,
        });
    }
    Ok(())
}

fn is_valid_utc_iso8601(ts: &str) -> bool {
    // Expects YYYY-MM-DDTHH:MM:SSZ or YYYY-MM-DDTHH:MM:SS.fff...Z
    let bytes = ts.as_bytes();
    if bytes.len() < 20 || !bytes.ends_with(b"Z") {
        return false;
    }
    let digit = |i: usize| bytes.get(i).is_some_and(u8::is_ascii_digit);
    if !(digit(0)
        && digit(1)
        && digit(2)
        && digit(3)
        && bytes[4] == b'-'
        && digit(5)
        && digit(6)
        && bytes[7] == b'-'
        && digit(8)
        && digit(9)
        && bytes[10] == b'T'
        && digit(11)
        && digit(12)
        && bytes[13] == b':'
        && digit(14)
        && digit(15)
        && bytes[16] == b':'
        && digit(17)
        && digit(18))
    {
        return false;
    }
    if bytes.len() == 20 {
        return true;
    }
    bytes[19] == b'.'
        && bytes.len() > 21
        && bytes[20..bytes.len() - 1].iter().all(u8::is_ascii_digit)
}
