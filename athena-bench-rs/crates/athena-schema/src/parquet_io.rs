use std::fs::File;
use std::io::Read;
use std::path::{Path, PathBuf};
use std::sync::Arc;

use arrow::array::{
    Array, ArrayRef, BinaryArray, BinaryBuilder, BooleanArray, BooleanBuilder, Float32Array,
    Float64Array, Float64Builder, RecordBatch, StringArray, StringBuilder, UInt64Array,
    UInt64Builder,
};
use arrow::datatypes::{DataType, Field, Schema, SchemaRef};
use parquet::arrow::ArrowWriter;
use parquet::arrow::arrow_reader::ParquetRecordBatchReaderBuilder;
use parquet::basic::{Compression, ZstdLevel};
use parquet::file::metadata::KeyValue;
use parquet::file::properties::WriterProperties;
use serde::{Deserialize, Serialize};

use crate::{
    ContenderOutput, CostProjectionRow, DocRecord, MemorySample, NetworkSample, OracleScoreRow,
    PlaneProvenance, REQUIRED_PROVENANCE_COLUMNS, SCHEMA_VERSION, SchemaError, TimingSample,
    normalize_host_arch, validate_provenance_fields,
};

/// Canonical Parquet key-value metadata keys stamped by `TelemetryWriter`.
pub const META_SCHEMA_VERSION: &str = "athena.schema_version";
pub const META_TABLE_KIND: &str = "athena.table_kind";
pub const META_PLANE_ID: &str = "athena.plane_id";
pub const META_HOST_ARCH: &str = "athena.host_arch";
pub const META_GIT_SHA: &str = "athena.git_sha";
pub const META_RUN_ID: &str = "athena.run_id";

/// Enumeration of all 7 canonical telemetry tables in Athena-CloudBench v6.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum TableKind {
    DocRecords,
    ContenderOutputs,
    OracleScoreRows,
    TimingSamples,
    MemorySamples,
    NetworkSamples,
    CostProjectionRows,
}

impl TableKind {
    /// Canonical SQL/Parquet table name matching `athena-bench-rs/sql/views_v6.sql`.
    #[must_use]
    pub const fn table_name(self) -> &'static str {
        match self {
            Self::DocRecords => "doc_records",
            Self::ContenderOutputs => "contender_outputs",
            Self::OracleScoreRows => "oracle_score_rows",
            Self::TimingSamples => "timing_samples",
            Self::MemorySamples => "memory_samples",
            Self::NetworkSamples => "network_samples",
            Self::CostProjectionRows => "cost_projection_rows",
        }
    }

    /// Parse `TableKind` from its canonical SQL/metadata name.
    pub fn from_table_name(name: &str) -> Option<Self> {
        match name {
            "doc_records" => Some(Self::DocRecords),
            "contender_outputs" => Some(Self::ContenderOutputs),
            "oracle_score_rows" => Some(Self::OracleScoreRows),
            "timing_samples" => Some(Self::TimingSamples),
            "memory_samples" => Some(Self::MemorySamples),
            "network_samples" => Some(Self::NetworkSamples),
            "cost_projection_rows" => Some(Self::CostProjectionRows),
            _ => None,
        }
    }

    /// Return the exact Arrow `Schema` for this table kind.
    #[must_use]
    pub fn schema(self) -> SchemaRef {
        match self {
            Self::DocRecords => doc_records_schema(),
            Self::ContenderOutputs => contender_outputs_schema(),
            Self::OracleScoreRows => oracle_score_rows_schema(),
            Self::TimingSamples => timing_samples_schema(),
            Self::MemorySamples => memory_samples_schema(),
            Self::NetworkSamples => network_samples_schema(),
            Self::CostProjectionRows => cost_projection_rows_schema(),
        }
    }

    /// Infer the `TableKind` from an Arrow `Schema` by checking distinctive columns.
    pub fn infer_from_schema(schema: &Schema) -> Option<Self> {
        let has = |col: &str| schema.index_of(col).is_ok();
        if has("raw_html_bytes") && has("minhash_band_sig") {
            Some(Self::DocRecords)
        } else if has("extracted_text") && has("output_blake3_hex") {
            Some(Self::ContenderOutputs)
        } else if has("oracle_name") && has("boilerplate_tokens_o200k") {
            Some(Self::OracleScoreRows)
        } else if has("scheduled_latency_us") && has("service_latency_us") {
            Some(Self::TimingSamples)
        } else if has("rust_heap_peak_bytes") && has("faf_end") {
            Some(Self::MemorySamples)
        } else if has("gated_host_packet_count") && has("follower_survival_rate") {
            Some(Self::NetworkSamples)
        } else if has("layer1_compute_usd") && has("layer6_llm_token_tax_usd") {
            Some(Self::CostProjectionRows)
        } else {
            None
        }
    }
}

/// Trait implemented by all 7 typed telemetry structs for generic batch conversion.
pub trait TelemetryRow: Sized {
    const TABLE_KIND: TableKind;

    fn to_record_batch(rows: &[Self]) -> Result<RecordBatch, SchemaError>;
    fn from_record_batch(batch: &RecordBatch) -> Result<Vec<Self>, SchemaError>;
}

impl TelemetryRow for DocRecord {
    const TABLE_KIND: TableKind = TableKind::DocRecords;

    fn to_record_batch(rows: &[Self]) -> Result<RecordBatch, SchemaError> {
        doc_records_to_batch(rows)
    }

    fn from_record_batch(batch: &RecordBatch) -> Result<Vec<Self>, SchemaError> {
        batch_to_doc_records(batch)
    }
}

impl TelemetryRow for ContenderOutput {
    const TABLE_KIND: TableKind = TableKind::ContenderOutputs;

    fn to_record_batch(rows: &[Self]) -> Result<RecordBatch, SchemaError> {
        contender_outputs_to_batch(rows)
    }

    fn from_record_batch(batch: &RecordBatch) -> Result<Vec<Self>, SchemaError> {
        batch_to_contender_outputs(batch)
    }
}

impl TelemetryRow for OracleScoreRow {
    const TABLE_KIND: TableKind = TableKind::OracleScoreRows;

    fn to_record_batch(rows: &[Self]) -> Result<RecordBatch, SchemaError> {
        oracle_score_rows_to_batch(rows)
    }

    fn from_record_batch(batch: &RecordBatch) -> Result<Vec<Self>, SchemaError> {
        batch_to_oracle_score_rows(batch)
    }
}

impl TelemetryRow for TimingSample {
    const TABLE_KIND: TableKind = TableKind::TimingSamples;

    fn to_record_batch(rows: &[Self]) -> Result<RecordBatch, SchemaError> {
        timing_samples_to_batch(rows)
    }

    fn from_record_batch(batch: &RecordBatch) -> Result<Vec<Self>, SchemaError> {
        batch_to_timing_samples(batch)
    }
}

impl TelemetryRow for MemorySample {
    const TABLE_KIND: TableKind = TableKind::MemorySamples;

    fn to_record_batch(rows: &[Self]) -> Result<RecordBatch, SchemaError> {
        memory_samples_to_batch(rows)
    }

    fn from_record_batch(batch: &RecordBatch) -> Result<Vec<Self>, SchemaError> {
        batch_to_memory_samples(batch)
    }
}

impl TelemetryRow for NetworkSample {
    const TABLE_KIND: TableKind = TableKind::NetworkSamples;

    fn to_record_batch(rows: &[Self]) -> Result<RecordBatch, SchemaError> {
        network_samples_to_batch(rows)
    }

    fn from_record_batch(batch: &RecordBatch) -> Result<Vec<Self>, SchemaError> {
        batch_to_network_samples(batch)
    }
}

impl TelemetryRow for CostProjectionRow {
    const TABLE_KIND: TableKind = TableKind::CostProjectionRows;

    fn to_record_batch(rows: &[Self]) -> Result<RecordBatch, SchemaError> {
        cost_projection_rows_to_batch(rows)
    }

    fn from_record_batch(batch: &RecordBatch) -> Result<Vec<Self>, SchemaError> {
        batch_to_cost_projection_rows(batch)
    }
}

fn provenance_fields() -> Vec<Field> {
    vec![
        Field::new("run_id", DataType::Utf8, false),
        Field::new("plane_id", DataType::Utf8, false),
        Field::new("host_arch", DataType::Utf8, false),
        Field::new("git_sha", DataType::Utf8, false),
        Field::new("epistemic_tag", DataType::Utf8, false),
        Field::new("recorded_at_utc", DataType::Utf8, false),
    ]
}

#[must_use]
pub fn doc_records_schema() -> SchemaRef {
    let mut fields = provenance_fields();
    fields.extend([
        Field::new("doc_id", DataType::Utf8, false),
        Field::new("corpus", DataType::Utf8, false),
        Field::new("split", DataType::Utf8, false),
        Field::new("url", DataType::Utf8, false),
        Field::new("psu_etld1", DataType::Utf8, false),
        Field::new("script_family", DataType::Utf8, false),
        Field::new("declared_charset", DataType::Utf8, false),
        Field::new("detected_charset", DataType::Utf8, false),
        Field::new("blake3_hex", DataType::Utf8, false),
        Field::new("minhash_band_sig", DataType::UInt64, false),
        Field::new("raw_byte_len", DataType::UInt64, false),
        Field::new("truncated", DataType::Boolean, false),
        Field::new("raw_html_bytes", DataType::Binary, false),
        Field::new("gold_text", DataType::Utf8, true),
        Field::new("metadata_json", DataType::Utf8, false),
    ]);
    Arc::new(Schema::new(fields))
}

#[must_use]
pub fn contender_outputs_schema() -> SchemaRef {
    let mut fields = provenance_fields();
    fields.extend([
        Field::new("doc_id", DataType::Utf8, false),
        Field::new("corpus", DataType::Utf8, false),
        Field::new("split", DataType::Utf8, false),
        Field::new("psu_etld1", DataType::Utf8, false),
        Field::new("subsystem", DataType::Utf8, false),
        Field::new("contender_id", DataType::Utf8, false),
        Field::new("runtime_kind", DataType::Utf8, false),
        Field::new("status", DataType::Utf8, false),
        Field::new("extracted_text", DataType::Utf8, false),
        Field::new("output_blake3_hex", DataType::Utf8, false),
        Field::new("bytes_in", DataType::UInt64, false),
        Field::new("bytes_out", DataType::UInt64, false),
        Field::new("tokens_o200k", DataType::UInt64, false),
        Field::new("worker_cpu_us", DataType::Float64, false),
        Field::new("wall_us", DataType::Float64, false),
        Field::new("peak_rss_bytes", DataType::UInt64, false),
        Field::new("error_detail", DataType::Utf8, true),
    ]);
    Arc::new(Schema::new(fields))
}

#[must_use]
pub fn oracle_score_rows_schema() -> SchemaRef {
    let mut fields = provenance_fields();
    fields.extend([
        Field::new("doc_id", DataType::Utf8, false),
        Field::new("corpus", DataType::Utf8, false),
        Field::new("split", DataType::Utf8, false),
        Field::new("psu_etld1", DataType::Utf8, false),
        Field::new("script_family", DataType::Utf8, false),
        Field::new("contender_id", DataType::Utf8, false),
        Field::new("oracle_name", DataType::Utf8, false),
        Field::new("metric_id", DataType::Utf8, false),
        Field::new("numerator", DataType::Float64, false),
        Field::new("denominator", DataType::Float64, false),
        Field::new("value", DataType::Float64, false),
        Field::new("tokens_o200k", DataType::UInt64, false),
        Field::new("boilerplate_tokens_o200k", DataType::UInt64, false),
        Field::new("bytes_out", DataType::UInt64, false),
        Field::new("status", DataType::Utf8, false),
    ]);
    Arc::new(Schema::new(fields))
}

#[must_use]
pub fn timing_samples_schema() -> SchemaRef {
    let mut fields = provenance_fields();
    fields.extend([
        Field::new("mode", DataType::Utf8, false),
        Field::new("cohort_id", DataType::Utf8, false),
        Field::new("block_idx", DataType::UInt64, false),
        Field::new("block_order", DataType::Utf8, false),
        Field::new("is_warmup", DataType::Boolean, false),
        Field::new("contender_id", DataType::Utf8, false),
        Field::new("baseline_id", DataType::Utf8, false),
        Field::new("metric_id", DataType::Utf8, false),
        Field::new("bytes_processed", DataType::UInt64, false),
        Field::new("worker_cpu_us", DataType::Float64, false),
        Field::new("wall_us", DataType::Float64, false),
        Field::new("scheduled_latency_us", DataType::Float64, false),
        Field::new("service_latency_us", DataType::Float64, false),
        Field::new("us_per_kib", DataType::Float64, false),
    ]);
    Arc::new(Schema::new(fields))
}

#[must_use]
pub fn memory_samples_schema() -> SchemaRef {
    let mut fields = provenance_fields();
    fields.extend([
        Field::new("contender_id", DataType::Utf8, false),
        Field::new("allocator", DataType::Utf8, false),
        Field::new("workload_id", DataType::Utf8, false),
        Field::new("cgroup_limit_bytes", DataType::UInt64, false),
        Field::new("rust_heap_live_bytes", DataType::UInt64, false),
        Field::new("rust_heap_peak_bytes", DataType::UInt64, false),
        Field::new("c_heap_peak_bytes", DataType::UInt64, false),
        Field::new("rss_bytes", DataType::UInt64, false),
        Field::new("pss_bytes", DataType::UInt64, false),
        Field::new("cgroup_memory_peak_bytes", DataType::UInt64, false),
        Field::new("psi_some_avg10", DataType::Float64, false),
        Field::new("psi_full_avg10", DataType::Float64, false),
        Field::new("psi_available", DataType::Boolean, false),
        Field::new("faf_end", DataType::Float64, false),
        Field::new("oom_events", DataType::UInt64, false),
    ]);
    Arc::new(Schema::new(fields))
}

#[must_use]
pub fn network_samples_schema() -> SchemaRef {
    let mut fields = provenance_fields();
    fields.extend([
        Field::new("suite_id", DataType::Utf8, false),
        Field::new("contender_id", DataType::Utf8, false),
        Field::new("protocol", DataType::Utf8, false),
        Field::new("tls_backend", DataType::Utf8, false),
        Field::new("netem_profile", DataType::Utf8, false),
        Field::new("target_rps", DataType::Float64, false),
        Field::new("achieved_rps", DataType::Float64, false),
        Field::new("total_requests", DataType::UInt64, false),
        Field::new("error_count", DataType::UInt64, false),
        Field::new("p50_us", DataType::Float64, false),
        Field::new("p95_us", DataType::Float64, false),
        Field::new("p99_us", DataType::Float64, false),
        Field::new("p999_us", DataType::Float64, false),
        Field::new("bytes_rx", DataType::UInt64, false),
        Field::new("bytes_tx", DataType::UInt64, false),
        Field::new("gated_host_packet_count", DataType::UInt64, false),
        Field::new("ssrf_egress_count", DataType::UInt64, false),
        Field::new("follower_survival_rate", DataType::Float64, false),
    ]);
    Arc::new(Schema::new(fields))
}

#[must_use]
pub fn cost_projection_rows_schema() -> SchemaRef {
    let mut fields = provenance_fields();
    fields.extend([
        Field::new("scenario_id", DataType::Utf8, false),
        Field::new("contender_id", DataType::Utf8, false),
        Field::new("topology", DataType::Utf8, false),
        Field::new("region", DataType::Utf8, false),
        Field::new("pricing_tier", DataType::Utf8, false),
        Field::new("monthly_requests", DataType::UInt64, false),
        Field::new("llm_price_usd_per_1m_tokens", DataType::Float64, false),
        Field::new("layer1_compute_usd", DataType::Float64, false),
        Field::new("layer2_network_usd", DataType::Float64, false),
        Field::new("layer3_acquisition_usd", DataType::Float64, false),
        Field::new("layer4_storage_cache_usd", DataType::Float64, false),
        Field::new("layer5_observability_sec_usd", DataType::Float64, false),
        Field::new("layer6_llm_token_tax_usd", DataType::Float64, false),
        Field::new("layer7_reliability_tax_usd", DataType::Float64, false),
        Field::new("total_monthly_usd", DataType::Float64, false),
        Field::new("usd_per_1k_requests", DataType::Float64, false),
        Field::new("usd_per_verified_grounded_answer", DataType::Float64, false),
        Field::new("sku_snapshot_blake3", DataType::Utf8, false),
    ]);
    Arc::new(Schema::new(fields))
}

struct ProvenanceBuilders {
    run_id: StringBuilder,
    plane_id: StringBuilder,
    host_arch: StringBuilder,
    git_sha: StringBuilder,
    epistemic_tag: StringBuilder,
    recorded_at_utc: StringBuilder,
}

impl ProvenanceBuilders {
    fn new() -> Self {
        Self {
            run_id: StringBuilder::new(),
            plane_id: StringBuilder::new(),
            host_arch: StringBuilder::new(),
            git_sha: StringBuilder::new(),
            epistemic_tag: StringBuilder::new(),
            recorded_at_utc: StringBuilder::new(),
        }
    }

    fn append(&mut self, p: &PlaneProvenance) {
        self.run_id.append_value(&p.run_id);
        self.plane_id.append_value(&p.plane_id);
        self.host_arch.append_value(&p.host_arch);
        self.git_sha.append_value(&p.git_sha);
        self.epistemic_tag.append_value(&p.epistemic_tag);
        self.recorded_at_utc.append_value(&p.recorded_at_utc);
    }

    fn finish(mut self) -> Vec<ArrayRef> {
        vec![
            Arc::new(self.run_id.finish()),
            Arc::new(self.plane_id.finish()),
            Arc::new(self.host_arch.finish()),
            Arc::new(self.git_sha.finish()),
            Arc::new(self.epistemic_tag.finish()),
            Arc::new(self.recorded_at_utc.finish()),
        ]
    }
}

fn col_utf8<'a>(batch: &'a RecordBatch, name: &str) -> Result<&'a StringArray, SchemaError> {
    let idx = batch
        .schema()
        .index_of(name)
        .map_err(|_| SchemaError::MissingColumn {
            column: name.to_owned(),
        })?;
    batch
        .column(idx)
        .as_any()
        .downcast_ref::<StringArray>()
        .ok_or_else(|| SchemaError::InvalidColumnType {
            column: name.to_owned(),
            expected: "Utf8".to_owned(),
            actual: format!("{:?}", batch.column(idx).data_type()),
        })
}

fn col_u64<'a>(batch: &'a RecordBatch, name: &str) -> Result<&'a UInt64Array, SchemaError> {
    let idx = batch
        .schema()
        .index_of(name)
        .map_err(|_| SchemaError::MissingColumn {
            column: name.to_owned(),
        })?;
    batch
        .column(idx)
        .as_any()
        .downcast_ref::<UInt64Array>()
        .ok_or_else(|| SchemaError::InvalidColumnType {
            column: name.to_owned(),
            expected: "UInt64".to_owned(),
            actual: format!("{:?}", batch.column(idx).data_type()),
        })
}

fn col_f64<'a>(batch: &'a RecordBatch, name: &str) -> Result<&'a Float64Array, SchemaError> {
    let idx = batch
        .schema()
        .index_of(name)
        .map_err(|_| SchemaError::MissingColumn {
            column: name.to_owned(),
        })?;
    batch
        .column(idx)
        .as_any()
        .downcast_ref::<Float64Array>()
        .ok_or_else(|| SchemaError::InvalidColumnType {
            column: name.to_owned(),
            expected: "Float64".to_owned(),
            actual: format!("{:?}", batch.column(idx).data_type()),
        })
}

fn col_bool<'a>(batch: &'a RecordBatch, name: &str) -> Result<&'a BooleanArray, SchemaError> {
    let idx = batch
        .schema()
        .index_of(name)
        .map_err(|_| SchemaError::MissingColumn {
            column: name.to_owned(),
        })?;
    batch
        .column(idx)
        .as_any()
        .downcast_ref::<BooleanArray>()
        .ok_or_else(|| SchemaError::InvalidColumnType {
            column: name.to_owned(),
            expected: "Boolean".to_owned(),
            actual: format!("{:?}", batch.column(idx).data_type()),
        })
}

fn col_binary<'a>(batch: &'a RecordBatch, name: &str) -> Result<&'a BinaryArray, SchemaError> {
    let idx = batch
        .schema()
        .index_of(name)
        .map_err(|_| SchemaError::MissingColumn {
            column: name.to_owned(),
        })?;
    batch
        .column(idx)
        .as_any()
        .downcast_ref::<BinaryArray>()
        .ok_or_else(|| SchemaError::InvalidColumnType {
            column: name.to_owned(),
            expected: "Binary".to_owned(),
            actual: format!("{:?}", batch.column(idx).data_type()),
        })
}

fn read_provenance(batch: &RecordBatch, row: usize) -> Result<PlaneProvenance, SchemaError> {
    Ok(PlaneProvenance {
        run_id: col_utf8(batch, "run_id")?.value(row).to_owned(),
        plane_id: col_utf8(batch, "plane_id")?.value(row).to_owned(),
        host_arch: col_utf8(batch, "host_arch")?.value(row).to_owned(),
        git_sha: col_utf8(batch, "git_sha")?.value(row).to_owned(),
        epistemic_tag: col_utf8(batch, "epistemic_tag")?.value(row).to_owned(),
        recorded_at_utc: col_utf8(batch, "recorded_at_utc")?.value(row).to_owned(),
    })
}

/// Strictly validate any telemetry `RecordBatch` for:
/// 1. Presence and zero-null invariant on all required provenance columns.
/// 2. Zero nulls on all non-nullable schema fields.
/// 3. Zero `NaN` and zero `+/-Inf` across every `Float64`/`Float32` column.
/// 4. Per-row provenance invariants (`plane_id`, `host_arch`, `git_sha`, `epistemic_tag`, UTC timestamp).
pub fn validate_record_batch(batch: &RecordBatch) -> Result<(), SchemaError> {
    let schema = batch.schema();

    // 1. Ensure all required provenance columns exist and have zero nulls.
    for col_name in REQUIRED_PROVENANCE_COLUMNS {
        let idx = schema
            .index_of(col_name)
            .map_err(|_| SchemaError::MissingColumn {
                column: col_name.to_owned(),
            })?;
        let col = batch.column(idx);
        if col.null_count() > 0 {
            return Err(SchemaError::NullInRequiredColumn {
                column: col_name.to_owned(),
                null_count: col.null_count(),
            });
        }
        if !matches!(col.data_type(), DataType::Utf8) {
            return Err(SchemaError::InvalidColumnType {
                column: col_name.to_owned(),
                expected: "Utf8".to_owned(),
                actual: format!("{:?}", col.data_type()),
            });
        }
    }

    // 2. Enforce zero nulls on every non-nullable field and zero NaN/Inf on every float column.
    for (idx, field) in schema.fields().iter().enumerate() {
        let col = batch.column(idx);
        if !field.is_nullable() && col.null_count() > 0 {
            return Err(SchemaError::NullInRequiredColumn {
                column: field.name().clone(),
                null_count: col.null_count(),
            });
        }
        match col.data_type() {
            DataType::Float64 => {
                if let Some(arr) = col.as_any().downcast_ref::<Float64Array>() {
                    for row in 0..arr.len() {
                        if !arr.is_null(row) {
                            let v = arr.value(row);
                            if !v.is_finite() {
                                return Err(SchemaError::NonFiniteFloat {
                                    column: field.name().clone(),
                                    row,
                                    value: v,
                                });
                            }
                        }
                    }
                }
            }
            DataType::Float32 => {
                if let Some(arr) = col.as_any().downcast_ref::<Float32Array>() {
                    for row in 0..arr.len() {
                        if !arr.is_null(row) {
                            let v = arr.value(row);
                            if !v.is_finite() {
                                return Err(SchemaError::NonFiniteFloat {
                                    column: field.name().clone(),
                                    row,
                                    value: f64::from(v),
                                });
                            }
                        }
                    }
                }
            }
            _ => {}
        }
    }

    // 3. Validate every row's provenance fields.
    let run_id = col_utf8(batch, "run_id")?;
    let plane_id = col_utf8(batch, "plane_id")?;
    let host_arch = col_utf8(batch, "host_arch")?;
    let git_sha = col_utf8(batch, "git_sha")?;
    let epistemic_tag = col_utf8(batch, "epistemic_tag")?;
    let recorded_at_utc = col_utf8(batch, "recorded_at_utc")?;

    for row in 0..batch.num_rows() {
        validate_provenance_fields(
            run_id.value(row),
            plane_id.value(row),
            host_arch.value(row),
            git_sha.value(row),
            epistemic_tag.value(row),
            recorded_at_utc.value(row),
            row,
        )?;
    }

    Ok(())
}

pub fn doc_records_to_batch(rows: &[DocRecord]) -> Result<RecordBatch, SchemaError> {
    let mut prov = ProvenanceBuilders::new();
    let mut doc_id = StringBuilder::new();
    let mut corpus = StringBuilder::new();
    let mut split = StringBuilder::new();
    let mut url = StringBuilder::new();
    let mut psu_etld1 = StringBuilder::new();
    let mut script_family = StringBuilder::new();
    let mut declared_charset = StringBuilder::new();
    let mut detected_charset = StringBuilder::new();
    let mut blake3_hex = StringBuilder::new();
    let mut minhash_band_sig = UInt64Builder::new();
    let mut raw_byte_len = UInt64Builder::new();
    let mut truncated = BooleanBuilder::new();
    let mut raw_html_bytes = BinaryBuilder::new();
    let mut gold_text = StringBuilder::new();
    let mut metadata_json = StringBuilder::new();

    for (idx, r) in rows.iter().enumerate() {
        r.validate_at_row(idx)?;
        prov.append(&r.provenance);
        doc_id.append_value(&r.doc_id);
        corpus.append_value(&r.corpus);
        split.append_value(&r.split);
        url.append_value(&r.url);
        psu_etld1.append_value(&r.psu_etld1);
        script_family.append_value(&r.script_family);
        declared_charset.append_value(&r.declared_charset);
        detected_charset.append_value(&r.detected_charset);
        blake3_hex.append_value(&r.blake3_hex);
        minhash_band_sig.append_value(r.minhash_band_sig);
        raw_byte_len.append_value(r.raw_byte_len);
        truncated.append_value(r.truncated);
        raw_html_bytes.append_value(&r.raw_html_bytes);
        match &r.gold_text {
            Some(s) => gold_text.append_value(s),
            None => gold_text.append_null(),
        }
        metadata_json.append_value(&r.metadata_json);
    }

    let mut cols = prov.finish();
    cols.extend::<Vec<ArrayRef>>(vec![
        Arc::new(doc_id.finish()),
        Arc::new(corpus.finish()),
        Arc::new(split.finish()),
        Arc::new(url.finish()),
        Arc::new(psu_etld1.finish()),
        Arc::new(script_family.finish()),
        Arc::new(declared_charset.finish()),
        Arc::new(detected_charset.finish()),
        Arc::new(blake3_hex.finish()),
        Arc::new(minhash_band_sig.finish()),
        Arc::new(raw_byte_len.finish()),
        Arc::new(truncated.finish()),
        Arc::new(raw_html_bytes.finish()),
        Arc::new(gold_text.finish()),
        Arc::new(metadata_json.finish()),
    ]);

    let batch = RecordBatch::try_new(doc_records_schema(), cols)?;
    validate_record_batch(&batch)?;
    Ok(batch)
}

pub fn batch_to_doc_records(batch: &RecordBatch) -> Result<Vec<DocRecord>, SchemaError> {
    validate_record_batch(batch)?;
    let doc_id = col_utf8(batch, "doc_id")?;
    let corpus = col_utf8(batch, "corpus")?;
    let split = col_utf8(batch, "split")?;
    let url = col_utf8(batch, "url")?;
    let psu_etld1 = col_utf8(batch, "psu_etld1")?;
    let script_family = col_utf8(batch, "script_family")?;
    let declared_charset = col_utf8(batch, "declared_charset")?;
    let detected_charset = col_utf8(batch, "detected_charset")?;
    let blake3_hex = col_utf8(batch, "blake3_hex")?;
    let minhash_band_sig = col_u64(batch, "minhash_band_sig")?;
    let raw_byte_len = col_u64(batch, "raw_byte_len")?;
    let truncated = col_bool(batch, "truncated")?;
    let raw_html_bytes = col_binary(batch, "raw_html_bytes")?;
    let gold_text = col_utf8(batch, "gold_text")?;
    let metadata_json = col_utf8(batch, "metadata_json")?;

    let mut out = Vec::with_capacity(batch.num_rows());
    for row in 0..batch.num_rows() {
        let rec = DocRecord {
            provenance: read_provenance(batch, row)?,
            doc_id: doc_id.value(row).to_owned(),
            corpus: corpus.value(row).to_owned(),
            split: split.value(row).to_owned(),
            url: url.value(row).to_owned(),
            psu_etld1: psu_etld1.value(row).to_owned(),
            script_family: script_family.value(row).to_owned(),
            declared_charset: declared_charset.value(row).to_owned(),
            detected_charset: detected_charset.value(row).to_owned(),
            blake3_hex: blake3_hex.value(row).to_owned(),
            minhash_band_sig: minhash_band_sig.value(row),
            raw_byte_len: raw_byte_len.value(row),
            truncated: truncated.value(row),
            raw_html_bytes: raw_html_bytes.value(row).to_vec(),
            gold_text: if gold_text.is_null(row) {
                None
            } else {
                Some(gold_text.value(row).to_owned())
            },
            metadata_json: metadata_json.value(row).to_owned(),
        };
        rec.validate_at_row(row)?;
        out.push(rec);
    }
    Ok(out)
}

pub fn contender_outputs_to_batch(rows: &[ContenderOutput]) -> Result<RecordBatch, SchemaError> {
    let mut prov = ProvenanceBuilders::new();
    let mut doc_id = StringBuilder::new();
    let mut corpus = StringBuilder::new();
    let mut split = StringBuilder::new();
    let mut psu_etld1 = StringBuilder::new();
    let mut subsystem = StringBuilder::new();
    let mut contender_id = StringBuilder::new();
    let mut runtime_kind = StringBuilder::new();
    let mut status = StringBuilder::new();
    let mut extracted_text = StringBuilder::new();
    let mut output_blake3_hex = StringBuilder::new();
    let mut bytes_in = UInt64Builder::new();
    let mut bytes_out = UInt64Builder::new();
    let mut tokens_o200k = UInt64Builder::new();
    let mut worker_cpu_us = Float64Builder::new();
    let mut wall_us = Float64Builder::new();
    let mut peak_rss_bytes = UInt64Builder::new();
    let mut error_detail = StringBuilder::new();

    for (idx, r) in rows.iter().enumerate() {
        r.validate_at_row(idx)?;
        prov.append(&r.provenance);
        doc_id.append_value(&r.doc_id);
        corpus.append_value(&r.corpus);
        split.append_value(&r.split);
        psu_etld1.append_value(&r.psu_etld1);
        subsystem.append_value(&r.subsystem);
        contender_id.append_value(&r.contender_id);
        runtime_kind.append_value(&r.runtime_kind);
        status.append_value(&r.status);
        extracted_text.append_value(&r.extracted_text);
        output_blake3_hex.append_value(&r.output_blake3_hex);
        bytes_in.append_value(r.bytes_in);
        bytes_out.append_value(r.bytes_out);
        tokens_o200k.append_value(r.tokens_o200k);
        worker_cpu_us.append_value(r.worker_cpu_us);
        wall_us.append_value(r.wall_us);
        peak_rss_bytes.append_value(r.peak_rss_bytes);
        match &r.error_detail {
            Some(s) => error_detail.append_value(s),
            None => error_detail.append_null(),
        }
    }

    let mut cols = prov.finish();
    cols.extend::<Vec<ArrayRef>>(vec![
        Arc::new(doc_id.finish()),
        Arc::new(corpus.finish()),
        Arc::new(split.finish()),
        Arc::new(psu_etld1.finish()),
        Arc::new(subsystem.finish()),
        Arc::new(contender_id.finish()),
        Arc::new(runtime_kind.finish()),
        Arc::new(status.finish()),
        Arc::new(extracted_text.finish()),
        Arc::new(output_blake3_hex.finish()),
        Arc::new(bytes_in.finish()),
        Arc::new(bytes_out.finish()),
        Arc::new(tokens_o200k.finish()),
        Arc::new(worker_cpu_us.finish()),
        Arc::new(wall_us.finish()),
        Arc::new(peak_rss_bytes.finish()),
        Arc::new(error_detail.finish()),
    ]);

    let batch = RecordBatch::try_new(contender_outputs_schema(), cols)?;
    validate_record_batch(&batch)?;
    Ok(batch)
}

pub fn batch_to_contender_outputs(
    batch: &RecordBatch,
) -> Result<Vec<ContenderOutput>, SchemaError> {
    validate_record_batch(batch)?;
    let doc_id = col_utf8(batch, "doc_id")?;
    let corpus = col_utf8(batch, "corpus")?;
    let split = col_utf8(batch, "split")?;
    let psu_etld1 = col_utf8(batch, "psu_etld1")?;
    let subsystem = col_utf8(batch, "subsystem")?;
    let contender_id = col_utf8(batch, "contender_id")?;
    let runtime_kind = col_utf8(batch, "runtime_kind")?;
    let status = col_utf8(batch, "status")?;
    let extracted_text = col_utf8(batch, "extracted_text")?;
    let output_blake3_hex = col_utf8(batch, "output_blake3_hex")?;
    let bytes_in = col_u64(batch, "bytes_in")?;
    let bytes_out = col_u64(batch, "bytes_out")?;
    let tokens_o200k = col_u64(batch, "tokens_o200k")?;
    let worker_cpu_us = col_f64(batch, "worker_cpu_us")?;
    let wall_us = col_f64(batch, "wall_us")?;
    let peak_rss_bytes = col_u64(batch, "peak_rss_bytes")?;
    let error_detail = col_utf8(batch, "error_detail")?;

    let mut out = Vec::with_capacity(batch.num_rows());
    for row in 0..batch.num_rows() {
        let rec = ContenderOutput {
            provenance: read_provenance(batch, row)?,
            doc_id: doc_id.value(row).to_owned(),
            corpus: corpus.value(row).to_owned(),
            split: split.value(row).to_owned(),
            psu_etld1: psu_etld1.value(row).to_owned(),
            subsystem: subsystem.value(row).to_owned(),
            contender_id: contender_id.value(row).to_owned(),
            runtime_kind: runtime_kind.value(row).to_owned(),
            status: status.value(row).to_owned(),
            extracted_text: extracted_text.value(row).to_owned(),
            output_blake3_hex: output_blake3_hex.value(row).to_owned(),
            bytes_in: bytes_in.value(row),
            bytes_out: bytes_out.value(row),
            tokens_o200k: tokens_o200k.value(row),
            worker_cpu_us: worker_cpu_us.value(row),
            wall_us: wall_us.value(row),
            peak_rss_bytes: peak_rss_bytes.value(row),
            error_detail: if error_detail.is_null(row) {
                None
            } else {
                Some(error_detail.value(row).to_owned())
            },
        };
        rec.validate_at_row(row)?;
        out.push(rec);
    }
    Ok(out)
}

pub fn oracle_score_rows_to_batch(rows: &[OracleScoreRow]) -> Result<RecordBatch, SchemaError> {
    let mut prov = ProvenanceBuilders::new();
    let mut doc_id = StringBuilder::new();
    let mut corpus = StringBuilder::new();
    let mut split = StringBuilder::new();
    let mut psu_etld1 = StringBuilder::new();
    let mut script_family = StringBuilder::new();
    let mut contender_id = StringBuilder::new();
    let mut oracle_name = StringBuilder::new();
    let mut metric_id = StringBuilder::new();
    let mut numerator = Float64Builder::new();
    let mut denominator = Float64Builder::new();
    let mut value = Float64Builder::new();
    let mut tokens_o200k = UInt64Builder::new();
    let mut boilerplate_tokens_o200k = UInt64Builder::new();
    let mut bytes_out = UInt64Builder::new();
    let mut status = StringBuilder::new();

    for (idx, r) in rows.iter().enumerate() {
        r.validate_at_row(idx)?;
        prov.append(&r.provenance);
        doc_id.append_value(&r.doc_id);
        corpus.append_value(&r.corpus);
        split.append_value(&r.split);
        psu_etld1.append_value(&r.psu_etld1);
        script_family.append_value(&r.script_family);
        contender_id.append_value(&r.contender_id);
        oracle_name.append_value(&r.oracle_name);
        metric_id.append_value(&r.metric_id);
        numerator.append_value(r.numerator);
        denominator.append_value(r.denominator);
        value.append_value(r.value);
        tokens_o200k.append_value(r.tokens_o200k);
        boilerplate_tokens_o200k.append_value(r.boilerplate_tokens_o200k);
        bytes_out.append_value(r.bytes_out);
        status.append_value(&r.status);
    }

    let mut cols = prov.finish();
    cols.extend::<Vec<ArrayRef>>(vec![
        Arc::new(doc_id.finish()),
        Arc::new(corpus.finish()),
        Arc::new(split.finish()),
        Arc::new(psu_etld1.finish()),
        Arc::new(script_family.finish()),
        Arc::new(contender_id.finish()),
        Arc::new(oracle_name.finish()),
        Arc::new(metric_id.finish()),
        Arc::new(numerator.finish()),
        Arc::new(denominator.finish()),
        Arc::new(value.finish()),
        Arc::new(tokens_o200k.finish()),
        Arc::new(boilerplate_tokens_o200k.finish()),
        Arc::new(bytes_out.finish()),
        Arc::new(status.finish()),
    ]);

    let batch = RecordBatch::try_new(oracle_score_rows_schema(), cols)?;
    validate_record_batch(&batch)?;
    Ok(batch)
}

pub fn batch_to_oracle_score_rows(batch: &RecordBatch) -> Result<Vec<OracleScoreRow>, SchemaError> {
    validate_record_batch(batch)?;
    let doc_id = col_utf8(batch, "doc_id")?;
    let corpus = col_utf8(batch, "corpus")?;
    let split = col_utf8(batch, "split")?;
    let psu_etld1 = col_utf8(batch, "psu_etld1")?;
    let script_family = col_utf8(batch, "script_family")?;
    let contender_id = col_utf8(batch, "contender_id")?;
    let oracle_name = col_utf8(batch, "oracle_name")?;
    let metric_id = col_utf8(batch, "metric_id")?;
    let numerator = col_f64(batch, "numerator")?;
    let denominator = col_f64(batch, "denominator")?;
    let value = col_f64(batch, "value")?;
    let tokens_o200k = col_u64(batch, "tokens_o200k")?;
    let boilerplate_tokens_o200k = col_u64(batch, "boilerplate_tokens_o200k")?;
    let bytes_out = col_u64(batch, "bytes_out")?;
    let status = col_utf8(batch, "status")?;

    let mut out = Vec::with_capacity(batch.num_rows());
    for row in 0..batch.num_rows() {
        let rec = OracleScoreRow {
            provenance: read_provenance(batch, row)?,
            doc_id: doc_id.value(row).to_owned(),
            corpus: corpus.value(row).to_owned(),
            split: split.value(row).to_owned(),
            psu_etld1: psu_etld1.value(row).to_owned(),
            script_family: script_family.value(row).to_owned(),
            contender_id: contender_id.value(row).to_owned(),
            oracle_name: oracle_name.value(row).to_owned(),
            metric_id: metric_id.value(row).to_owned(),
            numerator: numerator.value(row),
            denominator: denominator.value(row),
            value: value.value(row),
            tokens_o200k: tokens_o200k.value(row),
            boilerplate_tokens_o200k: boilerplate_tokens_o200k.value(row),
            bytes_out: bytes_out.value(row),
            status: status.value(row).to_owned(),
        };
        rec.validate_at_row(row)?;
        out.push(rec);
    }
    Ok(out)
}

pub fn timing_samples_to_batch(rows: &[TimingSample]) -> Result<RecordBatch, SchemaError> {
    let mut prov = ProvenanceBuilders::new();
    let mut mode = StringBuilder::new();
    let mut cohort_id = StringBuilder::new();
    let mut block_idx = UInt64Builder::new();
    let mut block_order = StringBuilder::new();
    let mut is_warmup = BooleanBuilder::new();
    let mut contender_id = StringBuilder::new();
    let mut baseline_id = StringBuilder::new();
    let mut metric_id = StringBuilder::new();
    let mut bytes_processed = UInt64Builder::new();
    let mut worker_cpu_us = Float64Builder::new();
    let mut wall_us = Float64Builder::new();
    let mut scheduled_latency_us = Float64Builder::new();
    let mut service_latency_us = Float64Builder::new();
    let mut us_per_kib = Float64Builder::new();

    for (idx, r) in rows.iter().enumerate() {
        r.validate_at_row(idx)?;
        prov.append(&r.provenance);
        mode.append_value(&r.mode);
        cohort_id.append_value(&r.cohort_id);
        block_idx.append_value(r.block_idx);
        block_order.append_value(&r.block_order);
        is_warmup.append_value(r.is_warmup);
        contender_id.append_value(&r.contender_id);
        baseline_id.append_value(&r.baseline_id);
        metric_id.append_value(&r.metric_id);
        bytes_processed.append_value(r.bytes_processed);
        worker_cpu_us.append_value(r.worker_cpu_us);
        wall_us.append_value(r.wall_us);
        scheduled_latency_us.append_value(r.scheduled_latency_us);
        service_latency_us.append_value(r.service_latency_us);
        us_per_kib.append_value(r.us_per_kib);
    }

    let mut cols = prov.finish();
    cols.extend::<Vec<ArrayRef>>(vec![
        Arc::new(mode.finish()),
        Arc::new(cohort_id.finish()),
        Arc::new(block_idx.finish()),
        Arc::new(block_order.finish()),
        Arc::new(is_warmup.finish()),
        Arc::new(contender_id.finish()),
        Arc::new(baseline_id.finish()),
        Arc::new(metric_id.finish()),
        Arc::new(bytes_processed.finish()),
        Arc::new(worker_cpu_us.finish()),
        Arc::new(wall_us.finish()),
        Arc::new(scheduled_latency_us.finish()),
        Arc::new(service_latency_us.finish()),
        Arc::new(us_per_kib.finish()),
    ]);

    let batch = RecordBatch::try_new(timing_samples_schema(), cols)?;
    validate_record_batch(&batch)?;
    Ok(batch)
}

pub fn batch_to_timing_samples(batch: &RecordBatch) -> Result<Vec<TimingSample>, SchemaError> {
    validate_record_batch(batch)?;
    let mode = col_utf8(batch, "mode")?;
    let cohort_id = col_utf8(batch, "cohort_id")?;
    let block_idx = col_u64(batch, "block_idx")?;
    let block_order = col_utf8(batch, "block_order")?;
    let is_warmup = col_bool(batch, "is_warmup")?;
    let contender_id = col_utf8(batch, "contender_id")?;
    let baseline_id = col_utf8(batch, "baseline_id")?;
    let metric_id = col_utf8(batch, "metric_id")?;
    let bytes_processed = col_u64(batch, "bytes_processed")?;
    let worker_cpu_us = col_f64(batch, "worker_cpu_us")?;
    let wall_us = col_f64(batch, "wall_us")?;
    let scheduled_latency_us = col_f64(batch, "scheduled_latency_us")?;
    let service_latency_us = col_f64(batch, "service_latency_us")?;
    let us_per_kib = col_f64(batch, "us_per_kib")?;

    let mut out = Vec::with_capacity(batch.num_rows());
    for row in 0..batch.num_rows() {
        let rec = TimingSample {
            provenance: read_provenance(batch, row)?,
            mode: mode.value(row).to_owned(),
            cohort_id: cohort_id.value(row).to_owned(),
            block_idx: block_idx.value(row),
            block_order: block_order.value(row).to_owned(),
            is_warmup: is_warmup.value(row),
            contender_id: contender_id.value(row).to_owned(),
            baseline_id: baseline_id.value(row).to_owned(),
            metric_id: metric_id.value(row).to_owned(),
            bytes_processed: bytes_processed.value(row),
            worker_cpu_us: worker_cpu_us.value(row),
            wall_us: wall_us.value(row),
            scheduled_latency_us: scheduled_latency_us.value(row),
            service_latency_us: service_latency_us.value(row),
            us_per_kib: us_per_kib.value(row),
        };
        rec.validate_at_row(row)?;
        out.push(rec);
    }
    Ok(out)
}

pub fn memory_samples_to_batch(rows: &[MemorySample]) -> Result<RecordBatch, SchemaError> {
    let mut prov = ProvenanceBuilders::new();
    let mut contender_id = StringBuilder::new();
    let mut allocator = StringBuilder::new();
    let mut workload_id = StringBuilder::new();
    let mut cgroup_limit_bytes = UInt64Builder::new();
    let mut rust_heap_live_bytes = UInt64Builder::new();
    let mut rust_heap_peak_bytes = UInt64Builder::new();
    let mut c_heap_peak_bytes = UInt64Builder::new();
    let mut rss_bytes = UInt64Builder::new();
    let mut pss_bytes = UInt64Builder::new();
    let mut cgroup_memory_peak_bytes = UInt64Builder::new();
    let mut psi_some_avg10 = Float64Builder::new();
    let mut psi_full_avg10 = Float64Builder::new();
    let mut psi_available = BooleanBuilder::new();
    let mut faf_end = Float64Builder::new();
    let mut oom_events = UInt64Builder::new();

    for (idx, r) in rows.iter().enumerate() {
        r.validate_at_row(idx)?;
        prov.append(&r.provenance);
        contender_id.append_value(&r.contender_id);
        allocator.append_value(&r.allocator);
        workload_id.append_value(&r.workload_id);
        cgroup_limit_bytes.append_value(r.cgroup_limit_bytes);
        rust_heap_live_bytes.append_value(r.rust_heap_live_bytes);
        rust_heap_peak_bytes.append_value(r.rust_heap_peak_bytes);
        c_heap_peak_bytes.append_value(r.c_heap_peak_bytes);
        rss_bytes.append_value(r.rss_bytes);
        pss_bytes.append_value(r.pss_bytes);
        cgroup_memory_peak_bytes.append_value(r.cgroup_memory_peak_bytes);
        psi_some_avg10.append_value(r.psi_some_avg10);
        psi_full_avg10.append_value(r.psi_full_avg10);
        psi_available.append_value(r.psi_available);
        faf_end.append_value(r.faf_end);
        oom_events.append_value(r.oom_events);
    }

    let mut cols = prov.finish();
    cols.extend::<Vec<ArrayRef>>(vec![
        Arc::new(contender_id.finish()),
        Arc::new(allocator.finish()),
        Arc::new(workload_id.finish()),
        Arc::new(cgroup_limit_bytes.finish()),
        Arc::new(rust_heap_live_bytes.finish()),
        Arc::new(rust_heap_peak_bytes.finish()),
        Arc::new(c_heap_peak_bytes.finish()),
        Arc::new(rss_bytes.finish()),
        Arc::new(pss_bytes.finish()),
        Arc::new(cgroup_memory_peak_bytes.finish()),
        Arc::new(psi_some_avg10.finish()),
        Arc::new(psi_full_avg10.finish()),
        Arc::new(psi_available.finish()),
        Arc::new(faf_end.finish()),
        Arc::new(oom_events.finish()),
    ]);

    let batch = RecordBatch::try_new(memory_samples_schema(), cols)?;
    validate_record_batch(&batch)?;
    Ok(batch)
}

pub fn batch_to_memory_samples(batch: &RecordBatch) -> Result<Vec<MemorySample>, SchemaError> {
    validate_record_batch(batch)?;
    let contender_id = col_utf8(batch, "contender_id")?;
    let allocator = col_utf8(batch, "allocator")?;
    let workload_id = col_utf8(batch, "workload_id")?;
    let cgroup_limit_bytes = col_u64(batch, "cgroup_limit_bytes")?;
    let rust_heap_live_bytes = col_u64(batch, "rust_heap_live_bytes")?;
    let rust_heap_peak_bytes = col_u64(batch, "rust_heap_peak_bytes")?;
    let c_heap_peak_bytes = col_u64(batch, "c_heap_peak_bytes")?;
    let rss_bytes = col_u64(batch, "rss_bytes")?;
    let pss_bytes = col_u64(batch, "pss_bytes")?;
    let cgroup_memory_peak_bytes = col_u64(batch, "cgroup_memory_peak_bytes")?;
    let psi_some_avg10 = col_f64(batch, "psi_some_avg10")?;
    let psi_full_avg10 = col_f64(batch, "psi_full_avg10")?;
    let psi_available = col_bool(batch, "psi_available")?;
    let faf_end = col_f64(batch, "faf_end")?;
    let oom_events = col_u64(batch, "oom_events")?;

    let mut out = Vec::with_capacity(batch.num_rows());
    for row in 0..batch.num_rows() {
        let rec = MemorySample {
            provenance: read_provenance(batch, row)?,
            contender_id: contender_id.value(row).to_owned(),
            allocator: allocator.value(row).to_owned(),
            workload_id: workload_id.value(row).to_owned(),
            cgroup_limit_bytes: cgroup_limit_bytes.value(row),
            rust_heap_live_bytes: rust_heap_live_bytes.value(row),
            rust_heap_peak_bytes: rust_heap_peak_bytes.value(row),
            c_heap_peak_bytes: c_heap_peak_bytes.value(row),
            rss_bytes: rss_bytes.value(row),
            pss_bytes: pss_bytes.value(row),
            cgroup_memory_peak_bytes: cgroup_memory_peak_bytes.value(row),
            psi_some_avg10: psi_some_avg10.value(row),
            psi_full_avg10: psi_full_avg10.value(row),
            psi_available: psi_available.value(row),
            faf_end: faf_end.value(row),
            oom_events: oom_events.value(row),
        };
        rec.validate_at_row(row)?;
        out.push(rec);
    }
    Ok(out)
}

pub fn network_samples_to_batch(rows: &[NetworkSample]) -> Result<RecordBatch, SchemaError> {
    let mut prov = ProvenanceBuilders::new();
    let mut suite_id = StringBuilder::new();
    let mut contender_id = StringBuilder::new();
    let mut protocol = StringBuilder::new();
    let mut tls_backend = StringBuilder::new();
    let mut netem_profile = StringBuilder::new();
    let mut target_rps = Float64Builder::new();
    let mut achieved_rps = Float64Builder::new();
    let mut total_requests = UInt64Builder::new();
    let mut error_count = UInt64Builder::new();
    let mut p50_us = Float64Builder::new();
    let mut p95_us = Float64Builder::new();
    let mut p99_us = Float64Builder::new();
    let mut p999_us = Float64Builder::new();
    let mut bytes_rx = UInt64Builder::new();
    let mut bytes_tx = UInt64Builder::new();
    let mut gated_host_packet_count = UInt64Builder::new();
    let mut ssrf_egress_count = UInt64Builder::new();
    let mut follower_survival_rate = Float64Builder::new();

    for (idx, r) in rows.iter().enumerate() {
        r.validate_at_row(idx)?;
        prov.append(&r.provenance);
        suite_id.append_value(&r.suite_id);
        contender_id.append_value(&r.contender_id);
        protocol.append_value(&r.protocol);
        tls_backend.append_value(&r.tls_backend);
        netem_profile.append_value(&r.netem_profile);
        target_rps.append_value(r.target_rps);
        achieved_rps.append_value(r.achieved_rps);
        total_requests.append_value(r.total_requests);
        error_count.append_value(r.error_count);
        p50_us.append_value(r.p50_us);
        p95_us.append_value(r.p95_us);
        p99_us.append_value(r.p99_us);
        p999_us.append_value(r.p999_us);
        bytes_rx.append_value(r.bytes_rx);
        bytes_tx.append_value(r.bytes_tx);
        gated_host_packet_count.append_value(r.gated_host_packet_count);
        ssrf_egress_count.append_value(r.ssrf_egress_count);
        follower_survival_rate.append_value(r.follower_survival_rate);
    }

    let mut cols = prov.finish();
    cols.extend::<Vec<ArrayRef>>(vec![
        Arc::new(suite_id.finish()),
        Arc::new(contender_id.finish()),
        Arc::new(protocol.finish()),
        Arc::new(tls_backend.finish()),
        Arc::new(netem_profile.finish()),
        Arc::new(target_rps.finish()),
        Arc::new(achieved_rps.finish()),
        Arc::new(total_requests.finish()),
        Arc::new(error_count.finish()),
        Arc::new(p50_us.finish()),
        Arc::new(p95_us.finish()),
        Arc::new(p99_us.finish()),
        Arc::new(p999_us.finish()),
        Arc::new(bytes_rx.finish()),
        Arc::new(bytes_tx.finish()),
        Arc::new(gated_host_packet_count.finish()),
        Arc::new(ssrf_egress_count.finish()),
        Arc::new(follower_survival_rate.finish()),
    ]);

    let batch = RecordBatch::try_new(network_samples_schema(), cols)?;
    validate_record_batch(&batch)?;
    Ok(batch)
}

pub fn batch_to_network_samples(batch: &RecordBatch) -> Result<Vec<NetworkSample>, SchemaError> {
    validate_record_batch(batch)?;
    let suite_id = col_utf8(batch, "suite_id")?;
    let contender_id = col_utf8(batch, "contender_id")?;
    let protocol = col_utf8(batch, "protocol")?;
    let tls_backend = col_utf8(batch, "tls_backend")?;
    let netem_profile = col_utf8(batch, "netem_profile")?;
    let target_rps = col_f64(batch, "target_rps")?;
    let achieved_rps = col_f64(batch, "achieved_rps")?;
    let total_requests = col_u64(batch, "total_requests")?;
    let error_count = col_u64(batch, "error_count")?;
    let p50_us = col_f64(batch, "p50_us")?;
    let p95_us = col_f64(batch, "p95_us")?;
    let p99_us = col_f64(batch, "p99_us")?;
    let p999_us = col_f64(batch, "p999_us")?;
    let bytes_rx = col_u64(batch, "bytes_rx")?;
    let bytes_tx = col_u64(batch, "bytes_tx")?;
    let gated_host_packet_count = col_u64(batch, "gated_host_packet_count")?;
    let ssrf_egress_count = col_u64(batch, "ssrf_egress_count")?;
    let follower_survival_rate = col_f64(batch, "follower_survival_rate")?;

    let mut out = Vec::with_capacity(batch.num_rows());
    for row in 0..batch.num_rows() {
        let rec = NetworkSample {
            provenance: read_provenance(batch, row)?,
            suite_id: suite_id.value(row).to_owned(),
            contender_id: contender_id.value(row).to_owned(),
            protocol: protocol.value(row).to_owned(),
            tls_backend: tls_backend.value(row).to_owned(),
            netem_profile: netem_profile.value(row).to_owned(),
            target_rps: target_rps.value(row),
            achieved_rps: achieved_rps.value(row),
            total_requests: total_requests.value(row),
            error_count: error_count.value(row),
            p50_us: p50_us.value(row),
            p95_us: p95_us.value(row),
            p99_us: p99_us.value(row),
            p999_us: p999_us.value(row),
            bytes_rx: bytes_rx.value(row),
            bytes_tx: bytes_tx.value(row),
            gated_host_packet_count: gated_host_packet_count.value(row),
            ssrf_egress_count: ssrf_egress_count.value(row),
            follower_survival_rate: follower_survival_rate.value(row),
        };
        rec.validate_at_row(row)?;
        out.push(rec);
    }
    Ok(out)
}

pub fn cost_projection_rows_to_batch(
    rows: &[CostProjectionRow],
) -> Result<RecordBatch, SchemaError> {
    let mut prov = ProvenanceBuilders::new();
    let mut scenario_id = StringBuilder::new();
    let mut contender_id = StringBuilder::new();
    let mut topology = StringBuilder::new();
    let mut region = StringBuilder::new();
    let mut pricing_tier = StringBuilder::new();
    let mut monthly_requests = UInt64Builder::new();
    let mut llm_price_usd_per_1m_tokens = Float64Builder::new();
    let mut layer1_compute_usd = Float64Builder::new();
    let mut layer2_network_usd = Float64Builder::new();
    let mut layer3_acquisition_usd = Float64Builder::new();
    let mut layer4_storage_cache_usd = Float64Builder::new();
    let mut layer5_observability_sec_usd = Float64Builder::new();
    let mut layer6_llm_token_tax_usd = Float64Builder::new();
    let mut layer7_reliability_tax_usd = Float64Builder::new();
    let mut total_monthly_usd = Float64Builder::new();
    let mut usd_per_1k_requests = Float64Builder::new();
    let mut usd_per_verified_grounded_answer = Float64Builder::new();
    let mut sku_snapshot_blake3 = StringBuilder::new();

    for (idx, r) in rows.iter().enumerate() {
        r.validate_at_row(idx)?;
        prov.append(&r.provenance);
        scenario_id.append_value(&r.scenario_id);
        contender_id.append_value(&r.contender_id);
        topology.append_value(&r.topology);
        region.append_value(&r.region);
        pricing_tier.append_value(&r.pricing_tier);
        monthly_requests.append_value(r.monthly_requests);
        llm_price_usd_per_1m_tokens.append_value(r.llm_price_usd_per_1m_tokens);
        layer1_compute_usd.append_value(r.layer1_compute_usd);
        layer2_network_usd.append_value(r.layer2_network_usd);
        layer3_acquisition_usd.append_value(r.layer3_acquisition_usd);
        layer4_storage_cache_usd.append_value(r.layer4_storage_cache_usd);
        layer5_observability_sec_usd.append_value(r.layer5_observability_sec_usd);
        layer6_llm_token_tax_usd.append_value(r.layer6_llm_token_tax_usd);
        layer7_reliability_tax_usd.append_value(r.layer7_reliability_tax_usd);
        total_monthly_usd.append_value(r.total_monthly_usd);
        usd_per_1k_requests.append_value(r.usd_per_1k_requests);
        usd_per_verified_grounded_answer.append_value(r.usd_per_verified_grounded_answer);
        sku_snapshot_blake3.append_value(&r.sku_snapshot_blake3);
    }

    let mut cols = prov.finish();
    cols.extend::<Vec<ArrayRef>>(vec![
        Arc::new(scenario_id.finish()),
        Arc::new(contender_id.finish()),
        Arc::new(topology.finish()),
        Arc::new(region.finish()),
        Arc::new(pricing_tier.finish()),
        Arc::new(monthly_requests.finish()),
        Arc::new(llm_price_usd_per_1m_tokens.finish()),
        Arc::new(layer1_compute_usd.finish()),
        Arc::new(layer2_network_usd.finish()),
        Arc::new(layer3_acquisition_usd.finish()),
        Arc::new(layer4_storage_cache_usd.finish()),
        Arc::new(layer5_observability_sec_usd.finish()),
        Arc::new(layer6_llm_token_tax_usd.finish()),
        Arc::new(layer7_reliability_tax_usd.finish()),
        Arc::new(total_monthly_usd.finish()),
        Arc::new(usd_per_1k_requests.finish()),
        Arc::new(usd_per_verified_grounded_answer.finish()),
        Arc::new(sku_snapshot_blake3.finish()),
    ]);

    let batch = RecordBatch::try_new(cost_projection_rows_schema(), cols)?;
    validate_record_batch(&batch)?;
    Ok(batch)
}

pub fn batch_to_cost_projection_rows(
    batch: &RecordBatch,
) -> Result<Vec<CostProjectionRow>, SchemaError> {
    validate_record_batch(batch)?;
    let scenario_id = col_utf8(batch, "scenario_id")?;
    let contender_id = col_utf8(batch, "contender_id")?;
    let topology = col_utf8(batch, "topology")?;
    let region = col_utf8(batch, "region")?;
    let pricing_tier = col_utf8(batch, "pricing_tier")?;
    let monthly_requests = col_u64(batch, "monthly_requests")?;
    let llm_price_usd_per_1m_tokens = col_f64(batch, "llm_price_usd_per_1m_tokens")?;
    let layer1_compute_usd = col_f64(batch, "layer1_compute_usd")?;
    let layer2_network_usd = col_f64(batch, "layer2_network_usd")?;
    let layer3_acquisition_usd = col_f64(batch, "layer3_acquisition_usd")?;
    let layer4_storage_cache_usd = col_f64(batch, "layer4_storage_cache_usd")?;
    let layer5_observability_sec_usd = col_f64(batch, "layer5_observability_sec_usd")?;
    let layer6_llm_token_tax_usd = col_f64(batch, "layer6_llm_token_tax_usd")?;
    let layer7_reliability_tax_usd = col_f64(batch, "layer7_reliability_tax_usd")?;
    let total_monthly_usd = col_f64(batch, "total_monthly_usd")?;
    let usd_per_1k_requests = col_f64(batch, "usd_per_1k_requests")?;
    let usd_per_verified_grounded_answer = col_f64(batch, "usd_per_verified_grounded_answer")?;
    let sku_snapshot_blake3 = col_utf8(batch, "sku_snapshot_blake3")?;

    let mut out = Vec::with_capacity(batch.num_rows());
    for row in 0..batch.num_rows() {
        let rec = CostProjectionRow {
            provenance: read_provenance(batch, row)?,
            scenario_id: scenario_id.value(row).to_owned(),
            contender_id: contender_id.value(row).to_owned(),
            topology: topology.value(row).to_owned(),
            region: region.value(row).to_owned(),
            pricing_tier: pricing_tier.value(row).to_owned(),
            monthly_requests: monthly_requests.value(row),
            llm_price_usd_per_1m_tokens: llm_price_usd_per_1m_tokens.value(row),
            layer1_compute_usd: layer1_compute_usd.value(row),
            layer2_network_usd: layer2_network_usd.value(row),
            layer3_acquisition_usd: layer3_acquisition_usd.value(row),
            layer4_storage_cache_usd: layer4_storage_cache_usd.value(row),
            layer5_observability_sec_usd: layer5_observability_sec_usd.value(row),
            layer6_llm_token_tax_usd: layer6_llm_token_tax_usd.value(row),
            layer7_reliability_tax_usd: layer7_reliability_tax_usd.value(row),
            total_monthly_usd: total_monthly_usd.value(row),
            usd_per_1k_requests: usd_per_1k_requests.value(row),
            usd_per_verified_grounded_answer: usd_per_verified_grounded_answer.value(row),
            sku_snapshot_blake3: sku_snapshot_blake3.value(row).to_owned(),
        };
        rec.validate_at_row(row)?;
        out.push(rec);
    }
    Ok(out)
}

/// Cryptographic write receipt emitted when `TelemetryWriter::finish` seals a Parquet shard.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct WriteReceipt {
    pub path: PathBuf,
    pub table_kind: TableKind,
    pub rows_written: usize,
    pub batches_written: usize,
    pub plane_id: Option<String>,
    pub host_arch: Option<String>,
    pub git_sha: Option<String>,
    pub file_bytes: u64,
    pub blake3_hex: String,
}

/// Validating Parquet writer that rejects null provenance, NaN/Inf floats, and cross-plane mixing.
pub struct TelemetryWriter {
    path: PathBuf,
    table_kind: TableKind,
    schema: SchemaRef,
    writer: ArrowWriter<File>,
    rows_written: usize,
    batches_written: usize,
    locked_plane_id: Option<String>,
    locked_norm_arch: Option<&'static str>,
    locked_host_arch: Option<String>,
    locked_git_sha: Option<String>,
    locked_run_id: Option<String>,
}

impl TelemetryWriter {
    /// Create a new ZSTD-compressed Parquet telemetry writer for `table_kind`.
    pub fn create(path: impl AsRef<Path>, table_kind: TableKind) -> Result<Self, SchemaError> {
        let path_buf = path.as_ref().to_path_buf();
        if let Some(parent) = path_buf.parent()
            && !parent.as_os_str().is_empty()
        {
            std::fs::create_dir_all(parent)?;
        }
        let file = File::create(&path_buf)?;
        let schema = table_kind.schema();
        let props = WriterProperties::builder()
            .set_compression(Compression::ZSTD(ZstdLevel::try_new(3)?))
            .set_key_value_metadata(Some(vec![
                KeyValue::new(
                    META_SCHEMA_VERSION.to_owned(),
                    Some(SCHEMA_VERSION.to_owned()),
                ),
                KeyValue::new(
                    META_TABLE_KIND.to_owned(),
                    Some(table_kind.table_name().to_owned()),
                ),
            ]))
            .build();
        let writer = ArrowWriter::try_new(file, Arc::clone(&schema), Some(props))?;
        Ok(Self {
            path: path_buf,
            table_kind,
            schema,
            writer,
            rows_written: 0,
            batches_written: 0,
            locked_plane_id: None,
            locked_norm_arch: None,
            locked_host_arch: None,
            locked_git_sha: None,
            locked_run_id: None,
        })
    }

    /// Validate and append a single `RecordBatch` to the Parquet shard.
    pub fn append_batch(&mut self, batch: &RecordBatch) -> Result<(), SchemaError> {
        if batch.schema().fields() != self.schema.fields() {
            return Err(SchemaError::SchemaMismatch {
                expected: format!("{:?}", self.schema.fields()),
                actual: format!("{:?}", batch.schema().fields()),
            });
        }
        validate_record_batch(batch)?;
        self.validate_typed_invariants(batch)?;

        let plane_col = col_utf8(batch, "plane_id")?;
        let arch_col = col_utf8(batch, "host_arch")?;
        let sha_col = col_utf8(batch, "git_sha")?;
        let run_col = col_utf8(batch, "run_id")?;

        for row in 0..batch.num_rows() {
            let plane = plane_col.value(row);
            let arch = arch_col.value(row);
            let norm_arch = normalize_host_arch(arch, row)?;
            let sha = sha_col.value(row);
            let run = run_col.value(row);

            match &self.locked_plane_id {
                None => {
                    self.locked_plane_id = Some(plane.to_owned());
                    self.locked_norm_arch = Some(norm_arch);
                    self.locked_host_arch = Some(arch.to_owned());
                    self.locked_git_sha = Some(sha.to_owned());
                    self.locked_run_id = Some(run.to_owned());
                }
                Some(expected_plane) => {
                    if plane != expected_plane {
                        return Err(SchemaError::CrossPlaneMixing {
                            expected_plane: expected_plane.clone(),
                            actual_plane: plane.to_owned(),
                            row,
                        });
                    }
                    if let Some(expected_arch) = self.locked_norm_arch
                        && norm_arch != expected_arch
                    {
                        return Err(SchemaError::CrossArchMixing {
                            expected_arch: expected_arch.to_owned(),
                            actual_arch: norm_arch.to_owned(),
                            row,
                        });
                    }
                }
            }
        }

        self.writer.write(batch)?;
        self.rows_written += batch.num_rows();
        self.batches_written += 1;
        Ok(())
    }

    /// Convenience helper to convert and append typed rows directly.
    pub fn append_rows<T: TelemetryRow>(&mut self, rows: &[T]) -> Result<(), SchemaError> {
        if T::TABLE_KIND != self.table_kind {
            return Err(SchemaError::SchemaMismatch {
                expected: self.table_kind.table_name().to_owned(),
                actual: T::TABLE_KIND.table_name().to_owned(),
            });
        }
        let batch = T::to_record_batch(rows)?;
        self.append_batch(&batch)
    }

    /// Seal the Parquet footer with provenance metadata and return a BLAKE3 `WriteReceipt`.
    pub fn finish(mut self) -> Result<WriteReceipt, SchemaError> {
        if let Some(plane) = &self.locked_plane_id {
            self.writer.append_key_value_metadata(KeyValue::new(
                META_PLANE_ID.to_owned(),
                Some(plane.clone()),
            ));
        }
        if let Some(arch) = &self.locked_host_arch {
            self.writer.append_key_value_metadata(KeyValue::new(
                META_HOST_ARCH.to_owned(),
                Some(arch.clone()),
            ));
        }
        if let Some(sha) = &self.locked_git_sha {
            self.writer.append_key_value_metadata(KeyValue::new(
                META_GIT_SHA.to_owned(),
                Some(sha.clone()),
            ));
        }
        if let Some(run) = &self.locked_run_id {
            self.writer.append_key_value_metadata(KeyValue::new(
                META_RUN_ID.to_owned(),
                Some(run.clone()),
            ));
        }

        self.writer.close()?;
        let (file_bytes, blake3_hex) = hash_file_blake3(&self.path)?;

        Ok(WriteReceipt {
            path: self.path,
            table_kind: self.table_kind,
            rows_written: self.rows_written,
            batches_written: self.batches_written,
            plane_id: self.locked_plane_id,
            host_arch: self.locked_host_arch,
            git_sha: self.locked_git_sha,
            file_bytes,
            blake3_hex,
        })
    }

    fn validate_typed_invariants(&self, batch: &RecordBatch) -> Result<(), SchemaError> {
        match self.table_kind {
            TableKind::DocRecords => {
                let _ = batch_to_doc_records(batch)?;
            }
            TableKind::ContenderOutputs => {
                let _ = batch_to_contender_outputs(batch)?;
            }
            TableKind::OracleScoreRows => {
                let _ = batch_to_oracle_score_rows(batch)?;
            }
            TableKind::TimingSamples => {
                let _ = batch_to_timing_samples(batch)?;
            }
            TableKind::MemorySamples => {
                let _ = batch_to_memory_samples(batch)?;
            }
            TableKind::NetworkSamples => {
                let _ = batch_to_network_samples(batch)?;
            }
            TableKind::CostProjectionRows => {
                let _ = batch_to_cost_projection_rows(batch)?;
            }
        }
        Ok(())
    }
}

/// Read all `RecordBatch`es from a Parquet file, enforcing `validate_record_batch` on every batch.
pub fn read_validated_batches(path: impl AsRef<Path>) -> Result<Vec<RecordBatch>, SchemaError> {
    let file = File::open(path.as_ref())?;
    let builder = ParquetRecordBatchReaderBuilder::try_new(file)?;
    let reader = builder.build()?;
    let mut batches = Vec::new();
    for item in reader {
        let batch = item?;
        validate_record_batch(&batch)?;
        batches.push(batch);
    }
    Ok(batches)
}

/// Read typed rows from a Parquet file with full provenance and domain validation.
pub fn read_validated_rows<T: TelemetryRow>(path: impl AsRef<Path>) -> Result<Vec<T>, SchemaError> {
    let batches = read_validated_batches(path)?;
    let mut out = Vec::new();
    for batch in &batches {
        out.extend(T::from_record_batch(batch)?);
    }
    Ok(out)
}

pub(crate) fn hash_file_blake3(path: &Path) -> Result<(u64, String), SchemaError> {
    let mut file = File::open(path)?;
    let mut hasher = blake3::Hasher::new();
    let mut buf = [0u8; 64 * 1024];
    let mut total = 0u64;
    loop {
        let n = file.read(&mut buf)?;
        if n == 0 {
            break;
        }
        hasher.update(&buf[..n]);
        total += n as u64;
    }
    Ok((total, hasher.finalize().to_hex().to_string()))
}
