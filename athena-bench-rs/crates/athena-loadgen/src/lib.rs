#![forbid(unsafe_code)]

//! Pure-Rust open-loop load generator, protocol/compression/SSRF matrix,
//! paired C2/C6/C7/C8 cloud suites, and zero-bypass legal C9 suite for
//! Athena-CloudBench v6.

pub mod bandit_c6;
pub mod compression_ssrf;
pub mod h1_h2_h3;
pub mod legal_c9;
pub mod mcp_c7;
pub mod pacer;
pub mod singleflight_c2;

use std::path::Path;
use std::time::{SystemTime, UNIX_EPOCH};

use athena_schema::{
    NetworkSample, PlaneProvenance, SchemaError, TableKind, TelemetryWriter, WriteReceipt,
};
use thiserror::Error;

/// Unified error type across `athena-loadgen`.
#[derive(Debug, Error)]
pub enum LoadGenError {
    #[error("invalid configuration: {0}")]
    InvalidConfig(String),

    #[error("schema error: {0}")]
    Schema(#[from] SchemaError),

    #[error("I/O error: {0}")]
    Io(#[from] std::io::Error),

    #[error("TLS error: {0}")]
    Tls(String),

    #[error("HTTP/transport error: {0}")]
    Transport(String),

    #[error("compression error: {0}")]
    Compression(String),

    #[error("SSRF/policy violation: {0}")]
    Policy(String),

    #[error("JSON serialization error: {0}")]
    Json(#[from] serde_json::Error),
}

/// Canonical host architecture label accepted by `athena-schema`.
#[must_use]
pub const fn canonical_host_arch() -> &'static str {
    if cfg!(target_arch = "aarch64") {
        "arm64"
    } else if cfg!(target_arch = "x86_64") {
        "x86_64"
    } else {
        "arm64"
    }
}

/// Format current wall-clock UTC time as strict ISO-8601 (`YYYY-MM-DDTHH:MM:SSZ`)
/// using Howard Hinnant's exact civil-from-days algorithm without external date crates.
#[must_use]
pub fn utc_now_iso8601() -> String {
    let secs = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs();
    unix_secs_to_iso8601(secs)
}

/// Convert UNIX epoch seconds to UTC ISO-8601 (`YYYY-MM-DDTHH:MM:SSZ`).
#[must_use]
pub fn unix_secs_to_iso8601(secs: u64) -> String {
    let days = (secs / 86_400) as i64;
    let rem = secs % 86_400;
    let hour = rem / 3_600;
    let minute = (rem % 3_600) / 60;
    let second = rem % 60;

    let z = days + 719_468;
    let era = if z >= 0 { z } else { z - 146_096 } / 146_097;
    let doe = (z - era * 146_097) as u64;
    let yoe = (doe - doe / 1_460 + doe / 36_524 - doe / 146_096) / 365;
    let y = (yoe as i64) + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let m = if mp < 10 { mp + 3 } else { mp - 9 };
    let year = if m <= 2 { y + 1 } else { y };
    format!("{year:04}-{m:02}-{d:02}T{hour:02}:{minute:02}:{second:02}Z")
}

/// Build a validated `PlaneProvenance` for the local host.
pub fn build_provenance(
    run_id: impl Into<String>,
    plane_id: impl Into<String>,
    git_sha: impl Into<String>,
    epistemic_tag: impl Into<String>,
) -> Result<PlaneProvenance, LoadGenError> {
    let prov = PlaneProvenance::new(
        run_id,
        plane_id,
        canonical_host_arch(),
        git_sha,
        epistemic_tag,
        utc_now_iso8601(),
    )?;
    prov.validate()?;
    Ok(prov)
}

/// Write validated `NetworkSample` rows to a Parquet file via `athena-schema`.
pub fn write_network_samples_parquet(
    path: impl AsRef<Path>,
    samples: &[NetworkSample],
) -> Result<WriteReceipt, LoadGenError> {
    if samples.is_empty() {
        return Err(LoadGenError::InvalidConfig(
            "cannot write empty NetworkSample slice to Parquet".to_owned(),
        ));
    }
    for sample in samples {
        sample.validate()?;
    }
    let mut writer = TelemetryWriter::create(path.as_ref(), TableKind::NetworkSamples)?;
    writer.append_rows(samples)?;
    Ok(writer.finish()?)
}
