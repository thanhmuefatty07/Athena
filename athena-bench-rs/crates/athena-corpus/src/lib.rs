#![forbid(unsafe_code)]

//! High-speed pure-Rust corpus curation, anti-leakage partitioning, and SHA-256
//! manifest verification engine (`athena-corpus`) for Athena-CloudBench v6.

pub mod dedup;
pub mod stratify;
pub mod warc;
pub mod websec_gen;

use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet};
use std::fs::{self, File};
use std::io::{self, Read};
use std::path::{Path, PathBuf};
use std::time::{Instant, SystemTime, UNIX_EPOCH};

use athena_schema::{
    DocRecord, PlaneProvenance, SCHEMA_VERSION, SchemaError, read_validated_rows,
    verify_cross_plane_ledger,
};
use rayon::prelude::*;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use thiserror::Error;

use crate::dedup::{
    DEFAULT_MINHASH_JACCARD_THRESHOLD, MINHASH_NUM_BANDS, MinHash128, strip_html_for_shingles,
};

/// Canonical 12 UniScript families evaluated across Athena-CloudBench v6.
pub const CANONICAL_12_SCRIPTS: [&str; 12] = [
    "Latin",
    "Cyrillic",
    "Greek",
    "Arabic",
    "Hebrew",
    "Devanagari",
    "Bengali_Dravidian",
    "Thai_Lao",
    "Khmer_Myanmar",
    "CJK_Han",
    "Japanese_Kanji_Kana",
    "Korean_Hangul",
];

/// Default deterministic Philox4x32-10 seed matching Athena v5/v6 corpus pinning.
pub const DEFAULT_CORPUS_SEED: u64 = 20_261_014;

/// Default git SHA stamped when no explicit `--git-sha` is supplied and git lookup is unavailable.
pub const DEFAULT_FALLBACK_GIT_SHA: &str = "938b240e395782384e6eb7e2d0aabb1c57e41225";

/// Errors produced by `athena-corpus` build or verification workflows.
#[derive(Debug, Error)]
pub enum CorpusError {
    #[error("schema error: {0}")]
    Schema(#[from] SchemaError),

    #[error("i/o error: {0}")]
    Io(#[from] io::Error),

    #[error("json error: {0}")]
    Json(#[from] serde_json::Error),

    #[error("missing required dataset source: {path} ({detail})")]
    MissingSource { path: PathBuf, detail: String },

    #[error("invalid configuration: {detail}")]
    InvalidConfig { detail: String },

    #[error("corpus verification failed: {detail}")]
    VerificationFailed { detail: String },
}

/// Configuration for `athena-corpus build`.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct BuildConfig {
    pub data_root: PathBuf,
    pub out_dir: PathBuf,
    pub plane_id: String,
    pub host_arch: String,
    pub git_sha: String,
    pub run_id: String,
    pub epistemic_tag: String,
    pub recorded_at_utc: String,
    pub seed: u64,
    pub dev_fraction: f64,
    pub cc_target_count: usize,
    pub cc_max_scan_per_warc: Option<usize>,
    pub max_rows_per_shard: usize,
    pub max_raw_bytes_per_shard: usize,
}

impl BuildConfig {
    /// Create a default `BuildConfig` for the current machine targeting `data_root -> out_dir`.
    #[must_use]
    pub fn new(data_root: impl Into<PathBuf>, out_dir: impl Into<PathBuf>) -> Self {
        let host_arch = current_host_arch().to_owned();
        let plane_id = if host_arch == "arm64" {
            "plane1_mac_m1_pro".to_owned()
        } else {
            "plane1_local_x86_64".to_owned()
        };
        Self {
            data_root: data_root.into(),
            out_dir: out_dir.into(),
            plane_id,
            host_arch,
            git_sha: DEFAULT_FALLBACK_GIT_SHA.to_owned(),
            run_id: format!("v6-corpus-build-seed{DEFAULT_CORPUS_SEED}"),
            epistemic_tag: "[MEASURE]".to_owned(),
            recorded_at_utc: format_utc_now(),
            seed: DEFAULT_CORPUS_SEED,
            dev_fraction: 0.40,
            cc_target_count: 10_000,
            cc_max_scan_per_warc: Some(25_000),
            max_rows_per_shard: 1_000,
            max_raw_bytes_per_shard: 128 * 1024 * 1024,
        }
    }

    /// Build a validated `PlaneProvenance` shared by every emitted `DocRecord`.
    pub fn provenance(&self) -> Result<PlaneProvenance, CorpusError> {
        let prov = PlaneProvenance::new(
            self.run_id.clone(),
            self.plane_id.clone(),
            self.host_arch.clone(),
            self.git_sha.clone(),
            self.epistemic_tag.clone(),
            self.recorded_at_utc.clone(),
        )?;
        Ok(prov)
    }
}

/// Per-shard SHA-256 & BLAKE3 receipt recorded in `corpus_manifest_v6.json`.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ShardManifestEntry {
    pub relative_path: String,
    pub corpus: String,
    pub row_count: usize,
    pub dev_count: usize,
    pub confirm_count: usize,
    pub file_bytes: u64,
    pub raw_html_bytes: u64,
    pub sha256_hex: String,
    pub blake3_hex: String,
}

/// Per-dataset curation statistics and anti-leakage proof counters.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DatasetManifestEntry {
    pub corpus: String,
    pub total_docs: usize,
    pub dev_docs: usize,
    pub confirm_docs: usize,
    pub distinct_psu_etld1: usize,
    pub distinct_blake3: usize,
    pub dev_confirm_psu_overlap: usize,
    pub dev_confirm_blake3_overlap: usize,
    pub dev_confirm_minhash_band_overlap: usize,
    pub dev_confirm_near_dup_overlap: usize,
    pub truncated_count: usize,
    pub non_utf8_count: usize,
    pub total_raw_html_bytes: u64,
    pub total_parquet_bytes: u64,
    pub shard_count: usize,
    pub charset_histogram: BTreeMap<String, usize>,
    pub script_histogram: BTreeMap<String, usize>,
    pub extra_stats: serde_json::Value,
    pub elapsed_secs: f64,
}

/// Global corpus-wide verification invariants recorded in the manifest.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct GlobalInvariants {
    pub zero_truncation_verified: bool,
    pub zero_cross_split_etld1_overlap: bool,
    pub zero_cross_split_blake3_overlap: bool,
    pub zero_cross_split_minhash_overlap: bool,
    pub all_parquet_schema_valid: bool,
}

/// Canonical SHA-256-sealed manifest written to `corpus_manifest_v6.json`.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CorpusManifestV6 {
    pub schema_version: String,
    pub run_id: String,
    pub plane_id: String,
    pub host_arch: String,
    pub git_sha: String,
    pub epistemic_tag: String,
    pub recorded_at_utc: String,
    pub seed: u64,
    pub dev_fraction: f64,
    pub build_elapsed_secs: f64,
    pub total_docs: usize,
    pub total_shards: usize,
    pub total_parquet_bytes: u64,
    pub total_raw_html_bytes: u64,
    pub datasets: BTreeMap<String, DatasetManifestEntry>,
    pub shards: Vec<ShardManifestEntry>,
    pub global_invariants: GlobalInvariants,
}

/// Report emitted by `verify_manifest`.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct VerifyReport {
    pub manifest_path: PathBuf,
    pub datasets_verified: usize,
    pub shards_verified: usize,
    pub total_rows_verified: usize,
    pub total_truncated_rows: usize,
    pub total_etld1_overlaps: usize,
    pub total_blake3_overlaps: usize,
    pub total_minhash_band_overlaps: usize,
    pub total_near_dup_overlaps: usize,
    pub ledger_files_scanned: usize,
    pub ledger_violations: usize,
    pub elapsed_secs: f64,
    pub passed: bool,
}

/// Exact Salmon et al. (SC11) stateless Philox4x32-10 counter-based PRNG
/// (bit-for-bit identical to Athena's `philox_4x32_10_quad`).
#[must_use]
pub fn philox_4x32_10(seed: u64, step: u64, substream: u32, draw: u32) -> [u32; 4] {
    let mut c0 = (step & 0xFFFF_FFFF) as u32;
    let mut c1 = (step >> 32) as u32;
    let mut c2 = substream;
    let mut c3 = draw;
    let mut k0 = (seed & 0xFFFF_FFFF) as u32;
    let mut k1 = (seed >> 32) as u32;

    const M0: u64 = 0xD251_1F53;
    const M1: u64 = 0xCD9E_8D57;
    const W0: u32 = 0x9E37_79B9;
    const W1: u32 = 0xBB67_AE85;

    for _ in 0..10 {
        let p0 = M0 * u64::from(c0);
        let p1 = M1 * u64::from(c2);
        let hi0 = (p0 >> 32) as u32;
        let lo0 = p0 as u32;
        let hi1 = (p1 >> 32) as u32;
        let lo1 = p1 as u32;

        let next_c0 = hi1 ^ c1 ^ k0;
        let next_c1 = lo1;
        let next_c2 = hi0 ^ c3 ^ k1;
        let next_c3 = lo0;

        c0 = next_c0;
        c1 = next_c1;
        c2 = next_c2;
        c3 = next_c3;
        k0 = k0.wrapping_add(W0);
        k1 = k1.wrapping_add(W1);
    }

    [c0, c1, c2, c3]
}

/// Deterministic stateful stream backed by `philox_4x32_10`.
#[derive(Debug, Clone)]
pub struct PhiloxRng {
    seed: u64,
    substream: u32,
    step: u64,
}

impl PhiloxRng {
    #[must_use]
    pub const fn new(seed: u64, substream: u32) -> Self {
        Self {
            seed,
            substream,
            step: 0,
        }
    }

    /// Generate the next deterministic `u64`.
    pub fn next_u64(&mut self) -> u64 {
        let q = philox_4x32_10(self.seed, self.step, self.substream, 0);
        self.step = self.step.wrapping_add(1);
        (u64::from(q[0]) << 32) | u64::from(q[1])
    }

    /// Generate a deterministic uniform `f64` in `[0.0, 1.0)`.
    pub fn next_f64(&mut self) -> f64 {
        let bits = self.next_u64() >> 11;
        (bits as f64) * (1.0 / ((1u64 << 53) as f64))
    }

    /// Generate a uniform index in `0..upper` using rejection sampling (zero modulo bias).
    pub fn gen_range(&mut self, upper: usize) -> usize {
        if upper <= 1 {
            return 0;
        }
        let u = upper as u64;
        let zone = u64::MAX - (u64::MAX % u);
        loop {
            let v = self.next_u64();
            if v < zone {
                return (v % u) as usize;
            }
        }
    }

    /// Deterministic Fisher-Yates shuffle.
    pub fn shuffle<T>(&mut self, slice: &mut [T]) {
        if slice.len() <= 1 {
            return;
        }
        for i in (1..slice.len()).rev() {
            let j = self.gen_range(i + 1);
            slice.swap(i, j);
        }
    }
}

/// Deterministic order-independent uniform `[0.0, 1.0)` draw keyed by `(seed, key)`.
#[must_use]
pub fn philox_hash_unit(seed: u64, key: &str) -> f64 {
    let h = blake3::hash(key.as_bytes());
    let b = h.as_bytes();
    let step = u64::from_le_bytes([b[0], b[1], b[2], b[3], b[4], b[5], b[6], b[7]]);
    let substream = u32::from_le_bytes([b[8], b[9], b[10], b[11]]);
    let draw = u32::from_le_bytes([b[12], b[13], b[14], b[15]]);
    let q = philox_4x32_10(seed, step, substream, draw);
    let combined = ((u64::from(q[0]) << 32) | u64::from(q[1])) >> 11;
    (combined as f64) * (1.0 / ((1u64 << 53) as f64))
}

/// Detect the dominant canonical UniScript-12 script family of decoded HTML or text.
#[must_use]
pub fn detect_script_family(decoded_html: &str) -> &'static str {
    let visible = strip_html_for_shingles(decoded_html);
    let mut counts = [0usize; 12];
    let mut kana_count = 0usize;
    let mut inspected = 0usize;

    for ch in visible.chars() {
        if !ch.is_alphabetic() {
            continue;
        }
        inspected += 1;
        if inspected > 16_384 {
            break;
        }
        let cp = ch as u32;
        match cp {
            0x0041..=0x005A
            | 0x0061..=0x007A
            | 0x00C0..=0x024F
            | 0x1E00..=0x1EFF => counts[0] += 1, // Latin
            0x0400..=0x052F | 0x2DE0..=0x2DFF | 0xA640..=0xA69F => counts[1] += 1, // Cyrillic
            0x0370..=0x03FF | 0x1F00..=0x1FFF => counts[2] += 1, // Greek
            0x0600..=0x06FF | 0x0750..=0x077F | 0x08A0..=0x08FF | 0xFB50..=0xFDFF | 0xFE70..=0xFEFF => {
                counts[3] += 1 // Arabic
            }
            0x0590..=0x05FF | 0xFB1D..=0xFB4F => counts[4] += 1, // Hebrew
            0x0900..=0x097F | 0xA8E0..=0xA8FF => counts[5] += 1, // Devanagari
            0x0980..=0x09FF // Bengali
            | 0x0B80..=0x0BFF // Tamil
            | 0x0C00..=0x0C7F // Telugu
            | 0x0C80..=0x0CFF // Kannada
            | 0x0D00..=0x0D7F => counts[6] += 1, // Bengali_Dravidian
            0x0E00..=0x0EFF => counts[7] += 1, // Thai_Lao
            0x1000..=0x109F | 0x1780..=0x17FF | 0x19E0..=0x19FF => counts[8] += 1, // Khmer_Myanmar
            0x4E00..=0x9FFF | 0x3400..=0x4DBF | 0xF900..=0xFAFF | 0x20000..=0x2A6DF => {
                counts[9] += 1 // CJK_Han
            }
            0x3040..=0x309F | 0x30A0..=0x30FF | 0x31F0..=0x31FF | 0xFF65..=0xFF9F => {
                kana_count += 1;
                counts[10] += 1; // Japanese_Kanji_Kana
            }
            0xAC00..=0xD7AF | 0x1100..=0x11FF | 0x3130..=0x318F => counts[11] += 1, // Korean_Hangul
            _ => {}
        }
    }

    let total_letters: usize = counts.iter().sum();
    if total_letters == 0 {
        return "Latin";
    }

    // Japanese uses Kana + Han together; distinguish from Chinese CJK_Han.
    if kana_count >= 6 && (kana_count + counts[9]) * 10 >= total_letters {
        return "Japanese_Kanji_Kana";
    }
    // Korean Hangul.
    if counts[11] >= 8 && counts[11] * 10 >= total_letters {
        return "Korean_Hangul";
    }

    // Pick dominant non-Latin script if it represents a genuine body share (>=12 chars & >=12%).
    let mut best_non_latin_idx = None;
    let mut best_non_latin_cnt = 0usize;
    for (idx, &cnt) in counts.iter().enumerate().skip(1) {
        if cnt > best_non_latin_cnt {
            best_non_latin_cnt = cnt;
            best_non_latin_idx = Some(idx);
        }
    }

    if let Some(idx) = best_non_latin_idx
        && best_non_latin_cnt >= 12
        && best_non_latin_cnt * 100 >= total_letters * 12
    {
        return CANONICAL_12_SCRIPTS[idx];
    }

    "Latin"
}

/// Return the normalized architecture label expected by `athena-schema`.
#[must_use]
pub const fn current_host_arch() -> &'static str {
    if cfg!(target_arch = "aarch64") {
        "arm64"
    } else {
        "x86_64"
    }
}

/// Format the current wall-clock UTC time as `YYYY-MM-DDTHH:MM:SSZ` (zero external time crate).
#[must_use]
pub fn format_utc_now() -> String {
    let secs = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| d.as_secs());
    format_unix_secs_utc(secs)
}

/// Format Unix epoch seconds into strict UTC ISO-8601 `YYYY-MM-DDTHH:MM:SSZ`.
#[must_use]
pub fn format_unix_secs_utc(unix_secs: u64) -> String {
    let days = (unix_secs / 86_400) as i64;
    let rem = unix_secs % 86_400;
    let hour = rem / 3_600;
    let min = (rem % 3_600) / 60;
    let sec = rem % 60;

    // Howard Hinnant's civil_from_days algorithm.
    let z = days + 719_468;
    let era = if z >= 0 { z } else { z - 146_096 } / 146_097;
    let doe = (z - era * 146_097) as u64;
    let yoe = (doe - doe / 1_460 + doe / 36_524 - doe / 146_096) / 365;
    let y = (yoe as i64) + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let m = if mp < 10 { mp + 3 } else { mp - 9 };
    let year = y + i64::from(m <= 2);

    format!("{year:04}-{m:02}-{d:02}T{hour:02}:{min:02}:{sec:02}Z")
}

/// Stream-compute exact `(file_bytes, sha256_hex, blake3_hex)` for any file on disk.
pub fn hash_file_sha256_and_blake3(path: &Path) -> Result<(u64, String, String), CorpusError> {
    let mut file = File::open(path)?;
    let mut sha = Sha256::new();
    let mut b3 = blake3::Hasher::new();
    let mut buf = [0u8; 128 * 1024];
    let mut total = 0u64;
    loop {
        let n = file.read(&mut buf)?;
        if n == 0 {
            break;
        }
        sha.update(&buf[..n]);
        b3.update(&buf[..n]);
        total += n as u64;
    }
    let sha_hex = format!("{:x}", sha.finalize());
    let b3_hex = b3.finalize().to_hex().to_string();
    Ok((total, sha_hex, b3_hex))
}

/// Curate all 8 Athena-CloudBench v6 datasets from `config.data_root` into `config.out_dir`
/// and write the SHA-256-sealed `corpus_manifest_v6.json`.
pub fn build_corpus(config: &BuildConfig) -> Result<CorpusManifestV6, CorpusError> {
    if !(0.05..=0.95).contains(&config.dev_fraction) {
        return Err(CorpusError::InvalidConfig {
            detail: format!(
                "dev_fraction must be in 0.05..=0.95, got {}",
                config.dev_fraction
            ),
        });
    }
    let provenance = config.provenance()?;
    fs::create_dir_all(&config.out_dir)?;

    let started = Instant::now();
    let (datasets, shards) = stratify::build_all_8_datasets(config, &provenance)?;

    let total_docs: usize = datasets.values().map(|d| d.total_docs).sum();
    let total_shards = shards.len();
    let total_parquet_bytes: u64 = shards.iter().map(|s| s.file_bytes).sum();
    let total_raw_html_bytes: u64 = shards.iter().map(|s| s.raw_html_bytes).sum();

    let global_invariants = GlobalInvariants {
        zero_truncation_verified: datasets.values().all(|d| d.truncated_count == 0),
        zero_cross_split_etld1_overlap: datasets.values().all(|d| d.dev_confirm_psu_overlap == 0),
        zero_cross_split_blake3_overlap: datasets
            .values()
            .all(|d| d.dev_confirm_blake3_overlap == 0),
        zero_cross_split_minhash_overlap: datasets.values().all(|d| {
            d.dev_confirm_minhash_band_overlap == 0 && d.dev_confirm_near_dup_overlap == 0
        }),
        all_parquet_schema_valid: true,
    };

    let manifest = CorpusManifestV6 {
        schema_version: SCHEMA_VERSION.to_owned(),
        run_id: provenance.run_id,
        plane_id: provenance.plane_id,
        host_arch: provenance.host_arch,
        git_sha: provenance.git_sha,
        epistemic_tag: provenance.epistemic_tag,
        recorded_at_utc: provenance.recorded_at_utc,
        seed: config.seed,
        dev_fraction: config.dev_fraction,
        build_elapsed_secs: started.elapsed().as_secs_f64(),
        total_docs,
        total_shards,
        total_parquet_bytes,
        total_raw_html_bytes,
        datasets,
        shards,
        global_invariants,
    };

    let manifest_path = config.out_dir.join("corpus_manifest_v6.json");
    let json_bytes = serde_json::to_vec_pretty(&manifest)?;
    fs::write(&manifest_path, json_bytes)?;

    Ok(manifest)
}

/// Independently verify every shard, SHA-256 & BLAKE3 digest, `athena-schema` invariant,
/// cross-plane ledger rule, zero-truncation rule, and strict per-dataset `dev ∩ confirm == ∅`
/// anti-leakage proof declared in `corpus_manifest_v6.json`.
pub fn verify_manifest(manifest_path: impl AsRef<Path>) -> Result<VerifyReport, CorpusError> {
    let started = Instant::now();
    let manifest_path = manifest_path.as_ref().to_path_buf();
    let base_dir = manifest_path
        .parent()
        .ok_or_else(|| CorpusError::VerificationFailed {
            detail: format!(
                "manifest path has no parent directory: {}",
                manifest_path.display()
            ),
        })?;

    let raw = fs::read_to_string(&manifest_path)?;
    let manifest: CorpusManifestV6 = serde_json::from_str(&raw)?;

    if manifest.shards.is_empty() {
        return Err(CorpusError::VerificationFailed {
            detail: "manifest contains zero shards".to_owned(),
        });
    }

    // 1. Cross-plane anti-fabrication ledger audit across the curated directory.
    let ledger = verify_cross_plane_ledger(base_dir)?;
    if !ledger.violations.is_empty() {
        return Err(CorpusError::VerificationFailed {
            detail: format!(
                "cross-plane ledger found {} violation(s), first: {:?}",
                ledger.violations.len(),
                ledger.violations[0]
            ),
        });
    }

    // 2. Parallel per-shard SHA-256, BLAKE3, schema, zero-truncation, and fingerprint extraction.
    #[derive(Debug)]
    struct RowAuditSummary {
        split: String,
        psu_etld1: String,
        blake3_hex: String,
        minhash_band_sig: u64,
        minhash: Option<MinHash128>,
        truncated: bool,
    }

    let shard_results: Result<Vec<(String, usize, Vec<RowAuditSummary>)>, CorpusError> = manifest
        .shards
        .par_iter()
        .map(|entry| {
            let shard_path = base_dir.join(&entry.relative_path);
            if !shard_path.is_file() {
                return Err(CorpusError::VerificationFailed {
                    detail: format!("missing shard file: {}", shard_path.display()),
                });
            }
            let (actual_bytes, actual_sha256, actual_blake3) =
                hash_file_sha256_and_blake3(&shard_path)?;
            if actual_bytes != entry.file_bytes {
                return Err(CorpusError::VerificationFailed {
                    detail: format!(
                        "byte length mismatch for {}: manifest={} actual={}",
                        entry.relative_path, entry.file_bytes, actual_bytes
                    ),
                });
            }
            if actual_sha256 != entry.sha256_hex {
                return Err(CorpusError::VerificationFailed {
                    detail: format!(
                        "SHA-256 mismatch for {}: manifest={} actual={}",
                        entry.relative_path, entry.sha256_hex, actual_sha256
                    ),
                });
            }
            if actual_blake3 != entry.blake3_hex {
                return Err(CorpusError::VerificationFailed {
                    detail: format!(
                        "BLAKE3 mismatch for {}: manifest={} actual={}",
                        entry.relative_path, entry.blake3_hex, actual_blake3
                    ),
                });
            }

            let docs: Vec<DocRecord> = read_validated_rows(&shard_path)?;
            if docs.len() != entry.row_count {
                return Err(CorpusError::VerificationFailed {
                    detail: format!(
                        "row count mismatch for {}: manifest={} actual={}",
                        entry.relative_path,
                        entry.row_count,
                        docs.len()
                    ),
                });
            }

            let mut actual_raw_bytes = 0u64;
            let mut summaries = Vec::with_capacity(docs.len());
            for doc in docs {
                if doc.corpus != entry.corpus {
                    return Err(CorpusError::VerificationFailed {
                        detail: format!(
                            "shard {} contains unexpected corpus `{}` (expected `{}`)",
                            entry.relative_path, doc.corpus, entry.corpus
                        ),
                    });
                }
                if doc.split != "dev" && doc.split != "confirm" {
                    return Err(CorpusError::VerificationFailed {
                        detail: format!(
                            "doc `{}` has invalid split `{}` (expected dev or confirm)",
                            doc.doc_id, doc.split
                        ),
                    });
                }
                actual_raw_bytes = actual_raw_bytes.saturating_add(doc.raw_byte_len);
                let meta: serde_json::Value = serde_json::from_str(&doc.metadata_json)?;
                let minhash = meta
                    .get("minhash128_hex")
                    .and_then(|v| v.as_str())
                    .and_then(MinHash128::from_hex);
                if let Some(ref mh) = minhash
                    && mh.band_sig_u64() != doc.minhash_band_sig
                {
                    return Err(CorpusError::VerificationFailed {
                        detail: format!(
                            "doc `{}` minhash_band_sig mismatch against metadata minhash128_hex",
                            doc.doc_id
                        ),
                    });
                }
                summaries.push(RowAuditSummary {
                    split: doc.split,
                    psu_etld1: doc.psu_etld1,
                    blake3_hex: doc.blake3_hex,
                    minhash_band_sig: doc.minhash_band_sig,
                    minhash,
                    truncated: doc.truncated,
                });
            }

            if actual_raw_bytes != entry.raw_html_bytes {
                return Err(CorpusError::VerificationFailed {
                    detail: format!(
                        "raw_html_bytes mismatch for {}: manifest={} actual={}",
                        entry.relative_path, entry.raw_html_bytes, actual_raw_bytes
                    ),
                });
            }

            Ok((entry.corpus.clone(), entry.row_count, summaries))
        })
        .collect();

    let shard_results = shard_results?;

    // 3. Per-dataset strict dev ∩ confirm anti-leakage verification.
    let mut by_corpus: BTreeMap<String, Vec<RowAuditSummary>> = BTreeMap::new();
    let mut total_rows_verified = 0usize;
    for (corpus, cnt, rows) in shard_results {
        total_rows_verified += cnt;
        by_corpus.entry(corpus).or_default().extend(rows);
    }

    if total_rows_verified != manifest.total_docs {
        return Err(CorpusError::VerificationFailed {
            detail: format!(
                "total_docs mismatch: manifest={} verified={}",
                manifest.total_docs, total_rows_verified
            ),
        });
    }

    let mut total_truncated_rows = 0usize;
    let mut total_etld1_overlaps = 0usize;
    let mut total_blake3_overlaps = 0usize;
    let mut total_minhash_band_overlaps = 0usize;
    let mut total_near_dup_overlaps = 0usize;

    for (corpus, rows) in &by_corpus {
        let mut dev_psu: BTreeSet<&str> = BTreeSet::new();
        let mut conf_psu: BTreeSet<&str> = BTreeSet::new();
        let mut dev_b3: BTreeSet<&str> = BTreeSet::new();
        let mut conf_b3: BTreeSet<&str> = BTreeSet::new();
        let mut dev_band: BTreeSet<u64> = BTreeSet::new();
        let mut conf_band: BTreeSet<u64> = BTreeSet::new();

        let mut dev_mh: Vec<&MinHash128> = Vec::new();
        let mut conf_mh: Vec<&MinHash128> = Vec::new();
        let mut conf_lsh: Vec<HashMap<u64, Vec<usize>>> =
            (0..MINHASH_NUM_BANDS).map(|_| HashMap::new()).collect();

        for row in rows {
            if row.truncated {
                total_truncated_rows += 1;
            }
            if row.split == "dev" {
                dev_psu.insert(row.psu_etld1.as_str());
                dev_b3.insert(row.blake3_hex.as_str());
                dev_band.insert(row.minhash_band_sig);
                if let Some(ref mh) = row.minhash {
                    dev_mh.push(mh);
                }
            } else {
                conf_psu.insert(row.psu_etld1.as_str());
                conf_b3.insert(row.blake3_hex.as_str());
                conf_band.insert(row.minhash_band_sig);
                if let Some(ref mh) = row.minhash {
                    let idx = conf_mh.len();
                    conf_mh.push(mh);
                    for (b_idx, &bh) in mh.band_hashes().iter().enumerate() {
                        conf_lsh[b_idx].entry(bh).or_default().push(idx);
                    }
                }
            }
        }

        let psu_ov = dev_psu.intersection(&conf_psu).count();
        let b3_ov = dev_b3.intersection(&conf_b3).count();
        let band_ov = dev_band.intersection(&conf_band).count();

        let mut near_ov = 0usize;
        for dmh in &dev_mh {
            let mut seen = HashSet::new();
            'outer: for (b_idx, &bh) in dmh.band_hashes().iter().enumerate() {
                if let Some(cands) = conf_lsh[b_idx].get(&bh) {
                    for &ci in cands.iter().take(64) {
                        if seen.insert(ci)
                            && dmh.jaccard(conf_mh[ci]) >= DEFAULT_MINHASH_JACCARD_THRESHOLD
                        {
                            near_ov += 1;
                            break 'outer;
                        }
                    }
                }
            }
        }

        if psu_ov > 0 || b3_ov > 0 || band_ov > 0 || near_ov > 0 {
            return Err(CorpusError::VerificationFailed {
                detail: format!(
                    "anti-leakage violation in corpus `{corpus}`: psu_overlap={psu_ov}, blake3_overlap={b3_ov}, minhash_band_overlap={band_ov}, near_dup_overlap={near_ov}"
                ),
            });
        }

        total_etld1_overlaps += psu_ov;
        total_blake3_overlaps += b3_ov;
        total_minhash_band_overlaps += band_ov;
        total_near_dup_overlaps += near_ov;
    }

    if total_truncated_rows > 0 {
        return Err(CorpusError::VerificationFailed {
            detail: format!(
                "zero-truncation invariant violated: {total_truncated_rows} truncated rows"
            ),
        });
    }

    Ok(VerifyReport {
        manifest_path,
        datasets_verified: by_corpus.len(),
        shards_verified: manifest.shards.len(),
        total_rows_verified,
        total_truncated_rows,
        total_etld1_overlaps,
        total_blake3_overlaps,
        total_minhash_band_overlaps,
        total_near_dup_overlaps,
        ledger_files_scanned: ledger.files_scanned,
        ledger_violations: ledger.violations.len(),
        elapsed_secs: started.elapsed().as_secs_f64(),
        passed: true,
    })
}
