use std::collections::{BTreeMap, BTreeSet};
use std::fs::{self, File};
use std::path::{Path, PathBuf};

use arrow::array::StringArray;
use parquet::arrow::arrow_reader::ParquetRecordBatchReaderBuilder;
use rayon::prelude::*;
use serde::{Deserialize, Serialize};

use crate::parquet_io::{
    META_GIT_SHA, META_HOST_ARCH, META_PLANE_ID, META_TABLE_KIND, TableKind, batch_to_doc_records,
    batch_to_memory_samples, batch_to_network_samples, hash_file_blake3, validate_record_batch,
};
use crate::{PlaneTier, SchemaError, normalize_host_arch};

/// Machine-readable anti-fabrication violation codes emitted by `verify_cross_plane_ledger`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub enum ViolationCode {
    SymlinkEscape,
    ParquetReadError,
    SchemaOrProvenanceInvalid,
    CrossPlaneFileMixing,
    CrossArchFileMixing,
    CrossPlanePathMismatch,
    MetadataPayloadMismatch,
    ImpossibleHardwareCapability,
    ZeroBypassViolated,
    CorpusIntegrityViolated,
    EmptyParquetShard,
}

/// One concrete violation detected while verifying a telemetry directory tree.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct LedgerViolation {
    pub file: PathBuf,
    pub code: ViolationCode,
    pub detail: String,
}

/// Verified provenance and digest receipt for a single Parquet shard in the ledger.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct LedgerFileEntry {
    pub path: PathBuf,
    pub table_kind: Option<TableKind>,
    pub plane_id: String,
    pub host_arch: String,
    pub git_sha: String,
    pub row_count: usize,
    pub file_bytes: u64,
    pub blake3_hex: String,
}

/// Aggregate audit report returned by `verify_cross_plane_ledger`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct LedgerReport {
    pub root: PathBuf,
    pub files_scanned: usize,
    pub total_rows: usize,
    pub planes_seen: BTreeSet<String>,
    pub arches_seen: BTreeSet<String>,
    pub git_shas_seen: BTreeSet<String>,
    pub file_entries: Vec<LedgerFileEntry>,
    pub violations: Vec<LedgerViolation>,
}

impl LedgerReport {
    /// Returns `true` iff zero cross-plane, provenance, or integrity violations were detected.
    #[must_use]
    pub fn is_clean(&self) -> bool {
        self.violations.is_empty()
    }
}

struct FileAuditOutcome {
    entry: Option<LedgerFileEntry>,
    violations: Vec<LedgerViolation>,
}

/// Recursively audit every `.parquet` file under `root` in parallel (via `rayon`),
/// enforcing zero cross-plane fabrication, zero cross-ISA pooling inside a shard,
/// zero NaN/null provenance, path-vs-payload plane matching, and hardware/C9 honesty.
pub fn verify_cross_plane_ledger(root: impl AsRef<Path>) -> Result<LedgerReport, SchemaError> {
    let root_path = root.as_ref();
    let canonical_root = fs::canonicalize(root_path)?;

    let mut parquet_files = Vec::new();
    let mut walk_violations = Vec::new();
    collect_parquet_files(
        &canonical_root,
        &canonical_root,
        &mut parquet_files,
        &mut walk_violations,
    )?;
    parquet_files.sort();

    let outcomes: Vec<FileAuditOutcome> = parquet_files
        .par_iter()
        .map(|path| audit_single_parquet(&canonical_root, path))
        .collect();

    let mut total_rows = 0usize;
    let mut planes_seen = BTreeSet::new();
    let mut arches_seen = BTreeSet::new();
    let mut git_shas_seen = BTreeSet::new();
    let mut file_entries = Vec::new();
    let mut violations = walk_violations;

    for outcome in outcomes {
        violations.extend(outcome.violations);
        if let Some(entry) = outcome.entry {
            total_rows += entry.row_count;
            planes_seen.insert(entry.plane_id.clone());
            arches_seen.insert(entry.host_arch.clone());
            git_shas_seen.insert(entry.git_sha.clone());
            file_entries.push(entry);
        }
    }

    file_entries.sort_by(|a, b| a.path.cmp(&b.path));
    violations.sort_by(|a, b| {
        a.file
            .cmp(&b.file)
            .then_with(|| a.code.cmp(&b.code))
            .then_with(|| a.detail.cmp(&b.detail))
    });

    Ok(LedgerReport {
        root: canonical_root,
        files_scanned: parquet_files.len(),
        total_rows,
        planes_seen,
        arches_seen,
        git_shas_seen,
        file_entries,
        violations,
    })
}

fn collect_parquet_files(
    canonical_root: &Path,
    dir: &Path,
    out: &mut Vec<PathBuf>,
    violations: &mut Vec<LedgerViolation>,
) -> Result<(), SchemaError> {
    for entry in fs::read_dir(dir)? {
        let entry = entry?;
        let path = entry.path();
        let meta = fs::symlink_metadata(&path)?;
        if meta.file_type().is_symlink() {
            match fs::canonicalize(&path) {
                Ok(target) if target.starts_with(canonical_root) => {
                    violations.push(LedgerViolation {
                        file: path,
                        code: ViolationCode::SymlinkEscape,
                        detail: "symlinks are disallowed inside audited telemetry root".to_owned(),
                    });
                }
                _ => {
                    violations.push(LedgerViolation {
                        file: path,
                        code: ViolationCode::SymlinkEscape,
                        detail: "symlink escapes audited telemetry root".to_owned(),
                    });
                }
            }
            continue;
        }
        if meta.is_dir() {
            collect_parquet_files(canonical_root, &path, out, violations)?;
        } else if meta.is_file()
            && path
                .extension()
                .and_then(|e| e.to_str())
                .is_some_and(|ext| ext.eq_ignore_ascii_case("parquet"))
        {
            out.push(path);
        }
    }
    Ok(())
}

fn infer_expected_tier_from_path(root: &Path, file: &Path) -> Option<PlaneTier> {
    let rel = file.strip_prefix(root).ok()?;
    for comp in rel.components() {
        let s = comp.as_os_str().to_string_lossy().to_ascii_lowercase();
        if let Some(tier) = PlaneTier::from_plane_id(&s) {
            return Some(tier);
        }
    }
    None
}

fn audit_single_parquet(root: &Path, path: &Path) -> FileAuditOutcome {
    let mut violations = Vec::new();
    let (file_bytes, blake3_hex) = match hash_file_blake3(path) {
        Ok(res) => res,
        Err(e) => {
            violations.push(LedgerViolation {
                file: path.to_path_buf(),
                code: ViolationCode::ParquetReadError,
                detail: format!("failed to hash parquet file: {e}"),
            });
            return FileAuditOutcome {
                entry: None,
                violations,
            };
        }
    };

    let file = match File::open(path) {
        Ok(f) => f,
        Err(e) => {
            violations.push(LedgerViolation {
                file: path.to_path_buf(),
                code: ViolationCode::ParquetReadError,
                detail: format!("failed to open parquet file: {e}"),
            });
            return FileAuditOutcome {
                entry: None,
                violations,
            };
        }
    };

    let builder = match ParquetRecordBatchReaderBuilder::try_new(file) {
        Ok(b) => b,
        Err(e) => {
            violations.push(LedgerViolation {
                file: path.to_path_buf(),
                code: ViolationCode::ParquetReadError,
                detail: format!("invalid parquet file header/footer: {e}"),
            });
            return FileAuditOutcome {
                entry: None,
                violations,
            };
        }
    };

    let mut kv_map: BTreeMap<String, String> = BTreeMap::new();
    if let Some(kvs) = builder.metadata().file_metadata().key_value_metadata() {
        for kv in kvs {
            if let Some(val) = &kv.value {
                kv_map.insert(kv.key.clone(), val.clone());
            }
        }
    }

    let arrow_schema = builder.schema().clone();
    let inferred_kind = kv_map
        .get(META_TABLE_KIND)
        .and_then(|s| TableKind::from_table_name(s))
        .or_else(|| TableKind::infer_from_schema(&arrow_schema));

    let reader = match builder.build() {
        Ok(r) => r,
        Err(e) => {
            violations.push(LedgerViolation {
                file: path.to_path_buf(),
                code: ViolationCode::ParquetReadError,
                detail: format!("failed to build parquet batch reader: {e}"),
            });
            return FileAuditOutcome {
                entry: None,
                violations,
            };
        }
    };

    let mut row_count = 0usize;
    let mut planes_in_file: BTreeSet<String> = BTreeSet::new();
    let mut norm_arches_in_file: BTreeSet<String> = BTreeSet::new();
    let mut raw_arches_in_file: BTreeSet<String> = BTreeSet::new();
    let mut git_shas_in_file: BTreeSet<String> = BTreeSet::new();

    for (batch_idx, batch_res) in reader.enumerate() {
        let batch = match batch_res {
            Ok(b) => b,
            Err(e) => {
                violations.push(LedgerViolation {
                    file: path.to_path_buf(),
                    code: ViolationCode::ParquetReadError,
                    detail: format!("failed reading batch {batch_idx}: {e}"),
                });
                continue;
            }
        };

        row_count += batch.num_rows();
        if let Err(e) = validate_record_batch(&batch) {
            violations.push(LedgerViolation {
                file: path.to_path_buf(),
                code: ViolationCode::SchemaOrProvenanceInvalid,
                detail: format!("batch {batch_idx}: {e}"),
            });
            continue;
        }

        if let (Some(p_col), Some(a_col), Some(s_col)) = (
            batch
                .schema()
                .index_of("plane_id")
                .ok()
                .and_then(|i| batch.column(i).as_any().downcast_ref::<StringArray>()),
            batch
                .schema()
                .index_of("host_arch")
                .ok()
                .and_then(|i| batch.column(i).as_any().downcast_ref::<StringArray>()),
            batch
                .schema()
                .index_of("git_sha")
                .ok()
                .and_then(|i| batch.column(i).as_any().downcast_ref::<StringArray>()),
        ) {
            for row in 0..batch.num_rows() {
                let p = p_col.value(row);
                let a = a_col.value(row);
                let s = s_col.value(row);
                planes_in_file.insert(p.to_owned());
                raw_arches_in_file.insert(a.to_owned());
                if let Ok(na) = normalize_host_arch(a, row) {
                    norm_arches_in_file.insert(na.to_owned());
                }
                git_shas_in_file.insert(s.to_owned());
            }
        }

        // Domain-specific anti-fabrication checks per TableKind.
        match inferred_kind {
            Some(TableKind::DocRecords) => match batch_to_doc_records(&batch) {
                Ok(_) => {}
                Err(e) => violations.push(LedgerViolation {
                    file: path.to_path_buf(),
                    code: ViolationCode::CorpusIntegrityViolated,
                    detail: format!("batch {batch_idx}: {e}"),
                }),
            },
            Some(TableKind::MemorySamples) => match batch_to_memory_samples(&batch) {
                Ok(rows) => {
                    for (idx, r) in rows.iter().enumerate() {
                        if r.provenance.plane_id.contains("mac_m1")
                            && (r.psi_available || r.cgroup_limit_bytes > 0)
                        {
                            violations.push(LedgerViolation {
                                file: path.to_path_buf(),
                                code: ViolationCode::ImpossibleHardwareCapability,
                                detail: format!(
                                    "batch {batch_idx} row {idx}: macOS plane `{}` cannot report Linux PSI (psi_available={}) or cgroups v2 cap ({})",
                                    r.provenance.plane_id, r.psi_available, r.cgroup_limit_bytes
                                ),
                            });
                        }
                    }
                }
                Err(e) => violations.push(LedgerViolation {
                    file: path.to_path_buf(),
                    code: ViolationCode::SchemaOrProvenanceInvalid,
                    detail: format!("batch {batch_idx}: {e}"),
                }),
            },
            Some(TableKind::NetworkSamples) => match batch_to_network_samples(&batch) {
                Ok(rows) => {
                    for (idx, r) in rows.iter().enumerate() {
                        if r.gated_host_packet_count > 0 || r.ssrf_egress_count > 0 {
                            violations.push(LedgerViolation {
                                file: path.to_path_buf(),
                                code: ViolationCode::ZeroBypassViolated,
                                detail: format!(
                                    "batch {batch_idx} row {idx} suite `{}` violated zero-bypass/SSRF invariant (gated_host_packet_count={}, ssrf_egress_count={})",
                                    r.suite_id, r.gated_host_packet_count, r.ssrf_egress_count
                                ),
                            });
                        }
                    }
                }
                Err(e) => violations.push(LedgerViolation {
                    file: path.to_path_buf(),
                    code: ViolationCode::SchemaOrProvenanceInvalid,
                    detail: format!("batch {batch_idx}: {e}"),
                }),
            },
            _ => {}
        }
    }

    if row_count == 0 {
        violations.push(LedgerViolation {
            file: path.to_path_buf(),
            code: ViolationCode::EmptyParquetShard,
            detail: "parquet telemetry shard contains 0 rows".to_owned(),
        });
    }

    if planes_in_file.len() > 1 {
        violations.push(LedgerViolation {
            file: path.to_path_buf(),
            code: ViolationCode::CrossPlaneFileMixing,
            detail: format!(
                "single parquet shard mixes multiple plane_ids: {:?}",
                planes_in_file
            ),
        });
    }

    if norm_arches_in_file.len() > 1 {
        violations.push(LedgerViolation {
            file: path.to_path_buf(),
            code: ViolationCode::CrossArchFileMixing,
            detail: format!(
                "single parquet shard pools multiple host architectures: {:?}",
                norm_arches_in_file
            ),
        });
    }

    // Verify path plane tier vs payload plane tier.
    if let Some(expected_tier) = infer_expected_tier_from_path(root, path) {
        for actual_plane in &planes_in_file {
            match PlaneTier::from_plane_id(actual_plane) {
                Some(actual_tier) if actual_tier == expected_tier => {}
                other => {
                    violations.push(LedgerViolation {
                        file: path.to_path_buf(),
                        code: ViolationCode::CrossPlanePathMismatch,
                        detail: format!(
                            "file under `{}` directory contains payload plane_id `{actual_plane}` ({other:?})",
                            expected_tier.as_prefix()
                        ),
                    });
                }
            }
        }
    }

    // Verify Parquet footer metadata agrees with actual payload rows when present.
    if let (Some(meta_plane), Some(row_plane)) =
        (kv_map.get(META_PLANE_ID), planes_in_file.iter().next())
        && (planes_in_file.len() == 1 && meta_plane != row_plane)
    {
        violations.push(LedgerViolation {
            file: path.to_path_buf(),
            code: ViolationCode::MetadataPayloadMismatch,
            detail: format!(
                "parquet metadata `{META_PLANE_ID}={meta_plane}` != payload plane_id `{row_plane}`"
            ),
        });
    }
    if let (Some(meta_arch), Some(row_arch)) =
        (kv_map.get(META_HOST_ARCH), raw_arches_in_file.iter().next())
        && (raw_arches_in_file.len() == 1 && meta_arch != row_arch)
    {
        violations.push(LedgerViolation {
            file: path.to_path_buf(),
            code: ViolationCode::MetadataPayloadMismatch,
            detail: format!(
                "parquet metadata `{META_HOST_ARCH}={meta_arch}` != payload host_arch `{row_arch}`"
            ),
        });
    }
    if let (Some(meta_sha), Some(row_sha)) =
        (kv_map.get(META_GIT_SHA), git_shas_in_file.iter().next())
        && (git_shas_in_file.len() == 1 && meta_sha != row_sha)
    {
        violations.push(LedgerViolation {
            file: path.to_path_buf(),
            code: ViolationCode::MetadataPayloadMismatch,
            detail: format!(
                "parquet metadata `{META_GIT_SHA}={meta_sha}` != payload git_sha `{row_sha}`"
            ),
        });
    }

    let entry = if let (Some(plane_id), Some(host_arch), Some(git_sha)) = (
        planes_in_file.into_iter().next(),
        raw_arches_in_file.into_iter().next(),
        git_shas_in_file.into_iter().next(),
    ) {
        Some(LedgerFileEntry {
            path: path.to_path_buf(),
            table_kind: inferred_kind,
            plane_id,
            host_arch,
            git_sha,
            row_count,
            file_bytes,
            blake3_hex,
        })
    } else {
        None
    };

    FileAuditOutcome { entry, violations }
}
