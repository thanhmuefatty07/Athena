#![forbid(unsafe_code)]

//! CLI entrypoint for `athena-sec-fuzz`:
//! - `athena-sec-fuzz scan --source-root <dir> --output <results.sarif> [--changed-files <file>] [--previous-sarif <prev.sarif>] [--summary-json <summary.json>] [--git-sha <sha>]`
//! - `athena-sec-fuzz validate-sarif <results.sarif>`
//!
//! Exits with code `2` on SARIF export or validation errors (matching `openai/codex-security`).

#[cfg(loom)]
fn main() {}

#[cfg(not(loom))]
mod cli {
    use std::collections::BTreeSet;
    use std::path::{Path, PathBuf};
    use std::process::ExitCode;

    use athena_schema::PlaneProvenance;
    use athena_sec_fuzz::sarif_export::{
        CODEX_SECURITY_EXPORT_ERROR_EXIT_CODE, build_sarif_v2_1_0, extract_fingerprints_from_sarif,
        filter_findings_by_changed_files, validate_sarif_document,
    };
    use athena_sec_fuzz::{BASELINE_GIT_SHA, SecFuzzError, run_full_security_suite};
    use serde_json::json;

    pub fn entry() -> ExitCode {
        let args: Vec<String> = std::env::args().collect();
        if args.len() < 2 {
            eprintln!(
                "Usage:\n  athena-sec-fuzz scan --source-root <dir> --output <results.sarif> [--changed-files <file>] [--previous-sarif <prev.sarif>] [--summary-json <summary.json>] [--git-sha <sha>]\n  athena-sec-fuzz validate-sarif <results.sarif>"
            );
            return ExitCode::from(CODEX_SECURITY_EXPORT_ERROR_EXIT_CODE);
        }

        match args[1].as_str() {
            "scan" => match run_scan(&args[2..]) {
                Ok(()) => ExitCode::SUCCESS,
                Err(err) => {
                    eprintln!("athena-sec-fuzz scan error: {err}");
                    ExitCode::from(CODEX_SECURITY_EXPORT_ERROR_EXIT_CODE)
                }
            },
            "validate-sarif" => {
                let Some(path) = args.get(2) else {
                    eprintln!("validate-sarif requires <results.sarif> path");
                    return ExitCode::from(CODEX_SECURITY_EXPORT_ERROR_EXIT_CODE);
                };
                match run_validate_sarif(Path::new(path)) {
                    Ok(result_count) => {
                        println!("SARIF_VALID: version=2.1.0 results={result_count} path={path}");
                        ExitCode::SUCCESS
                    }
                    Err(err) => {
                        eprintln!("athena-sec-fuzz validate-sarif error: {err}");
                        ExitCode::from(CODEX_SECURITY_EXPORT_ERROR_EXIT_CODE)
                    }
                }
            }
            other => {
                eprintln!("unknown subcommand `{other}`");
                ExitCode::from(CODEX_SECURITY_EXPORT_ERROR_EXIT_CODE)
            }
        }
    }

    fn run_scan(args: &[String]) -> Result<(), SecFuzzError> {
        let mut source_root = PathBuf::from(".");
        let mut output_path = PathBuf::from("results.sarif");
        let mut changed_files_path: Option<PathBuf> = None;
        let mut previous_sarif_path: Option<PathBuf> = None;
        let mut summary_json_path: Option<PathBuf> = None;
        let mut git_sha = BASELINE_GIT_SHA.to_owned();
        let default_arch = match std::env::consts::ARCH {
            "aarch64" => "arm64",
            other => other,
        };
        let mut plane_id = if std::env::var("GITHUB_ACTIONS").ok().as_deref() == Some("true") {
            format!("plane2_gha_{default_arch}")
        } else if std::env::consts::OS == "macos" {
            "plane1_mac_m1_pro".to_owned()
        } else {
            format!("plane1_linux_{default_arch}")
        };

        let mut i = 0usize;
        while i < args.len() {
            match args[i].as_str() {
                "--source-root" => {
                    i += 1;
                    source_root = PathBuf::from(args.get(i).ok_or_else(|| {
                        SecFuzzError::SarifInvariant("--source-root requires a value".to_owned())
                    })?);
                }
                "--output" => {
                    i += 1;
                    output_path = PathBuf::from(args.get(i).ok_or_else(|| {
                        SecFuzzError::SarifInvariant("--output requires a value".to_owned())
                    })?);
                }
                "--changed-files" => {
                    i += 1;
                    changed_files_path = Some(PathBuf::from(args.get(i).ok_or_else(|| {
                        SecFuzzError::SarifInvariant("--changed-files requires a value".to_owned())
                    })?));
                }
                "--previous-sarif" => {
                    i += 1;
                    previous_sarif_path = Some(PathBuf::from(args.get(i).ok_or_else(|| {
                        SecFuzzError::SarifInvariant("--previous-sarif requires a value".to_owned())
                    })?));
                }
                "--summary-json" => {
                    i += 1;
                    summary_json_path = Some(PathBuf::from(args.get(i).ok_or_else(|| {
                        SecFuzzError::SarifInvariant("--summary-json requires a value".to_owned())
                    })?));
                }
                "--git-sha" => {
                    i += 1;
                    git_sha = args
                        .get(i)
                        .ok_or_else(|| {
                            SecFuzzError::SarifInvariant("--git-sha requires a value".to_owned())
                        })?
                        .clone();
                }
                "--plane-id" => {
                    i += 1;
                    plane_id = args
                        .get(i)
                        .ok_or_else(|| {
                            SecFuzzError::SarifInvariant("--plane-id requires a value".to_owned())
                        })?
                        .clone();
                }
                unknown => {
                    return Err(SecFuzzError::SarifInvariant(format!(
                        "unrecognized flag `{unknown}`"
                    )));
                }
            }
            i += 1;
        }

        // Validate PlaneProvenance contract via athena-schema.
        let host_arch = match std::env::consts::ARCH {
            "aarch64" => "arm64",
            other => other,
        };
        let prov = PlaneProvenance::new(
            "athena-sec-fuzz-scan",
            &plane_id,
            host_arch,
            &git_sha,
            "[MEASURE]",
            "2026-12-04T00:00:00Z",
        )?;
        prov.validate()?;

        let suite = run_full_security_suite();
        let total_input = suite.findings.len();

        let filtered = if let Some(ref cf_path) = changed_files_path {
            let raw = std::fs::read_to_string(cf_path)?;
            let changed: Vec<String> = raw
                .lines()
                .map(str::trim)
                .filter(|l| !l.is_empty())
                .map(ToOwned::to_owned)
                .collect();
            filter_findings_by_changed_files(&suite.findings, &changed)
        } else {
            suite.findings.clone()
        };

        let prev_fps = if let Some(ref prev_path) = previous_sarif_path {
            let raw = std::fs::read_to_string(prev_path)?;
            let doc: serde_json::Value = serde_json::from_str(&raw)?;
            extract_fingerprints_from_sarif(&doc)?
        } else {
            BTreeSet::new()
        };

        let (sarif, mut stats) =
            build_sarif_v2_1_0(&filtered, Some(&source_root), &prev_fps, &git_sha)?;
        stats.input_findings = total_input;
        stats.after_diff_filter = filtered.len();

        if let Some(parent) = output_path.parent()
            && !parent.as_os_str().is_empty()
        {
            std::fs::create_dir_all(parent)?;
        }
        std::fs::write(&output_path, serde_json::to_string_pretty(&sarif)?)?;

        if let Some(ref sum_path) = summary_json_path {
            if let Some(parent) = sum_path.parent()
                && !parent.as_os_str().is_empty()
            {
                std::fs::create_dir_all(parent)?;
            }
            let summary = json!({
                "schema_version": "athena.sec_fuzz.summary.v6.0",
                "provenance": prov,
                "baseline_git_sha": suite.baseline_git_sha,
                "claude_bughunter_vectors": suite.claude_bughunter_results.len(),
                "claude_bughunter_passed": suite.claude_bughunter_results.iter().filter(|r| r.defensive_invariant_passed).count(),
                "owasp_agentic_controls": suite.owasp_agentic_results.len(),
                "owasp_agentic_verified": suite.owasp_agentic_results.iter().filter(|r| r.verified).count(),
                "src_regressions_active": suite.src_regressions.len(),
                "harness_c9_regressions_confirmed": suite.harness_c9_regressions.len(),
                "rejected_reconciliations": suite.rejected_reconciliations.len(),
                "sarif_export_stats": stats,
                "sarif_output": output_path.to_string_lossy(),
            });
            std::fs::write(sum_path, serde_json::to_string_pretty(&summary)?)?;
        }

        println!(
            "ATHENA_SEC_FUZZ_SCAN_OK: input={} diff_filtered={} emitted={} dedup_suppressed={} rules={} output={}",
            stats.input_findings,
            stats.after_diff_filter,
            stats.emitted_results,
            stats.suppressed_duplicates,
            stats.rule_count,
            output_path.display()
        );
        Ok(())
    }

    fn run_validate_sarif(path: &Path) -> Result<usize, SecFuzzError> {
        let raw = std::fs::read_to_string(path)?;
        let doc: serde_json::Value = serde_json::from_str(&raw)?;
        validate_sarif_document(&doc)?;
        let count = doc
            .get("runs")
            .and_then(serde_json::Value::as_array)
            .map(|runs| {
                runs.iter()
                    .filter_map(|r| r.get("results").and_then(serde_json::Value::as_array))
                    .map(Vec::len)
                    .sum()
            })
            .unwrap_or(0);
        Ok(count)
    }
}

#[cfg(not(loom))]
fn main() -> std::process::ExitCode {
    cli::entry()
}
