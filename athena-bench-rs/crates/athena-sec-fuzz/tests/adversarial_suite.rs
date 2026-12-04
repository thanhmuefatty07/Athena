#![forbid(unsafe_code)]
#![cfg(not(loom))]

//! Full adversarial, Cloudflare regression, and SARIF v2.1.0 differential/dedup integration suite.

use std::collections::{BTreeSet, HashSet};

use athena_schema::PlaneProvenance;
use athena_sec_fuzz::claude_bughunter::{HuntClass, TriageDecision, TriageGate7Q};
use athena_sec_fuzz::sarif_export::{
    SARIF_RULES_CATALOG, build_sarif_v2_1_0, deduplicate_sarif_runs,
    extract_fingerprints_from_sarif, filter_findings_by_changed_files,
    normalize_repo_relative_posix_uri, validate_sarif_document,
};
use athena_sec_fuzz::{BASELINE_GIT_SHA, RegressionOutcome, run_full_security_suite};
use tempfile::TempDir;

#[test]
fn claude_bughunter_covers_all_8_classes_56_vectors_and_asi01_to_asi10() {
    let report = run_full_security_suite();

    assert_eq!(
        report.claude_bughunter_results.len(),
        56,
        "expected 29 IPI + 11 HTTP + 9 SSRF + 7 Cache = 56 vectors"
    );

    let covered_classes: BTreeSet<HuntClass> = report
        .claude_bughunter_results
        .iter()
        .map(|r| r.hunt_class)
        .collect();
    for class in HuntClass::ALL {
        assert!(
            covered_classes.contains(&class),
            "missing Claude-BugHunter class: {}",
            class.as_str()
        );
    }

    for res in &report.claude_bughunter_results {
        assert!(
            res.defensive_invariant_passed,
            "vector {} ({}) failed defensive invariant: {}",
            res.id, res.name, res.evidence
        );
        assert!(res.triage_gate.passes_all_7());
        assert_eq!(
            res.triage_gate.evaluate_promotion(),
            TriageDecision::Promote
        );
    }

    assert_eq!(report.owasp_agentic_results.len(), 10);
    for ctrl in &report.owasp_agentic_results {
        assert!(
            ctrl.verified,
            "OWASP Agentic {} ({}) failed: {}",
            ctrl.code, ctrl.name, ctrl.evidence
        );
    }

    // Verify 7-Question Triage Gate rejects out-of-scope and downgrades unverified findings.
    let mut out_of_scope = TriageGate7Q::all_pass();
    out_of_scope.q2_within_policy_scope = false;
    assert_eq!(out_of_scope.evaluate_promotion(), TriageDecision::Reject);
    assert_eq!(
        TriageGate7Q::needs_validation_gate().evaluate_promotion(),
        TriageDecision::Downgrade
    );
}

#[test]
fn cloudflare_regressions_cover_15_src_20_harness_and_3_rejected() {
    let report = run_full_security_suite();

    assert_eq!(report.src_regressions.len(), 15);
    let confirmed_src = report
        .src_regressions
        .iter()
        .filter(|r| r.verdict == "confirmed")
        .count();
    let needs_val_src = report
        .src_regressions
        .iter()
        .filter(|r| r.verdict == "needs_validation")
        .count();
    assert_eq!(confirmed_src, 13);
    assert_eq!(needs_val_src, 2);

    for reg in &report.src_regressions {
        assert!(
            reg.hardened_candidate_blocked,
            "src finding {} hardened candidate failed: {}",
            reg.fingerprint, reg.evidence
        );
        if reg.verdict == "confirmed" {
            assert_eq!(
                reg.outcome,
                RegressionOutcome::BaselineDefectConfirmed,
                "confirmed src finding {} must record BaselineDefectConfirmed",
                reg.fingerprint
            );
            assert!(
                reg.baseline_reproduced,
                "confirmed src finding {} failed to reproduce frozen baseline behavior: {}",
                reg.fingerprint, reg.evidence
            );
        } else {
            assert_eq!(reg.outcome, RegressionOutcome::NeedsValidationModelVerified);
        }
    }

    assert_eq!(report.harness_c9_regressions.len(), 20);
    let unique_harness: HashSet<&str> = report
        .harness_c9_regressions
        .iter()
        .map(|r| r.short_id.as_str())
        .collect();
    assert_eq!(unique_harness.len(), 20);
    for reg in &report.harness_c9_regressions {
        assert!(
            reg.hardened_candidate_blocked,
            "harness finding {} failed defensive invariant: {}",
            reg.short_id, reg.evidence
        );
    }

    assert_eq!(report.rejected_reconciliations.len(), 3);
    for rej in &report.rejected_reconciliations {
        assert!(
            rej.still_refuted,
            "rejected finding {} refutation failed: {}",
            rej.fingerprint, rej.reason
        );
    }
}

#[test]
fn sarif_v2_1_0_export_differential_filter_and_cross_run_deduplication() {
    let report = run_full_security_suite();
    let tmp = TempDir::new().expect("tempdir");

    // 1. Validate PlaneProvenance compatibility with athena-schema
    let prov = PlaneProvenance::new(
        "adversarial-suite-test",
        "plane1_mac_m1_pro",
        "arm64",
        BASELINE_GIT_SHA,
        "[MEASURE]",
        "2026-12-04T00:00:00Z",
    )
    .expect("valid provenance");
    prov.validate().expect("valid provenance");

    // 2. Full SARIF v2.1.0 export
    let empty_prev = BTreeSet::new();
    let (sarif_full, stats_full) = build_sarif_v2_1_0(
        &report.findings,
        Some(tmp.path()),
        &empty_prev,
        BASELINE_GIT_SHA,
    )
    .expect("sarif build");
    validate_sarif_document(&sarif_full).expect("sarif schema valid");
    assert_eq!(stats_full.rule_count, 29);
    assert_eq!(SARIF_RULES_CATALOG.len(), 29);
    assert_eq!(stats_full.emitted_results, report.findings.len());
    assert_eq!(stats_full.suppressed_duplicates, 0);

    // Persist results.sarif and re-parse to verify clean JSON roundtrip.
    let sarif_path = tmp.path().join("results.sarif");
    std::fs::write(
        &sarif_path,
        serde_json::to_string_pretty(&sarif_full).expect("serialize"),
    )
    .expect("write");
    let reloaded: serde_json::Value =
        serde_json::from_str(&std::fs::read_to_string(&sarif_path).expect("read")).expect("json");
    validate_sarif_document(&reloaded).expect("reloaded sarif valid");

    // 3. Cross-run deduplication: re-running with previous fingerprints suppresses 100%.
    let prev_fps = extract_fingerprints_from_sarif(&reloaded).expect("extract fps");
    assert_eq!(prev_fps.len(), stats_full.emitted_results);
    let (sarif_second, stats_second) = build_sarif_v2_1_0(
        &report.findings,
        Some(tmp.path()),
        &prev_fps,
        BASELINE_GIT_SHA,
    )
    .expect("second run");
    validate_sarif_document(&sarif_second).expect("second sarif valid");
    assert_eq!(stats_second.emitted_results, 0);
    assert_eq!(stats_second.suppressed_duplicates, report.findings.len());

    // 4. Merging two identical runs via deduplicate_sarif_runs eliminates all duplicates.
    let (merged, suppressed) =
        deduplicate_sarif_runs(&[sarif_full.clone(), sarif_full]).expect("dedup merge");
    validate_sarif_document(&merged).expect("merged valid");
    assert_eq!(suppressed, report.findings.len());

    // 5. Differential git-change filter selects only findings touching `src/table.rs`.
    let diff_findings =
        filter_findings_by_changed_files(&report.findings, &["src/table.rs".to_owned()]);
    assert!(!diff_findings.is_empty());
    assert!(diff_findings.iter().any(|f| f.id == "SRC-TABLE-001"));
    assert!(
        diff_findings.iter().all(
            |f| f.file == "src/table.rs" || f.related_files.iter().any(|r| r == "src/table.rs")
        )
    );

    // 6. Publication safety rejects path traversal, URI schemes, leading '/', and forbidden keys.
    assert!(normalize_repo_relative_posix_uri("../etc/passwd", None).is_err());
    assert!(normalize_repo_relative_posix_uri("/abs/path.rs", None).is_err());
    assert!(normalize_repo_relative_posix_uri("file:///src/lib.rs", None).is_err());
    assert!(normalize_repo_relative_posix_uri(r"src\lib.rs", None).is_err());

    let mut bad_sarif = reloaded.clone();
    bad_sarif["runs"][0]["originalUriBaseIds"] =
        serde_json::json!({"SRCROOT": {"uri": "file:///"}});
    assert!(validate_sarif_document(&bad_sarif).is_err());

    // 7. Symlink escape detection on Unix (`F-LOCAL-01` / `F-LEDGER-02` / SARIF safety).
    #[cfg(unix)]
    {
        let outside = TempDir::new().expect("outside dir");
        let secret_file = outside.path().join("outside_canary.txt");
        std::fs::write(&secret_file, b"CANARY_OUTSIDE").expect("write outside");
        let link_path = tmp.path().join("escape_link.txt");
        std::os::unix::fs::symlink(&secret_file, &link_path).expect("symlink");
        assert!(normalize_repo_relative_posix_uri("escape_link.txt", Some(tmp.path())).is_err());
        assert!(
            athena_sec_fuzz::cloudflare_regressions::verify_contained_path(
                tmp.path(),
                "escape_link.txt"
            )
            .is_err()
        );
    }
}
