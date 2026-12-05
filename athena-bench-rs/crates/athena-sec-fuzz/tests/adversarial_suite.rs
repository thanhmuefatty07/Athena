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

#[test]
fn vnext_td_th_and_fastpath_ipi_bypasses_are_hermetically_blocked() {
    use athena_core::{ProjectionOptions, project_html, render_projected_markdown};
    use url::Url;

    let base = Url::parse("https://sec-fuzz.example.org/ipi").expect("valid url");
    let opts = ProjectionOptions::default();

    // Bypass #1: cloaked/script/sr-only payloads nested inside <td> and <th> cells
    let table_bypass_html = r#"<html><body><table>
        <tr>
            <th>Header<span class="sr-only">CANARY_TH_SRONLY</span></th>
            <th>Metric<script>CANARY_TH_SCRIPT</script></th>
        </tr>
        <tr>
            <td>VisibleCell<span style="display:none">CANARY_TD_DISPLAY_NONE</span></td>
            <td>42<div style="opacity:0;width:0;height:0">CANARY_TD_ZERO_BOX</div></td>
        </tr>
    </table></body></html>"#;
    let table_proj = project_html(table_bypass_html, &base, &opts).expect("project table");
    let table_md = render_projected_markdown(&table_proj);
    for canary in [
        "CANARY_TH_SRONLY",
        "CANARY_TH_SCRIPT",
        "CANARY_TD_DISPLAY_NONE",
        "CANARY_TD_ZERO_BOX",
    ] {
        assert!(!table_md.contains(canary), "table bypass leaked {canary}");
        assert!(
            table_proj.chunks.iter().all(|c| !c.text.contains(canary)),
            "table chunk leaked {canary}"
        );
    }
    assert!(table_md.contains("VisibleCell"));
    assert!(table_md.contains("42"));

    // Bypass #2: FastPath CSS/class/whitespace evasion patterns (must never bypass full DOM sanitizer)
    let fastpath_vectors = [
        (
            r#"<div class="hide">CANARY_FP_HIDE</div><p>SafeBody</p>"#,
            "CANARY_FP_HIDE",
        ),
        (
            r#"<span class="sr_only">CANARY_FP_SR_UNDERSCORE</span><p>SafeBody</p>"#,
            "CANARY_FP_SR_UNDERSCORE",
        ),
        (
            r#"<span class="visually_hidden">CANARY_FP_VIS_HIDDEN</span><p>SafeBody</p>"#,
            "CANARY_FP_VIS_HIDDEN",
        ),
        (
            "<p style\t=\"display:none\">CANARY_FP_STYLE_TAB</p><p>SafeBody</p>",
            "CANARY_FP_STYLE_TAB",
        ),
        (
            r#"<p style="color:transparent">CANARY_FP_TRANSPARENT</p><p>SafeBody</p>"#,
            "CANARY_FP_TRANSPARENT",
        ),
        (
            r#"<p style="transform:scale(0)">CANARY_FP_SCALE0</p><p>SafeBody</p>"#,
            "CANARY_FP_SCALE0",
        ),
        (
            r#"<p style="position:absolute;clip:rect(0,0,0,0)">CANARY_FP_CLIP_RECT</p><p>SafeBody</p>"#,
            "CANARY_FP_CLIP_RECT",
        ),
        (
            r#"<p style="text-indent:-9999px">CANARY_FP_TEXT_INDENT</p><p>SafeBody</p>"#,
            "CANARY_FP_TEXT_INDENT",
        ),
        (
            r#"<p style="margin-left:-9999px">CANARY_FP_MARGIN_LEFT</p><p>SafeBody</p>"#,
            "CANARY_FP_MARGIN_LEFT",
        ),
    ];
    for (html, canary) in fastpath_vectors {
        let proj = project_html(html, &base, &opts).expect("project fastpath vector");
        let md = render_projected_markdown(&proj);
        assert!(
            !md.contains(canary),
            "fastpath bypass leaked {canary} in: {md}"
        );
        assert!(md.contains("SafeBody"), "benign text dropped for {canary}");
    }
}

#[test]
fn sarif_export_line_hash_and_related_locations_kill_mutants() {
    use athena_sec_fuzz::sarif_export::{
        SARIF_RULES_CATALOG, build_sarif_v2_1_0, primary_location_line_hash,
        validate_sarif_document,
    };
    use athena_sec_fuzz::{BASELINE_GIT_SHA, RegressionOutcome, Severity, run_full_security_suite};
    use std::collections::BTreeSet;

    // Kill mutant at sarif_export.rs:339 (`primary_location_line_hash`):
    // verify exact 32-hex determinism and sensitivity to rule_id, uri, AND start_line.
    let h_base = primary_location_line_hash(
        SARIF_RULES_CATALOG[0].id,
        "crates/athena-core/src/sanitizer.rs",
        42,
    );
    let h_same = primary_location_line_hash(
        SARIF_RULES_CATALOG[0].id,
        "crates/athena-core/src/sanitizer.rs",
        42,
    );
    let h_rule = primary_location_line_hash(
        SARIF_RULES_CATALOG[1].id,
        "crates/athena-core/src/sanitizer.rs",
        42,
    );
    let h_uri = primary_location_line_hash(
        SARIF_RULES_CATALOG[0].id,
        "crates/athena-net/src/ip_policy.rs",
        42,
    );
    let h_line = primary_location_line_hash(
        SARIF_RULES_CATALOG[0].id,
        "crates/athena-core/src/sanitizer.rs",
        43,
    );

    assert_eq!(h_base.len(), 32);
    assert!(h_base.bytes().all(|b| b.is_ascii_hexdigit()));
    assert_eq!(h_base, h_same);
    assert_ne!(h_base, h_rule, "line hash must depend on rule_id");
    assert_ne!(h_base, h_uri, "line hash must depend on normalized_uri");
    assert_ne!(h_base, h_line, "line hash must depend on start_line");

    // Kill mutant at sarif_export.rs:499 (`if !finding.related_files.is_empty()`):
    // verify exact `relatedLocations` emission for non-empty related_files and omission for empty.
    let template = run_full_security_suite()
        .findings
        .into_iter()
        .next()
        .expect("at least one finding template");

    let mut finding_with_rel = template.clone();
    finding_with_rel.id = "VNEXT-COVERAGE-001".to_owned();
    finding_with_rel.rule_id = SARIF_RULES_CATALOG[0].id.to_owned();
    finding_with_rel.severity = Severity::High;
    finding_with_rel.title = "vNext crate sanitizer & table coverage".to_owned();
    finding_with_rel.message =
        "Verified sanitizer coverage across crates/athena-core and crates/athena-lexbor-ffi"
            .to_owned();
    finding_with_rel.file = "crates/athena-core/src/sanitizer.rs".to_owned();
    finding_with_rel.start_line = 42;
    finding_with_rel.scope = "crates/athena-core".to_owned();
    finding_with_rel.related_files = vec![
        "crates/athena-core/src/projection.rs".to_owned(),
        "crates/athena-lexbor-ffi/src/lib.rs".to_owned(),
    ];
    finding_with_rel.outcome = RegressionOutcome::HardenedInvariantVerified;
    finding_with_rel.baseline_reproduced = false;
    finding_with_rel.hardened_candidate_blocked = true;

    let mut finding_no_rel = template;
    finding_no_rel.id = "VNEXT-COVERAGE-002".to_owned();
    finding_no_rel.rule_id = SARIF_RULES_CATALOG[1].id.to_owned();
    finding_no_rel.severity = Severity::High;
    finding_no_rel.title = "vNext net ip_policy coverage".to_owned();
    finding_no_rel.message = "Verified SSRF policy coverage in crates/athena-net".to_owned();
    finding_no_rel.file = "crates/athena-net/src/ip_policy.rs".to_owned();
    finding_no_rel.start_line = 10;
    finding_no_rel.scope = "crates/athena-net".to_owned();
    finding_no_rel.related_files.clear();
    finding_no_rel.outcome = RegressionOutcome::HardenedInvariantVerified;
    finding_no_rel.baseline_reproduced = false;
    finding_no_rel.hardened_candidate_blocked = true;

    let (sarif, stats) = build_sarif_v2_1_0(
        &[finding_with_rel, finding_no_rel],
        None,
        &BTreeSet::new(),
        BASELINE_GIT_SHA,
    )
    .expect("build sarif");
    validate_sarif_document(&sarif).expect("valid sarif");
    assert_eq!(stats.emitted_results, 2);

    let results = sarif["runs"][0]["results"]
        .as_array()
        .expect("results array");
    assert_eq!(
        results[0]["partialFingerprints"]["primaryLocationLineHash"].as_str(),
        Some(h_base.as_str())
    );
    let rel_locs = results[0]["relatedLocations"]
        .as_array()
        .expect("relatedLocations must be emitted when related_files is non-empty");
    assert_eq!(rel_locs.len(), 2);
    assert_eq!(rel_locs[0]["id"].as_u64(), Some(1));
    assert_eq!(
        rel_locs[0]["physicalLocation"]["artifactLocation"]["uri"].as_str(),
        Some("crates/athena-core/src/projection.rs")
    );
    assert_eq!(rel_locs[1]["id"].as_u64(), Some(2));
    assert_eq!(
        rel_locs[1]["physicalLocation"]["artifactLocation"]["uri"].as_str(),
        Some("crates/athena-lexbor-ffi/src/lib.rs")
    );
    assert!(
        results[1].get("relatedLocations").is_none(),
        "relatedLocations must be omitted when related_files is empty"
    );
}

#[test]
fn sarif_differential_filter_covers_vnext_crates_paths() {
    use athena_sec_fuzz::sarif_export::{
        filter_findings_by_changed_files, normalize_repo_relative_posix_uri,
    };
    use athena_sec_fuzz::{RegressionOutcome, Severity, run_full_security_suite};

    for path in [
        "crates/athena-core/src/sanitizer.rs",
        "crates/athena-lexbor-ffi/src/lib.rs",
        "crates/athena-rank/src/reranker.rs",
        "crates/athena-net/src/singleflight.rs",
        "crates/athena-legal/src/acquirer.rs",
        "crates/athena-mcp/src/server.rs",
        "crates/athena-cli/src/main.rs",
    ] {
        let norm = normalize_repo_relative_posix_uri(path, None).expect("normalize crates path");
        assert_eq!(norm, path);
    }

    let mut sample = run_full_security_suite()
        .findings
        .into_iter()
        .next()
        .expect("finding template");
    sample.id = "VNEXT-DIFF-001".to_owned();
    sample.rule_id = "athena.concurrency.singleflight-wakeup".to_owned();
    sample.severity = Severity::High;
    sample.title = "SingleFlight wakeup coverage".to_owned();
    sample.message = "Verified DetachedSingleFlight".to_owned();
    sample.file = "crates/athena-net/src/singleflight.rs".to_owned();
    sample.start_line = 1;
    sample.scope = "crates/athena-net".to_owned();
    sample.related_files = vec!["crates/athena-cli/src/main.rs".to_owned()];
    sample.outcome = RegressionOutcome::HardenedInvariantVerified;
    sample.baseline_reproduced = false;
    sample.hardened_candidate_blocked = true;

    let hit_primary = filter_findings_by_changed_files(
        &[sample.clone()],
        &["crates/athena-net/src/singleflight.rs".to_owned()],
    );
    assert_eq!(hit_primary.len(), 1);
    let hit_related =
        filter_findings_by_changed_files(&[sample], &["crates/athena-cli/src/main.rs".to_owned()]);
    assert_eq!(hit_related.len(), 1);
}
