//! End-to-end integration test for `athena-harness`:
//! Writes validated Parquet `DocRecord` shards via `athena-schema`, invokes `mode_cpu`,
//! `mode_mem`, `mode_quality`, and `ablation-matrix` (both via library and compiled CLI binary),
//! and verifies every emitted Parquet batch passes `athena-schema` validation & cross-plane ledger audit.

use athena_harness::mode_cpu::{ModeCpuConfig, run_mode_cpu};
use athena_harness::mode_mem::{ModeMemConfig, run_mode_mem};
use athena_harness::mode_quality::{ModeQualityConfig, run_ablation_matrix, run_mode_quality};
use athena_harness::{HarnessProvenanceConfig, build_registry, load_doc_records};
use athena_schema::{
    ContenderOutput, DocRecord, MemorySample, TableKind, TelemetryWriter, TimingSample,
    read_validated_rows, verify_cross_plane_ledger,
};
use std::process::Command;

fn build_sample_docs(prov: &athena_schema::PlaneProvenance) -> Vec<DocRecord> {
    let html_a = br#"<!doctype html><html lang="en"><body><main><article><h1>Doc Alpha</h1><p>Athena CloudBench v6 validates Rust and Python contenders on identical Parquet shards.</p></article></main></body></html>"#;
    let html_b = br#"<!doctype html><html lang="en"><body><main><article><h1>Doc Beta</h1><p>Single-pass CETD extraction avoids duplicate DOM construction while bounding table memory.</p><table><tr><th>Col</th><th>Val</th></tr><tr><td>X</td><td>42</td></tr></table></article></main></body></html>"#;

    vec![
        DocRecord {
            provenance: prov.clone(),
            doc_id: "doc_alpha".to_owned(),
            corpus: "cc_warc_test".to_owned(),
            split: "dev".to_owned(),
            url: "https://alpha.example/article".to_owned(),
            psu_etld1: "alpha.example".to_owned(),
            script_family: "Latin".to_owned(),
            declared_charset: "utf-8".to_owned(),
            detected_charset: "utf-8".to_owned(),
            blake3_hex: blake3::hash(html_a).to_hex().to_string(),
            minhash_band_sig: 101,
            raw_byte_len: html_a.len() as u64,
            truncated: false,
            raw_html_bytes: html_a.to_vec(),
            gold_text: Some("Doc Alpha".to_owned()),
            metadata_json: "{}".to_owned(),
        },
        DocRecord {
            provenance: prov.clone(),
            doc_id: "doc_beta".to_owned(),
            corpus: "cc_warc_test".to_owned(),
            split: "confirm".to_owned(),
            url: "https://beta.example/report".to_owned(),
            psu_etld1: "beta.example".to_owned(),
            script_family: "Latin".to_owned(),
            declared_charset: "utf-8".to_owned(),
            detected_charset: "utf-8".to_owned(),
            blake3_hex: blake3::hash(html_b).to_hex().to_string(),
            minhash_band_sig: 202,
            raw_byte_len: html_b.len() as u64,
            truncated: false,
            raw_html_bytes: html_b.to_vec(),
            gold_text: Some("Doc Beta".to_owned()),
            metadata_json: "{}".to_owned(),
        },
    ]
}

#[test]
fn harness_modes_parquet_roundtrip_and_ledger_clean() {
    let tmp = tempfile::tempdir().expect("tempdir");
    let prov = HarnessProvenanceConfig::detect_default(
        "harness-roundtrip-01",
        "938b240e395782384e6eb7e2d0aabb1c57e41225",
    )
    .build()
    .expect("valid provenance");

    let plane_dir = tmp
        .path()
        .join(prov.plane_tier().expect("tier").as_prefix());
    let input_dir = plane_dir.join("shards");
    let out_dir = plane_dir.join("out");
    std::fs::create_dir_all(&input_dir).expect("mkdir shards");

    let docs = build_sample_docs(&prov);
    let shard_path = input_dir.join("docs_000.parquet");
    let mut writer =
        TelemetryWriter::create(&shard_path, TableKind::DocRecords).expect("create shard");
    writer.append_rows(&docs).expect("append docs");
    writer.finish().expect("finish shard");

    let loaded = load_doc_records(&input_dir, None).expect("load docs");
    assert_eq!(loaded.len(), 2);

    let (reg, _pool) = build_registry(false, 1).expect("registry");

    // 1. mode_quality
    let q_sum = run_mode_quality(
        &reg,
        &loaded,
        &prov,
        &ModeQualityConfig {
            contenders: vec![
                "athena_legacy_61a9cad".to_owned(),
                "candidate_v6_full".to_owned(),
                "lol_html".to_owned(),
                "lexbor_pure".to_owned(),
            ],
            query: None,
        },
        &out_dir.join("quality"),
    )
    .expect("mode_quality");
    assert_eq!(q_sum.total_rows, 8);
    assert_eq!(q_sum.error_rows, 0);
    let q_rows: Vec<ContenderOutput> =
        read_validated_rows(&q_sum.outputs_parquet_path).expect("read quality parquet");
    assert_eq!(q_rows.len(), 8);

    // 2. mode_cpu
    let c_sum = run_mode_cpu(
        &reg,
        &loaded,
        &prov,
        &ModeCpuConfig {
            baseline_id: "athena_breakthrough_61a9cad".to_owned(),
            contenders: vec!["candidate_v6_full".to_owned()],
            macroblocks: 2,
            warmup_blocks: 1,
            cohort_id: "test_cohort".to_owned(),
            query: None,
        },
        &out_dir.join("cpu"),
    )
    .expect("mode_cpu");
    assert_eq!(c_sum.total_timing_rows, 6); // 3 blocks * 2 arms
    let t_rows: Vec<TimingSample> =
        read_validated_rows(&c_sum.timing_parquet_path).expect("read timing parquet");
    assert_eq!(t_rows.len(), 6);

    // 3. mode_mem
    let m_sum = run_mode_mem(
        &reg,
        &loaded,
        &prov,
        &ModeMemConfig {
            contenders: vec!["candidate_v6_full".to_owned(), "lexbor_pure".to_owned()],
            workload_id: "test_mem".to_owned(),
            query: None,
        },
        &out_dir.join("mem"),
    )
    .expect("mode_mem");
    assert_eq!(m_sum.total_memory_rows, 4);
    let m_rows: Vec<MemorySample> =
        read_validated_rows(&m_sum.memory_parquet_path).expect("read mem parquet");
    assert_eq!(m_rows.len(), 4);
    assert!(
        m_rows
            .iter()
            .filter(|r| r.contender_id == "lexbor_pure")
            .all(|r| r.c_heap_peak_bytes > 0),
        "mode_mem must capture positive Lexbor C-heap peak bytes"
    );

    // 4. ablation-matrix
    let ab_sum = run_ablation_matrix(
        &reg,
        &loaded,
        &prov,
        1,
        0,
        Some("Parquet shards".to_owned()),
        &out_dir.join("ablation"),
    )
    .expect("ablation_matrix");
    assert_eq!(ab_sum.contenders_evaluated.len(), 15);
    assert_eq!(ab_sum.quality.total_rows, 30);

    // 5. CLI binary smoke test (`list-contenders` + `mode_quality` alias).
    let bin = env!("CARGO_BIN_EXE_athena-harness");
    let list_out = Command::new(bin)
        .args(["list-contenders"])
        .output()
        .expect("run list-contenders");
    assert!(list_out.status.success());
    let list_json: serde_json::Value =
        serde_json::from_slice(&list_out.stdout).expect("valid list JSON");
    assert!(list_json["count"].as_u64().unwrap_or(0) >= 25);

    let cli_out = Command::new(bin)
        .args([
            "mode_quality",
            "--input",
            shard_path.to_str().expect("utf8"),
            "--out-dir",
            out_dir.join("cli_quality").to_str().expect("utf8"),
            "--contenders",
            "candidate_v6_full,lol_html",
        ])
        .output()
        .expect("run mode_quality CLI");
    assert!(
        cli_out.status.success(),
        "CLI mode_quality failed: {}",
        String::from_utf8_lossy(&cli_out.stderr)
    );

    // 6. Cross-plane ledger verification over the entire temp directory tree!
    let ledger = verify_cross_plane_ledger(tmp.path()).expect("ledger check");
    assert!(
        ledger.violations.is_empty(),
        "expected zero cross-plane ledger violations, got {:?}",
        ledger.violations
    );
}
