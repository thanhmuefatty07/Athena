use std::fs::File;
use std::sync::Arc;

use arrow::array::{Float64Array, RecordBatch, StringArray, UInt64Array};
use arrow::datatypes::{DataType, Field, Schema};
use athena_schema::{
    ContenderOutput, CostProjectionRow, DocRecord, MemorySample, NetworkSample, OracleScoreRow,
    PlaneProvenance, PlaneTier, SchemaError, TableKind, TelemetryWriter, TimingSample,
    ViolationCode, batch_to_contender_outputs, batch_to_cost_projection_rows, batch_to_doc_records,
    batch_to_memory_samples, batch_to_network_samples, batch_to_oracle_score_rows,
    batch_to_timing_samples, contender_outputs_to_batch, cost_projection_rows_to_batch,
    doc_records_to_batch, memory_samples_to_batch, network_samples_to_batch,
    oracle_score_rows_to_batch, read_validated_batches, read_validated_rows,
    timing_samples_to_batch, validate_record_batch, verify_cross_plane_ledger,
};
use hdrhistogram::Histogram;
use parquet::arrow::ArrowWriter;
use tempfile::TempDir;

const BASELINE_SHA: &str = "7d30eb594717eda4d6d70b29628315afb3573c95";

fn sample_provenance(plane_id: &str, host_arch: &str, tag: &str) -> PlaneProvenance {
    PlaneProvenance::new(
        "run-v6-test-001",
        plane_id,
        host_arch,
        BASELINE_SHA,
        tag,
        "2026-12-04T00:15:00Z",
    )
    .expect("valid sample provenance")
}

fn sample_doc(prov: PlaneProvenance) -> DocRecord {
    let html = b"<!doctype html><html><body><main><h1>Athena v6</h1></main></body></html>".to_vec();
    let digest = blake3::hash(&html).to_hex().to_string();
    DocRecord {
        provenance: prov,
        doc_id: "doc-0001".to_owned(),
        corpus: "cc_warc_10k".to_owned(),
        split: "confirm".to_owned(),
        url: "https://example.org/article/athena".to_owned(),
        psu_etld1: "example.org".to_owned(),
        script_family: "Latin".to_owned(),
        declared_charset: "utf-8".to_owned(),
        detected_charset: "utf-8".to_owned(),
        blake3_hex: digest,
        minhash_band_sig: 0x1234_5678_9abc_def0,
        raw_byte_len: html.len() as u64,
        truncated: false,
        raw_html_bytes: html,
        gold_text: Some("Athena v6".to_owned()),
        metadata_json: r#"{"decile":5}"#.to_owned(),
    }
}

fn sample_contender_output(prov: PlaneProvenance) -> ContenderOutput {
    let text = "Athena v6".to_owned();
    let digest = blake3::hash(text.as_bytes()).to_hex().to_string();
    ContenderOutput {
        provenance: prov,
        doc_id: "doc-0001".to_owned(),
        corpus: "cc_warc_10k".to_owned(),
        split: "confirm".to_owned(),
        psu_etld1: "example.org".to_owned(),
        subsystem: "html5_parser".to_owned(),
        contender_id: "athena_61a9cad_breakthrough".to_owned(),
        runtime_kind: "rust_inproc".to_owned(),
        status: "ok".to_owned(),
        extracted_text: text,
        output_blake3_hex: digest,
        bytes_in: 74,
        bytes_out: 9,
        tokens_o200k: 3,
        worker_cpu_us: 14.5,
        wall_us: 16.2,
        peak_rss_bytes: 6_815_744,
        error_detail: None,
    }
}

fn sample_oracle_score(prov: PlaneProvenance) -> OracleScoreRow {
    OracleScoreRow {
        provenance: prov,
        doc_id: "doc-0001".to_owned(),
        corpus: "wcxb_clean".to_owned(),
        split: "confirm".to_owned(),
        psu_etld1: "example.org".to_owned(),
        script_family: "Latin".to_owned(),
        contender_id: "athena_61a9cad_breakthrough".to_owned(),
        oracle_name: "uax29_lcs".to_owned(),
        metric_id: "rouge_l_f1".to_owned(),
        numerator: 9.0,
        denominator: 10.0,
        value: 0.9,
        tokens_o200k: 120,
        boilerplate_tokens_o200k: 8,
        bytes_out: 512,
        status: "ok".to_owned(),
    }
}

fn sample_timing(prov: PlaneProvenance) -> TimingSample {
    TimingSample {
        provenance: prov,
        mode: "mode_a_cpu".to_owned(),
        cohort_id: "cc_decile_5".to_owned(),
        block_idx: 3,
        block_order: "AB".to_owned(),
        is_warmup: false,
        contender_id: "html5ever_0_40".to_owned(),
        baseline_id: "athena_61a9cad_breakthrough".to_owned(),
        metric_id: "parse_project_us_per_kib".to_owned(),
        bytes_processed: 184_791,
        worker_cpu_us: 412.5,
        wall_us: 428.0,
        scheduled_latency_us: 435.0,
        service_latency_us: 428.0,
        us_per_kib: 2.285,
    }
}

fn sample_memory(prov: PlaneProvenance, psi_available: bool, cgroup_limit: u64) -> MemorySample {
    MemorySample {
        provenance: prov,
        contender_id: "athena_61a9cad_breakthrough".to_owned(),
        allocator: "jemalloc".to_owned(),
        workload_id: "cc_warc_10k_stream".to_owned(),
        cgroup_limit_bytes: cgroup_limit,
        rust_heap_live_bytes: 2_097_152,
        rust_heap_peak_bytes: 4_194_304,
        c_heap_peak_bytes: 0,
        rss_bytes: 6_815_744,
        pss_bytes: 6_291_456,
        cgroup_memory_peak_bytes: if cgroup_limit > 0 { 7_340_032 } else { 0 },
        psi_some_avg10: if psi_available { 0.12 } else { 0.0 },
        psi_full_avg10: if psi_available { 0.02 } else { 0.0 },
        psi_available,
        faf_end: 3.25,
        oom_events: 0,
    }
}

fn sample_network(prov: PlaneProvenance) -> NetworkSample {
    let mut hist = Histogram::<u64>::new(3).expect("histogram init");
    for v in [120, 150, 180, 210, 450, 900, 1_500] {
        hist.record(v).expect("record sample");
    }
    let (p50, p95, p99, p999) = NetworkSample::percentiles_from_histogram(&hist);
    NetworkSample {
        provenance: prov,
        suite_id: "C9".to_owned(),
        contender_id: "athena_loadgen_h2".to_owned(),
        protocol: "h2".to_owned(),
        tls_backend: "aws-lc-rs".to_owned(),
        netem_profile: "wan_40ms".to_owned(),
        target_rps: 2_000.0,
        achieved_rps: 1_998.4,
        total_requests: 200_000,
        error_count: 0,
        p50_us: p50,
        p95_us: p95,
        p99_us: p99,
        p999_us: p999,
        bytes_rx: 36_000_000_000,
        bytes_tx: 84_000_000,
        gated_host_packet_count: 0,
        ssrf_egress_count: 0,
        follower_survival_rate: 1.0,
    }
}

fn sample_cost(prov: PlaneProvenance) -> CostProjectionRow {
    let sku_hash = blake3::hash(b"gcp-live-skus-v6-snapshot")
        .to_hex()
        .to_string();
    let l1 = 120.0;
    let l2 = 410.0;
    let l3 = 85.0;
    let l4 = 25.0;
    let l5 = 40.0;
    let l6 = 310.0;
    let l7 = 10.0;
    let total = l1 + l2 + l3 + l4 + l5 + l6 + l7;
    let monthly_requests = 10_000_000u64;
    let per_1k = total / (monthly_requests as f64 / 1000.0);
    CostProjectionRow {
        provenance: prov,
        scenario_id: "10m_diurnal_us_central1".to_owned(),
        contender_id: "athena_v6_candidate".to_owned(),
        topology: "gce_c4a_axion_direct".to_owned(),
        region: "us-central1".to_owned(),
        pricing_tier: "on_demand".to_owned(),
        monthly_requests,
        llm_price_usd_per_1m_tokens: 1.25,
        layer1_compute_usd: l1,
        layer2_network_usd: l2,
        layer3_acquisition_usd: l3,
        layer4_storage_cache_usd: l4,
        layer5_observability_sec_usd: l5,
        layer6_llm_token_tax_usd: l6,
        layer7_reliability_tax_usd: l7,
        total_monthly_usd: total,
        usd_per_1k_requests: per_1k,
        usd_per_verified_grounded_answer: per_1k / 850.0,
        sku_snapshot_blake3: sku_hash,
    }
}

#[test]
fn roundtrip_all_seven_record_types() {
    let dir = TempDir::new().expect("tempdir");
    let prov = sample_provenance("plane1_mac_m1pro", "arm64", "[MEASURE]");
    assert_eq!(prov.plane_tier().unwrap(), PlaneTier::Plane1);
    assert_eq!(prov.normalized_arch().unwrap(), "arm64");

    // 1. DocRecord
    let docs = vec![sample_doc(prov.clone())];
    let p_doc = dir.path().join("doc_records.parquet");
    let mut w = TelemetryWriter::create(&p_doc, TableKind::DocRecords).unwrap();
    w.append_batch(&doc_records_to_batch(&docs).unwrap())
        .unwrap();
    let r = w.finish().unwrap();
    assert_eq!(r.rows_written, 1);
    assert_eq!(r.blake3_hex.len(), 64);
    let read_docs = batch_to_doc_records(&read_validated_batches(&p_doc).unwrap()[0]).unwrap();
    assert_eq!(read_docs, docs);

    // 2. ContenderOutput
    let outs = vec![sample_contender_output(prov.clone())];
    let p_out = dir.path().join("contender_outputs.parquet");
    let mut w = TelemetryWriter::create(&p_out, TableKind::ContenderOutputs).unwrap();
    w.append_batch(&contender_outputs_to_batch(&outs).unwrap())
        .unwrap();
    w.finish().unwrap();
    let read_outs =
        batch_to_contender_outputs(&read_validated_batches(&p_out).unwrap()[0]).unwrap();
    assert_eq!(read_outs, outs);

    // 3. OracleScoreRow
    let scores = vec![sample_oracle_score(prov.clone())];
    let p_score = dir.path().join("oracle_score_rows.parquet");
    let mut w = TelemetryWriter::create(&p_score, TableKind::OracleScoreRows).unwrap();
    w.append_batch(&oracle_score_rows_to_batch(&scores).unwrap())
        .unwrap();
    w.finish().unwrap();
    let read_scores =
        batch_to_oracle_score_rows(&read_validated_batches(&p_score).unwrap()[0]).unwrap();
    assert_eq!(read_scores, scores);

    // 4. TimingSample
    let timings = vec![sample_timing(prov.clone())];
    let p_time = dir.path().join("timing_samples.parquet");
    let mut w = TelemetryWriter::create(&p_time, TableKind::TimingSamples).unwrap();
    w.append_batch(&timing_samples_to_batch(&timings).unwrap())
        .unwrap();
    w.finish().unwrap();
    let read_timings =
        batch_to_timing_samples(&read_validated_batches(&p_time).unwrap()[0]).unwrap();
    assert_eq!(read_timings, timings);

    // 5. MemorySample
    let mems = vec![sample_memory(prov.clone(), false, 0)];
    let p_mem = dir.path().join("memory_samples.parquet");
    let mut w = TelemetryWriter::create(&p_mem, TableKind::MemorySamples).unwrap();
    w.append_batch(&memory_samples_to_batch(&mems).unwrap())
        .unwrap();
    w.finish().unwrap();
    let read_mems = batch_to_memory_samples(&read_validated_batches(&p_mem).unwrap()[0]).unwrap();
    assert_eq!(read_mems, mems);

    // 6. NetworkSample
    let nets = vec![sample_network(prov.clone())];
    let p_net = dir.path().join("network_samples.parquet");
    let mut w = TelemetryWriter::create(&p_net, TableKind::NetworkSamples).unwrap();
    w.append_batch(&network_samples_to_batch(&nets).unwrap())
        .unwrap();
    w.finish().unwrap();
    let read_nets = batch_to_network_samples(&read_validated_batches(&p_net).unwrap()[0]).unwrap();
    assert_eq!(read_nets, nets);

    // 7. CostProjectionRow
    let costs = vec![sample_cost(sample_provenance(
        "plane1_mac_m1pro",
        "arm64",
        "[DERIVED]",
    ))];
    let p_cost = dir.path().join("cost_projection_rows.parquet");
    let mut w = TelemetryWriter::create(&p_cost, TableKind::CostProjectionRows).unwrap();
    w.append_batch(&cost_projection_rows_to_batch(&costs).unwrap())
        .unwrap();
    w.finish().unwrap();
    let read_costs =
        batch_to_cost_projection_rows(&read_validated_batches(&p_cost).unwrap()[0]).unwrap();
    assert_eq!(read_costs, costs);
    assert_eq!(
        read_validated_rows::<CostProjectionRow>(&p_cost).unwrap(),
        costs
    );
}

#[test]
fn rejects_nan_and_infinity_floats() {
    let prov = sample_provenance("plane1_mac_m1pro", "arm64", "[MEASURE]");

    let mut bad_score = sample_oracle_score(prov.clone());
    bad_score.value = f64::NAN;
    assert!(matches!(
        oracle_score_rows_to_batch(&[bad_score]),
        Err(SchemaError::NonFiniteFloat { column, .. }) if column == "value"
    ));

    let mut bad_timing = sample_timing(prov.clone());
    bad_timing.us_per_kib = f64::INFINITY;
    assert!(matches!(
        timing_samples_to_batch(&[bad_timing]),
        Err(SchemaError::NonFiniteFloat { column, .. }) if column == "us_per_kib"
    ));

    let mut bad_mem = sample_memory(prov, false, 0);
    bad_mem.faf_end = f64::NEG_INFINITY;
    assert!(matches!(
        memory_samples_to_batch(&[bad_mem]),
        Err(SchemaError::NonFiniteFloat { column, .. }) if column == "faf_end"
    ));
}

#[test]
fn rejects_null_or_invalid_provenance_fields() {
    // Construct a RecordBatch with a NULL plane_id directly through Arrow.
    let schema = Arc::new(Schema::new(vec![
        Field::new("run_id", DataType::Utf8, true),
        Field::new("plane_id", DataType::Utf8, true),
        Field::new("host_arch", DataType::Utf8, true),
        Field::new("git_sha", DataType::Utf8, true),
        Field::new("epistemic_tag", DataType::Utf8, true),
        Field::new("recorded_at_utc", DataType::Utf8, true),
        Field::new("val", DataType::Float64, false),
    ]));
    let batch = RecordBatch::try_new(
        schema,
        vec![
            Arc::new(StringArray::from(vec![Some("run-1")])),
            Arc::new(StringArray::from(vec![None::<&str>])),
            Arc::new(StringArray::from(vec![Some("arm64")])),
            Arc::new(StringArray::from(vec![Some(BASELINE_SHA)])),
            Arc::new(StringArray::from(vec![Some("[MEASURE]")])),
            Arc::new(StringArray::from(vec![Some("2026-12-04T00:00:00Z")])),
            Arc::new(Float64Array::from(vec![1.0])),
        ],
    )
    .unwrap();
    assert!(matches!(
        validate_record_batch(&batch),
        Err(SchemaError::NullInRequiredColumn { column, null_count: 1 }) if column == "plane_id"
    ));

    // Invalid epistemic_tag
    assert!(matches!(
        PlaneProvenance::new(
            "run-1",
            "plane1_mac_m1pro",
            "arm64",
            BASELINE_SHA,
            "MADE_UP_TAG",
            "2026-12-04T00:00:00Z"
        ),
        Err(SchemaError::InvalidEpistemicTag { .. })
    ));

    // Invalid git_sha
    assert!(matches!(
        PlaneProvenance::new(
            "run-1",
            "plane1_mac_m1pro",
            "arm64",
            "not-a-git-sha!",
            "[MEASURE]",
            "2026-12-04T00:00:00Z"
        ),
        Err(SchemaError::InvalidGitSha { .. })
    ));

    // Invalid plane_id
    assert!(matches!(
        PlaneProvenance::new(
            "run-1",
            "plane9_hallucinated",
            "arm64",
            BASELINE_SHA,
            "[MEASURE]",
            "2026-12-04T00:00:00Z"
        ),
        Err(SchemaError::InvalidPlaneId { .. })
    ));

    // Plane/arch mismatch (Mac M1 Pro cannot claim x86_64; GCP C4 cannot claim arm64)
    assert!(matches!(
        PlaneProvenance::new(
            "run-1",
            "plane1_mac_m1pro",
            "x86_64",
            BASELINE_SHA,
            "[MEASURE]",
            "2026-12-04T00:00:00Z"
        ),
        Err(SchemaError::PlaneArchMismatch { .. })
    ));
    assert!(matches!(
        PlaneProvenance::new(
            "run-1",
            "plane3_gcp_c4_x86_64",
            "aarch64",
            BASELINE_SHA,
            "[MEASURE]",
            "2026-12-04T00:00:00Z"
        ),
        Err(SchemaError::PlaneArchMismatch { .. })
    ));
}

#[test]
fn rejects_mixed_plane_in_single_telemetry_writer() {
    let dir = TempDir::new().unwrap();
    let path = dir.path().join("mixed.parquet");
    let mut writer = TelemetryWriter::create(&path, TableKind::OracleScoreRows).unwrap();

    let p1 = sample_provenance("plane1_mac_m1pro", "arm64", "[MEASURE]");
    let p3 = sample_provenance("plane3_gcp_c4_x86_64", "x86_64", "[MEASURE]");
    writer
        .append_rows(&[sample_oracle_score(p1)])
        .expect("first plane1 batch succeeds");

    let err = writer
        .append_rows(&[sample_oracle_score(p3)])
        .expect_err("second plane3 batch must be rejected");
    assert!(matches!(err, SchemaError::CrossPlaneMixing { .. }));
}

#[test]
fn rejects_cost_sum_mismatch_and_doc_truncation() {
    let prov = sample_provenance("plane1_mac_m1pro", "arm64", "[DERIVED]");
    let mut bad_cost = sample_cost(prov.clone());
    bad_cost.total_monthly_usd += 50.0;
    assert!(matches!(
        bad_cost.validate(),
        Err(SchemaError::ValidationFailed { .. })
    ));

    let mut bad_doc = sample_doc(prov);
    bad_doc.truncated = true;
    assert!(matches!(
        bad_doc.validate(),
        Err(SchemaError::ValidationFailed { .. })
    ));
}

#[test]
fn verify_cross_plane_ledger_accepts_clean_three_plane_tree() {
    let dir = TempDir::new().unwrap();

    let p1_path = dir.path().join("plane1/oracle_scores.parquet");
    let mut w1 = TelemetryWriter::create(&p1_path, TableKind::OracleScoreRows).unwrap();
    w1.append_rows(&[sample_oracle_score(sample_provenance(
        "plane1_mac_m1pro",
        "arm64",
        "[MEASURE]",
    ))])
    .unwrap();
    w1.finish().unwrap();

    let p2_path = dir.path().join("plane2/timing_gha.parquet");
    let mut w2 = TelemetryWriter::create(&p2_path, TableKind::TimingSamples).unwrap();
    w2.append_rows(&[sample_timing(sample_provenance(
        "plane2_gha_x86_64",
        "x86_64",
        "[MEASURE]",
    ))])
    .unwrap();
    w2.finish().unwrap();

    let p3_path = dir.path().join("plane3/memory_c4a.parquet");
    let mut w3 = TelemetryWriter::create(&p3_path, TableKind::MemorySamples).unwrap();
    w3.append_rows(&[sample_memory(
        sample_provenance("plane3_gcp_c4a_arm64", "aarch64", "[MEASURE]"),
        true,
        268_435_456,
    )])
    .unwrap();
    w3.finish().unwrap();

    let report = verify_cross_plane_ledger(dir.path()).unwrap();
    assert!(
        report.is_clean(),
        "expected clean ledger, got violations: {:?}",
        report.violations
    );
    assert_eq!(report.files_scanned, 3);
    assert_eq!(report.total_rows, 3);
    assert_eq!(report.planes_seen.len(), 3);
    assert_eq!(report.arches_seen.len(), 3);
    assert_eq!(report.git_shas_seen.len(), 1);
}

#[test]
fn verify_cross_plane_ledger_catches_fabrication_and_bypass_violations() {
    let dir = TempDir::new().unwrap();

    // 1. Cross-plane fabrication: plane1 payload placed under plane3/ directory
    let fake_p3_path = dir.path().join("plane3/forged_from_mac.parquet");
    let mut w1 = TelemetryWriter::create(&fake_p3_path, TableKind::OracleScoreRows).unwrap();
    w1.append_rows(&[sample_oracle_score(sample_provenance(
        "plane1_mac_m1pro",
        "arm64",
        "[MEASURE]",
    ))])
    .unwrap();
    w1.finish().unwrap();

    // 2. Impossible macOS Linux PSI / cgroup capability
    let fake_psi_path = dir.path().join("plane1/impossible_mac_psi.parquet");
    let mut w2 = TelemetryWriter::create(&fake_psi_path, TableKind::MemorySamples).unwrap();
    w2.append_rows(&[sample_memory(
        sample_provenance("plane1_mac_m1pro", "arm64", "[MEASURE]"),
        true,
        134_217_728,
    )])
    .unwrap();
    w2.finish().unwrap();

    // 3. C9 zero-bypass violation
    let bad_c9_path = dir.path().join("plane1/c9_bypass_leak.parquet");
    let mut bad_net = sample_network(sample_provenance("plane1_mac_m1pro", "arm64", "[MEASURE]"));
    bad_net.gated_host_packet_count = 1;
    let mut w3 = TelemetryWriter::create(&bad_c9_path, TableKind::NetworkSamples).unwrap();
    w3.append_rows(&[bad_net]).unwrap();
    w3.finish().unwrap();

    // 4. Raw tampered Parquet bypassing TelemetryWriter with NaN float & bad epistemic tag
    let raw_bad_path = dir.path().join("plane2/tampered_raw.parquet");
    std::fs::create_dir_all(raw_bad_path.parent().unwrap()).unwrap();
    let raw_schema = Arc::new(Schema::new(vec![
        Field::new("run_id", DataType::Utf8, false),
        Field::new("plane_id", DataType::Utf8, false),
        Field::new("host_arch", DataType::Utf8, false),
        Field::new("git_sha", DataType::Utf8, false),
        Field::new("epistemic_tag", DataType::Utf8, false),
        Field::new("recorded_at_utc", DataType::Utf8, false),
        Field::new("score", DataType::Float64, false),
        Field::new("count", DataType::UInt64, false),
    ]));
    let raw_batch = RecordBatch::try_new(
        Arc::clone(&raw_schema),
        vec![
            Arc::new(StringArray::from(vec!["run-bad"])),
            Arc::new(StringArray::from(vec!["plane2_gha_x86_64"])),
            Arc::new(StringArray::from(vec!["x86_64"])),
            Arc::new(StringArray::from(vec![BASELINE_SHA])),
            Arc::new(StringArray::from(vec!["[HALLUCINATED]"])),
            Arc::new(StringArray::from(vec!["2026-12-04T00:00:00Z"])),
            Arc::new(Float64Array::from(vec![f64::NAN])),
            Arc::new(UInt64Array::from(vec![1])),
        ],
    )
    .unwrap();
    let f = File::create(&raw_bad_path).unwrap();
    let mut raw_writer = ArrowWriter::try_new(f, raw_schema, None).unwrap();
    raw_writer.write(&raw_batch).unwrap();
    raw_writer.close().unwrap();

    let report = verify_cross_plane_ledger(dir.path()).unwrap();
    assert!(!report.is_clean());
    let codes: Vec<ViolationCode> = report.violations.iter().map(|v| v.code).collect();
    assert!(
        codes.contains(&ViolationCode::CrossPlanePathMismatch),
        "missing CrossPlanePathMismatch in {codes:?}"
    );
    assert!(
        codes.contains(&ViolationCode::ImpossibleHardwareCapability),
        "missing ImpossibleHardwareCapability in {codes:?}"
    );
    assert!(
        codes.contains(&ViolationCode::ZeroBypassViolated),
        "missing ZeroBypassViolated in {codes:?}"
    );
    assert!(
        codes.contains(&ViolationCode::SchemaOrProvenanceInvalid),
        "missing SchemaOrProvenanceInvalid in {codes:?}"
    );
}

#[test]
fn rejects_empty_provenance_strings_and_bad_timestamps() {
    assert!(matches!(
        PlaneProvenance::new(
            "   ",
            "plane1_mac_m1pro",
            "arm64",
            BASELINE_SHA,
            "[MEASURE]",
            "2026-12-04T00:00:00Z"
        ),
        Err(SchemaError::EmptyProvenanceField {
            field: "run_id",
            ..
        })
    ));
    assert!(matches!(
        PlaneProvenance::new(
            "run-1",
            "plane1_mac_m1pro",
            "arm64",
            BASELINE_SHA,
            "[MEASURE]",
            "2026-12-04 00:00:00"
        ),
        Err(SchemaError::InvalidTimestamp { .. })
    ));
    assert!(matches!(
        PlaneProvenance::new(
            "run-1",
            "plane1_mac_m1pro",
            "arm64",
            "ABCDEF123456",
            "[MEASURE]",
            "2026-12-04T00:00:00Z"
        ),
        Err(SchemaError::InvalidGitSha { .. })
    ));
}

#[test]
fn rejects_non_monotonic_network_percentiles_and_fake_psi_when_unavailable() {
    let prov = sample_provenance("plane1_orbstack_linux_arm64", "aarch64", "[MEASURE]");
    let mut bad_net = sample_network(prov.clone());
    bad_net.p50_us = 500.0;
    bad_net.p95_us = 200.0;
    assert!(matches!(
        bad_net.validate(),
        Err(SchemaError::ValidationFailed { .. })
    ));

    let mut bad_mem = sample_memory(prov, false, 134_217_728);
    bad_mem.psi_some_avg10 = 1.5;
    assert!(matches!(
        bad_mem.validate(),
        Err(SchemaError::ValidationFailed { .. })
    ));
}

#[test]
fn rejects_cross_arch_mixing_in_single_writer() {
    let dir = TempDir::new().unwrap();
    let path = dir.path().join("cross_arch.parquet");
    let mut writer = TelemetryWriter::create(&path, TableKind::TimingSamples).unwrap();

    let arm_row = sample_timing(sample_provenance(
        "plane3_gcp_cloudrun",
        "aarch64",
        "[MEASURE]",
    ));
    let x86_row = sample_timing(sample_provenance(
        "plane3_gcp_cloudrun",
        "x86_64",
        "[MEASURE]",
    ));

    let batch = timing_samples_to_batch(&[arm_row, x86_row]).unwrap();
    let err = writer
        .append_batch(&batch)
        .expect_err("cross-ISA mixing inside one writer must fail");
    assert!(matches!(err, SchemaError::CrossArchMixing { .. }));
}

#[test]
fn rejects_parquet_metadata_payload_tampering() {
    use parquet::file::metadata::KeyValue;
    use parquet::file::properties::WriterProperties;

    let dir = TempDir::new().unwrap();
    let path = dir.path().join("plane1/meta_tampered.parquet");
    std::fs::create_dir_all(path.parent().unwrap()).unwrap();

    let batch = oracle_score_rows_to_batch(&[sample_oracle_score(sample_provenance(
        "plane1_mac_m1pro",
        "arm64",
        "[MEASURE]",
    ))])
    .unwrap();
    let props = WriterProperties::builder()
        .set_key_value_metadata(Some(vec![
            KeyValue::new(
                "athena.plane_id".to_owned(),
                Some("plane3_gcp_c4_x86_64".to_owned()),
            ),
            KeyValue::new(
                "athena.table_kind".to_owned(),
                Some("oracle_score_rows".to_owned()),
            ),
        ]))
        .build();
    let file = File::create(&path).unwrap();
    let mut w = ArrowWriter::try_new(file, batch.schema(), Some(props)).unwrap();
    w.write(&batch).unwrap();
    w.close().unwrap();

    let report = verify_cross_plane_ledger(dir.path()).unwrap();
    assert!(!report.is_clean());
    assert!(
        report
            .violations
            .iter()
            .any(|v| v.code == ViolationCode::MetadataPayloadMismatch),
        "expected MetadataPayloadMismatch, got {:?}",
        report.violations
    );
}

#[cfg(unix)]
#[test]
fn rejects_symlink_inside_audited_ledger_root() {
    let dir = TempDir::new().unwrap();
    let real_path = dir.path().join("plane1/real.parquet");
    let mut w = TelemetryWriter::create(&real_path, TableKind::OracleScoreRows).unwrap();
    w.append_rows(&[sample_oracle_score(sample_provenance(
        "plane1_mac_m1pro",
        "arm64",
        "[MEASURE]",
    ))])
    .unwrap();
    w.finish().unwrap();

    let link_path = dir.path().join("plane3/symlinked.parquet");
    std::fs::create_dir_all(link_path.parent().unwrap()).unwrap();
    std::os::unix::fs::symlink(&real_path, &link_path).unwrap();

    let report = verify_cross_plane_ledger(dir.path()).unwrap();
    assert!(!report.is_clean());
    assert!(
        report
            .violations
            .iter()
            .any(|v| v.code == ViolationCode::SymlinkEscape),
        "expected SymlinkEscape, got {:?}",
        report.violations
    );
}

#[test]
fn duckdb_views_v6_sql_executes_cleanly_on_written_parquet() {
    let sql_path = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("../../sql/views_v6.sql");
    let sql_text = std::fs::read_to_string(&sql_path).expect("sql/views_v6.sql must exist");
    for required_view in [
        "v_plane_provenance_summary_v6",
        "v_corpus_split_integrity_v6",
        "v_oracle_scores_by_plane_v6",
        "v_timing_by_plane_arch_v6",
        "v_memory_allocator_matrix_v6",
        "v_network_suites_by_plane_v6",
        "v_tco_7layer_by_plane_v6",
        "v_cross_plane_integrity_audit_v6",
    ] {
        assert!(
            sql_text.contains(required_view),
            "views_v6.sql missing required view `{required_view}`"
        );
    }

    let dir = TempDir::new().unwrap();
    let p1 = sample_provenance("plane1_mac_m1pro", "arm64", "[MEASURE]");
    let p2 = sample_provenance("plane2_gha_x86_64", "x86_64", "[MEASURE]");
    let p3 = sample_provenance("plane3_gcp_c4a_arm64", "aarch64", "[MEASURE]");
    let p3_derived = sample_provenance("plane3_gcp_c4a_arm64", "aarch64", "[DERIVED]");

    let write = |name: &str, kind: TableKind, batch: arrow::array::RecordBatch| {
        let p = dir.path().join(name);
        let mut w = TelemetryWriter::create(&p, kind).unwrap();
        w.append_batch(&batch).unwrap();
        w.finish().unwrap();
        p
    };

    let f_doc = write(
        "doc_records.parquet",
        TableKind::DocRecords,
        doc_records_to_batch(&[sample_doc(p1.clone())]).unwrap(),
    );
    let f_out = write(
        "contender_outputs.parquet",
        TableKind::ContenderOutputs,
        contender_outputs_to_batch(&[sample_contender_output(p1.clone())]).unwrap(),
    );
    let f_score = write(
        "oracle_score_rows.parquet",
        TableKind::OracleScoreRows,
        oracle_score_rows_to_batch(&[sample_oracle_score(p1.clone())]).unwrap(),
    );
    let f_time = write(
        "timing_samples.parquet",
        TableKind::TimingSamples,
        timing_samples_to_batch(&[sample_timing(p2)]).unwrap(),
    );
    let f_mem = write(
        "memory_samples.parquet",
        TableKind::MemorySamples,
        memory_samples_to_batch(&[sample_memory(p3.clone(), true, 268_435_456)]).unwrap(),
    );
    let f_net = write(
        "network_samples.parquet",
        TableKind::NetworkSamples,
        network_samples_to_batch(&[sample_network(p3)]).unwrap(),
    );
    let f_cost = write(
        "cost_projection_rows.parquet",
        TableKind::CostProjectionRows,
        cost_projection_rows_to_batch(&[sample_cost(p3_derived)]).unwrap(),
    );

    // If `duckdb` CLI is available on the host (always true on Mac M1 Pro), execute all views live.
    if let Ok(ver) = std::process::Command::new("duckdb")
        .arg("--version")
        .output()
        && ver.status.success()
    {
        let query_script = format!(
            "CREATE VIEW doc_records AS SELECT * FROM read_parquet('{}');\n\
             CREATE VIEW contender_outputs AS SELECT * FROM read_parquet('{}');\n\
             CREATE VIEW oracle_score_rows AS SELECT * FROM read_parquet('{}');\n\
             CREATE VIEW timing_samples AS SELECT * FROM read_parquet('{}');\n\
             CREATE VIEW memory_samples AS SELECT * FROM read_parquet('{}');\n\
             CREATE VIEW network_samples AS SELECT * FROM read_parquet('{}');\n\
             CREATE VIEW cost_projection_rows AS SELECT * FROM read_parquet('{}');\n\
             {}\n\
             SELECT COUNT(*) AS prov_rows FROM v_plane_provenance_summary_v6;\n\
             SELECT COUNT(*) AS corpus_rows FROM v_corpus_split_integrity_v6;\n\
             SELECT COUNT(*) AS oracle_rows FROM v_oracle_scores_by_plane_v6;\n\
             SELECT COUNT(*) AS timing_rows FROM v_timing_by_plane_arch_v6;\n\
             SELECT COUNT(*) AS mem_rows FROM v_memory_allocator_matrix_v6;\n\
             SELECT COUNT(*) AS net_rows FROM v_network_suites_by_plane_v6;\n\
             SELECT COUNT(*) AS tco_rows FROM v_tco_7layer_by_plane_v6;\n\
             SELECT COUNT(*) AS audit_violations FROM v_cross_plane_integrity_audit_v6;\n",
            f_doc.display(),
            f_out.display(),
            f_score.display(),
            f_time.display(),
            f_mem.display(),
            f_net.display(),
            f_cost.display(),
            sql_text
        );
        let script_file = dir.path().join("run_views.sql");
        std::fs::write(&script_file, query_script).unwrap();
        let out = std::process::Command::new("duckdb")
            .args([":memory:", "-csv", "-noheader", "-f"])
            .arg(&script_file)
            .output()
            .expect("run duckdb");
        assert!(
            out.status.success(),
            "duckdb execution of views_v6.sql failed: stderr={}",
            String::from_utf8_lossy(&out.stderr)
        );
        let lines: Vec<String> = String::from_utf8_lossy(&out.stdout)
            .lines()
            .map(|l| l.trim().to_owned())
            .filter(|l| !l.is_empty())
            .collect();
        assert_eq!(
            lines,
            vec!["7", "1", "1", "1", "1", "1", "1", "0"],
            "unexpected DuckDB view row counts (last entry must be 0 integrity violations)"
        );
    }
}
