-- Athena-CloudBench v6 — Unified DuckDB SQL Views Across Plane 1, Plane 2, and Plane 3
-- Strictly preserves provenance isolation: every analytical view partitions by
-- (plane_id, host_arch, git_sha, epistemic_tag) so Plane 1 (Mac/OrbStack),
-- Plane 2 (GitHub Actions), and Plane 3 (GCP C4/C4A/N4/Cloud Run) are NEVER
-- silently pooled across planes or ISAs.
--
-- Usage:
--   Register the 7 Parquet tables (or glob views) in DuckDB:
--     CREATE OR REPLACE VIEW doc_records AS SELECT * FROM read_parquet('.../doc_records*.parquet');
--     CREATE OR REPLACE VIEW contender_outputs AS SELECT * FROM read_parquet('.../contender_outputs*.parquet');
--     CREATE OR REPLACE VIEW oracle_score_rows AS SELECT * FROM read_parquet('.../oracle_score_rows*.parquet');
--     CREATE OR REPLACE VIEW timing_samples AS SELECT * FROM read_parquet('.../timing_samples*.parquet');
--     CREATE OR REPLACE VIEW memory_samples AS SELECT * FROM read_parquet('.../memory_samples*.parquet');
--     CREATE OR REPLACE VIEW network_samples AS SELECT * FROM read_parquet('.../network_samples*.parquet');
--     CREATE OR REPLACE VIEW cost_projection_rows AS SELECT * FROM read_parquet('.../cost_projection_rows*.parquet');
--   Then execute this file: `.read athena-bench-rs/sql/views_v6.sql`

-- 1. Canonical plane tier extraction macro (zero cross-plane conflation)
CREATE OR REPLACE MACRO athena_plane_tier(plane_id) AS (
    CASE
        WHEN plane_id = 'plane1' OR starts_with(plane_id, 'plane1_') OR starts_with(plane_id, 'plane1-') THEN 'plane1'
        WHEN plane_id = 'plane2' OR starts_with(plane_id, 'plane2_') OR starts_with(plane_id, 'plane2-') THEN 'plane2'
        WHEN plane_id = 'plane3' OR starts_with(plane_id, 'plane3_') OR starts_with(plane_id, 'plane3-') THEN 'plane3'
        ELSE 'INVALID_PLANE'
    END
);

-- 2. Unified provenance summary across all 7 telemetry tables (strictly separated by plane & arch)
CREATE OR REPLACE VIEW v_plane_provenance_summary_v6 AS
WITH unioned AS (
    SELECT 'doc_records' AS table_name, run_id, plane_id, host_arch, git_sha, epistemic_tag, recorded_at_utc FROM doc_records
    UNION ALL
    SELECT 'contender_outputs' AS table_name, run_id, plane_id, host_arch, git_sha, epistemic_tag, recorded_at_utc FROM contender_outputs
    UNION ALL
    SELECT 'oracle_score_rows' AS table_name, run_id, plane_id, host_arch, git_sha, epistemic_tag, recorded_at_utc FROM oracle_score_rows
    UNION ALL
    SELECT 'timing_samples' AS table_name, run_id, plane_id, host_arch, git_sha, epistemic_tag, recorded_at_utc FROM timing_samples
    UNION ALL
    SELECT 'memory_samples' AS table_name, run_id, plane_id, host_arch, git_sha, epistemic_tag, recorded_at_utc FROM memory_samples
    UNION ALL
    SELECT 'network_samples' AS table_name, run_id, plane_id, host_arch, git_sha, epistemic_tag, recorded_at_utc FROM network_samples
    UNION ALL
    SELECT 'cost_projection_rows' AS table_name, run_id, plane_id, host_arch, git_sha, epistemic_tag, recorded_at_utc FROM cost_projection_rows
)
SELECT
    athena_plane_tier(plane_id) AS plane_tier,
    plane_id,
    host_arch,
    git_sha,
    epistemic_tag,
    table_name,
    COUNT(*) AS row_count,
    COUNT(DISTINCT run_id) AS distinct_runs,
    MIN(recorded_at_utc) AS first_recorded_at_utc,
    MAX(recorded_at_utc) AS last_recorded_at_utc
FROM unioned
GROUP BY
    plane_tier,
    plane_id,
    host_arch,
    git_sha,
    epistemic_tag,
    table_name
ORDER BY plane_tier, plane_id, table_name;

-- 3. Corpus anti-leakage & zero-truncation verification view
CREATE OR REPLACE VIEW v_corpus_split_integrity_v6 AS
SELECT
    athena_plane_tier(plane_id) AS plane_tier,
    plane_id,
    host_arch,
    git_sha,
    epistemic_tag,
    corpus,
    split,
    COUNT(*) AS doc_count,
    COUNT(DISTINCT doc_id) AS distinct_doc_ids,
    COUNT(DISTINCT psu_etld1) AS distinct_psu_domains,
    COUNT(DISTINCT blake3_hex) AS distinct_blake3_hashes,
    SUM(CASE WHEN truncated THEN 1 ELSE 0 END) AS truncated_count,
    MIN(raw_byte_len) AS min_raw_bytes,
    AVG(raw_byte_len) AS mean_raw_bytes,
    quantile_cont(raw_byte_len, 0.99) AS p99_raw_bytes
FROM doc_records
GROUP BY
    plane_tier,
    plane_id,
    host_arch,
    git_sha,
    epistemic_tag,
    corpus,
    split;

-- 4. Clean-room oracle scores partitioned by plane, ISA, corpus, split, contender & metric
CREATE OR REPLACE VIEW v_oracle_scores_by_plane_v6 AS
SELECT
    athena_plane_tier(plane_id) AS plane_tier,
    plane_id,
    host_arch,
    git_sha,
    epistemic_tag,
    corpus,
    split,
    contender_id,
    oracle_name,
    metric_id,
    COUNT(*) AS n_obs,
    COUNT(DISTINCT psu_etld1) AS n_clusters,
    AVG(value) AS mean_value,
    stddev_samp(value) AS std_value,
    quantile_cont(value, 0.50) AS p50_value,
    AVG(tokens_o200k) AS mean_tokens_o200k,
    AVG(boilerplate_tokens_o200k) AS mean_boilerplate_tokens_o200k,
    AVG(bytes_out) AS mean_bytes_out
FROM oracle_score_rows
WHERE LOWER(status) = 'ok'
GROUP BY
    plane_tier,
    plane_id,
    host_arch,
    git_sha,
    epistemic_tag,
    corpus,
    split,
    contender_id,
    oracle_name,
    metric_id;

-- 5. Dual-clock contender timing (in-worker CPU vs wall-clock) & open-loop scheduled latency by plane & ISA
CREATE OR REPLACE VIEW v_timing_by_plane_arch_v6 AS
SELECT
    athena_plane_tier(plane_id) AS plane_tier,
    plane_id,
    host_arch,
    git_sha,
    epistemic_tag,
    mode,
    cohort_id,
    baseline_id,
    contender_id,
    metric_id,
    COUNT(*) AS post_warmup_samples,
    AVG(worker_cpu_us) AS mean_worker_cpu_us,
    AVG(wall_us) AS mean_wall_us,
    quantile_cont(scheduled_latency_us, 0.50) AS p50_scheduled_us,
    quantile_cont(scheduled_latency_us, 0.99) AS p99_scheduled_us,
    quantile_cont(service_latency_us, 0.99) AS p99_service_us,
    AVG(us_per_kib) AS mean_us_per_kib,
    quantile_cont(us_per_kib, 0.99) AS p99_us_per_kib
FROM timing_samples
WHERE NOT is_warmup
GROUP BY
    plane_tier,
    plane_id,
    host_arch,
    git_sha,
    epistemic_tag,
    mode,
    cohort_id,
    baseline_id,
    contender_id,
    metric_id;

-- 6. Unified Rust + C + RSS/PSS + cgroups v2 allocator fragmentation matrix by plane & ISA
CREATE OR REPLACE VIEW v_memory_allocator_matrix_v6 AS
SELECT
    athena_plane_tier(plane_id) AS plane_tier,
    plane_id,
    host_arch,
    git_sha,
    epistemic_tag,
    contender_id,
    allocator,
    workload_id,
    cgroup_limit_bytes,
    psi_available,
    COUNT(*) AS sample_count,
    MAX(rust_heap_peak_bytes) AS max_rust_heap_peak_bytes,
    MAX(c_heap_peak_bytes) AS max_c_heap_peak_bytes,
    MAX(rss_bytes) AS max_rss_bytes,
    MAX(pss_bytes) AS max_pss_bytes,
    MAX(cgroup_memory_peak_bytes) AS max_cgroup_memory_peak_bytes,
    AVG(faf_end) AS mean_faf_end,
    MAX(faf_end) AS max_faf_end,
    MAX(psi_some_avg10) AS max_psi_some_avg10,
    MAX(psi_full_avg10) AS max_psi_full_avg10,
    SUM(oom_events) AS total_oom_events
FROM memory_samples
GROUP BY
    plane_tier,
    plane_id,
    host_arch,
    git_sha,
    epistemic_tag,
    contender_id,
    allocator,
    workload_id,
    cgroup_limit_bytes,
    psi_available;

-- 7. Network, MCP C7, SingleFlight C2 & Legal C9 zero-bypass safety gate by plane & ISA
CREATE OR REPLACE VIEW v_network_suites_by_plane_v6 AS
SELECT
    athena_plane_tier(plane_id) AS plane_tier,
    plane_id,
    host_arch,
    git_sha,
    epistemic_tag,
    suite_id,
    contender_id,
    protocol,
    tls_backend,
    netem_profile,
    COUNT(*) AS run_rows,
    SUM(total_requests) AS total_requests,
    SUM(error_count) AS total_errors,
    AVG(achieved_rps) AS mean_achieved_rps,
    quantile_cont(p99_us, 0.50) AS median_p99_us,
    MAX(p999_us) AS worst_p999_us,
    MIN(follower_survival_rate) AS min_follower_survival_rate,
    SUM(gated_host_packet_count) AS total_gated_host_packets,
    SUM(ssrf_egress_count) AS total_ssrf_egress_packets,
    (SUM(gated_host_packet_count) = 0 AND SUM(ssrf_egress_count) = 0) AS zero_bypass_gate_pass
FROM network_samples
GROUP BY
    plane_tier,
    plane_id,
    host_arch,
    git_sha,
    epistemic_tag,
    suite_id,
    contender_id,
    protocol,
    tls_backend,
    netem_profile;

-- 8. Seven-layer GCP TCO & Total Cost per Verified Grounded Answer by plane, topology & scale
CREATE OR REPLACE VIEW v_tco_7layer_by_plane_v6 AS
SELECT
    athena_plane_tier(plane_id) AS plane_tier,
    plane_id,
    host_arch,
    git_sha,
    epistemic_tag,
    scenario_id,
    contender_id,
    topology,
    region,
    pricing_tier,
    monthly_requests,
    llm_price_usd_per_1m_tokens,
    sku_snapshot_blake3,
    AVG(layer1_compute_usd) AS layer1_compute_usd,
    AVG(layer2_network_usd) AS layer2_network_usd,
    AVG(layer3_acquisition_usd) AS layer3_acquisition_usd,
    AVG(layer4_storage_cache_usd) AS layer4_storage_cache_usd,
    AVG(layer5_observability_sec_usd) AS layer5_observability_sec_usd,
    AVG(layer6_llm_token_tax_usd) AS layer6_llm_token_tax_usd,
    AVG(layer7_reliability_tax_usd) AS layer7_reliability_tax_usd,
    AVG(total_monthly_usd) AS total_monthly_usd,
    AVG(usd_per_1k_requests) AS usd_per_1k_requests,
    AVG(usd_per_verified_grounded_answer) AS usd_per_verified_grounded_answer
FROM cost_projection_rows
GROUP BY
    plane_tier,
    plane_id,
    host_arch,
    git_sha,
    epistemic_tag,
    scenario_id,
    contender_id,
    topology,
    region,
    pricing_tier,
    monthly_requests,
    llm_price_usd_per_1m_tokens,
    sku_snapshot_blake3;

-- 9. Automated cross-plane integrity & anti-fabrication audit view (must return 0 rows on clean telemetry)
CREATE OR REPLACE VIEW v_cross_plane_integrity_audit_v6 AS
SELECT 'doc_records' AS table_name, 'TRUNCATED_DOC' AS violation_code, plane_id, doc_id AS entity_id
FROM doc_records
WHERE truncated
UNION ALL
SELECT 'oracle_score_rows', 'NON_FINITE_FLOAT', plane_id, doc_id
FROM oracle_score_rows
WHERE isnan(value) OR isinf(value) OR isnan(numerator) OR isinf(numerator) OR isnan(denominator) OR isinf(denominator)
UNION ALL
SELECT 'timing_samples', 'NON_FINITE_FLOAT', plane_id, cohort_id
FROM timing_samples
WHERE isnan(worker_cpu_us) OR isinf(worker_cpu_us) OR isnan(wall_us) OR isinf(wall_us)
   OR isnan(scheduled_latency_us) OR isinf(scheduled_latency_us) OR isnan(us_per_kib) OR isinf(us_per_kib)
UNION ALL
SELECT 'memory_samples', 'IMPOSSIBLE_MACOS_LINUX_CAP', plane_id, contender_id
FROM memory_samples
WHERE contains(plane_id, 'mac_m1') AND (psi_available OR cgroup_limit_bytes > 0)
UNION ALL
SELECT 'network_samples', 'ZERO_BYPASS_VIOLATION', plane_id, suite_id
FROM network_samples
WHERE gated_host_packet_count > 0 OR ssrf_egress_count > 0
UNION ALL
SELECT table_name, 'INVALID_PROVENANCE', plane_id, run_id
FROM (
    SELECT 'doc_records' AS table_name, run_id, plane_id, host_arch, git_sha, epistemic_tag FROM doc_records
    UNION ALL SELECT 'contender_outputs', run_id, plane_id, host_arch, git_sha, epistemic_tag FROM contender_outputs
    UNION ALL SELECT 'oracle_score_rows', run_id, plane_id, host_arch, git_sha, epistemic_tag FROM oracle_score_rows
    UNION ALL SELECT 'timing_samples', run_id, plane_id, host_arch, git_sha, epistemic_tag FROM timing_samples
    UNION ALL SELECT 'memory_samples', run_id, plane_id, host_arch, git_sha, epistemic_tag FROM memory_samples
    UNION ALL SELECT 'network_samples', run_id, plane_id, host_arch, git_sha, epistemic_tag FROM network_samples
    UNION ALL SELECT 'cost_projection_rows', run_id, plane_id, host_arch, git_sha, epistemic_tag FROM cost_projection_rows
) AS all_prov
WHERE plane_id IS NULL OR host_arch IS NULL OR git_sha IS NULL OR epistemic_tag IS NULL
   OR athena_plane_tier(plane_id) = 'INVALID_PLANE'
   OR epistemic_tag NOT IN ('[STD]', '[DERIVED]', '[IMPLEMENTED]', '[MEASURE]', '[PROPOSED]');
