-- Athena-CloudBench (v5) Dual Telemetry Schema
-- Supports:
--   1. Local / Controller SQLite 3.37+ STRICT + WAL (telemetry_v5.sqlite)
--   2. Google Cloud BigQuery Partitioned & Clustered DDL (athena-core-research-261017.athena_telemetry_v5)
-- Evidence Tag: [IMPLEMENTED]

-- BEGIN SQLITE_STRICT_SCHEMA
PRAGMA journal_mode = WAL;
PRAGMA synchronous = NORMAL;
PRAGMA foreign_keys = ON;

CREATE TABLE IF NOT EXISTS runs_v5 (
    run_id TEXT PRIMARY KEY,
    recorded_at TEXT NOT NULL,
    plane TEXT NOT NULL,
    host_arch TEXT NOT NULL,
    git_commit TEXT NOT NULL,
    track TEXT NOT NULL,
    mode TEXT NOT NULL,
    split TEXT NOT NULL,
    seed INTEGER NOT NULL,
    config_json TEXT NOT NULL
) STRICT;

CREATE TABLE IF NOT EXISTS page_observations_v5 (
    run_id TEXT NOT NULL,
    recorded_at TEXT NOT NULL,
    plane TEXT NOT NULL,
    contender_id TEXT NOT NULL,
    corpus TEXT NOT NULL,
    split TEXT NOT NULL,
    doc_id TEXT NOT NULL,
    psu_id TEXT NOT NULL,
    script_family TEXT NOT NULL,
    metric_id TEXT NOT NULL,
    numerator REAL NOT NULL,
    denominator REAL NOT NULL,
    value REAL NOT NULL,
    tokens_o200k INTEGER NOT NULL,
    bytes_out INTEGER NOT NULL,
    status TEXT NOT NULL,
    PRIMARY KEY (run_id, contender_id, corpus, doc_id, metric_id),
    FOREIGN KEY (run_id) REFERENCES runs_v5(run_id)
) STRICT;

CREATE INDEX IF NOT EXISTS idx_page_obs_psu
    ON page_observations_v5 (run_id, corpus, split, metric_id, psu_id);

CREATE TABLE IF NOT EXISTS macroblock_timings_v5 (
    run_id TEXT NOT NULL,
    recorded_at TEXT NOT NULL,
    plane TEXT NOT NULL,
    mode TEXT NOT NULL,
    cohort_id TEXT NOT NULL,
    block_idx INTEGER NOT NULL,
    block_order TEXT NOT NULL,
    is_warmup INTEGER NOT NULL,
    baseline_id TEXT NOT NULL,
    candidate_id TEXT NOT NULL,
    metric_id TEXT NOT NULL,
    baseline_val REAL NOT NULL,
    candidate_val REAL NOT NULL,
    regret_delta REAL NOT NULL,
    PRIMARY KEY (run_id, mode, cohort_id, block_idx, candidate_id, metric_id),
    FOREIGN KEY (run_id) REFERENCES runs_v5(run_id)
) STRICT;

CREATE TABLE IF NOT EXISTS confirmation_family_v5 (
    run_id TEXT NOT NULL,
    recorded_at TEXT NOT NULL,
    plane TEXT NOT NULL,
    baseline_id TEXT NOT NULL,
    candidate_id TEXT NOT NULL,
    metric_index INTEGER NOT NULL,
    metric_id TEXT NOT NULL,
    orientation_sign INTEGER NOT NULL,
    n_obs INTEGER NOT NULL,
    n_clusters INTEGER NOT NULL,
    icc_rho REAL NOT NULL,
    kish_deff REAL NOT NULL,
    n_eff REAL NOT NULL,
    baseline_est REAL NOT NULL,
    candidate_est REAL NOT NULL,
    regret_delta REAL NOT NULL,
    ci_bonf_low REAL NOT NULL,
    ci_bonf_high REAL NOT NULL,
    p_raw REAL NOT NULL,
    p_westfall_young REAL NOT NULL,
    q_by_fdr REAL NOT NULL,
    b_draws INTEGER NOT NULL,
    boundary_method TEXT NOT NULL,
    r_lag1 REAL,
    decision TEXT NOT NULL,
    PRIMARY KEY (run_id, baseline_id, candidate_id, metric_id),
    FOREIGN KEY (run_id) REFERENCES runs_v5(run_id)
) STRICT;

CREATE TABLE IF NOT EXISTS causal_shapley_v5 (
    run_id TEXT NOT NULL,
    recorded_at TEXT NOT NULL,
    metric_id TEXT NOT NULL,
    factor_id TEXT NOT NULL,
    union_group TEXT NOT NULL,
    myerson_shapley REAL NOT NULL,
    owen_value REAL NOT NULL,
    marginal_min REAL NOT NULL,
    marginal_max REAL NOT NULL,
    interaction_json TEXT NOT NULL,
    efficiency_residual REAL NOT NULL,
    PRIMARY KEY (run_id, metric_id, factor_id),
    FOREIGN KEY (run_id) REFERENCES runs_v5(run_id)
) STRICT;

CREATE TABLE IF NOT EXISTS rsm_surfaces_v5 (
    run_id TEXT NOT NULL,
    recorded_at TEXT NOT NULL,
    surface_id TEXT NOT NULL,
    split TEXT NOT NULL,
    metric_id TEXT NOT NULL,
    factor_names_json TEXT NOT NULL,
    intercept REAL NOT NULL,
    linear_json TEXT NOT NULL,
    quadratic_json TEXT NOT NULL,
    r2_adj REAL NOT NULL,
    stationary_point_json TEXT NOT NULL,
    predicted_optimum REAL NOT NULL,
    PRIMARY KEY (run_id, surface_id, metric_id),
    FOREIGN KEY (run_id) REFERENCES runs_v5(run_id)
) STRICT;

CREATE TABLE IF NOT EXISTS cart_failure_rules_v5 (
    run_id TEXT NOT NULL,
    recorded_at TEXT NOT NULL,
    split TEXT NOT NULL DEFAULT 'dev_discovery' CHECK (split = 'dev_discovery'),
    metric_id TEXT NOT NULL,
    rule_id INTEGER NOT NULL,
    depth INTEGER NOT NULL,
    predicate_sql TEXT NOT NULL,
    n_samples INTEGER NOT NULL,
    mean_residual_regret REAL NOT NULL,
    std_residual_regret REAL NOT NULL,
    impurity_gain REAL NOT NULL,
    PRIMARY KEY (run_id, metric_id, rule_id),
    FOREIGN KEY (run_id) REFERENCES runs_v5(run_id)
) STRICT;

CREATE TABLE IF NOT EXISTS pareto_6d_v5 (
    run_id TEXT NOT NULL,
    recorded_at TEXT NOT NULL,
    contender_id TEXT NOT NULL,
    j1a_fidelity_loss REAL NOT NULL,
    j1b_autuc_loss REAL NOT NULL,
    delta_recall_vs_base REAL NOT NULL,
    j2_cpu_p99_us_per_kib REAL NOT NULL,
    j3_peak_heap_bytes REAL NOT NULL,
    j4_cost_usd_per_1k REAL NOT NULL,
    j5_websec_leak_rate REAL NOT NULL,
    feasible INTEGER NOT NULL,
    infeasibility_reason TEXT NOT NULL,
    is_pareto_optimal INTEGER NOT NULL,
    utopia_distance REAL NOT NULL,
    PRIMARY KEY (run_id, contender_id),
    FOREIGN KEY (run_id) REFERENCES runs_v5(run_id)
) STRICT;

CREATE VIEW IF NOT EXISTS v_math_d2_strata_comparison_v5 AS
SELECT
    t1.run_id,
    t1.contender_id,
    t1.corpus,
    t1.split,
    t1.doc_id,
    t1.psu_id,
    t1.value AS tier1_annotation_copy_score,
    d2.value AS d2_mathml_recursive_score,
    (t1.value - d2.value) AS annotation_circularity_gap
FROM page_observations_v5 AS t1
LEFT JOIN page_observations_v5 AS d2
    ON t1.run_id = d2.run_id
   AND t1.contender_id = d2.contender_id
   AND t1.corpus = d2.corpus
   AND t1.doc_id = d2.doc_id
   AND d2.metric_id = 'math_d2_mathml_recursive'
WHERE t1.metric_id = 'math_tier1_annotation_copy';
-- END SQLITE_STRICT_SCHEMA

-- BEGIN BIGQUERY_DDL_SCHEMA
CREATE SCHEMA IF NOT EXISTS `athena-core-research-261017.athena_telemetry_v5`
OPTIONS (
    location = "us-central1",
    labels = [("datacloud", "antigravity"), ("suite", "athena_cloudbench_v5")]
);

CREATE TABLE IF NOT EXISTS `athena-core-research-261017.athena_telemetry_v5.runs_v5` (
    run_id STRING NOT NULL,
    recorded_at TIMESTAMP NOT NULL,
    plane STRING NOT NULL,
    host_arch STRING NOT NULL,
    git_commit STRING NOT NULL,
    track STRING NOT NULL,
    mode STRING NOT NULL,
    split STRING NOT NULL,
    seed INT64 NOT NULL,
    config_json JSON NOT NULL
)
PARTITION BY DATE(recorded_at)
CLUSTER BY plane, track, mode, split
OPTIONS (labels = [("datacloud", "antigravity")]);

CREATE TABLE IF NOT EXISTS `athena-core-research-261017.athena_telemetry_v5.page_observations_v5` (
    run_id STRING NOT NULL,
    recorded_at TIMESTAMP NOT NULL,
    plane STRING NOT NULL,
    contender_id STRING NOT NULL,
    corpus STRING NOT NULL,
    split STRING NOT NULL,
    doc_id STRING NOT NULL,
    psu_id STRING NOT NULL,
    script_family STRING NOT NULL,
    metric_id STRING NOT NULL,
    numerator FLOAT64 NOT NULL,
    denominator FLOAT64 NOT NULL,
    value FLOAT64 NOT NULL,
    tokens_o200k INT64 NOT NULL,
    bytes_out INT64 NOT NULL,
    status STRING NOT NULL
)
PARTITION BY DATE(recorded_at)
CLUSTER BY plane, contender_id, corpus, metric_id
OPTIONS (labels = [("datacloud", "antigravity")]);

CREATE TABLE IF NOT EXISTS `athena-core-research-261017.athena_telemetry_v5.macroblock_timings_v5` (
    run_id STRING NOT NULL,
    recorded_at TIMESTAMP NOT NULL,
    plane STRING NOT NULL,
    mode STRING NOT NULL,
    cohort_id STRING NOT NULL,
    block_idx INT64 NOT NULL,
    block_order STRING NOT NULL,
    is_warmup BOOL NOT NULL,
    baseline_id STRING NOT NULL,
    candidate_id STRING NOT NULL,
    metric_id STRING NOT NULL,
    baseline_val FLOAT64 NOT NULL,
    candidate_val FLOAT64 NOT NULL,
    regret_delta FLOAT64 NOT NULL
)
PARTITION BY DATE(recorded_at)
CLUSTER BY plane, mode, candidate_id, metric_id
OPTIONS (labels = [("datacloud", "antigravity")]);

CREATE TABLE IF NOT EXISTS `athena-core-research-261017.athena_telemetry_v5.confirmation_family_v5` (
    run_id STRING NOT NULL,
    recorded_at TIMESTAMP NOT NULL,
    plane STRING NOT NULL,
    baseline_id STRING NOT NULL,
    candidate_id STRING NOT NULL,
    metric_index INT64 NOT NULL,
    metric_id STRING NOT NULL,
    orientation_sign INT64 NOT NULL,
    n_obs INT64 NOT NULL,
    n_clusters INT64 NOT NULL,
    icc_rho FLOAT64 NOT NULL,
    kish_deff FLOAT64 NOT NULL,
    n_eff FLOAT64 NOT NULL,
    baseline_est FLOAT64 NOT NULL,
    candidate_est FLOAT64 NOT NULL,
    regret_delta FLOAT64 NOT NULL,
    ci_bonf_low FLOAT64 NOT NULL,
    ci_bonf_high FLOAT64 NOT NULL,
    p_raw FLOAT64 NOT NULL,
    p_westfall_young FLOAT64 NOT NULL,
    q_by_fdr FLOAT64 NOT NULL,
    b_draws INT64 NOT NULL,
    boundary_method STRING NOT NULL,
    r_lag1 FLOAT64,
    decision STRING NOT NULL
)
PARTITION BY DATE(recorded_at)
CLUSTER BY plane, candidate_id, metric_id, decision
OPTIONS (labels = [("datacloud", "antigravity")]);

CREATE TABLE IF NOT EXISTS `athena-core-research-261017.athena_telemetry_v5.causal_shapley_v5` (
    run_id STRING NOT NULL,
    recorded_at TIMESTAMP NOT NULL,
    metric_id STRING NOT NULL,
    factor_id STRING NOT NULL,
    union_group STRING NOT NULL,
    myerson_shapley FLOAT64 NOT NULL,
    owen_value FLOAT64 NOT NULL,
    marginal_min FLOAT64 NOT NULL,
    marginal_max FLOAT64 NOT NULL,
    interaction_json JSON NOT NULL,
    efficiency_residual FLOAT64 NOT NULL
)
PARTITION BY DATE(recorded_at)
CLUSTER BY metric_id, union_group, factor_id
OPTIONS (labels = [("datacloud", "antigravity")]);

CREATE TABLE IF NOT EXISTS `athena-core-research-261017.athena_telemetry_v5.rsm_surfaces_v5` (
    run_id STRING NOT NULL,
    recorded_at TIMESTAMP NOT NULL,
    surface_id STRING NOT NULL,
    split STRING NOT NULL,
    metric_id STRING NOT NULL,
    factor_names_json JSON NOT NULL,
    intercept FLOAT64 NOT NULL,
    linear_json JSON NOT NULL,
    quadratic_json JSON NOT NULL,
    r2_adj FLOAT64 NOT NULL,
    stationary_point_json JSON NOT NULL,
    predicted_optimum FLOAT64 NOT NULL
)
PARTITION BY DATE(recorded_at)
CLUSTER BY surface_id, metric_id
OPTIONS (labels = [("datacloud", "antigravity")]);

CREATE TABLE IF NOT EXISTS `athena-core-research-261017.athena_telemetry_v5.cart_failure_rules_v5` (
    run_id STRING NOT NULL,
    recorded_at TIMESTAMP NOT NULL,
    split STRING NOT NULL,
    metric_id STRING NOT NULL,
    rule_id INT64 NOT NULL,
    depth INT64 NOT NULL,
    predicate_sql STRING NOT NULL,
    n_samples INT64 NOT NULL,
    mean_residual_regret FLOAT64 NOT NULL,
    std_residual_regret FLOAT64 NOT NULL,
    impurity_gain FLOAT64 NOT NULL
)
PARTITION BY DATE(recorded_at)
CLUSTER BY metric_id
OPTIONS (labels = [("datacloud", "antigravity")]);

CREATE TABLE IF NOT EXISTS `athena-core-research-261017.athena_telemetry_v5.pareto_6d_v5` (
    run_id STRING NOT NULL,
    recorded_at TIMESTAMP NOT NULL,
    contender_id STRING NOT NULL,
    j1a_fidelity_loss FLOAT64 NOT NULL,
    j1b_autuc_loss FLOAT64 NOT NULL,
    delta_recall_vs_base FLOAT64 NOT NULL,
    j2_cpu_p99_us_per_kib FLOAT64 NOT NULL,
    j3_peak_heap_bytes FLOAT64 NOT NULL,
    j4_cost_usd_per_1k FLOAT64 NOT NULL,
    j5_websec_leak_rate FLOAT64 NOT NULL,
    feasible BOOL NOT NULL,
    infeasibility_reason STRING NOT NULL,
    is_pareto_optimal BOOL NOT NULL,
    utopia_distance FLOAT64 NOT NULL
)
PARTITION BY DATE(recorded_at)
CLUSTER BY contender_id, is_pareto_optimal
OPTIONS (labels = [("datacloud", "antigravity")]);

CREATE OR REPLACE VIEW `athena-core-research-261017.athena_telemetry_v5.v_math_d2_strata_comparison_v5` AS
SELECT
    t1.run_id,
    t1.contender_id,
    t1.corpus,
    t1.split,
    t1.doc_id,
    t1.psu_id,
    t1.value AS tier1_annotation_copy_score,
    d2.value AS d2_mathml_recursive_score,
    (t1.value - d2.value) AS annotation_circularity_gap
FROM `athena-core-research-261017.athena_telemetry_v5.page_observations_v5` AS t1
LEFT JOIN `athena-core-research-261017.athena_telemetry_v5.page_observations_v5` AS d2
    ON t1.run_id = d2.run_id
   AND t1.contender_id = d2.contender_id
   AND t1.corpus = d2.corpus
   AND t1.doc_id = d2.doc_id
   AND d2.metric_id = 'math_d2_mathml_recursive'
WHERE t1.metric_id = 'math_tier1_annotation_copy';
-- END BIGQUERY_DDL_SCHEMA
