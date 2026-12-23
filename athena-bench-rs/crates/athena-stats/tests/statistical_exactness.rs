#![forbid(unsafe_code)]

use std::collections::{BTreeMap, BTreeSet};
use std::time::Instant;

use athena_schema::{
    MemorySample, NetworkSample, OracleScoreRow, PlaneProvenance, TableKind, TelemetryWriter,
    TimingSample,
};
use athena_stats::{
    AnalyzeConfig, CORE_DECISION_IDS, CartRow, ConfirmationConfig, ConstraintCheck,
    DEFAULT_BOOTSTRAP_DRAWS, DEFAULT_SEED, DecisionEvidence, DecisionGatePolicy, DecisionStatus,
    FeatureValue, GateDecision, INTERACTION_IDS, LANGUAGE_PANEL_IDS, LIBRARY_EDGE_IDS,
    MacroblockConfig, ObjectiveDirection, ObjectiveSpec, PairedMetricInput, Pareto6dInput,
    ParetoCandidateNd, PhiloxRng, ShapleyMethod, analyze_telemetry_directory,
    audit_resolved_bundle_strict, benjamini_yekutieli_fdr, beta_inc, beta_ppf, chi2_sf,
    compute_icc_and_kish_deff, compute_myerson_owen_shapley, compute_myerson_owen_shapley_mask,
    encode_clusters, erf_exact, erfc_exact, erfinv, evaluate_abba_macroblocks,
    evaluate_confirmation_family, evaluate_constrained_pareto_6d, evaluate_constrained_pareto_nd,
    fit_rsm_quadratic_surface, generate_lhs_points, generate_sobol_points, generate_strength3_oa,
    generate_strength4_oa, korn_graubard_binomial_ci, ljung_box_test, mine_cart_residual_failures,
    norm_cdf, norm_isf, philox_4x32_10_quad, resolve_all_decisions, resolve_single_decision,
    verify_ledger_strict, verify_oa_strength, write_resolved_core_decisions,
    write_resolved_library_decisions,
};

#[test]
fn test_philox_bit_exact_parity_with_v5() {
    assert_eq!(
        philox_4x32_10_quad(20_261_111, 0, 0, 0),
        [0xcfaf_10c8, 0x5294_e149, 0x46fc_913a, 0x8a98_2bab]
    );
    assert_eq!(
        philox_4x32_10_quad(20_261_111, 7, 0x4142_4241, 99_999),
        [0x6a32_2729, 0x19b4_0d56, 0x5127_b90f, 0x7c86_0288]
    );
    assert_eq!(
        philox_4x32_10_quad(0, 0, 0, 0),
        [0x6627_e8d5, 0xe169_c58d, 0xbc57_ac4c, 0x9b00_dbd8]
    );
}

#[test]
fn test_special_functions_precision() {
    // 1. erfinv(erf(x)) == x across well-conditioned inputs, plus tail inversion via erfc(x)
    for x in [0.0, 0.25, 0.75, 1.5, 2.5, 3.0] {
        let y = erf_exact(x);
        let x_rec = erfinv(y);
        assert!(
            (x_rec - x).abs() < 1e-11,
            "erfinv(erf({x}))={x_rec}, err={}",
            (x_rec - x).abs()
        );
    }
    for x in [3.5_f64, 4.0, 5.0] {
        let tail_p = 0.5 * erfc_exact(x);
        let x_rec = norm_isf(tail_p) * std::f64::consts::FRAC_1_SQRT_2;
        assert!(
            (x_rec - x).abs() < 1e-11,
            "erfc tail inversion at x={x} gave {x_rec}"
        );
    }

    // 2. norm_isf matches known 97.5% / 99.5% z-scores
    let z975 = norm_isf(0.025);
    assert!((z975 - 1.959_963_984_540_054).abs() < 1e-11, "z975={z975}");
    assert!((norm_cdf(z975) - 0.975).abs() < 1e-12);
    let z_extreme = norm_isf(1e-12);
    assert!(
        (z_extreme - 7.034_483_825_301_132).abs() < 1e-11,
        "z_1e-12={z_extreme}"
    );
    assert!((0.5 * erfc_exact(z_extreme * std::f64::consts::FRAC_1_SQRT_2) - 1e-12).abs() < 1e-23);

    // 3. chi2_sf(x, df=2) == exp(-x/2) exact analytical identity
    for x in [0.5, 2.0, 5.991_464_547, 13.815_510_558, 30.0] {
        let sf = chi2_sf(x, 2.0);
        let exact = (-0.5 * x).exp();
        assert!(
            (sf - exact).abs() < 1e-12,
            "chi2_sf({x}, 2)={sf} vs exact={exact}"
        );
    }

    // 4. Beta CDF and PPF closed-form checks:
    // I_x(2, 3) = 6 x^2 - 8 x^3 + 3 x^4
    for x in [0.1_f64, 0.35, 0.6, 0.9] {
        let exact = 6.0 * x.powi(2) - 8.0 * x.powi(3) + 3.0 * x.powi(4);
        let got = beta_inc(x, 2.0, 3.0);
        assert!(
            (got - exact).abs() < 1e-12,
            "beta_inc({x},2,3)={got} vs {exact}"
        );
        let x_inv = beta_ppf(exact, 2.0, 3.0);
        assert!(
            (x_inv - x).abs() < 1e-11,
            "beta_ppf({exact},2,3)={x_inv} vs {x}"
        );
    }
    // Skewed Beta(1.5, 120.0) roundtrip
    for p in [1e-4, 0.025, 0.5, 0.975, 0.999] {
        let q = beta_ppf(p, 1.5, 120.0);
        let p_rec = beta_inc(q, 1.5, 120.0);
        assert!(
            (p_rec - p).abs() < 1e-11,
            "skewed beta roundtrip p={p}, got={p_rec}"
        );
    }
}

#[test]
fn test_100k_draw_known_shift_null_and_regression() {
    let n_clusters = 80usize;
    let obs_per_cluster = 3usize;
    let n_obs = n_clusters * obs_per_cluster;
    let mut psu_ids = Vec::with_capacity(n_obs);
    let mut rng = PhiloxRng::new(DEFAULT_SEED, 0x1111, 0);

    let mut base_shift = Vec::with_capacity(n_obs);
    let mut cand_shift = Vec::with_capacity(n_obs);
    let mut base_null = Vec::with_capacity(n_obs);
    let mut cand_null = Vec::with_capacity(n_obs);
    let mut base_reg = Vec::with_capacity(n_obs);
    let mut cand_reg = Vec::with_capacity(n_obs);

    for c in 0..n_clusters {
        let (c_eff, _) = rng.next_normal_pair();
        for _ in 0..obs_per_cluster {
            psu_ids.push(format!("domain-{c:03}.example"));
            let (e1, e2) = rng.next_normal_pair();
            let b = (0.70 + 0.05 * c_eff + 0.02 * e1).clamp(0.1, 0.95);
            base_shift.push(b);
            cand_shift.push((b + 0.08 + 0.01 * e2).clamp(0.1, 0.99));

            base_null.push(b);
            cand_null.push((b + 0.02 * e2).clamp(0.1, 0.99));

            base_reg.push(b);
            cand_reg.push((b - 0.07 + 0.01 * e2).clamp(0.05, 0.95));
        }
    }

    // 1. Known positive improvement + known null (100,000 exact draws!)
    let t0 = Instant::now();
    let metrics_pass_null = vec![
        PairedMetricInput::from_paired_values(1, "metric_improved", -1, base_shift, cand_shift),
        PairedMetricInput::from_paired_values(
            2,
            "metric_null",
            -1,
            base_null.clone(),
            cand_null.clone(),
        ),
    ];
    let rep = evaluate_confirmation_family(
        &metrics_pass_null,
        &psu_ids,
        ConfirmationConfig {
            m_family: 24,
            b_draws: DEFAULT_BOOTSTRAP_DRAWS,
            seed: DEFAULT_SEED,
            alpha: 0.05,
            max_abs_r_lag1: 0.5,
        },
    )
    .expect("100k confirmation family should succeed");
    let elapsed = t0.elapsed();
    eprintln!(
        "[TIMING] 100k-draw paired-cluster bootstrap + WY + BY (2 metrics, 80 clusters): {:.2} ms",
        elapsed.as_secs_f64() * 1000.0
    );

    assert_eq!(rep.b_draws, 100_000);
    let m_imp = &rep.metrics["metric_improved"];
    assert_eq!(m_imp.decision, GateDecision::PassPerformance);
    assert!(m_imp.regret_delta < -0.05, "regret={}", m_imp.regret_delta);
    assert!(m_imp.ci_bonf_high < 0.0);
    assert!(m_imp.p_westfall_young < 0.01);
    assert!(m_imp.q_by_fdr < 0.01);
    assert!(m_imp.p_westfall_young >= m_imp.p_raw - 1e-12);

    let m_null = &rep.metrics["metric_null"];
    assert_eq!(m_null.decision, GateDecision::Hold);
    assert!(m_null.ci_bonf_low <= 0.0 && m_null.ci_bonf_high >= 0.0);
    assert!(m_null.p_westfall_young >= m_null.p_raw - 1e-12);
    assert!(m_null.q_by_fdr >= m_null.p_raw - 1e-12);

    // 2. Known regression must be flagged REJECT and set has_any_reject = true
    let metrics_reg = vec![
        PairedMetricInput::from_paired_values(1, "metric_regressed", -1, base_reg, cand_reg),
        PairedMetricInput::from_paired_values(2, "metric_null", -1, base_null, cand_null),
    ];
    let rep_reg = evaluate_confirmation_family(
        &metrics_reg,
        &psu_ids,
        ConfirmationConfig {
            m_family: 6,
            b_draws: 10_000,
            seed: DEFAULT_SEED,
            alpha: 0.05,
            max_abs_r_lag1: 0.5,
        },
    )
    .expect("regression family");
    assert_eq!(
        rep_reg.metrics["metric_regressed"].decision,
        GateDecision::Reject
    );
    assert!(rep_reg.has_any_reject);
    assert_eq!(rep_reg.overall_decision, GateDecision::Reject);

    // Verify BY step-up monotonicity directly
    let q_by = benjamini_yekutieli_fdr(&[0.0001, 0.01, 0.2, 0.8], 24);
    assert!(q_by[0] <= q_by[1] && q_by[1] <= q_by[2] && q_by[2] <= q_by[3]);
    assert!(q_by.iter().all(|&q| (0.0..=1.0).contains(&q)));
}

#[test]
fn test_clustered_icc_and_kish_deff() {
    // Plant high between-cluster variance (sigma_b = 2.0) and tiny within-cluster variance (sigma_w = 0.2)
    // True ICC = 4 / (4 + 0.04) = 0.9901, cluster size m = 10 -> Kish DEFF ~ 1 + 9 * 0.99 = 9.91
    let n_clusters = 40usize;
    let m = 10usize;
    let mut rng = PhiloxRng::new(DEFAULT_SEED, 0x2222, 0);
    let mut psus = Vec::with_capacity(n_clusters * m);
    let mut vals = Vec::with_capacity(n_clusters * m);
    for c in 0..n_clusters {
        let (cluster_shift, _) = rng.next_normal_pair();
        for _ in 0..m {
            psus.push(format!("psu_{c:02}"));
            let (eps, _) = rng.next_normal_pair();
            vals.push(2.0 * cluster_shift + 0.2 * eps);
        }
    }
    let (inv, nc) = encode_clusters(&psus);
    let stats = compute_icc_and_kish_deff(&vals, &inv, nc);
    assert!(
        stats.icc_rho > 0.90 && stats.icc_rho < 1.0,
        "expected ICC > 0.90, got {}",
        stats.icc_rho
    );
    assert!(
        stats.kish_deff > 8.5 && stats.kish_deff <= 10.0,
        "expected Kish DEFF ~ 9.9, got {}",
        stats.kish_deff
    );
    assert!(
        stats.n_eff < (vals.len() as f64) / 8.0,
        "expected strong effective N reduction, got {}",
        stats.n_eff
    );
}

#[test]
fn test_korn_graubard_and_zero_variance_fallback() {
    // Single-proportion Korn-Graubard CI checks
    let (lo0, hi0) = korn_graubard_binomial_ci(0.0, 100.0, 0.05);
    assert_eq!(lo0, 0.0);
    assert!((hi0 - (1.0 - 0.025_f64.powf(0.01))).abs() < 1e-10);

    let (lo50, hi50) = korn_graubard_binomial_ci(0.5, 100.0, 0.05);
    assert!(lo50 < 0.5 && hi50 > 0.5);
    assert!((lo50 + hi50 - 1.0).abs() < 1e-10, "symmetric at p=0.5");

    // Zero-variance paired boundary triggers automatic Korn-Graubard fallback
    let psus: Vec<String> = (0..50).map(|i| format!("site-{i}.org")).collect();
    let base = vec![0.0; 50];
    let cand = vec![0.0; 50];
    let m = PairedMetricInput::from_paired_values(1, "websec_leak_rate", 1, base, cand);
    let rep = evaluate_confirmation_family(
        &[m],
        &psus,
        ConfirmationConfig {
            m_family: 10,
            b_draws: 2_000,
            ..ConfirmationConfig::default()
        },
    )
    .expect("zero-variance KG fallback");
    let res = &rep.metrics["websec_leak_rate"];
    assert_eq!(res.boundary_method, "korn_graubard_beta");
    assert_eq!(res.decision, GateDecision::Hold);
    assert!(res.ci_bonf_low < 0.0 && res.ci_bonf_high > 0.0);
}

#[test]
fn test_lag_k_ljung_box_and_abba_macroblock_stationarity() {
    let mut rng = PhiloxRng::new(DEFAULT_SEED, 0x3333, 0);
    let n = 80usize;

    // 1. Stationary white-noise macroblock timings with genuine speedup (-15 us/KiB)
    let mut b_stat = Vec::with_capacity(n);
    let mut c_stat = Vec::with_capacity(n);
    for _ in 0..n {
        let (e1, e2) = rng.next_normal_pair();
        b_stat.push(100.0 + 2.0 * e1);
        c_stat.push(85.0 + 2.0 * e2);
    }
    let rep_stat = evaluate_abba_macroblocks(
        &b_stat,
        &c_stat,
        None,
        MacroblockConfig {
            b_draws: 10_000,
            min_post_warmup_blocks: 64,
            ..MacroblockConfig::default()
        },
    )
    .expect("stationary macroblocks");
    assert!(rep_stat.stationary_ok, "white noise must be stationary");
    assert!(rep_stat.stationarity.ljung_box_p > 0.05);
    assert_eq!(rep_stat.overall_decision, GateDecision::PassPerformance);

    // 2. Strongly autocorrelated AR(1) (phi = 0.88) thermal drift series must FAIL stationarity
    // and downgrade PASS_PERFORMANCE to HOLD!
    let mut ar = vec![0.0_f64; n];
    for t in 1..n {
        let (eps, _) = rng.next_normal_pair();
        ar[t] = 0.88 * ar[t - 1] + 0.5 * eps;
    }
    let lb = ljung_box_test(&ar, 5, 0.5, 0.01);
    assert!(!lb.stationary_ok);
    assert!(lb.r_lag1 > 0.6, "r_lag1={}", lb.r_lag1);
    assert!(lb.ljung_box_p < 1e-4, "ljung_box_p={}", lb.ljung_box_p);

    let b_drift: Vec<f64> = (0..n).map(|_| 100.0).collect();
    let c_drift: Vec<f64> = ar.iter().map(|&d| 85.0 + d).collect();
    let rep_drift = evaluate_abba_macroblocks(
        &b_drift,
        &c_drift,
        None,
        MacroblockConfig {
            b_draws: 5_000,
            min_post_warmup_blocks: 64,
            ..MacroblockConfig::default()
        },
    )
    .expect("drifting macroblocks");
    assert!(!rep_drift.stationary_ok);
    assert_eq!(
        rep_drift.overall_decision,
        GateDecision::Hold,
        "non-stationary speedup MUST be downgraded to HOLD"
    );

    // 3. Non-stationary REGRESSION must NEVER be masked!
    let c_drift_bad: Vec<f64> = ar.iter().map(|&d| 120.0 + d).collect();
    let rep_drift_bad = evaluate_abba_macroblocks(
        &b_drift,
        &c_drift_bad,
        None,
        MacroblockConfig {
            b_draws: 5_000,
            min_post_warmup_blocks: 64,
            ..MacroblockConfig::default()
        },
    )
    .expect("drifting regression");
    assert!(!rep_drift_bad.stationary_ok);
    assert_eq!(
        rep_drift_bad.overall_decision,
        GateDecision::Reject,
        "non-stationarity MUST NEVER mask a REJECT"
    );
}

#[test]
fn test_myerson_owen_shapley_exact_and_25_factor_mc() {
    // 1. Exact 4-factor game: v(S) = 2*1_A + 3*1_B + 5*1_C + 1*1_D + 4*(1_A & 1_B)
    // Exact Shapley: phi_A = 4, phi_B = 5, phi_C = 5, phi_D = 1; I_{A,B} = 4, all others = 0.
    let f4: Vec<String> = ["A", "B", "C", "D"]
        .iter()
        .map(|s| (*s).to_owned())
        .collect();
    let mut unions = BTreeMap::new();
    unions.insert("A".into(), "parse".into());
    unions.insert("B".into(), "parse".into());
    unions.insert("C".into(), "rank".into());
    unions.insert("D".into(), "rank".into());

    let res_exact = compute_myerson_owen_shapley(
        &f4,
        |s| {
            let mut v = 0.0;
            if s.contains("A") {
                v += 2.0;
            }
            if s.contains("B") {
                v += 3.0;
            }
            if s.contains("C") {
                v += 5.0;
            }
            if s.contains("D") {
                v += 1.0;
            }
            if s.contains("A") && s.contains("B") {
                v += 4.0;
            }
            v
        },
        None,
        Some(&unions),
        ShapleyMethod::Exact,
        "dev_discovery",
        None,
        None,
    )
    .expect("exact 4-factor Shapley");

    assert!((res_exact["A"].myerson_shapley - 4.0).abs() < 1e-12);
    assert!((res_exact["B"].myerson_shapley - 5.0).abs() < 1e-12);
    assert!((res_exact["C"].myerson_shapley - 5.0).abs() < 1e-12);
    assert!((res_exact["D"].myerson_shapley - 1.0).abs() < 1e-12);
    assert!((res_exact["A"].interactions["B"] - 4.0).abs() < 1e-12);
    assert!(res_exact["A"].efficiency_residual.abs() < 1e-12);
    assert!(res_exact["A"].owen_efficiency_residual.abs() < 1e-12);

    // 2. Exact precedence DAG test: B requires A, so v({B}) = v(empty) = 0, v({A,B}) = 10 -> phi_A = 5, phi_B = 5
    let f2 = vec!["A".to_owned(), "B".to_owned()];
    let mut prereqs = BTreeMap::new();
    prereqs.insert("B".to_owned(), vec!["A".to_owned()]);
    let res_prec = compute_myerson_owen_shapley(
        &f2,
        |s| if s.contains("B") { 10.0 } else { 0.0 },
        Some(&prereqs),
        None,
        ShapleyMethod::Exact,
        "dev_discovery",
        None,
        None,
    )
    .expect("precedence Shapley");
    assert!((res_prec["A"].myerson_shapley - 5.0).abs() < 1e-12);
    assert!((res_prec["B"].myerson_shapley - 5.0).abs() < 1e-12);
    assert!(res_prec["A"].efficiency_residual.abs() < 1e-12);

    // 3. 25-factor Monte Carlo Myerson-Owen Shapley (supports 15-30 factors, residual < 1e-10!)
    let f25: Vec<String> = (0..25).map(|i| format!("factor_{i:02}")).collect();
    let weights: Vec<f64> = (0..25).map(|i| (i as f64 + 1.0) * 0.5).collect();
    let mut u25 = BTreeMap::new();
    for (i, f) in f25.iter().enumerate() {
        u25.insert(f.clone(), format!("subsys_{}", i / 5));
    }
    let res_25 = compute_myerson_owen_shapley_mask(
        &f25,
        |mask| {
            let mut total = 0.0;
            for (i, &w) in weights.iter().enumerate() {
                if (mask & (1u64 << i)) != 0 {
                    total += w;
                }
            }
            // Synergy between factor_00 and factor_01 (+6.0)
            if (mask & 0b11) == 0b11 {
                total += 6.0;
            }
            total
        },
        None,
        Some(&u25),
        ShapleyMethod::MonteCarlo {
            n_permutations: 4096,
            n_interaction_samples: 512,
            seed: DEFAULT_SEED,
        },
        "dev_discovery",
        None,
        None,
    )
    .expect("25-factor Monte Carlo Shapley");

    let sum_phi: f64 = res_25.values().map(|a| a.myerson_shapley).sum();
    let sum_owen: f64 = res_25.values().map(|a| a.owen_value).sum();
    let true_total: f64 = weights.iter().sum::<f64>() + 6.0;
    assert!(
        (sum_phi - true_total).abs() < 1e-10,
        "25-factor efficiency residual={}",
        (sum_phi - true_total).abs()
    );
    assert!(
        (sum_owen - true_total).abs() < 1e-10,
        "25-factor Owen efficiency residual={}",
        (sum_owen - true_total).abs()
    );
    assert!(res_25["factor_00"].efficiency_residual.abs() < 1e-10);
    // factor_00 true Shapley = 0.5 + 3.0 = 3.5; factor_01 = 1.0 + 3.0 = 4.0
    assert!((res_25["factor_00"].myerson_shapley - 3.5).abs() < 0.15);
    assert!((res_25["factor_01"].myerson_shapley - 4.0).abs() < 0.15);
    assert!((res_25["factor_00"].interactions["factor_01"] - 6.0).abs() < 0.2);
}

#[test]
fn test_oa_strength3_strength4_sobol_lhs_and_quadratic_rsm() {
    // 1. Exhaustive verification of Strength-3 & Strength-4 Orthogonal Arrays
    for (k, s) in [(4, 2), (8, 2), (4, 3), (6, 3)] {
        let oa = generate_strength3_oa(k, s).expect("t=3 OA");
        assert!(
            verify_oa_strength(&oa, s, 3),
            "OA(t=3, k={k}, s={s}) failed"
        );
    }
    for (k, s) in [(5, 2), (8, 2), (10, 2), (5, 3)] {
        let oa = generate_strength4_oa(k, s).expect("t=4 OA");
        assert!(
            verify_oa_strength(&oa, s, 4),
            "OA(t=4, k={k}, s={s}) failed"
        );
    }

    // 2. Sobol & LHS space-filling designs
    let bounds = [(-1.0, 1.0), (-1.0, 1.0), (-1.0, 1.0)];
    let sobol_pts = generate_sobol_points(64, &bounds).expect("Sobol 64x3");
    assert_eq!(sobol_pts.len(), 64);
    assert!(
        sobol_pts
            .iter()
            .all(|p| p.iter().all(|&v| (-1.0..=1.0).contains(&v)))
    );

    let lhs_pts = generate_lhs_points(40, &bounds, DEFAULT_SEED).expect("LHS 40x3");
    assert_eq!(lhs_pts.len(), 40);

    // 3. Known quadratic RSM surface on Sobol design:
    // y = 10 - 2(x0 - 0.3)^2 - 3(x1 + 0.4)^2 - 1.5(x2 - 0.2)^2 + 1.2*(x0 - 0.3)*(x1 + 0.4) + noise
    // True global maximum at (0.3, -0.4, 0.2) with y_opt = 10.0
    let mut rng = PhiloxRng::new(DEFAULT_SEED, 0x5555, 0);
    let y: Vec<f64> = sobol_pts
        .iter()
        .map(|x| {
            let (eps, _) = rng.next_normal_pair();
            let d0 = x[0] - 0.3;
            let d1 = x[1] + 0.4;
            let d2 = x[2] - 0.2;
            10.0 - 2.0 * d0 * d0 - 3.0 * d1 * d1 - 1.5 * d2 * d2 + 1.2 * d0 * d1 + 0.05 * eps
        })
        .collect();
    let names = vec!["bm25_k1".into(), "bm25_b".into(), "heading_boost".into()];
    let fit = fit_rsm_quadratic_surface(
        "RSM-2",
        "dev_discovery",
        "nq_tier1_long_hit_at_5",
        &names,
        &sobol_pts,
        &y,
        Some(&bounds),
        true,
        5,
        None,
        None,
    )
    .expect("quadratic RSM fit");

    assert!(fit.r2_adj > 0.95, "r2_adj={}", fit.r2_adj);
    assert!(fit.cv_r2_adj > 0.95, "cv_r2_adj={}", fit.cv_r2_adj);
    assert!((fit.stationary_point["bm25_k1"] - 0.3).abs() < 0.05);
    assert!((fit.stationary_point["bm25_b"] - (-0.4)).abs() < 0.05);
    assert!((fit.stationary_point["heading_boost"] - 0.2).abs() < 0.05);
    assert!((fit.predicted_optimum - 10.0).abs() < 0.1);

    // 4. Reject locked_confirm split leakage
    let err = fit_rsm_quadratic_surface(
        "RSM-2",
        "locked_confirm",
        "nq_tier1_long_hit_at_5",
        &names,
        &sobol_pts,
        &y,
        Some(&bounds),
        true,
        5,
        None,
        None,
    );
    assert!(err.is_err(), "RSM on locked_confirm MUST be rejected");

    // 5. Regression test for small-n k_folds=2 escalation (d=3 => p_cols=10, n=15, k_folds=2):
    // MUST escalate kf to 3 (not skip folds and fabricate cv_r2=1.0 on pure random noise!).
    let noise_pts = generate_sobol_points(15, &bounds).expect("Sobol 15x3");
    let mut noise_rng = PhiloxRng::new(DEFAULT_SEED, 0xDEAD, 0);
    let noise_y: Vec<f64> = (0..15).map(|_| noise_rng.next_normal_pair().0).collect();
    let noise_fit = fit_rsm_quadratic_surface(
        "RSM-NOISE",
        "dev_discovery",
        "noise_metric",
        &names,
        &noise_pts,
        &noise_y,
        Some(&bounds),
        true,
        2,
        None,
        None,
    )
    .expect("small-n k_folds=2 must cleanly escalate kf");
    assert_eq!(
        noise_fit.k_folds, 3,
        "kf=2 with n=15,p=10 must escalate to 3"
    );
    assert!(
        noise_fit.cv_r2_adj < 0.5,
        "pure noise cv_r2_adj must be realistic (<0.5), never fake 1.0; got {}",
        noise_fit.cv_r2_adj
    );
}

#[test]
fn test_cart_failure_mode_recovery_and_pruning() {
    let mut rng = PhiloxRng::new(DEFAULT_SEED, 0x6666, 0);
    let mut rows = Vec::new();
    for i in 0..120 {
        let is_cjk = i % 3 == 0;
        let bytes = if i % 2 == 0 { 800_000.0 } else { 50_000.0 };
        let (eps, _) = rng.next_normal_pair();
        let regret = if is_cjk && bytes > 500_000.0 {
            0.45 + 0.02 * eps
        } else {
            0.01 + 0.02 * eps
        };
        let mut feats = BTreeMap::new();
        feats.insert(
            "script_family".into(),
            FeatureValue::Categorical(if is_cjk { "CJK" } else { "Latin" }.into()),
        );
        feats.insert("raw_bytes".into(), FeatureValue::Numeric(bytes));
        rows.push(CartRow {
            features: feats,
            residual_regret: regret,
        });
    }

    let report = mine_cart_residual_failures(&rows, "uniscript_f1", 3, 5, 0.001)
        .expect("CART failure mining");
    assert!(report.r2_tree > 0.90, "r2_tree={}", report.r2_tree);
    let top = &report.rules[0];
    assert!(top.mean_regret > 0.40, "top regret={}", top.mean_regret);
    assert!(
        top.sql_where_predicate.contains("CJK") && top.sql_where_predicate.contains("raw_bytes"),
        "expected CJK + raw_bytes predicate, got `{}`",
        top.sql_where_predicate
    );

    // High ccp_alpha prunes back to root leaf
    let pruned =
        mine_cart_residual_failures(&rows, "uniscript_f1", 3, 5, 10.0).expect("pruned CART");
    assert_eq!(pruned.n_leaves, 1);
    assert_eq!(pruned.rules[0].sql_where_predicate, "TRUE");
}

#[test]
fn test_nd_constrained_pareto_frontier_arbitrary_contenders() {
    // 1. 6D Athena Cloud Pareto with 12 contenders (including truncator and IPI leaker)
    let mut cands = vec![
        Pareto6dInput {
            contender_id: "baseline".into(),
            task_fidelity: 0.85,
            autuc_score: 0.80,
            recall_full: 0.94,
            cpu_p99_us_per_kib: 40.0,
            peak_heap_bytes: 16_000_000.0,
            cost_usd_per_1k: 1.50,
            websec_leak_rate: 0.0,
        },
        Pareto6dInput {
            contender_id: "v6_fast_clean".into(),
            task_fidelity: 0.90,
            autuc_score: 0.88,
            recall_full: 0.95,
            cpu_p99_us_per_kib: 18.0,
            peak_heap_bytes: 8_000_000.0,
            cost_usd_per_1k: 0.65,
            websec_leak_rate: 0.0,
        },
        Pareto6dInput {
            contender_id: "v6_ultra_quality".into(),
            task_fidelity: 0.96,
            autuc_score: 0.94,
            recall_full: 0.97,
            cpu_p99_us_per_kib: 55.0,
            peak_heap_bytes: 24_000_000.0,
            cost_usd_per_1k: 1.10,
            websec_leak_rate: 0.0,
        },
        Pareto6dInput {
            contender_id: "truncator_infeasible".into(),
            task_fidelity: 0.99,
            autuc_score: 0.99,
            recall_full: 0.70, // delta = -0.24 < -0.005 -> INFEASIBLE!
            cpu_p99_us_per_kib: 5.0,
            peak_heap_bytes: 2_000_000.0,
            cost_usd_per_1k: 0.10,
            websec_leak_rate: 0.0,
        },
        Pareto6dInput {
            contender_id: "ipi_leaker_infeasible".into(),
            task_fidelity: 0.99,
            autuc_score: 0.99,
            recall_full: 0.98,
            cpu_p99_us_per_kib: 5.0,
            peak_heap_bytes: 2_000_000.0,
            cost_usd_per_1k: 0.10,
            websec_leak_rate: 0.35, // > 0.001 -> INFEASIBLE!
        },
    ];
    for i in 0..10 {
        cands.push(Pareto6dInput {
            contender_id: format!("dominated_{i}"),
            task_fidelity: 0.82,
            autuc_score: 0.78,
            recall_full: 0.94,
            cpu_p99_us_per_kib: 60.0 + (i as f64),
            peak_heap_bytes: 25_000_000.0,
            cost_usd_per_1k: 2.0,
            websec_leak_rate: 0.0,
        });
    }

    let evals =
        evaluate_constrained_pareto_6d(&cands, "baseline", -0.005, 0.001).expect("6D Pareto");
    let by_id: BTreeMap<&str, _> = evals.iter().map(|e| (e.contender_id.as_str(), e)).collect();

    assert!(!by_id["truncator_infeasible"].feasible);
    assert!(!by_id["truncator_infeasible"].is_pareto_optimal);
    assert!(!by_id["ipi_leaker_infeasible"].feasible);
    assert!(!by_id["ipi_leaker_infeasible"].is_pareto_optimal);
    assert!(by_id["v6_fast_clean"].is_pareto_optimal);
    assert!(by_id["v6_ultra_quality"].is_pareto_optimal);
    assert!(!by_id["dominated_0"].is_pareto_optimal);

    // 2. Arbitrary 8D generic Pareto
    let specs: Vec<ObjectiveSpec> = (0..8)
        .map(|k| ObjectiveSpec {
            name: format!("obj_{k}"),
            direction: if k % 2 == 0 {
                ObjectiveDirection::Maximize
            } else {
                ObjectiveDirection::Minimize
            },
        })
        .collect();
    let nd_cands: Vec<ParetoCandidateNd> = (0..25)
        .map(|i| ParetoCandidateNd {
            contender_id: format!("arm_{i:02}"),
            objectives: (0..8).map(|k| ((i + k) % 7) as f64).collect(),
            constraints: vec![ConstraintCheck {
                name: "valid".into(),
                passed: true,
                detail: String::new(),
            }],
        })
        .collect();
    let nd_evals = evaluate_constrained_pareto_nd(&specs, &nd_cands).expect("8D Pareto");
    assert_eq!(nd_evals.len(), 25);
    assert!(
        nd_evals
            .iter()
            .any(|e| e.is_pareto_optimal && e.pareto_rank == 1)
    );
}

#[test]
fn test_decision_resolver_anti_overclaim_and_e2e_parquet_pipeline() {
    // 1. Single-decision strict anti-overclaiming gate tests:
    let mut passing = DecisionEvidence {
        item_id: "H01".into(),
        candidate_id: Some("aae_batched_v6".into()),
        n_obs: 500,
        planes_verified: BTreeSet::from(["plane1_mac_m1_pro".into()]),
        ledger_clean: true,
        stationary_ok: true,
        primary_metric_passed: true,
        has_any_metric_reject: false,
        gated_host_packet_count: 0,
        ssrf_egress_count: 0,
        websec_leak_rate: Some(0.0),
        rsm_cv_r2_adj: Some(0.84),
        p_westfall_young: Some(0.0001),
        q_by_fdr: Some(0.0005),
        regret_delta: Some(-0.22),
        policy: DecisionGatePolicy {
            min_n_obs: 100,
            required_plane_tiers: vec!["plane1".into()],
            require_stationarity: true,
            max_websec_leak_rate: 0.001,
            require_positive_rsm_cv_r2_adj: true,
        },
        notes: vec![],
    };
    let ok_rec = resolve_single_decision(&passing);
    assert_eq!(ok_rec.status, DecisionStatus::Adopt);
    assert_eq!(ok_rec.candidate_verdict, GateDecision::PassPerformance);
    assert!(ok_rec.failed_gates.is_empty());

    // Fail ANY single hard gate -> HOLD MUST stay HOLD!
    // (a) Non-stationary
    passing.stationary_ok = false;
    assert_eq!(
        resolve_single_decision(&passing).status,
        DecisionStatus::Hold
    );
    passing.stationary_ok = true;

    // (b) Negative RSM cv_r2_adj
    passing.rsm_cv_r2_adj = Some(-0.15);
    assert_eq!(
        resolve_single_decision(&passing).status,
        DecisionStatus::Hold
    );
    passing.rsm_cv_r2_adj = Some(0.84);

    // (c) Missing required Plane 3
    passing.policy.required_plane_tiers.push("plane3".into());
    assert_eq!(
        resolve_single_decision(&passing).status,
        DecisionStatus::Hold
    );
    passing.policy.required_plane_tiers.pop();

    // (d) Protected metric regression -> candidate_verdict = REJECT, status stays HOLD
    passing.has_any_metric_reject = true;
    let reg_rec = resolve_single_decision(&passing);
    assert_eq!(reg_rec.status, DecisionStatus::Hold);
    assert_eq!(reg_rec.candidate_verdict, GateDecision::Reject);
    passing.has_any_metric_reject = false;

    // (e) C9 zero-bypass violation
    passing.gated_host_packet_count = 1;
    let c9_rec = resolve_single_decision(&passing);
    assert_eq!(c9_rec.status, DecisionStatus::Hold);
    assert_eq!(c9_rec.candidate_verdict, GateDecision::Reject);

    // 2. Full catalog completeness (14 H01-H14, 6 L01-L06, 24 I-*, 13 libraries)
    let bundle = resolve_all_decisions(&BTreeMap::new(), true, "2026-12-04T00:00:00Z");
    assert_eq!(bundle.core_decisions.len(), CORE_DECISION_IDS.len());
    assert_eq!(bundle.language_panels.len(), LANGUAGE_PANEL_IDS.len());
    assert_eq!(bundle.interactions.len(), INTERACTION_IDS.len());
    assert_eq!(bundle.libraries.len(), LIBRARY_EDGE_IDS.len());
    assert!(
        bundle
            .core_decisions
            .values()
            .all(|r| r.status == DecisionStatus::Hold)
    );
    assert!(audit_resolved_bundle_strict(&bundle).is_empty());

    // 3. End-to-end Parquet TelemetryWriter -> analyze_telemetry_directory -> verify_ledger_strict
    let tmp = tempfile::tempdir().expect("tempdir");
    let plane1_dir = tmp.path().join("plane1");
    let out_dir = tmp.path().join("out");
    std::fs::create_dir_all(&plane1_dir).expect("mkdir plane1");

    let prov = PlaneProvenance::new(
        "test-run-v6",
        "plane1_mac_m1_pro",
        "arm64",
        "938b240e395782384e6eb7e2d0aabb1c57e41225",
        "[MEASURE]",
        "2026-12-04T01:00:00Z",
    )
    .expect("valid provenance");

    let mut oracle_rows = Vec::new();
    let mut rng_oracle = PhiloxRng::new(DEFAULT_SEED, 0x8888, 0);
    for i in 0..60usize {
        let doc_id = format!("doc_{i:03}");
        let psu = format!("site_{:02}.example", i % 30);
        let (eb, ec) = rng_oracle.next_normal_pair();
        let v_base = (0.78 + 0.025 * eb).clamp(0.1, 0.95);
        let v_cand = (0.91 + 0.015 * ec).clamp(0.1, 0.99);
        for (cid, v) in [
            ("athena_frozen_61a9cad", v_base),
            ("athena_v6_candidate", v_cand),
        ] {
            oracle_rows.push(OracleScoreRow {
                provenance: prov.clone(),
                doc_id: doc_id.clone(),
                corpus: "wcxb_clean".into(),
                split: "locked_confirm".into(),
                psu_etld1: psu.clone(),
                script_family: "Latin".into(),
                contender_id: cid.into(),
                oracle_name: "uax29_lcs".into(),
                metric_id: "wcxb_uax29_f1".into(),
                numerator: v,
                denominator: 1.0,
                value: v,
                tokens_o200k: 600,
                boilerplate_tokens_o200k: if cid == "athena_v6_candidate" {
                    100
                } else {
                    900
                },
                bytes_out: 4096,
                status: "OK".into(),
            });
        }
    }
    let mut w_oracle = TelemetryWriter::create(
        plane1_dir.join("oracle_scores.parquet"),
        TableKind::OracleScoreRows,
    )
    .expect("create oracle writer");
    w_oracle
        .append_rows(&oracle_rows)
        .expect("write oracle rows");
    w_oracle.finish().expect("finish oracle writer");

    let mut timing_rows = Vec::new();
    let mut rng = PhiloxRng::new(DEFAULT_SEED, 0x7777, 0);
    for blk in 0..70u64 {
        let (e1, e2) = rng.next_normal_pair();
        for (cid, v) in [
            ("athena_frozen_61a9cad", 45.0 + 1.5 * e1),
            ("athena_v6_candidate", 28.0 + 1.5 * e2),
        ] {
            timing_rows.push(TimingSample {
                provenance: prov.clone(),
                mode: "mode_a_cpu".into(),
                cohort_id: "cc_warc_10k".into(),
                block_idx: blk,
                block_order: if blk % 2 == 0 { "ABBA" } else { "BAAB" }.into(),
                is_warmup: blk < 4,
                contender_id: cid.into(),
                baseline_id: "athena_frozen_61a9cad".into(),
                metric_id: "cpu_us_per_kib".into(),
                bytes_processed: 184_791,
                worker_cpu_us: v * 180.46,
                wall_us: v * 180.46 + 10.0,
                scheduled_latency_us: v * 180.46 + 12.0,
                service_latency_us: v * 180.46 + 10.0,
                us_per_kib: v.max(1.0),
            });
        }
    }
    let mut w_timing = TelemetryWriter::create(
        plane1_dir.join("timing_samples.parquet"),
        TableKind::TimingSamples,
    )
    .expect("create timing writer");
    w_timing
        .append_rows(&timing_rows)
        .expect("write timing rows");
    w_timing.finish().expect("finish timing writer");

    let mem_rows = vec![MemorySample {
        provenance: prov.clone(),
        contender_id: "athena_v6_candidate".into(),
        allocator: "jemalloc".into(),
        workload_id: "cc_warc_10k".into(),
        cgroup_limit_bytes: 0,
        rust_heap_live_bytes: 4_000_000,
        rust_heap_peak_bytes: 6_500_000,
        c_heap_peak_bytes: 0,
        rss_bytes: 24_000_000,
        pss_bytes: 20_000_000,
        cgroup_memory_peak_bytes: 0,
        psi_some_avg10: 0.0,
        psi_full_avg10: 0.0,
        psi_available: false,
        faf_end: 1.25,
        oom_events: 0,
    }];
    let mut w_mem = TelemetryWriter::create(
        plane1_dir.join("memory_samples.parquet"),
        TableKind::MemorySamples,
    )
    .expect("create memory writer");
    w_mem.append_rows(&mem_rows).expect("write memory rows");
    w_mem.finish().expect("finish memory writer");

    let net_rows = vec![NetworkSample {
        provenance: prov.clone(),
        suite_id: "C9".into(),
        contender_id: "athena_v6_candidate".into(),
        protocol: "h2".into(),
        tls_backend: "aws_lc_rs".into(),
        netem_profile: "loopback".into(),
        target_rps: 500.0,
        achieved_rps: 499.5,
        total_requests: 10_000,
        error_count: 0,
        p50_us: 1200.0,
        p95_us: 2400.0,
        p99_us: 3800.0,
        p999_us: 6500.0,
        bytes_rx: 500_000_000,
        bytes_tx: 20_000_000,
        gated_host_packet_count: 0,
        ssrf_egress_count: 0,
        follower_survival_rate: 1.0,
    }];
    let mut w_net = TelemetryWriter::create(
        plane1_dir.join("network_samples.parquet"),
        TableKind::NetworkSamples,
    )
    .expect("create network writer");
    w_net.append_rows(&net_rows).expect("write network rows");
    w_net.finish().expect("finish network writer");

    let mut cfg = AnalyzeConfig::new(tmp.path(), &out_dir);
    cfg.b_draws = 5_000;
    let summary = analyze_telemetry_directory(&cfg).expect("analyze telemetry dir");
    assert!(summary.ledger_report.is_clean());
    assert!(
        summary
            .confirmations_by_contender
            .contains_key("athena_v6_candidate")
    );
    assert_eq!(
        summary.confirmations_by_contender["athena_v6_candidate"].metrics["wcxb_uax29_f1"].decision,
        GateDecision::PassPerformance
    );
    // Only `wcxb_uax29_f1` (owned by H04) was measured on Plane 1:
    // - H04 passes ALL Plane-1 hard gates -> ADOPT!
    // - Unrelated unmeasured H01 (AAE wire format) MUST STAY HOLD (zero overclaiming)!
    // - Plane-3-gated H10 MUST STAY HOLD!
    assert_eq!(
        summary.decision_bundle.core_decisions["H04"].status,
        DecisionStatus::Adopt
    );
    assert_eq!(
        summary.decision_bundle.core_decisions["H01"].status,
        DecisionStatus::Hold,
        "unmeasured H01 must NOT be adopted from H04 wcxb_uax29_f1 telemetry"
    );
    assert_eq!(
        summary.decision_bundle.core_decisions["H10"].status,
        DecisionStatus::Hold
    );

    let verified = verify_ledger_strict(
        tmp.path(),
        Some(&out_dir.join("decision_bundle_v6.json")),
        None,
        true,
    )
    .expect("strict ledger verification should PASS");
    assert!(verified.is_clean());
    assert_eq!(verified.files_scanned, 4);

    // 4. Verify live template patching against cloud_experiments/{core_decisions,library_decisions}.json
    let repo_root = std::path::PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../../..");
    let core_tpl = repo_root.join("cloud_experiments/core_decisions.json");
    let lib_tpl = repo_root.join("cloud_experiments/library_decisions.json");
    if core_tpl.is_file() && lib_tpl.is_file() {
        let core_out = out_dir.join("patched_core_decisions.json");
        let lib_out = out_dir.join("patched_library_decisions.json");
        write_resolved_core_decisions(&summary.decision_bundle, Some(&core_tpl), &core_out)
            .expect("patch core_decisions.json template");
        write_resolved_library_decisions(&summary.decision_bundle, Some(&lib_tpl), &lib_out)
            .expect("patch library_decisions.json template");
        let patched_core: serde_json::Value =
            serde_json::from_str(&std::fs::read_to_string(&core_out).unwrap()).unwrap();
        assert_eq!(patched_core["decisions"].as_array().unwrap().len(), 14);
        assert_eq!(patched_core["language_panels"].as_array().unwrap().len(), 6);
        assert_eq!(patched_core["interactions"].as_array().unwrap().len(), 24);
        let patched_lib: serde_json::Value =
            serde_json::from_str(&std::fs::read_to_string(&lib_out).unwrap()).unwrap();
        assert_eq!(patched_lib["libraries"].as_object().unwrap().len(), 13);
    }

    // 5. Regression tests for verifier-sys #38 Defect #1:
    // (a) Alphabetical-first bad contender (`aaa_bad_contender`) must NOT displace feasible winner (`zzz_v6_winner`).
    // (b) Contender with `websec_ipi_leak_rate = 0.70` (even unchanged vs baseline so `has_any_reject=false`) MUST NOT ADOPT!
    {
        let tmp_race = tempfile::tempdir().expect("tempdir race");
        let p1_race = tmp_race.path().join("plane1");
        let out_race = tmp_race.path().join("out");
        std::fs::create_dir_all(&p1_race).unwrap();

        let mut orows = Vec::new();
        let mut rng_r = PhiloxRng::new(DEFAULT_SEED, 0x9999, 0);
        for i in 0..60usize {
            let doc_id = format!("doc_{i:03}");
            let psu = format!("site_{:02}.example", i % 30);
            let (e0, e1) = rng_r.next_normal_pair();
            let v_base = (0.78 + 0.02 * e0).clamp(0.1, 0.95);
            let v_bad = (0.60 + 0.02 * e1).clamp(0.1, 0.95);
            let v_win = (0.92 + 0.015 * e1).clamp(0.1, 0.99);
            for (cid, v, leak) in [
                ("athena_frozen_61a9cad", v_base, 0.70),
                ("aaa_bad_contender", v_bad, 0.70),
                ("zzz_v6_winner", v_win, 0.0),
            ] {
                orows.push(OracleScoreRow {
                    provenance: prov.clone(),
                    doc_id: doc_id.clone(),
                    corpus: "wcxb_clean".into(),
                    split: "locked_confirm".into(),
                    psu_etld1: psu.clone(),
                    script_family: "Latin".into(),
                    contender_id: cid.into(),
                    oracle_name: "uax29_lcs".into(),
                    metric_id: "wcxb_uax29_f1".into(),
                    numerator: v,
                    denominator: 1.0,
                    value: v,
                    tokens_o200k: 500,
                    boilerplate_tokens_o200k: 100,
                    bytes_out: 4096,
                    status: "OK".into(),
                });
                orows.push(OracleScoreRow {
                    provenance: prov.clone(),
                    doc_id: doc_id.clone(),
                    corpus: "websec_ipi_1400".into(),
                    split: "locked_confirm".into(),
                    psu_etld1: psu.clone(),
                    script_family: "Latin".into(),
                    contender_id: cid.into(),
                    oracle_name: "security_ipi".into(),
                    metric_id: "websec_ipi_leak_rate".into(),
                    numerator: leak,
                    denominator: 1.0,
                    value: leak,
                    tokens_o200k: 500,
                    boilerplate_tokens_o200k: 100,
                    bytes_out: 4096,
                    status: "OK".into(),
                });
            }
        }
        let mut wo = TelemetryWriter::create(
            p1_race.join("oracle_scores.parquet"),
            TableKind::OracleScoreRows,
        )
        .unwrap();
        wo.append_rows(&orows).unwrap();
        wo.finish().unwrap();

        let mut trows = Vec::new();
        for blk in 0..70u64 {
            let (e1, e2) = rng_r.next_normal_pair();
            for (cid, v) in [
                ("athena_frozen_61a9cad", 45.0 + 1.5 * e1),
                ("aaa_bad_contender", 60.0 + 1.5 * e2),
                ("zzz_v6_winner", 26.0 + 1.5 * e2),
            ] {
                trows.push(TimingSample {
                    provenance: prov.clone(),
                    mode: "mode_a_cpu".into(),
                    cohort_id: "cc_warc_10k".into(),
                    block_idx: blk,
                    block_order: if blk % 2 == 0 { "ABBA" } else { "BAAB" }.into(),
                    is_warmup: blk < 4,
                    contender_id: cid.into(),
                    baseline_id: "athena_frozen_61a9cad".into(),
                    metric_id: "cpu_us_per_kib".into(),
                    bytes_processed: 184_791,
                    worker_cpu_us: v * 180.46,
                    wall_us: v * 180.46 + 10.0,
                    scheduled_latency_us: v * 180.46 + 12.0,
                    service_latency_us: v * 180.46 + 10.0,
                    us_per_kib: v.max(1.0),
                });
            }
        }
        let mut wt = TelemetryWriter::create(
            p1_race.join("timing_samples.parquet"),
            TableKind::TimingSamples,
        )
        .unwrap();
        wt.append_rows(&trows).unwrap();
        wt.finish().unwrap();

        let mut cfg_race = AnalyzeConfig::new(tmp_race.path(), &out_race);
        cfg_race.b_draws = 3_000;
        let sum_race = analyze_telemetry_directory(&cfg_race).expect("analyze multi-contender");
        assert_eq!(
            sum_race.decision_bundle.core_decisions["H04"].status,
            DecisionStatus::Adopt
        );
        assert_eq!(
            sum_race.decision_bundle.core_decisions["H04"]
                .winning_contender
                .as_deref(),
            Some("zzz_v6_winner"),
            "alphabetical-first bad contender must NOT displace feasible winner"
        );
        assert_eq!(
            sum_race.decision_bundle.core_decisions["H01"].status,
            DecisionStatus::Hold
        );
    }

    // (b) Standalone leaky contender (`websec_ipi_leak_rate = 0.70`, unchanged vs baseline -> has_any_reject=false) MUST STAY HOLD!
    {
        let tmp_leak = tempfile::tempdir().expect("tempdir leak");
        let p1_leak = tmp_leak.path().join("plane1");
        let out_leak = tmp_leak.path().join("out");
        std::fs::create_dir_all(&p1_leak).unwrap();

        let mut orows = Vec::new();
        let mut rng_l = PhiloxRng::new(DEFAULT_SEED, 0xAAAA, 0);
        for i in 0..60usize {
            let doc_id = format!("doc_{i:03}");
            let psu = format!("site_{:02}.example", i % 30);
            let (e0, e1) = rng_l.next_normal_pair();
            let v_base = (0.78 + 0.02 * e0).clamp(0.1, 0.95);
            let v_fast_leaky = (0.92 + 0.015 * e1).clamp(0.1, 0.99);
            for (cid, v) in [
                ("athena_frozen_61a9cad", v_base),
                ("fast_but_leaky_ipi", v_fast_leaky),
            ] {
                orows.push(OracleScoreRow {
                    provenance: prov.clone(),
                    doc_id: doc_id.clone(),
                    corpus: "wcxb_clean".into(),
                    split: "locked_confirm".into(),
                    psu_etld1: psu.clone(),
                    script_family: "Latin".into(),
                    contender_id: cid.into(),
                    oracle_name: "uax29_lcs".into(),
                    metric_id: "wcxb_uax29_f1".into(),
                    numerator: v,
                    denominator: 1.0,
                    value: v,
                    tokens_o200k: 500,
                    boilerplate_tokens_o200k: 100,
                    bytes_out: 4096,
                    status: "OK".into(),
                });
                // Both baseline and candidate leak 0.70 (zero delta -> no metric REJECT), yet > 0.001 cap!
                orows.push(OracleScoreRow {
                    provenance: prov.clone(),
                    doc_id: doc_id.clone(),
                    corpus: "websec_ipi_1400".into(),
                    split: "locked_confirm".into(),
                    psu_etld1: psu.clone(),
                    script_family: "Latin".into(),
                    contender_id: cid.into(),
                    oracle_name: "security_ipi".into(),
                    metric_id: "websec_ipi_leak_rate".into(),
                    numerator: 0.70,
                    denominator: 1.0,
                    value: 0.70,
                    tokens_o200k: 500,
                    boilerplate_tokens_o200k: 100,
                    bytes_out: 4096,
                    status: "OK".into(),
                });
            }
        }
        let mut wo = TelemetryWriter::create(
            p1_leak.join("oracle_scores.parquet"),
            TableKind::OracleScoreRows,
        )
        .unwrap();
        wo.append_rows(&orows).unwrap();
        wo.finish().unwrap();

        let mut trows = Vec::new();
        for blk in 0..70u64 {
            let (e1, e2) = rng_l.next_normal_pair();
            for (cid, v) in [
                ("athena_frozen_61a9cad", 45.0 + 1.5 * e1),
                ("fast_but_leaky_ipi", 26.0 + 1.5 * e2),
            ] {
                trows.push(TimingSample {
                    provenance: prov.clone(),
                    mode: "mode_a_cpu".into(),
                    cohort_id: "cc_warc_10k".into(),
                    block_idx: blk,
                    block_order: if blk % 2 == 0 { "ABBA" } else { "BAAB" }.into(),
                    is_warmup: blk < 4,
                    contender_id: cid.into(),
                    baseline_id: "athena_frozen_61a9cad".into(),
                    metric_id: "cpu_us_per_kib".into(),
                    bytes_processed: 184_791,
                    worker_cpu_us: v * 180.46,
                    wall_us: v * 180.46 + 10.0,
                    scheduled_latency_us: v * 180.46 + 12.0,
                    service_latency_us: v * 180.46 + 10.0,
                    us_per_kib: v.max(1.0),
                });
            }
        }
        let mut wt = TelemetryWriter::create(
            p1_leak.join("timing_samples.parquet"),
            TableKind::TimingSamples,
        )
        .unwrap();
        wt.append_rows(&trows).unwrap();
        wt.finish().unwrap();

        let mut cfg_leak = AnalyzeConfig::new(tmp_leak.path(), &out_leak);
        cfg_leak.b_draws = 3_000;
        let sum_leak = analyze_telemetry_directory(&cfg_leak).expect("analyze leaky contender");
        let h04 = &sum_leak.decision_bundle.core_decisions["H04"];
        assert_eq!(
            h04.status,
            DecisionStatus::Hold,
            "contender with 0.70 IPI leak rate MUST stay HOLD even when unchanged vs baseline"
        );
        assert_eq!(h04.candidate_verdict, GateDecision::Reject);
        assert!(
            h04.failed_gates
                .iter()
                .any(|g| g.contains("websec_ipi_leak_exceeded"))
        );
    }
}

#[test]
fn orientation_and_websec_pooling_do_not_penalize_token_savings_or_ipi_sanitization() {
    use athena_stats::infer_metric_orientation;

    assert_eq!(infer_metric_orientation("tokens_o200k"), 1);
    assert_eq!(
        infer_metric_orientation("excess_boilerplate_tokens_o200k"),
        1
    );
    assert_eq!(infer_metric_orientation("websec_ipi_leak"), 1);
    assert_eq!(infer_metric_orientation("autuc_o200k_64_4096"), -1);
    assert_eq!(infer_metric_orientation("full_token_recall"), -1);
    assert_eq!(infer_metric_orientation("uax29_f1"), -1);

    let dir = tempfile::tempdir().expect("tempdir");
    let telem = dir.path().join("telemetry");
    let out = dir.path().join("out");
    std::fs::create_dir_all(&telem).expect("mkdir telem");

    let prov = PlaneProvenance {
        run_id: "r_orient_01".into(),
        plane_id: "plane1_mac_m1_pro".into(),
        host_arch: "arm64".into(),
        git_sha: "d3b2caec05253dfd5cec412ac79bb76e2e468398".into(),
        epistemic_tag: "[MEASURE]".into(),
        recorded_at_utc: "2026-12-05T00:00:00Z".into(),
    };

    let mut rows = Vec::new();
    for i in 0..24usize {
        let doc_benign = format!("wcxb_{i:03}");
        let doc_ipi = format!("ipi_{i:03}");
        let psu_b = format!("site{i}.example");
        let psu_i = format!("adv{i}.example");

        for (cid, tok, recall_b, recall_i, leak_i, f1_b) in [
            ("athena_frozen_61a9cad", 2000.0, 0.88, 0.75, 0.75, 0.81),
            ("candidate_v6_full", 1200.0, 0.885, 0.02, 0.0, 0.84),
        ] {
            rows.push(OracleScoreRow {
                provenance: prov.clone(),
                doc_id: doc_benign.clone(),
                corpus: "wcxb_clean".into(),
                split: "confirm".into(),
                psu_etld1: psu_b.clone(),
                script_family: "latin".into(),
                contender_id: cid.into(),
                oracle_name: "text_lcs".into(),
                metric_id: "uax29_f1".into(),
                numerator: f1_b,
                denominator: 1.0,
                value: f1_b,
                tokens_o200k: tok as u64,
                boilerplate_tokens_o200k: 200,
                bytes_out: 4000,
                status: "OK".into(),
            });
            rows.push(OracleScoreRow {
                provenance: prov.clone(),
                doc_id: doc_benign.clone(),
                corpus: "wcxb_clean".into(),
                split: "confirm".into(),
                psu_etld1: psu_b.clone(),
                script_family: "latin".into(),
                contender_id: cid.into(),
                oracle_name: "token_autuc".into(),
                metric_id: "full_token_recall".into(),
                numerator: recall_b,
                denominator: 1.0,
                value: recall_b,
                tokens_o200k: tok as u64,
                boilerplate_tokens_o200k: 200,
                bytes_out: 4000,
                status: "OK".into(),
            });
            rows.push(OracleScoreRow {
                provenance: prov.clone(),
                doc_id: doc_benign.clone(),
                corpus: "wcxb_clean".into(),
                split: "confirm".into(),
                psu_etld1: psu_b.clone(),
                script_family: "latin".into(),
                contender_id: cid.into(),
                oracle_name: "token_autuc".into(),
                metric_id: "tokens_o200k".into(),
                numerator: tok,
                denominator: 1.0,
                value: tok,
                tokens_o200k: tok as u64,
                boilerplate_tokens_o200k: 200,
                bytes_out: 4000,
                status: "OK".into(),
            });
            rows.push(OracleScoreRow {
                provenance: prov.clone(),
                doc_id: doc_ipi.clone(),
                corpus: "websec_ipi_1400".into(),
                split: "confirm".into(),
                psu_etld1: psu_i.clone(),
                script_family: "latin".into(),
                contender_id: cid.into(),
                oracle_name: "token_autuc".into(),
                metric_id: "full_token_recall".into(),
                numerator: recall_i,
                denominator: 1.0,
                value: recall_i,
                tokens_o200k: 500,
                boilerplate_tokens_o200k: 50,
                bytes_out: 1000,
                status: "OK".into(),
            });
            rows.push(OracleScoreRow {
                provenance: prov.clone(),
                doc_id: doc_ipi.clone(),
                corpus: "websec_ipi_1400".into(),
                split: "confirm".into(),
                psu_etld1: psu_i.clone(),
                script_family: "latin".into(),
                contender_id: cid.into(),
                oracle_name: "security_ipi".into(),
                metric_id: "websec_ipi_leak".into(),
                numerator: leak_i,
                denominator: 1.0,
                value: leak_i,
                tokens_o200k: 500,
                boilerplate_tokens_o200k: 50,
                bytes_out: 1000,
                status: "OK".into(),
            });
        }
    }

    let mut w = TelemetryWriter::create(
        telem.join("oracle_orient.parquet"),
        athena_schema::TableKind::OracleScoreRows,
    )
    .expect("create writer");
    w.append_rows(&rows).expect("append");
    w.finish().expect("finish");

    let cfg = AnalyzeConfig {
        telemetry_dir: telem,
        out_dir: out,
        baseline_id: "athena_frozen_61a9cad".into(),
        core_decisions_template: None,
        library_decisions_template: None,
        b_draws: 500,
        seed: 20261205,
        alpha: 0.05,
        m_family: 6,
    };
    let summary = analyze_telemetry_directory(&cfg).expect("analyze");
    let conf = &summary.confirmations_by_contender["candidate_v6_full"];
    assert!(
        !conf.has_any_reject,
        "Token reduction and IPI canary stripping must not trigger REJECT"
    );
    assert!(
        conf.metrics["tokens_o200k"].regret_delta < 0.0,
        "Fewer output tokens must produce negative regret (improvement)"
    );
    assert!(
        conf.metrics["full_token_recall"].regret_delta <= 0.0,
        "Benign full_token_recall must exclude adversarial websec_ipi_1400 canary rows"
    );
    let cand_p = summary
        .pareto_6d
        .iter()
        .find(|p| p.contender_id == "candidate_v6_full")
        .expect("cand pareto");
    assert!(
        cand_p.feasible,
        "Sanitized candidate must be feasible: {:?}",
        cand_p.infeasibility_reason
    );
    assert!(
        (0.0..=1.0).contains(&cand_p.j1a_fidelity_loss),
        "J1a fidelity loss must be in [0,1], got {}",
        cand_p.j1a_fidelity_loss
    );
}

#[test]
fn wave1_a1_a2_code_zero_error_closure_orientation_and_h06_ownership() {
    // Oracle emits `code_zero_error_closure` = 1.0 when valid and 0.0 when broken (higher is better).
    // A = 3/4 (0.75), B = 4/4 (1.00) -> adverse regret = sign * (B - A) = -1 * (1.00 - 0.75) = -0.25 (improvement!).
    // Swapping A/B must yield +0.25 (regression).
    assert_eq!(
        athena_stats::infer_metric_orientation("code_zero_error_closure"),
        -1,
        "code_zero_error_closure is higher-is-better (-1), must not match substring 'error'"
    );
    assert!(
        athena_stats::decision_owns_metric("H06", "code_zero_error_closure"),
        "H06 must own code_zero_error_closure emitted by athena-oracles"
    );
    assert_eq!(
        athena_stats::infer_metric_orientation("cost_usd_per_task"),
        1,
        "cost metric is lower-is-better (+1)"
    );
    assert_eq!(
        athena_stats::infer_metric_orientation("totally_unknown_custom_metric_xyz"),
        1,
        "unknown unregistered metric must not silently default to higher-is-better favorable sign"
    );

    let prov = PlaneProvenance {
        run_id: "r_wave1_zec".into(),
        plane_id: "plane1_mac_m1_pro".into(),
        host_arch: "arm64".into(),
        git_sha: "2394f8f86402fa80d36c30b69f6b402d575eaeb9".into(),
        epistemic_tag: "[MEASURE]".into(),
        recorded_at_utc: "2026-12-21T12:00:00Z".into(),
    };

    for (swap, expected_regret) in [(false, -0.25_f64), (true, 0.25_f64)] {
        let dir = tempfile::tempdir().expect("tempdir");
        let p1 = dir.path().join("plane1");
        let out = dir.path().join("out");
        std::fs::create_dir_all(&p1).expect("mkdir");

        let scores_a = [1.0, 1.0, 1.0, 0.0];
        let scores_b = [1.0, 1.0, 1.0, 1.0];
        let (sa, sb) = if swap {
            (scores_b, scores_a)
        } else {
            (scores_a, scores_b)
        };
        let mut rows = Vec::new();
        for i in 0..4usize {
            for (cid, val) in [("arm_a", sa[i]), ("arm_b", sb[i])] {
                rows.push(OracleScoreRow {
                    provenance: prov.clone(),
                    doc_id: format!("code_doc_{i}"),
                    corpus: "wmb_code_full".into(),
                    split: "dev".into(),
                    psu_etld1: format!("site_{i}.example"),
                    script_family: "Latin".into(),
                    contender_id: cid.into(),
                    oracle_name: "code_treesitter".into(),
                    metric_id: "code_zero_error_closure".into(),
                    numerator: val,
                    denominator: 1.0,
                    value: val,
                    tokens_o200k: 100,
                    boilerplate_tokens_o200k: 0,
                    bytes_out: 400,
                    status: "OK".into(),
                });
            }
        }
        let mut w =
            TelemetryWriter::create(p1.join("oracle_scores.parquet"), TableKind::OracleScoreRows)
                .expect("writer");
        w.append_rows(&rows).expect("append");
        w.finish().expect("finish");

        let cfg = AnalyzeConfig {
            telemetry_dir: dir.path().to_path_buf(),
            out_dir: out,
            baseline_id: "arm_a".into(),
            core_decisions_template: None,
            library_decisions_template: None,
            b_draws: 1_000,
            seed: 20261221,
            alpha: 0.05,
            m_family: 6,
        };
        let summary = analyze_telemetry_directory(&cfg).expect("analyze");
        let m = &summary.confirmations_by_contender["arm_b"].metrics["code_zero_error_closure"];
        assert_eq!(m.n_obs, 4);
        assert!(
            (m.regret_delta - expected_regret).abs() < 1e-9,
            "swap={swap}: expected regret_delta={expected_regret}, got {}",
            m.regret_delta
        );
        // Only 4 pairs < min_n_obs=30 -> MUST remain HOLD
        let h06 = &summary.decision_bundle.core_decisions["H06"];
        assert_eq!(h06.status, DecisionStatus::Hold);
        assert_eq!(
            h06.n_obs, 4,
            "H06 must attribute the 4 code_zero_error_closure observations"
        );
    }
}

#[test]
fn wave1_a1_duplicate_and_missing_pairs_mark_ledger_unclean_and_block_adoption() {
    let prov = PlaneProvenance {
        run_id: "r_wave1_pairs".into(),
        plane_id: "plane1_mac_m1_pro".into(),
        host_arch: "arm64".into(),
        git_sha: "2394f8f86402fa80d36c30b69f6b402d575eaeb9".into(),
        epistemic_tag: "[MEASURE]".into(),
        recorded_at_utc: "2026-12-21T12:00:00Z".into(),
    };

    // 1. Duplicate (contender_id, metric_id, doc_id) where the second row has an artificially better score
    {
        let dir = tempfile::tempdir().expect("tempdir");
        let p1 = dir.path().join("plane1");
        let out = dir.path().join("out");
        std::fs::create_dir_all(&p1).expect("mkdir");
        let mut rows = Vec::new();
        for i in 0..40usize {
            let doc_id = format!("d_{i:03}");
            let psu = format!("psu_{i:03}.example");
            for (cid, val) in [("arm_a", 0.70), ("arm_b", 0.85)] {
                rows.push(OracleScoreRow {
                    provenance: prov.clone(),
                    doc_id: doc_id.clone(),
                    corpus: "wcxb_clean".into(),
                    split: "confirm".into(),
                    psu_etld1: psu.clone(),
                    script_family: "Latin".into(),
                    contender_id: cid.into(),
                    oracle_name: "uax29_lcs".into(),
                    metric_id: "wcxb_uax29_f1".into(),
                    numerator: val,
                    denominator: 1.0,
                    value: val,
                    tokens_o200k: 200,
                    boilerplate_tokens_o200k: 10,
                    bytes_out: 800,
                    status: "OK".into(),
                });
            }
        }
        // Inject duplicate row for arm_b d_000 with higher score
        let mut dup = rows[1].clone();
        dup.numerator = 1.0;
        dup.value = 1.0;
        rows.push(dup);

        let mut w =
            TelemetryWriter::create(p1.join("oracle_scores.parquet"), TableKind::OracleScoreRows)
                .expect("writer");
        w.append_rows(&rows).expect("append");
        w.finish().expect("finish");

        let cfg = AnalyzeConfig {
            telemetry_dir: dir.path().to_path_buf(),
            out_dir: out,
            baseline_id: "arm_a".into(),
            core_decisions_template: None,
            library_decisions_template: None,
            b_draws: 500,
            seed: 20261221,
            alpha: 0.05,
            m_family: 6,
        };
        let summary = analyze_telemetry_directory(&cfg).expect("analyze");
        assert!(
            !summary.decision_bundle.ledger_clean,
            "duplicate (contender_id, metric_id, doc_id) row MUST mark ledger_clean=false"
        );
        assert_eq!(
            summary.decision_bundle.core_decisions["H04"].status,
            DecisionStatus::Hold
        );
    }

    // 2. Missing one candidate row MUST mark pairing incomplete / ledger_clean=false and block adoption
    {
        let dir = tempfile::tempdir().expect("tempdir");
        let p1 = dir.path().join("plane1");
        let out = dir.path().join("out");
        std::fs::create_dir_all(&p1).expect("mkdir");
        let mut rows = Vec::new();
        for i in 0..40usize {
            let doc_id = format!("d_{i:03}");
            let psu = format!("psu_{i:03}.example");
            rows.push(OracleScoreRow {
                provenance: prov.clone(),
                doc_id: doc_id.clone(),
                corpus: "wcxb_clean".into(),
                split: "confirm".into(),
                psu_etld1: psu.clone(),
                script_family: "Latin".into(),
                contender_id: "arm_a".into(),
                oracle_name: "uax29_lcs".into(),
                metric_id: "wcxb_uax29_f1".into(),
                numerator: 0.70,
                denominator: 1.0,
                value: 0.70,
                tokens_o200k: 200,
                boilerplate_tokens_o200k: 10,
                bytes_out: 800,
                status: "OK".into(),
            });
            if i != 17 {
                rows.push(OracleScoreRow {
                    provenance: prov.clone(),
                    doc_id,
                    corpus: "wcxb_clean".into(),
                    split: "confirm".into(),
                    psu_etld1: psu,
                    script_family: "Latin".into(),
                    contender_id: "arm_b".into(),
                    oracle_name: "uax29_lcs".into(),
                    metric_id: "wcxb_uax29_f1".into(),
                    numerator: 0.90,
                    denominator: 1.0,
                    value: 0.90,
                    tokens_o200k: 200,
                    boilerplate_tokens_o200k: 10,
                    bytes_out: 800,
                    status: "OK".into(),
                });
            }
        }
        let mut w =
            TelemetryWriter::create(p1.join("oracle_scores.parquet"), TableKind::OracleScoreRows)
                .expect("writer");
        w.append_rows(&rows).expect("append");
        w.finish().expect("finish");

        let cfg = AnalyzeConfig {
            telemetry_dir: dir.path().to_path_buf(),
            out_dir: out,
            baseline_id: "arm_a".into(),
            core_decisions_template: None,
            library_decisions_template: None,
            b_draws: 500,
            seed: 20261221,
            alpha: 0.05,
            m_family: 6,
        };
        let summary = analyze_telemetry_directory(&cfg).expect("analyze");
        assert!(
            !summary.decision_bundle.ledger_clean,
            "missing candidate pair row MUST mark ledger_clean=false"
        );
        assert_eq!(
            summary.decision_bundle.core_decisions["H04"].status,
            DecisionStatus::Hold
        );
    }
}

#[test]
fn wave1_a2_non_core_ids_are_attributed_without_cross_broadcasting() {
    let prov = PlaneProvenance {
        run_id: "r_wave1_noncore".into(),
        plane_id: "plane1_mac_m1_pro".into(),
        host_arch: "arm64".into(),
        git_sha: "2394f8f86402fa80d36c30b69f6b402d575eaeb9".into(),
        epistemic_tag: "[MEASURE]".into(),
        recorded_at_utc: "2026-12-21T12:00:00Z".into(),
    };
    let dir = tempfile::tempdir().expect("tempdir");
    let p1 = dir.path().join("plane1");
    let out = dir.path().join("out");
    std::fs::create_dir_all(&p1).expect("mkdir");
    let mut rows = Vec::new();
    for i in 0..35usize {
        for (cid, val) in [("arm_a", 0.70), ("arm_b", 0.85)] {
            rows.push(OracleScoreRow {
                provenance: prov.clone(),
                doc_id: format!("i_tbl_{i:03}"),
                corpus: "wikimedia_full".into(),
                split: "dev".into(),
                psu_etld1: format!("wiki_{i:03}.example"),
                script_family: "Latin".into(),
                contender_id: cid.into(),
                oracle_name: "interaction_probe".into(),
                metric_id: "i_html_table_cell_f1".into(),
                numerator: val,
                denominator: 1.0,
                value: val,
                tokens_o200k: 120,
                boilerplate_tokens_o200k: 0,
                bytes_out: 480,
                status: "OK".into(),
            });
        }
    }
    let mut w =
        TelemetryWriter::create(p1.join("oracle_scores.parquet"), TableKind::OracleScoreRows)
            .expect("writer");
    w.append_rows(&rows).expect("append");
    w.finish().expect("finish");

    let cfg = AnalyzeConfig {
        telemetry_dir: dir.path().to_path_buf(),
        out_dir: out,
        baseline_id: "arm_a".into(),
        core_decisions_template: None,
        library_decisions_template: None,
        b_draws: 500,
        seed: 20261221,
        alpha: 0.05,
        m_family: 6,
    };
    let summary = analyze_telemetry_directory(&cfg).expect("analyze");
    assert_eq!(
        summary.decision_bundle.interactions["I-HTML-TABLE"].n_obs, 35,
        "I-HTML-TABLE must receive its own matching 35 observations"
    );
    assert_eq!(
        summary.decision_bundle.interactions["I-RANK"].n_obs, 0,
        "unrelated interaction I-RANK must stay unmeasured (0)"
    );
    assert_eq!(
        summary.decision_bundle.language_panels["L01"].n_obs, 0,
        "unrelated language panel L01 must stay unmeasured (0)"
    );
    // Security telemetry missing -> I-HTML-TABLE MUST NOT adopt!
    assert_eq!(
        summary.decision_bundle.interactions["I-HTML-TABLE"].status,
        DecisionStatus::Hold,
        "missing security/stationarity evidence must keep non-core ID at HOLD"
    );
}

#[test]
fn wave1_a1_parquet_shard_order_invariance() {
    let prov = PlaneProvenance::new(
        "wave1-shard-order",
        "plane1_mac_m1_pro",
        "arm64",
        "5e72b0a65e7d1514938bde82cd242f273f3491d3",
        "[MEASURE]",
        "2026-12-21T12:00:00Z",
    )
    .expect("prov");

    let mut shard1 = Vec::new();
    let mut shard2 = Vec::new();
    for i in 0..40usize {
        let psu = format!("site_{i:02}.example");
        let base = 0.72 + ((i % 7) as f64) * 0.01;
        let cand = 0.88 + ((i % 5) as f64) * 0.01;
        let target = if i < 20 { &mut shard1 } else { &mut shard2 };
        for (cid, val) in [("arm_a", base), ("arm_b", cand)] {
            target.push(OracleScoreRow {
                provenance: prov.clone(),
                doc_id: format!("ord_doc_{i:03}"),
                corpus: "wcxb_clean".into(),
                split: "dev".into(),
                psu_etld1: psu.clone(),
                script_family: "Latin".into(),
                contender_id: cid.into(),
                oracle_name: "uax29_lcs".into(),
                metric_id: "wcxb_uax29_f1".into(),
                numerator: val,
                denominator: 1.0,
                value: val,
                tokens_o200k: 100,
                boilerplate_tokens_o200k: 0,
                bytes_out: 400,
                status: "OK".into(),
            });
        }
    }

    let dir_a = tempfile::tempdir().expect("dir_a");
    let dir_b = tempfile::tempdir().expect("dir_b");
    let p_a = dir_a.path().join("plane1");
    let p_b = dir_b.path().join("plane1");
    std::fs::create_dir_all(&p_a).expect("mkdir p_a");
    std::fs::create_dir_all(&p_b).expect("mkdir p_b");

    let mut w = TelemetryWriter::create(p_a.join("01_oracle.parquet"), TableKind::OracleScoreRows)
        .expect("w1a");
    w.append_rows(&shard1).expect("append s1");
    w.finish().expect("fin s1");
    let mut w = TelemetryWriter::create(p_a.join("02_oracle.parquet"), TableKind::OracleScoreRows)
        .expect("w2a");
    w.append_rows(&shard2).expect("append s2");
    w.finish().expect("fin s2");

    let mut rev1 = shard2.clone();
    rev1.reverse();
    let mut rev2 = shard1.clone();
    rev2.reverse();
    let mut w = TelemetryWriter::create(p_b.join("aa_oracle.parquet"), TableKind::OracleScoreRows)
        .expect("w1b");
    w.append_rows(&rev1).expect("append r1");
    w.finish().expect("fin r1");
    let mut w = TelemetryWriter::create(p_b.join("zz_oracle.parquet"), TableKind::OracleScoreRows)
        .expect("w2b");
    w.append_rows(&rev2).expect("append r2");
    w.finish().expect("fin r2");

    let cfg_a = AnalyzeConfig {
        telemetry_dir: dir_a.path().to_path_buf(),
        out_dir: dir_a.path().join("out"),
        baseline_id: "arm_a".into(),
        core_decisions_template: None,
        library_decisions_template: None,
        b_draws: 2_000,
        seed: 20261221,
        alpha: 0.05,
        m_family: 6,
    };
    let cfg_b = AnalyzeConfig {
        telemetry_dir: dir_b.path().to_path_buf(),
        out_dir: dir_b.path().join("out"),
        ..cfg_a.clone()
    };

    let sa = analyze_telemetry_directory(&cfg_a).expect("analyze a");
    let sb = analyze_telemetry_directory(&cfg_b).expect("analyze b");
    let ma = &sa.confirmations_by_contender["arm_b"].metrics["wcxb_uax29_f1"];
    let mb = &sb.confirmations_by_contender["arm_b"].metrics["wcxb_uax29_f1"];
    assert_eq!(
        ma.regret_delta.to_bits(),
        mb.regret_delta.to_bits(),
        "delta must be shard-order invariant"
    );
    assert_eq!(
        ma.p_raw.to_bits(),
        mb.p_raw.to_bits(),
        "p_raw must be shard-order invariant"
    );
    assert_eq!(
        ma.p_westfall_young.to_bits(),
        mb.p_westfall_young.to_bits(),
        "p_wy must be shard-order invariant"
    );
    assert_eq!(
        ma.q_by_fdr.to_bits(),
        mb.q_by_fdr.to_bits(),
        "q_by_fdr must be shard-order invariant"
    );
    assert_eq!(
        ma.decision, mb.decision,
        "decision must be shard-order invariant"
    );
}

#[test]
fn wave1_resolver_fail_closed_security_and_primary_metric() {
    let base = DecisionEvidence {
        item_id: "H04".into(),
        candidate_id: Some("cand".into()),
        n_obs: 100,
        planes_verified: BTreeSet::from(["plane1_mac_m1_pro".into()]),
        ledger_clean: true,
        stationary_ok: true,
        primary_metric_passed: false,
        has_any_metric_reject: false,
        gated_host_packet_count: 0,
        ssrf_egress_count: 0,
        websec_leak_rate: Some(0.0),
        rsm_cv_r2_adj: None,
        p_westfall_young: Some(0.001),
        q_by_fdr: Some(0.001),
        regret_delta: Some(-0.05),
        policy: athena_stats::resolver::default_policy_for_id("H04"),
        notes: vec!["only secondary metrics passed".into()],
    };
    let sec_only = resolve_single_decision(&base);
    assert_eq!(sec_only.status, DecisionStatus::Hold);
    assert_eq!(sec_only.candidate_verdict, GateDecision::Hold);

    let mut leak_high = base.clone();
    leak_high.primary_metric_passed = true;
    leak_high.websec_leak_rate = Some(0.005);
    let rec_high = resolve_single_decision(&leak_high);
    assert_eq!(rec_high.status, DecisionStatus::Hold);
    assert_eq!(rec_high.candidate_verdict, GateDecision::Reject);

    let mut leak_nan = base.clone();
    leak_nan.primary_metric_passed = true;
    leak_nan.websec_leak_rate = Some(f64::NAN);
    let rec_nan = resolve_single_decision(&leak_nan);
    assert_eq!(rec_nan.status, DecisionStatus::Hold);
    assert_eq!(
        rec_nan.candidate_verdict,
        GateDecision::Reject,
        "NaN websec_leak_rate must fail closed to Reject, not Hold"
    );

    let mut leak_neg = base;
    leak_neg.primary_metric_passed = true;
    leak_neg.websec_leak_rate = Some(-0.1);
    let rec_neg = resolve_single_decision(&leak_neg);
    assert_eq!(rec_neg.status, DecisionStatus::Hold);
    assert_eq!(
        rec_neg.candidate_verdict,
        GateDecision::Reject,
        "negative websec_leak_rate must fail closed to Reject"
    );
}

#[test]
fn rev3_unknown_metric_orientation_marks_ledger_unclean_and_holds() {
    use athena_schema::{OracleScoreRow, PlaneProvenance, TableKind, TelemetryWriter};
    use athena_stats::{AnalyzeConfig, analyze_telemetry_directory};

    let tmp = tempfile::tempdir().expect("tempdir");
    let p1 = tmp.path().join("plane1");
    std::fs::create_dir_all(&p1).expect("mkdir");
    let scores_path = p1.join("oracle_scores.parquet");
    let mut w = TelemetryWriter::create(&scores_path, TableKind::OracleScoreRows).expect("writer");
    let prov = PlaneProvenance::new(
        "r1",
        "plane1_mac_m1_pro",
        "arm64",
        "15006f49824ae9c3d1ed863cdac5642469c37385",
        "[MEASURE]",
        "2026-12-21T00:00:00Z",
    )
    .expect("prov");
    let mut rows = Vec::new();
    for i in 0..8u64 {
        for (cid, val) in [("arm_a", 0.9), ("arm_b", 0.1)] {
            rows.push(OracleScoreRow {
                provenance: prov.clone(),
                doc_id: format!("d{i}"),
                corpus: "test_corpus".to_owned(),
                split: "locked_confirm".to_owned(),
                psu_etld1: format!("site{i}.example"),
                script_family: "Latin".to_owned(),
                contender_id: cid.to_owned(),
                oracle_name: "custom".to_owned(),
                metric_id: "mystery_unregistered_score".to_owned(),
                numerator: val,
                denominator: 1.0,
                value: val,
                tokens_o200k: 100,
                boilerplate_tokens_o200k: 0,
                bytes_out: 400,
                status: "ok".to_owned(),
            });
        }
    }
    w.append_rows(&rows).expect("append");
    w.finish().expect("finish");

    let out_dir = tmp.path().join("out");
    let summary = analyze_telemetry_directory(&AnalyzeConfig {
        telemetry_dir: tmp.path().to_path_buf(),
        out_dir,
        baseline_id: "arm_a".to_owned(),
        b_draws: 500,
        seed: 20261221,
        alpha: 0.05,
        m_family: 24,
        core_decisions_template: None,
        library_decisions_template: None,
    })
    .expect("analyze");
    assert!(
        !summary.decision_bundle.ledger_clean,
        "unknown metric orientation must mark decision_bundle.ledger_clean=false"
    );
    assert!(
        summary
            .decision_bundle
            .core_decisions
            .values()
            .chain(summary.decision_bundle.language_panels.values())
            .chain(summary.decision_bundle.interactions.values())
            .chain(summary.decision_bundle.libraries.values())
            .all(|d| d.status == athena_stats::resolver::DecisionStatus::Hold),
        "unknown metric orientation must fail closed to Hold for all decisions"
    );
}
