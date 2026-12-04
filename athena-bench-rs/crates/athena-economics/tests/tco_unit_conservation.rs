#![forbid(unsafe_code)]

use std::path::PathBuf;
use std::time::Instant;

use athena_economics::{
    ComputeTopology, DEFAULT_MC_SEED, DEFAULT_MONTE_CARLO_TRIALS, EgressPath,
    EmpiricalByteDistribution, GceFamily, GcePricingModel, GcpRegion, GcsWriteLayout,
    InternetEgressTier, LLM_TOKEN_TIERS_USD_PER_1M, MonteCarloConfig, RedisTier, SkuCatalog,
    TRAFFIC_SCALES_MONTHLY, TcoScenario, erlang_c_probability, erlang_c_required_servers,
    evaluate_tco_7layer, simulate_tco_monte_carlo,
};
use athena_schema::{PlaneProvenance, TableKind, TelemetryWriter, verify_cross_plane_ledger};
use rust_decimal::Decimal;

fn live_skus_path() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../../data/gcp_live_skus_v6.json")
}

fn dec(s: &str) -> Decimal {
    Decimal::from_str_exact(s).expect("valid exact decimal literal")
}

#[test]
fn test_live_sku_catalog_reconciles_all_194_skus_and_exact_tiers() {
    let catalog = SkuCatalog::load_from_path(live_skus_path()).expect("load 194 live SKUs");
    assert_eq!(catalog.len(), 194, "expected exact 194 live GCP SKUs");
    assert_eq!(catalog.snapshot_blake3.len(), 64);

    let by_region = catalog.counts_by_region_scope();
    assert_eq!(by_region["us-central1"], 86);
    assert_eq!(by_region["asia-southeast1"], 86);
    assert_eq!(by_region["global"], 20);

    let by_cat = catalog.counts_by_category();
    assert_eq!(by_cat["compute_engine"], 89);
    assert_eq!(by_cat["storage"], 50);
    assert_eq!(by_cat["networking"], 32);
    assert_eq!(by_cat["cloud_run"], 15);
    assert_eq!(by_cat["observability_security"], 8);

    // Exact live rate assertions matching plan baselines bit-for-bit in Decimal
    assert_eq!(
        catalog
            .get("gce.c4.cpu.on_demand.us-central1")
            .unwrap()
            .unit_price_usd,
        dec("0.03465")
    );
    assert_eq!(
        catalog
            .get("gce.c4.ram.on_demand.us-central1")
            .unwrap()
            .unit_price_usd,
        dec("0.003938")
    );
    assert_eq!(
        catalog
            .get("gce.c4a.cpu.on_demand.us-central1")
            .unwrap()
            .unit_price_usd,
        dec("0.03086")
    );
    assert_eq!(
        catalog
            .get("gce.c4a.ram.on_demand.us-central1")
            .unwrap()
            .unit_price_usd,
        dec("0.00351")
    );
    assert_eq!(
        catalog
            .get("net.cloud_nat.data_processing.global")
            .unwrap()
            .unit_price_usd,
        dec("0.045")
    );
    assert_eq!(
        catalog
            .get("obs.cloud_logging.ingestion.global")
            .unwrap()
            .unit_price_usd,
        dec("0.50")
    );
    assert_eq!(
        catalog
            .get("obs.cloud_logging.vended_logs.global")
            .unwrap()
            .unit_price_usd,
        dec("0.25")
    );

    // Exact progressive tiered billing checks (zero float drift!):
    // 1. Cloud Run Requests (>2M free, $0.40 per 1M)
    assert_eq!(
        catalog
            .price_tiered("cloud_run.requests.global", dec("1000000"))
            .unwrap(),
        Decimal::ZERO
    );
    assert_eq!(
        catalog
            .price_tiered("cloud_run.requests.global", dec("10000000"))
            .unwrap(),
        dec("3.20")
    );

    // 2. Premium Internet Egress US->Americas: 0-1 GiB free, 1-1024 $0.12, 1024-10240 $0.11, >10240 $0.08
    let prem_20k = catalog
        .price_tiered(
            "net.egress.internet_premium.us-central1_to_americas",
            dec("20000"),
        )
        .unwrap();
    let expected_prem_20k =
        dec("1023") * dec("0.12") + dec("9216") * dec("0.11") + dec("9760") * dec("0.08");
    assert_eq!(prem_20k, expected_prem_20k);

    // 3. Standard Internet Egress US: 0-200 GiB free, 200-10240 $0.085, 10240-153600 $0.065, >153600 $0.045
    assert_eq!(
        catalog
            .price_tiered("net.egress.internet_standard.us-central1", dec("200"))
            .unwrap(),
        Decimal::ZERO
    );
    assert_eq!(
        catalog
            .price_tiered("net.egress.internet_standard.us-central1", dec("1200"))
            .unwrap(),
        dec("85.00")
    );

    // 4. GCS Class A ops (>5k free, $0.05/10k)
    assert_eq!(
        catalog
            .price_tiered("storage.gcs.class_a_ops_regional.global", dec("1000000"))
            .unwrap(),
        dec("4.975")
    );

    // 5. Secret Manager access ops (>10k free, $0.03/10k)
    assert_eq!(
        catalog
            .price_tiered("sec.secret_manager.access_ops.global", dec("1000000"))
            .unwrap(),
        dec("2.97")
    );

    // 6. Cloud Logging ingestion (>50 GiB free, $0.50/GiB)
    assert_eq!(
        catalog
            .price_tiered("obs.cloud_logging.ingestion.global", dec("150"))
            .unwrap(),
        dec("50.00")
    );
}

#[test]
fn test_zero_2500x_unit_mismatch_and_anti_toy_32kib_guard() {
    let catalog = SkuCatalog::load_from_path(live_skus_path()).expect("load SKUs");

    // 1. Explicitly reject Phase-A's broken 32 KiB toy page assumption!
    let mut toy_scen = TcoScenario::athena_v6_default(10_000_000, dec("3.00"));
    toy_scen.byte_dist.mean_uncompressed_kib = 32.0;
    assert!(
        evaluate_tco_7layer(&catalog, &toy_scen).is_err(),
        "32 KiB toy page assumption MUST be rejected"
    );

    // 2. Verify CC-MAIN-2026-43 empirical byte distribution mean is exact 180.46 KiB (5.64x larger than 32 KiB)
    let cc = EmpiricalByteDistribution::cc_main_2026_43();
    let decile_mean: f64 = cc.decile_kib.iter().sum::<f64>() / 10.0;
    assert!((decile_mean - 180.46).abs() < 1e-9);
    assert!((cc.mean_uncompressed_kib / 32.0 - 5.639_375).abs() < 1e-4);

    // 3. Exact unit conservation across all 4 traffic scales (zero 2,500x discrepancy!)
    for &scale in &TRAFFIC_SCALES_MONTHLY {
        let scen = TcoScenario::athena_v6_default(scale, dec("3.00"));
        let res = evaluate_tco_7layer(&catalog, &scen).expect("evaluate 7-layer TCO");
        res.verify_conservation()
            .expect("exact decimal conservation");
        let k_reqs = Decimal::from(scale) / Decimal::from(1000u64);
        let recomputed_per_1k = res.total_monthly_usd / k_reqs;
        assert!(
            (res.usd_per_1k_requests - recomputed_per_1k).abs() < dec("0.000000001"),
            "unit mismatch at scale={scale}: {} vs {recomputed_per_1k}",
            res.usd_per_1k_requests
        );
        // Verify USD per verified grounded answer strictly exceeds USD per raw request when yield < 1
        let raw_per_req = res.total_monthly_usd / Decimal::from(scale);
        assert!(res.usd_per_verified_grounded_answer > raw_per_req);
    }
}

#[test]
fn test_7layer_conservation_across_all_scales_regions_topologies_and_llm_tiers() {
    let catalog = SkuCatalog::load_from_path(live_skus_path()).expect("load SKUs");
    let prov = PlaneProvenance::new(
        "tco-conservation-test",
        "plane1_mac_m1_pro",
        "arm64",
        "938b240e395782384e6eb7e2d0aabb1c57e41225",
        "[DERIVED]",
        "2026-12-04T01:00:00Z",
    )
    .expect("valid provenance");

    let topologies = vec![
        ComputeTopology::Gce {
            family: GceFamily::C4,
            pricing: GcePricingModel::OnDemand,
            vcpus_per_vm: 16,
            ram_gib_per_vm: 64,
            min_vms: 2,
        },
        ComputeTopology::Gce {
            family: GceFamily::C4a,
            pricing: GcePricingModel::Spot,
            vcpus_per_vm: 16,
            ram_gib_per_vm: 64,
            min_vms: 2,
        },
        ComputeTopology::Gce {
            family: GceFamily::N4,
            pricing: GcePricingModel::Cud1Y,
            vcpus_per_vm: 16,
            ram_gib_per_vm: 64,
            min_vms: 2,
        },
        ComputeTopology::Gce {
            family: GceFamily::E2,
            pricing: GcePricingModel::Cud3Y,
            vcpus_per_vm: 16,
            ram_gib_per_vm: 64,
            min_vms: 2,
        },
        ComputeTopology::CloudRunRequestBased {
            vcpu_per_instance: 2.0,
            ram_gib_per_instance: 2.0,
            concurrency: 32,
            min_instances: 2,
            cold_start_ms: 250.0,
            cold_start_rate: 0.002,
        },
        ComputeTopology::CloudRunInstanceBased {
            vcpu_per_instance: 2.0,
            ram_gib_per_instance: 2.0,
            concurrency: 32,
            min_instances: 2,
        },
        ComputeTopology::GkeAutopilot {
            arm64: true,
            pod_vcpu: 4.0,
            pod_ram_gib: 16.0,
            cluster_count: 1,
            min_pods: 2,
        },
        ComputeTopology::GkeAutopilot {
            arm64: false,
            pod_vcpu: 4.0,
            pod_ram_gib: 16.0,
            cluster_count: 1,
            min_pods: 2,
        },
    ];

    let mut validated_count = 0usize;
    for region in [GcpRegion::UsCentral1, GcpRegion::AsiaSoutheast1] {
        for &scale in &TRAFFIC_SCALES_MONTHLY {
            for &llm_str in &LLM_TOKEN_TIERS_USD_PER_1M {
                let llm_dec = dec(llm_str);
                for topo in &topologies {
                    let mut scen = TcoScenario::athena_v6_default(scale, llm_dec);
                    scen.region = region;
                    scen.topology = topo.clone();
                    scen.scenario_id = format!(
                        "{}_{}_{scale}_llm{llm_str}",
                        topo.topology_label(),
                        region.as_str()
                    );
                    let bd = evaluate_tco_7layer(&catalog, &scen).expect("eval TCO");
                    bd.verify_conservation().expect("exact conservation");
                    let row = bd
                        .to_cost_projection_row(prov.clone())
                        .expect("athena-schema CostProjectionRow validation");
                    assert!(row.total_monthly_usd > 0.0);
                    validated_count += 1;
                }
            }
        }
    }
    assert_eq!(validated_count, 2 * 4 * 4 * 8);
}

#[test]
fn test_strict_monotonicity_across_all_7_layers_and_architectures() {
    let catalog = SkuCatalog::load_from_path(live_skus_path()).expect("load SKUs");

    // 1. Traffic scale monotonicity: 1M < 10M < 100M < 1B
    let totals_by_scale: Vec<Decimal> = TRAFFIC_SCALES_MONTHLY
        .iter()
        .map(|&s| {
            evaluate_tco_7layer(&catalog, &TcoScenario::athena_v6_default(s, dec("3.00")))
                .unwrap()
                .total_monthly_usd
        })
        .collect();
    for w in totals_by_scale.windows(2) {
        assert!(
            w[0] < w[1],
            "cost must strictly grow with traffic: {} vs {}",
            w[0],
            w[1]
        );
    }

    // 2. Layer 1 ISA & commitment ordering: C4A ARM64 < C4 x86_64 (~10.92% cheaper!), 3Y CUD < 1Y CUD < On-Demand, Spot < On-Demand
    let eval_gce = |fam, prc| {
        let mut s = TcoScenario::athena_v6_default(100_000_000, dec("3.00"));
        s.topology = ComputeTopology::Gce {
            family: fam,
            pricing: prc,
            vcpus_per_vm: 16,
            ram_gib_per_vm: 64,
            min_vms: 2,
        };
        evaluate_tco_7layer(&catalog, &s)
            .unwrap()
            .layer1_compute_usd
    };
    let c4_od = eval_gce(GceFamily::C4, GcePricingModel::OnDemand);
    let c4a_od = eval_gce(GceFamily::C4a, GcePricingModel::OnDemand);
    let c4a_1y = eval_gce(GceFamily::C4a, GcePricingModel::Cud1Y);
    let c4a_3y = eval_gce(GceFamily::C4a, GcePricingModel::Cud3Y);
    let c4a_spot = eval_gce(GceFamily::C4a, GcePricingModel::Spot);
    assert!(
        c4a_od < c4_od,
        "Axion C4A ({c4a_od}) must be cheaper than C4 ({c4_od})"
    );
    assert!(c4a_3y < c4a_1y && c4a_1y < c4a_od);
    assert!(c4a_spot < c4a_od);

    // 3. Layer 1 Allocator FAF_end monotonicity (glibc 60x bloat >> jemalloc 1.2x!)
    let mut s_jem = TcoScenario::athena_v6_default(1_000_000_000, dec("3.00"));
    s_jem.per_doc_peak_ram_mib = 12.0;
    s_jem.allocator_faf_end = 1.2;
    let mut s_glibc = s_jem.clone();
    s_glibc.allocator_faf_end = 60.0;
    let l1_jem = evaluate_tco_7layer(&catalog, &s_jem)
        .unwrap()
        .layer1_compute_usd;
    let l1_glibc = evaluate_tco_7layer(&catalog, &s_glibc)
        .unwrap()
        .layer1_compute_usd;
    assert!(
        l1_glibc > l1_jem,
        "60x allocator FAF_end bloat ({l1_glibc}) MUST increase RAM-coupled Layer 1 cost vs jemalloc ({l1_jem})"
    );

    // 4. Layer 2 Networking: Cloud NAT ($0.045/GiB) > Direct External IP >= Direct VPC Egress ($0); Premium > Standard
    let mut s_nat = TcoScenario::athena_v6_default(100_000_000, dec("3.00"));
    s_nat.egress_path = EgressPath::CloudNat { num_static_ips: 2 };
    let mut s_dir_ip = s_nat.clone();
    s_dir_ip.egress_path = EgressPath::DirectExternalIp;
    let mut s_dir_vpc = s_nat.clone();
    s_dir_vpc.egress_path = EgressPath::DirectVpcEgress;

    let l2_nat = evaluate_tco_7layer(&catalog, &s_nat)
        .unwrap()
        .layer2_network_usd;
    let l2_dir_ip = evaluate_tco_7layer(&catalog, &s_dir_ip)
        .unwrap()
        .layer2_network_usd;
    let l2_dir_vpc = evaluate_tco_7layer(&catalog, &s_dir_vpc)
        .unwrap()
        .layer2_network_usd;
    assert!(l2_nat > l2_dir_ip && l2_dir_ip >= l2_dir_vpc);

    let mut s_prem = s_dir_vpc.clone();
    s_prem.internet_egress_tier = InternetEgressTier::Premium;
    let l2_prem = evaluate_tco_7layer(&catalog, &s_prem)
        .unwrap()
        .layer2_network_usd;
    assert!(
        l2_prem > l2_dir_vpc,
        "Premium egress ({l2_prem}) must exceed Standard ({l2_dir_vpc})"
    );

    // 5. Layer 3 Acquisition: Headless browser & proxy increase Layer 3 cost; Accept: text/markdown lowers wire bytes
    let mut s_no_browser = TcoScenario::athena_v6_default(10_000_000, dec("3.00"));
    s_no_browser.acquisition.headless_browser_fraction = 0.0;
    let mut s_browser = s_no_browser.clone();
    s_browser.acquisition.headless_browser_fraction = 0.25;
    assert!(
        evaluate_tco_7layer(&catalog, &s_browser)
            .unwrap()
            .layer3_acquisition_usd
            > evaluate_tco_7layer(&catalog, &s_no_browser)
                .unwrap()
                .layer3_acquisition_usd
    );

    // 6. Layer 4 Storage: Per-Object GCS Class A >> Sharded Parquet Class A; Memorystore Redis & LSSD add cost
    let mut s_sharded = TcoScenario::athena_v6_default(100_000_000, dec("3.00"));
    s_sharded.storage_cache.gcs_layout = GcsWriteLayout::ShardedParquet {
        docs_per_shard: 1000,
    };
    let mut s_per_obj = s_sharded.clone();
    s_per_obj.storage_cache.gcs_layout = GcsWriteLayout::PerObject;
    let l4_sharded = evaluate_tco_7layer(&catalog, &s_sharded)
        .unwrap()
        .layer4_storage_cache_usd;
    let l4_per_obj = evaluate_tco_7layer(&catalog, &s_per_obj)
        .unwrap()
        .layer4_storage_cache_usd;
    assert!(
        l4_per_obj > l4_sharded + dec("100"),
        "Per-object GCS writes ({l4_per_obj}) must dramatically exceed Sharded Parquet ({l4_sharded})"
    );
    let mut s_redis = s_sharded.clone();
    s_redis.storage_cache.redis_tier = RedisTier::StandardHaM2;
    s_redis.storage_cache.redis_capacity_gib = 16;
    assert!(
        evaluate_tco_7layer(&catalog, &s_redis)
            .unwrap()
            .layer4_storage_cache_usd
            > l4_sharded
    );

    // 7. Layer 5 Observability/Security: Uncached Secret Manager >> Cached Secret Manager
    let mut s_sec_cached = TcoScenario::athena_v6_default(10_000_000, dec("3.00"));
    s_sec_cached.observability.secret_manager_cached = true;
    let mut s_sec_uncached = s_sec_cached.clone();
    s_sec_uncached.observability.secret_manager_cached = false;
    assert!(
        evaluate_tco_7layer(&catalog, &s_sec_uncached)
            .unwrap()
            .layer5_observability_sec_usd
            > evaluate_tco_7layer(&catalog, &s_sec_cached)
                .unwrap()
                .layer5_observability_sec_usd
    );

    // 8. Layer 6 Downstream LLM Boilerplate Token Tax exact formula & monotonicity
    let mut prev_l6 = Decimal::ZERO;
    for &tier in &LLM_TOKEN_TIERS_USD_PER_1M {
        let mut s = TcoScenario::athena_v6_default(10_000_000, dec(tier));
        s.excess_boilerplate_tokens_per_req = 2_000;
        let l6 = evaluate_tco_7layer(&catalog, &s)
            .unwrap()
            .layer6_llm_token_tax_usd;
        // 10M * 2,000 / 1M = 20,000 million tokens -> 20,000 * tier
        assert_eq!(l6, dec("20000") * dec(tier));
        assert!(l6 > prev_l6);
        prev_l6 = l6;
    }

    // 9. Layer 7 Reliability Tax: broken SingleFlight follower survival (0.10) >> fixed (0.99)
    let mut s_rel_good = TcoScenario::athena_v6_default(10_000_000, dec("3.00"));
    s_rel_good.reliability.follower_survival_rate = 0.99;
    let mut s_rel_storm = s_rel_good.clone();
    s_rel_storm.reliability.follower_survival_rate = 0.10;
    assert!(
        evaluate_tco_7layer(&catalog, &s_rel_storm)
            .unwrap()
            .layer7_reliability_tax_usd
            > evaluate_tco_7layer(&catalog, &s_rel_good)
                .unwrap()
                .layer7_reliability_tax_usd
    );

    // 10. Grounded-answer yield monotonicity
    let mut s_hi_yield = TcoScenario::athena_v6_default(10_000_000, dec("3.00"));
    s_hi_yield.grounded_answer_yield = 0.95;
    let mut s_lo_yield = s_hi_yield.clone();
    s_lo_yield.grounded_answer_yield = 0.45;
    assert!(
        evaluate_tco_7layer(&catalog, &s_lo_yield)
            .unwrap()
            .usd_per_verified_grounded_answer
            > evaluate_tco_7layer(&catalog, &s_hi_yield)
                .unwrap()
                .usd_per_verified_grounded_answer
    );

    // 11. Erlang-C sanity checks
    assert_eq!(erlang_c_probability(4, 5.0), 1.0);
    let c_req = erlang_c_required_servers(10.0, 0.05, 0.75);
    assert!(c_req >= 14);
    assert!(erlang_c_probability(c_req, 10.0) <= 0.05);
}

#[test]
fn test_10k_trial_monte_carlo_determinism_and_parquet_roundtrip() {
    let catalog = SkuCatalog::load_from_path(live_skus_path()).expect("load SKUs");
    let scen = TcoScenario::athena_v6_default(100_000_000, dec("3.00"));
    let cfg = MonteCarloConfig {
        n_trials: DEFAULT_MONTE_CARLO_TRIALS,
        seed: DEFAULT_MC_SEED,
        ..MonteCarloConfig::default()
    };

    let t0 = Instant::now();
    let rep1 = simulate_tco_monte_carlo(&catalog, &scen, cfg).expect("10k MC run 1");
    let elapsed = t0.elapsed();
    eprintln!(
        "[TIMING] 10k-trial Monte Carlo 7-layer Decimal TCO: {:.2} ms",
        elapsed.as_secs_f64() * 1000.0
    );
    let rep2 = simulate_tco_monte_carlo(&catalog, &scen, cfg).expect("10k MC run 2");

    // Bit-for-bit determinism across parallel runs
    assert_eq!(rep1, rep2);
    assert_eq!(rep1.n_trials, 10_000);

    // Quantile monotonicity
    let s = &rep1.total_monthly_usd;
    assert!(s.p05 <= s.p50 && s.p50 <= s.p90 && s.p90 <= s.p95 && s.p95 <= s.p99);
    assert!(
        s.p05 < s.p99,
        "Monte Carlo spread must be strictly positive"
    );

    // Median trial satisfies exact Decimal conservation & writes cleanly to Parquet + ledger check!
    rep1.median_trial_breakdown.verify_conservation().unwrap();
    let prov = PlaneProvenance::new(
        "mc-tco-test",
        "plane1_mac_m1_pro",
        "arm64",
        "938b240e395782384e6eb7e2d0aabb1c57e41225",
        "[DERIVED]",
        "2026-12-04T01:05:00Z",
    )
    .expect("valid provenance");
    let row = rep1
        .to_cost_projection_row(prov.clone())
        .expect("valid CostProjectionRow");

    let tmp = tempfile::tempdir().expect("tempdir");
    let p1 = tmp.path().join("plane1");
    std::fs::create_dir_all(&p1).unwrap();
    let out_file = p1.join("cost_projections.parquet");
    let mut writer = TelemetryWriter::create(&out_file, TableKind::CostProjectionRows)
        .expect("create TelemetryWriter");
    writer
        .append_rows(&[row])
        .expect("append CostProjectionRow");
    let receipt = writer.finish().expect("finish Parquet");
    assert_eq!(receipt.rows_written, 1);

    let ledger = verify_cross_plane_ledger(tmp.path()).expect("verify ledger");
    assert!(ledger.is_clean(), "violations={:?}", ledger.violations);
    assert_eq!(ledger.total_rows, 1);
}
