#![forbid(unsafe_code)]

//! CLI binary for `athena-economics`:
//! - `athena-economics reconcile-skus --skus <JSON>`
//! - `athena-economics simulate --skus <JSON> --out-dir <DIR> [--trials 10000] [--seed 20261111] [--region us-central1|asia-southeast1|both]`

use std::env;
use std::fs;
use std::path::PathBuf;
use std::process::ExitCode;

use athena_economics::{
    ComputeTopology, DEFAULT_MC_SEED, DEFAULT_MONTE_CARLO_TRIALS, EgressPath, GceFamily,
    GcePricingModel, GcpRegion, InternetEgressTier, LLM_TOKEN_TIERS_USD_PER_1M, MonteCarloConfig,
    SkuCatalog, TRAFFIC_SCALES_MONTHLY, TcoScenario, simulate_tco_monte_carlo,
};
use athena_schema::{PlaneProvenance, TelemetryWriter};
use rust_decimal::Decimal;

fn print_usage() {
    eprintln!(
        "athena-economics (Athena-CloudBench v6)\n\
         USAGE:\n\
           athena-economics reconcile-skus --skus <JSON>\n\
           athena-economics simulate --skus <JSON> --out-dir <DIR> [--trials <N>] [--seed <U64>] \\\n\
                                     [--region us-central1|asia-southeast1|both] [--git-sha <SHA>]"
    );
}

fn next_arg(args: &[String], idx: &mut usize, flag: &str) -> Result<String, String> {
    *idx += 1;
    args.get(*idx)
        .cloned()
        .ok_or_else(|| format!("missing value after `{flag}`"))
}

fn run_cli() -> Result<(), String> {
    let args: Vec<String> = env::args().collect();
    if args.len() < 2 {
        print_usage();
        return Err("missing subcommand (`reconcile-skus` or `simulate`)".into());
    }

    match args[1].as_str() {
        "-h" | "--help" => {
            print_usage();
            Ok(())
        }
        "reconcile-skus" => {
            let mut skus_path: Option<PathBuf> = None;
            let mut i = 2;
            while i < args.len() {
                match args[i].as_str() {
                    "--skus" => {
                        skus_path = Some(PathBuf::from(next_arg(&args, &mut i, "--skus")?));
                    }
                    other => {
                        return Err(format!("unknown argument for `reconcile-skus`: `{other}`"));
                    }
                }
                i += 1;
            }
            let sp = skus_path.ok_or("`reconcile-skus` requires `--skus <JSON>`")?;
            let catalog = SkuCatalog::load_from_path(&sp).map_err(|e| e.to_string())?;
            println!(
                "athena-economics reconcile-skus PASS: total_skus={} blake3={} categories={:?} regions={:?}",
                catalog.len(),
                catalog.snapshot_blake3,
                catalog.counts_by_category(),
                catalog.counts_by_region_scope()
            );
            Ok(())
        }
        "simulate" => {
            let mut skus_path: Option<PathBuf> = None;
            let mut out_dir: Option<PathBuf> = None;
            let mut n_trials = DEFAULT_MONTE_CARLO_TRIALS;
            let mut seed = DEFAULT_MC_SEED;
            let mut region_arg = "both".to_owned();
            let mut git_sha = "938b240e395782384e6eb7e2d0aabb1c57e41225".to_owned();

            let mut i = 2;
            while i < args.len() {
                match args[i].as_str() {
                    "--skus" => {
                        skus_path = Some(PathBuf::from(next_arg(&args, &mut i, "--skus")?));
                    }
                    "--out-dir" => {
                        out_dir = Some(PathBuf::from(next_arg(&args, &mut i, "--out-dir")?));
                    }
                    "--trials" => {
                        let v = next_arg(&args, &mut i, "--trials")?;
                        n_trials = v
                            .parse::<usize>()
                            .map_err(|e| format!("invalid --trials `{v}`: {e}"))?;
                    }
                    "--seed" => {
                        let v = next_arg(&args, &mut i, "--seed")?;
                        seed = v
                            .parse::<u64>()
                            .map_err(|e| format!("invalid --seed `{v}`: {e}"))?;
                    }
                    "--region" => {
                        region_arg = next_arg(&args, &mut i, "--region")?;
                    }
                    "--git-sha" => {
                        git_sha = next_arg(&args, &mut i, "--git-sha")?;
                    }
                    other => return Err(format!("unknown argument for `simulate`: `{other}`")),
                }
                i += 1;
            }

            let sp = skus_path.ok_or("`simulate` requires `--skus <JSON>`")?;
            let odir = out_dir.ok_or("`simulate` requires `--out-dir <DIR>`")?;
            let catalog = SkuCatalog::load_from_path(&sp).map_err(|e| e.to_string())?;

            let regions = match region_arg.as_str() {
                "us-central1" => vec![GcpRegion::UsCentral1],
                "asia-southeast1" => vec![GcpRegion::AsiaSoutheast1],
                "both" => vec![GcpRegion::UsCentral1, GcpRegion::AsiaSoutheast1],
                other => {
                    return Err(format!(
                        "invalid --region `{other}` (expected us-central1, asia-southeast1, or both)"
                    ));
                }
            };

            let mc_cfg = MonteCarloConfig {
                n_trials,
                seed,
                ..MonteCarloConfig::default()
            };
            let provenance = PlaneProvenance::new(
                "athena-economics-v6-sim",
                "plane1_mac_m1_pro",
                "arm64",
                git_sha,
                "[DERIVED]",
                "2026-12-04T00:00:00Z",
            )
            .map_err(|e| e.to_string())?;

            let mut reports = Vec::new();
            let mut parquet_rows = Vec::new();

            for region in regions {
                for &scale in &TRAFFIC_SCALES_MONTHLY {
                    for &llm_str in &LLM_TOKEN_TIERS_USD_PER_1M {
                        let llm_dec =
                            Decimal::from_str_exact(llm_str).map_err(|e| e.to_string())?;
                        // Representative architecture comparison matrix across GCE C4A, GCE C4+NAT, Cloud Run Direct VPC
                        let mut c4a = TcoScenario::athena_v6_default(scale, llm_dec);
                        c4a.region = region;
                        c4a.scenario_id =
                            format!("c4a_directip_{}_{scale}_llm{llm_str}", region.as_str());

                        let mut c4_nat = TcoScenario::athena_v6_default(scale, llm_dec);
                        c4_nat.region = region;
                        c4_nat.topology = ComputeTopology::Gce {
                            family: GceFamily::C4,
                            pricing: GcePricingModel::OnDemand,
                            vcpus_per_vm: 16,
                            ram_gib_per_vm: 64,
                            min_vms: 2,
                        };
                        c4_nat.egress_path = EgressPath::CloudNat { num_static_ips: 2 };
                        c4_nat.internet_egress_tier = InternetEgressTier::Premium;
                        c4_nat.scenario_id =
                            format!("c4_cloudnat_{}_{scale}_llm{llm_str}", region.as_str());

                        let mut cr_direct = TcoScenario::athena_v6_default(scale, llm_dec);
                        cr_direct.region = region;
                        cr_direct.topology = ComputeTopology::CloudRunRequestBased {
                            vcpu_per_instance: 2.0,
                            ram_gib_per_instance: 2.0,
                            concurrency: 32,
                            min_instances: 2,
                            cold_start_ms: 250.0,
                            cold_start_rate: 0.002,
                        };
                        cr_direct.egress_path = EgressPath::DirectVpcEgress;
                        cr_direct.scenario_id = format!(
                            "cloudrun_directvpc_{}_{scale}_llm{llm_str}",
                            region.as_str()
                        );

                        for scen in [c4a, c4_nat, cr_direct] {
                            let rep = simulate_tco_monte_carlo(&catalog, &scen, mc_cfg)
                                .map_err(|e| e.to_string())?;
                            let row = rep
                                .to_cost_projection_row(provenance.clone())
                                .map_err(|e| e.to_string())?;
                            parquet_rows.push(row);
                            reports.push(rep);
                        }
                    }
                }
            }

            fs::create_dir_all(&odir).map_err(|e| e.to_string())?;
            fs::write(
                odir.join("tco_monte_carlo_v6.json"),
                serde_json::to_string_pretty(&reports).map_err(|e| e.to_string())?,
            )
            .map_err(|e| e.to_string())?;

            let parquet_path = odir.join("plane1_cost_projections_v6.parquet");
            let mut writer = TelemetryWriter::create(
                &parquet_path,
                athena_schema::TableKind::CostProjectionRows,
            )
            .map_err(|e| e.to_string())?;
            writer
                .append_rows(&parquet_rows)
                .map_err(|e| e.to_string())?;
            let receipt = writer.finish().map_err(|e| e.to_string())?;

            println!(
                "athena-economics simulate PASS: scenarios={} trials_each={} parquet_rows={} blake3={}",
                reports.len(),
                n_trials,
                receipt.rows_written,
                receipt.blake3_hex
            );
            Ok(())
        }
        other => {
            print_usage();
            Err(format!("unknown subcommand `{other}`"))
        }
    }
}

fn main() -> ExitCode {
    match run_cli() {
        Ok(()) => ExitCode::SUCCESS,
        Err(msg) => {
            eprintln!("athena-economics error: {msg}");
            ExitCode::from(2)
        }
    }
}
