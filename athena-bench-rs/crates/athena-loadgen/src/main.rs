#![forbid(unsafe_code)]

//! `athena-loadgen` CLI — Pure-Rust open-loop load generator, protocol/TLS/compression/SSRF
//! matrix, paired C2/C6/C7/C8 cloud suites, and zero-bypass legal C9 (`C9.1–C9.8`) runner.

use std::path::PathBuf;
use std::time::Duration;

use clap::{Parser, Subcommand, ValueEnum};
use serde_json::json;

use athena_loadgen::bandit_c6::run_suite_c6;
use athena_loadgen::compression_ssrf::run_compression_ssrf_matrix;
use athena_loadgen::h1_h2_h3::run_protocol_matrix;
use athena_loadgen::legal_c9::{run_suite_c8_watchdog, run_suite_c9};
use athena_loadgen::mcp_c7::run_suite_c7;
use athena_loadgen::pacer::{ArrivalProcess, OpenLoopPacer, PacerConfig, RequestMeasurement};
use athena_loadgen::singleflight_c2::run_suite_c2;
use athena_loadgen::{LoadGenError, build_provenance, write_network_samples_parquet};

#[derive(Debug, Clone, Copy, ValueEnum)]
enum ProcessArg {
    Poisson,
    Hawkes,
}

#[derive(Debug, Parser)]
#[command(
    name = "athena-loadgen",
    version,
    about = "Athena-CloudBench v6 pure-Rust open-loop load generator, protocol/SSRF matrix, C2/C6/C7/C8 & legal C9 suite"
)]
struct Cli {
    #[arg(long, default_value = "v6-loadgen-run")]
    run_id: String,

    #[arg(long, default_value = "plane1_mac")]
    plane_id: String,

    #[arg(long, default_value = "938b240e395782384e6eb7e2d0aabb1c57e41225")]
    git_sha: String,

    #[arg(long, default_value = "[MEASURE]")]
    epistemic_tag: String,

    #[arg(long, default_value_t = 2026_1204)]
    seed: u64,

    #[command(subcommand)]
    command: Commands,
}

#[derive(Debug, Subcommand)]
enum Commands {
    /// Run Philox4x32-10 open-loop Poisson or Hawkes arrival pacer (with optional artificial stall).
    Pacer {
        #[arg(long, value_enum, default_value = "poisson")]
        process: ProcessArg,
        #[arg(long, default_value_t = 2_000.0)]
        rate_rps: f64,
        #[arg(long, default_value_t = 1_000)]
        arrivals: usize,
        #[arg(long, default_value_t = 16)]
        max_in_flight: usize,
        #[arg(long, default_value_t = 0)]
        stall_ms: u64,
        #[arg(long)]
        out_parquet: Option<PathBuf>,
    },

    /// Run paired H1 vs H2 vs QUIC/H3, aws-lc-rs vs ring TLS handshakes, 304 ETag (SRC-ORCH-001), and Accept: text/markdown.
    ProtocolMatrix {
        #[arg(long, default_value_t = 40)]
        handshake_iterations: usize,
        #[arg(long, default_value_t = 128)]
        arrivals: usize,
        #[arg(long, default_value_t = 800.0)]
        rate_rps: f64,
        #[arg(long)]
        out_parquet: Option<PathBuf>,
    },

    /// Run D8 raw-deflate mod-31==0, SRC-NET-001/002, brotli/zstd, D9 #fragment/sorted DNS, and SSRF/IPv6-zone/GCP-metadata suite.
    CompressionSsrf,

    /// Run paired Suite C2 (200k-1M capable open-loop + detached SingleFlight survival fixing D10 & SRC-ORCH-003).
    SuiteC2 {
        #[arg(long, default_value_t = 200_000)]
        arrivals: usize,
        #[arg(long, default_value_t = 250_000.0)]
        rate_rps: f64,
        #[arg(long, default_value_t = false)]
        hawkes: bool,
        #[arg(long)]
        out_parquet: Option<PathBuf>,
    },

    /// Run paired Suite C6 Bandit (EXP3 fixed floor D13 + bounded EmpiricalBayesProxyPool SRC-BANDIT-001 + CUSUM).
    SuiteC6 {
        #[arg(long, default_value_t = 8)]
        arms: usize,
        #[arg(long, default_value_t = 3_000)]
        rounds: usize,
        #[arg(long, default_value_t = 25_000)]
        eb_observations: usize,
    },

    /// Run open-loop MCP Suite C7 (1..512 concurrent sessions, zero Python GIL, <50ms cancel propagation).
    SuiteC7 {
        #[arg(long, default_value_t = 64)]
        sessions: usize,
        #[arg(long, default_value_t = 512)]
        total_requests: usize,
        #[arg(long, default_value_t = 1_500.0)]
        target_rps: f64,
        #[arg(long, default_value_t = 8)]
        cancel_probes: usize,
        #[arg(long)]
        target_url: Option<String>,
        #[arg(long, default_value = "rust_axum_mcp_v6")]
        contender_label: String,
        #[arg(long)]
        out_parquet: Option<PathBuf>,
    },

    /// Run Suite C8 poison-pill watchdog isolation benchmark.
    SuiteC8 {
        #[arg(long, default_value_t = 50)]
        watchdog_ms: u64,
        #[arg(long, default_value_t = 4)]
        workers: usize,
        #[arg(long, default_value_t = 4)]
        poison_count: usize,
        #[arg(long, default_value_t = 32)]
        benign_count: usize,
    },

    /// Run Rust-native Suite C9 (C9.1-C9.8) zero-bypass legal acquisition suite (fixing F-LEGAL-01..05).
    SuiteC9 {
        #[arg(long)]
        out_parquet: Option<PathBuf>,
    },

    /// Execute all suites end-to-end and optionally persist all NetworkSample rows to Parquet.
    RunAll {
        #[arg(long, default_value_t = 20_000)]
        c2_arrivals: usize,
        #[arg(long, default_value_t = 32)]
        c7_sessions: usize,
        #[arg(long)]
        out_parquet: Option<PathBuf>,
    },
}

#[tokio::main]
async fn main() {
    if let Err(err) = run().await {
        eprintln!("athena-loadgen error: {err}");
        std::process::exit(1);
    }
}

async fn run() -> Result<(), LoadGenError> {
    let cli = Cli::parse();
    let provenance =
        build_provenance(&cli.run_id, &cli.plane_id, &cli.git_sha, &cli.epistemic_tag)?;

    match cli.command {
        Commands::Pacer {
            process,
            rate_rps,
            arrivals,
            max_in_flight,
            stall_ms,
            out_parquet,
        } => {
            let proc_kind = match process {
                ProcessArg::Poisson => ArrivalProcess::Poisson { rate_rps },
                ProcessArg::Hawkes => ArrivalProcess::Hawkes {
                    baseline_rps: rate_rps * 0.6,
                    alpha: rate_rps * 0.4,
                    beta: rate_rps,
                },
            };
            let report = if stall_ms > 0 {
                OpenLoopPacer::run_artificial_stall_probe_with_process(
                    proc_kind,
                    arrivals,
                    1,
                    arrivals / 4,
                    Duration::from_millis(stall_ms),
                    cli.seed,
                )
                .await?
            } else {
                OpenLoopPacer::run_async(
                    PacerConfig {
                        process: proc_kind,
                        total_requests: arrivals,
                        max_in_flight,
                        seed: cli.seed,
                        stream: 0x5041_4345,
                    },
                    |_| async {
                        RequestMeasurement {
                            bytes_tx: 64,
                            bytes_rx: 256,
                            ok: true,
                        }
                    },
                )
                .await?
            };
            if let Some(path) = out_parquet {
                let sample = report.to_network_sample(
                    provenance,
                    "pacer",
                    "open_loop_pacer_v6",
                    report.process.kind_label(),
                    "none",
                    "local_0ms",
                    0,
                    0,
                    1.0,
                )?;
                let _ = write_network_samples_parquet(path, &[sample])?;
            }
            println!("{}", serde_json::to_string_pretty(&report)?);
        }
        Commands::ProtocolMatrix {
            handshake_iterations,
            arrivals,
            rate_rps,
            out_parquet,
        } => {
            let report = run_protocol_matrix(
                &provenance,
                handshake_iterations,
                arrivals,
                rate_rps,
                cli.seed,
            )
            .await?;
            if let Some(path) = out_parquet {
                let _ = write_network_samples_parquet(path, &report.network_samples)?;
            }
            println!("{}", serde_json::to_string_pretty(&report)?);
        }
        Commands::CompressionSsrf => {
            let report = run_compression_ssrf_matrix()?;
            println!("{}", serde_json::to_string_pretty(&report)?);
            if !report.all_passed {
                return Err(LoadGenError::Policy(
                    "compression-ssrf matrix failed one or more assertions".to_owned(),
                ));
            }
        }
        Commands::SuiteC2 {
            arrivals,
            rate_rps,
            hawkes,
            out_parquet,
        } => {
            let report = run_suite_c2(&provenance, arrivals, rate_rps, hawkes, cli.seed).await?;
            if let Some(path) = out_parquet {
                let _ = write_network_samples_parquet(path, &report.network_samples)?;
            }
            println!("{}", serde_json::to_string_pretty(&report)?);
        }
        Commands::SuiteC6 {
            arms,
            rounds,
            eb_observations,
        } => {
            let report = run_suite_c6(arms, rounds, eb_observations, cli.seed)?;
            println!("{}", serde_json::to_string_pretty(&report)?);
            if !report.passed {
                return Err(LoadGenError::Policy("Suite C6 failed gate".to_owned()));
            }
        }
        Commands::SuiteC7 {
            sessions,
            total_requests,
            target_rps,
            cancel_probes,
            target_url,
            contender_label,
            out_parquet,
        } => {
            let report = run_suite_c7(
                &provenance,
                sessions,
                total_requests,
                target_rps,
                cancel_probes,
                target_url.as_deref(),
                &contender_label,
                cli.seed,
            )
            .await?;
            if let Some(path) = out_parquet {
                let _ = write_network_samples_parquet(
                    path,
                    std::slice::from_ref(&report.network_sample),
                )?;
            }
            println!("{}", serde_json::to_string_pretty(&report)?);
        }
        Commands::SuiteC8 {
            watchdog_ms,
            workers,
            poison_count,
            benign_count,
        } => {
            let report =
                run_suite_c8_watchdog(watchdog_ms, workers, poison_count, benign_count).await?;
            println!("{}", serde_json::to_string_pretty(&report)?);
            if !report.passed {
                return Err(LoadGenError::Policy("Suite C8 failed gate".to_owned()));
            }
        }
        Commands::SuiteC9 { out_parquet } => {
            let report = run_suite_c9(&provenance).await?;
            if let Some(path) = out_parquet {
                let _ = write_network_samples_parquet(
                    path,
                    std::slice::from_ref(&report.network_sample),
                )?;
            }
            println!("{}", serde_json::to_string_pretty(&report)?);
            if !report.all_passed {
                return Err(LoadGenError::Policy("Suite C9 failed gate".to_owned()));
            }
        }
        Commands::RunAll {
            c2_arrivals,
            c7_sessions,
            out_parquet,
        } => {
            let proto = run_protocol_matrix(&provenance, 20, 64, 800.0, cli.seed).await?;
            let comp = run_compression_ssrf_matrix()?;
            let c2 = run_suite_c2(&provenance, c2_arrivals, 250_000.0, false, cli.seed).await?;
            let c6 = run_suite_c6(8, 3_000, 25_000, cli.seed)?;
            let c7 = run_suite_c7(
                &provenance,
                c7_sessions,
                c7_sessions * 8,
                1_500.0,
                6,
                None,
                "rust_axum_mcp_v6",
                cli.seed,
            )
            .await?;
            let c8 = run_suite_c8_watchdog(50, 4, 4, 32).await?;
            let c9 = run_suite_c9(&provenance).await?;

            let mut all_samples = Vec::new();
            all_samples.extend(proto.network_samples.clone());
            all_samples.extend(c2.network_samples.clone());
            all_samples.push(c7.network_sample.clone());
            all_samples.push(c9.network_sample.clone());

            if let Some(path) = out_parquet {
                let _ = write_network_samples_parquet(path, &all_samples)?;
            }

            let summary = json!({
                "protocol_matrix": proto,
                "compression_ssrf": comp,
                "suite_c2": c2,
                "suite_c6": c6,
                "suite_c7": c7,
                "suite_c8": c8,
                "suite_c9": c9,
            });
            println!("{}", serde_json::to_string_pretty(&summary)?);
        }
    }

    Ok(())
}
