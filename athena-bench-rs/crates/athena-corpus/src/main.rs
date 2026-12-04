#![forbid(unsafe_code)]

//! CLI entry point for `athena-corpus`:
//! - `athena-corpus build --data-root ~/athena_data --out ~/athena_data/v6_curated`
//! - `athena-corpus verify --manifest ~/athena_data/v6_curated/corpus_manifest_v6.json`

use std::path::PathBuf;
use std::process::Command;

use athena_corpus::{
    BuildConfig, DEFAULT_CORPUS_SEED, DEFAULT_FALLBACK_GIT_SHA, build_corpus, current_host_arch,
    format_utc_now, verify_manifest,
};
use clap::{Parser, Subcommand};

#[derive(Debug, Parser)]
#[command(
    name = "athena-corpus",
    version,
    about = "Athena-CloudBench v6 pure-Rust corpus curation & anti-leakage verification engine"
)]
struct Cli {
    #[command(subcommand)]
    command: Commands,
}

#[derive(Debug, Subcommand)]
enum Commands {
    /// Curate all 8 Athena-CloudBench v6 datasets into SHA-256-sealed Parquet shards.
    Build {
        /// Root directory containing raw Mac datasets (`cc/`, `nq/`, `wcxb/`, `webmainbench/`, `wikimedia/`, `v5_pinned/`).
        #[arg(long)]
        data_root: PathBuf,

        /// Output directory for curated Parquet shards and `corpus_manifest_v6.json`.
        #[arg(long)]
        out: PathBuf,

        /// Execution plane identifier stamped into Parquet provenance.
        #[arg(long, default_value = "plane1_mac_m1_pro")]
        plane_id: String,

        /// Host ISA label (`arm64` or `x86_64`). Defaults to compile-time target architecture.
        #[arg(long)]
        host_arch: Option<String>,

        /// Git commit SHA stamped into Parquet provenance (auto-detected if omitted).
        #[arg(long)]
        git_sha: Option<String>,

        /// Run identifier stamped into Parquet provenance.
        #[arg(long)]
        run_id: Option<String>,

        /// Deterministic Philox4x32-10 sampling seed.
        #[arg(long, default_value_t = DEFAULT_CORPUS_SEED)]
        seed: u64,

        /// Target dev split fraction (disjoint PSU clusters).
        #[arg(long, default_value_t = 0.40)]
        dev_fraction: f64,

        /// Target document count for `cc_warc_10k`.
        #[arg(long, default_value_t = 10_000)]
        cc_target: usize,

        /// Optional per-WARC HTML-200 scan limit (`0` scans every record in every WARC).
        #[arg(long, default_value_t = 25_000)]
        cc_max_scan_per_warc: usize,

        /// Fixed UTC ISO-8601 timestamp override for deterministic reproducible runs.
        #[arg(long)]
        recorded_at_utc: Option<String>,
    },

    /// Independently verify SHA-256/BLAKE3 digests, schema integrity, zero truncation, and dev ∩ confirm == ∅.
    Verify {
        /// Path to `corpus_manifest_v6.json`.
        #[arg(long)]
        manifest: PathBuf,
    },
}

fn expand_tilde(path: PathBuf) -> PathBuf {
    if let Some(s) = path.to_str()
        && let Some(rest) = s.strip_prefix("~/")
        && let Ok(home) = std::env::var("HOME")
    {
        return PathBuf::from(home).join(rest);
    }
    path
}

fn detect_git_sha() -> String {
    let output = Command::new("git").args(["rev-parse", "HEAD"]).output();
    if let Ok(out) = output
        && out.status.success()
        && let Ok(s) = String::from_utf8(out.stdout)
    {
        let trimmed = s.trim().to_ascii_lowercase();
        if (7..=40).contains(&trimmed.len())
            && trimmed
                .bytes()
                .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
        {
            return trimmed;
        }
    }
    DEFAULT_FALLBACK_GIT_SHA.to_owned()
}

fn main() {
    let cli = Cli::parse();
    match cli.command {
        Commands::Build {
            data_root,
            out,
            plane_id,
            host_arch,
            git_sha,
            run_id,
            seed,
            dev_fraction,
            cc_target,
            cc_max_scan_per_warc,
            recorded_at_utc,
        } => {
            let mut cfg = BuildConfig::new(expand_tilde(data_root), expand_tilde(out));
            cfg.plane_id = plane_id;
            cfg.host_arch = host_arch.unwrap_or_else(|| current_host_arch().to_owned());
            cfg.git_sha = git_sha.unwrap_or_else(detect_git_sha);
            cfg.run_id = run_id.unwrap_or_else(|| format!("v6-corpus-build-seed{seed}"));
            cfg.seed = seed;
            cfg.dev_fraction = dev_fraction;
            cfg.cc_target_count = cc_target;
            cfg.cc_max_scan_per_warc = if cc_max_scan_per_warc == 0 {
                None
            } else {
                Some(cc_max_scan_per_warc)
            };
            cfg.recorded_at_utc = recorded_at_utc.unwrap_or_else(format_utc_now);

            match build_corpus(&cfg) {
                Ok(manifest) => {
                    println!(
                        "{}",
                        serde_json::to_string_pretty(&serde_json::json!({
                            "status": "OK",
                            "out_dir": cfg.out_dir,
                            "manifest": cfg.out_dir.join("corpus_manifest_v6.json"),
                            "total_docs": manifest.total_docs,
                            "total_shards": manifest.total_shards,
                            "total_parquet_bytes": manifest.total_parquet_bytes,
                            "total_raw_html_bytes": manifest.total_raw_html_bytes,
                            "build_elapsed_secs": manifest.build_elapsed_secs,
                            "global_invariants": manifest.global_invariants,
                            "datasets": manifest.datasets.iter().map(|(k, v)| (
                                k.clone(),
                                serde_json::json!({
                                    "total_docs": v.total_docs,
                                    "dev_docs": v.dev_docs,
                                    "confirm_docs": v.confirm_docs,
                                    "shards": v.shard_count,
                                    "distinct_psu_etld1": v.distinct_psu_etld1,
                                    "non_utf8_count": v.non_utf8_count,
                                    "elapsed_secs": v.elapsed_secs,
                                })
                            )).collect::<serde_json::Map<String, serde_json::Value>>()
                        }))
                        .unwrap_or_else(|_| "{\"status\":\"OK\"}".to_owned())
                    );
                }
                Err(err) => {
                    eprintln!("athena-corpus build failed: {err}");
                    std::process::exit(1);
                }
            }
        }
        Commands::Verify { manifest } => {
            let path = expand_tilde(manifest);
            match verify_manifest(&path) {
                Ok(report) => {
                    println!(
                        "{}",
                        serde_json::to_string_pretty(&report)
                            .unwrap_or_else(|_| "{\"passed\":true}".to_owned())
                    );
                }
                Err(err) => {
                    eprintln!("athena-corpus verify failed: {err}");
                    std::process::exit(1);
                }
            }
        }
    }
}
