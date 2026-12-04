#![forbid(unsafe_code)]

//! CLI binary for `athena-stats`:
//! - `athena-stats analyze --telemetry-dir <DIR> --out-dir <DIR> [...]`
//! - `athena-stats verify-ledger --telemetry-dir <DIR> [--decision-bundle <JSON>] [--rsm-fits <JSON>] [--strict]`

use std::env;
use std::path::PathBuf;
use std::process::ExitCode;

use athena_stats::{
    AnalyzeConfig, DEFAULT_BOOTSTRAP_DRAWS, DEFAULT_SEED, analyze_telemetry_directory,
    verify_ledger_strict,
};

fn print_usage() {
    eprintln!(
        "athena-stats (Athena-CloudBench v6)\n\
         USAGE:\n\
           athena-stats analyze --telemetry-dir <DIR> --out-dir <DIR> [--baseline <ID>] \\\n\
                                [--core-decisions <JSON>] [--library-decisions <JSON>] \\\n\
                                [--draws <N>] [--seed <U64>] [--alpha <F64>] [--m-family <N>]\n\
           athena-stats verify-ledger --telemetry-dir <DIR> [--decision-bundle <JSON>] \\\n\
                                      [--rsm-fits <JSON>] [--strict]"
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
        return Err("missing subcommand (`analyze` or `verify-ledger`)".into());
    }

    match args[1].as_str() {
        "-h" | "--help" => {
            print_usage();
            Ok(())
        }
        "analyze" => {
            let mut telemetry_dir: Option<PathBuf> = None;
            let mut out_dir: Option<PathBuf> = None;
            let mut baseline_id = "athena_frozen_61a9cad".to_owned();
            let mut core_template: Option<PathBuf> = None;
            let mut lib_template: Option<PathBuf> = None;
            let mut b_draws = DEFAULT_BOOTSTRAP_DRAWS;
            let mut seed = DEFAULT_SEED;
            let mut alpha = 0.05_f64;
            let mut m_family = 24usize;

            let mut i = 2;
            while i < args.len() {
                match args[i].as_str() {
                    "--telemetry-dir" => {
                        telemetry_dir =
                            Some(PathBuf::from(next_arg(&args, &mut i, "--telemetry-dir")?));
                    }
                    "--out-dir" => {
                        out_dir = Some(PathBuf::from(next_arg(&args, &mut i, "--out-dir")?));
                    }
                    "--baseline" => {
                        baseline_id = next_arg(&args, &mut i, "--baseline")?;
                    }
                    "--core-decisions" => {
                        core_template =
                            Some(PathBuf::from(next_arg(&args, &mut i, "--core-decisions")?));
                    }
                    "--library-decisions" => {
                        lib_template = Some(PathBuf::from(next_arg(
                            &args,
                            &mut i,
                            "--library-decisions",
                        )?));
                    }
                    "--draws" => {
                        let v = next_arg(&args, &mut i, "--draws")?;
                        b_draws = v
                            .parse::<usize>()
                            .map_err(|e| format!("invalid --draws `{v}`: {e}"))?;
                    }
                    "--seed" => {
                        let v = next_arg(&args, &mut i, "--seed")?;
                        seed = v
                            .parse::<u64>()
                            .map_err(|e| format!("invalid --seed `{v}`: {e}"))?;
                    }
                    "--alpha" => {
                        let v = next_arg(&args, &mut i, "--alpha")?;
                        alpha = v
                            .parse::<f64>()
                            .map_err(|e| format!("invalid --alpha `{v}`: {e}"))?;
                    }
                    "--m-family" => {
                        let v = next_arg(&args, &mut i, "--m-family")?;
                        m_family = v
                            .parse::<usize>()
                            .map_err(|e| format!("invalid --m-family `{v}`: {e}"))?;
                    }
                    other => return Err(format!("unknown argument for `analyze`: `{other}`")),
                }
                i += 1;
            }

            let tdir = telemetry_dir.ok_or("`analyze` requires `--telemetry-dir <DIR>`")?;
            let odir = out_dir.ok_or("`analyze` requires `--out-dir <DIR>`")?;
            let mut cfg = AnalyzeConfig::new(tdir, odir);
            cfg.baseline_id = baseline_id;
            cfg.core_decisions_template = core_template;
            cfg.library_decisions_template = lib_template;
            cfg.b_draws = b_draws;
            cfg.seed = seed;
            cfg.alpha = alpha;
            cfg.m_family = m_family;

            let summary = analyze_telemetry_directory(&cfg).map_err(|e| e.to_string())?;
            println!(
                "athena-stats analyze OK: shards={} rows={} contenders={} violations={}",
                summary.ledger_report.files_scanned,
                summary.ledger_report.total_rows,
                summary.contenders_analyzed.len(),
                summary.ledger_report.violations.len()
            );
            Ok(())
        }
        "verify-ledger" => {
            let mut telemetry_dir: Option<PathBuf> = None;
            let mut decision_bundle: Option<PathBuf> = None;
            let mut rsm_fits: Option<PathBuf> = None;
            let mut strict = false;

            let mut i = 2;
            while i < args.len() {
                match args[i].as_str() {
                    "--telemetry-dir" => {
                        telemetry_dir =
                            Some(PathBuf::from(next_arg(&args, &mut i, "--telemetry-dir")?));
                    }
                    "--decision-bundle" => {
                        decision_bundle =
                            Some(PathBuf::from(next_arg(&args, &mut i, "--decision-bundle")?));
                    }
                    "--rsm-fits" => {
                        rsm_fits = Some(PathBuf::from(next_arg(&args, &mut i, "--rsm-fits")?));
                    }
                    "--strict" => {
                        strict = true;
                    }
                    other => {
                        return Err(format!("unknown argument for `verify-ledger`: `{other}`"));
                    }
                }
                i += 1;
            }

            let tdir = telemetry_dir.ok_or("`verify-ledger` requires `--telemetry-dir <DIR>`")?;
            let report = verify_ledger_strict(
                &tdir,
                decision_bundle.as_deref(),
                rsm_fits.as_deref(),
                strict,
            )
            .map_err(|e| e.to_string())?;
            println!(
                "athena-stats verify-ledger PASS: files_scanned={} total_rows={} planes={:?} violations=0",
                report.files_scanned, report.total_rows, report.planes_seen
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
            eprintln!("athena-stats error: {msg}");
            ExitCode::from(2)
        }
    }
}
