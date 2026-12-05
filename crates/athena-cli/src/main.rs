#![forbid(unsafe_code)]
//! Athena vNext production CLI binary (`athena`).

#[cfg(all(unix, feature = "alloc-jemalloc", not(feature = "alloc-mimalloc")))]
#[global_allocator]
static GLOBAL_ALLOCATOR: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;

#[cfg(feature = "alloc-mimalloc")]
#[global_allocator]
static GLOBAL_ALLOCATOR: mimalloc::MiMalloc = mimalloc::MiMalloc;

use clap::{Parser, Subcommand};
use serde::Serialize;

#[derive(Debug, Parser)]
#[command(name = "athena", version, about = "Athena vNext production core CLI")]
struct Cli {
    #[command(subcommand)]
    command: Option<Commands>,
}

#[derive(Debug, Subcommand)]
enum Commands {
    /// Print compiled build capabilities (allocator, TLS backend, optional features).
    Info,
}

#[derive(Debug, Serialize)]
struct BuildInfo {
    version: &'static str,
    allocator: &'static str,
    tls_backend: &'static str,
    parser_lexbor: bool,
    reranker_onnx: bool,
    mcp_tools: usize,
    legal_fail_closed: bool,
}

const fn active_allocator() -> &'static str {
    #[cfg(feature = "alloc-mimalloc")]
    {
        "mimalloc"
    }
    #[cfg(all(unix, feature = "alloc-jemalloc", not(feature = "alloc-mimalloc")))]
    {
        "jemalloc"
    }
    #[cfg(not(any(feature = "alloc-mimalloc", all(unix, feature = "alloc-jemalloc"))))]
    {
        "system"
    }
}

fn build_info() -> BuildInfo {
    let legal = athena_legal::LegalPolicyConfig::default();
    let tools = athena_mcp::default_tool_descriptors();
    let _budget = athena_core::ParseBudget::default();
    #[cfg(feature = "parser-lexbor")]
    let parser_lexbor = athena_lexbor_ffi::LexborParserBackend::is_compiled_with_lexbor();
    #[cfg(not(feature = "parser-lexbor"))]
    let parser_lexbor = false;

    BuildInfo {
        version: env!("CARGO_PKG_VERSION"),
        allocator: active_allocator(),
        tls_backend: athena_net::active_tls_backend().as_str(),
        parser_lexbor,
        reranker_onnx: athena_rank::onnx_reranker_compiled(),
        mcp_tools: tools.len(),
        legal_fail_closed: legal.fail_closed_on_robots_error,
    }
}

fn main() {
    let cli = Cli::parse();
    match cli.command.unwrap_or(Commands::Info) {
        Commands::Info => {
            let info = build_info();
            let json = serde_json::to_string_pretty(&info).expect("BuildInfo serializes to JSON");
            println!("{json}");
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn build_info_reports_consistent_capabilities() {
        let info = build_info();
        assert_eq!(info.version, env!("CARGO_PKG_VERSION"));
        assert!(info.legal_fail_closed);
        assert!(info.mcp_tools >= 2);
        assert_eq!(info.reranker_onnx, cfg!(feature = "reranker-onnx"));
        assert_eq!(info.parser_lexbor, cfg!(feature = "parser-lexbor"));
    }
}
