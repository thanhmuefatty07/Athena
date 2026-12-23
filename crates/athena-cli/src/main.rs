#![forbid(unsafe_code)]
//! Athena vNext production CLI & MCP server binary (`athena`, `SRC-MAIN-001`).
//!
//! Zero `.unwrap()` / `.expect()` panics on user or input errors: every invalid URL,
//! oversize input (`>4 MiB`), invalid UTF-8, budget overrun, or invalid server config
//! prints a structured JSON diagnostic to stderr and exits with a typed non-zero `ExitCode`.

#[cfg(all(feature = "alloc-jemalloc", feature = "alloc-mimalloc"))]
compile_error!(
    "Features `alloc-jemalloc` and `alloc-mimalloc` are mutually exclusive; \
     build with `--no-default-features --features alloc-mimalloc` to select mimalloc."
);

#[cfg(all(unix, feature = "alloc-jemalloc", not(feature = "alloc-mimalloc")))]
#[global_allocator]
static GLOBAL_ALLOCATOR: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;

#[cfg(all(feature = "alloc-mimalloc", not(feature = "alloc-jemalloc")))]
#[global_allocator]
static GLOBAL_ALLOCATOR: mimalloc::MiMalloc = mimalloc::MiMalloc;

use athena_core::{
    BoxFuture, Chunk, CoreError, CoreResult, DEFAULT_MAX_AAE_BYTES, DocumentOutput,
    DocumentProvenance, EgressTransport, LinkMode, OutputFormat, ParseBudget, ProjectedDocument,
    ProjectionOptions, QueryMode, decode_html_whatwg, export_jsonl_with_highlights,
    render_projected_markdown_with_limit,
};
use athena_design_audit::audit_html;
use athena_design_kb::DesignKb;
use athena_docs::{DocsBudget, DocumentFormat, parse_document_as, sniff_format};
use athena_gateway::{
    AcquisitionRuntimeConfig, DEFAULT_UDS_MAX_CONNECTIONS, GatewayDaemonConfig, QaRunMode,
    QaRunRequest, ShutdownSignal, SkillVerificationReport, UdsClient, default_lock_path,
    default_pid_path, default_socket_path, discover_skills_root, execute_qa_run_with_ledger,
    read_qa_ledger_file, run_gateway_server, run_uds_daemon_server, verify_skills_tree,
    verify_socket_security,
};
use athena_legal::crypto::{base64_encode_std, blake3_hex};
use athena_legal::{
    AcquisitionResult, AcquisitionStatus, FetchOptions, LegalPolicyConfig, Purpose, RightsState,
    ZeroBypassAcquirer, parse_base_url,
};
use athena_mcp::{
    AuthConfig, AuthenticatedTenant, CancellationToken, DEFAULT_MAX_OUTPUT_BYTES,
    DEFAULT_MAX_RAW_HTML_BYTES, HardenedMcpConfig, HostAllowlistPolicy, MCP_PROTOCOL_VERSION,
    McpServerConfig, McpServerHandle, McpToolExecutor, TimeoutPolicy, ToolExecutionOutput,
    render_projected_toon,
};
use athena_net::NetConfig;
use athena_net::http::HardenedHttpTransport;
use athena_net::ip_policy::SsrfPolicy;
use athena_net::singleflight::DetachedSingleFlight;
use athena_rank::{
    L05HybridReranker, PassageReranker, RerankRequest, format_reranked_passages_markdown,
};
use clap::{Parser, Subcommand, ValueEnum};
use serde::Serialize;
use serde_json::{Value, json};
use std::env;
use std::fs::{self, File, OpenOptions};
use std::io::{self, Read, Write};
use std::path::{Path, PathBuf};
use std::process::{Command, ExitCode, Stdio};
use std::sync::Arc;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};
use thiserror::Error;

/// Default maximum input HTML size (`4 MiB`), matching `ParseBudget::default().max_html_bytes`.
const DEFAULT_MAX_INPUT_BYTES: usize = 4 * 1024 * 1024;
/// Hard ceiling for `--max-bytes` (`4 MiB`) enforcing bounded CLI memory (`SRC-MAIN-001`).
const HARD_MAX_INPUT_BYTES: usize = 4 * 1024 * 1024;
const MAX_CLI_DESIGN_BYTES: usize = 16 * 1024 * 1024;
const MAX_POST_DECODE_EXPANSION_FACTOR: usize = 3;
/// Default number of query-focused top passages returned in Markdown query mode.
const DEFAULT_QUERY_TOP_K: usize = 5;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(u8)]
enum CliExitCode {
    Success = 0,
    InvalidArgument = 2,
    IoFailure = 3,
    OversizeInput = 4,
    InvalidUtf8 = 5,
    BudgetOverrun = 6,
    ServerError = 7,
}

impl From<CliExitCode> for ExitCode {
    fn from(code: CliExitCode) -> Self {
        Self::from(code as u8)
    }
}

#[derive(Debug, Error)]
enum CliError {
    #[error("{0}")]
    InvalidArgument(String),

    #[error("{0}")]
    InvalidUrl(String),

    #[error("{0}")]
    Io(String),

    #[error("input exceeds {limit}-byte limit (observed >= {observed} bytes)")]
    OversizeInput { limit: usize, observed: usize },

    #[error("input is not valid UTF-8: {0}")]
    InvalidUtf8(String),

    #[error("resource budget exceeded for {resource}: observed {observed} > limit {limit}")]
    BudgetOverrun {
        resource: &'static str,
        limit: usize,
        observed: usize,
    },

    #[error("{0}")]
    Server(String),
}

impl CliError {
    const fn exit_code(&self) -> CliExitCode {
        match self {
            Self::InvalidArgument(_) | Self::InvalidUrl(_) => CliExitCode::InvalidArgument,
            Self::Io(_) => CliExitCode::IoFailure,
            Self::OversizeInput { .. } => CliExitCode::OversizeInput,
            Self::InvalidUtf8(_) => CliExitCode::InvalidUtf8,
            Self::BudgetOverrun { .. } => CliExitCode::BudgetOverrun,
            Self::Server(_) => CliExitCode::ServerError,
        }
    }

    const fn error_code(&self) -> &'static str {
        match self {
            Self::InvalidArgument(_) => "INVALID_ARGUMENT",
            Self::InvalidUrl(_) => "INVALID_URL",
            Self::Io(_) => "IO_ERROR",
            Self::OversizeInput { .. } => "INPUT_TOO_LARGE",
            Self::InvalidUtf8(_) => "INVALID_UTF8",
            Self::BudgetOverrun { .. } => "BUDGET_OVERRUN",
            Self::Server(_) => "SERVER_ERROR",
        }
    }
}

#[derive(Debug, Clone, Copy, ValueEnum)]
enum CliOutputFormat {
    Markdown,
    Toon,
    #[value(name = "aae-jsonl")]
    AaeJsonl,
}

impl CliOutputFormat {
    const fn as_str(self) -> &'static str {
        match self {
            Self::Markdown => "markdown",
            Self::Toon => "toon",
            Self::AaeJsonl => "aae-jsonl",
        }
    }
}

#[derive(Debug, Parser)]
#[command(
    name = "athena",
    version,
    about = "Athena vNext production extraction CLI and hardened MCP Streamable HTTP gateway"
)]
struct Cli {
    #[command(subcommand)]
    command: Option<Commands>,
}

#[derive(Debug, Subcommand)]
enum Commands {
    /// Extract structured Markdown, TOON, or AAE JSONL from HTML/PDF/Office/CSV/XML/MD/TXT or stdin (`-`).
    Extract {
        /// Path to a document file, or `-` to read from standard input (optional if `--input` is supplied).
        #[arg(value_name = "INPUT")]
        input: Option<String>,

        /// Path to a document file, or `-` to read from standard input.
        #[arg(long = "input", value_name = "PATH", conflicts_with = "input")]
        input_flag: Option<String>,

        /// Canonical `http://` or `https://` base URL for provenance and link resolution.
        #[arg(long)]
        base_url: String,

        /// Optional MIME Content-Type hint (useful for stdin CSV/TSV/XML/Markdown/PlainText).
        #[arg(long)]
        content_type: Option<String>,

        /// Wire output format (`markdown`, `toon`, or `aae-jsonl`).
        #[arg(long, value_enum, default_value_t = CliOutputFormat::Markdown)]
        format: CliOutputFormat,

        /// Optional retrieval query for L05 hybrid passage reranking (`"\n\n"` Markdown / AAE highlights).
        #[arg(long)]
        query: Option<String>,

        /// Maximum input bytes accepted (default & hard cap: 4194304 = 4 MiB).
        #[arg(long, default_value_t = DEFAULT_MAX_INPUT_BYTES)]
        max_bytes: usize,

        /// Reject non-UTF-8 text/HTML inputs with exit code 5 instead of WHATWG encoding_rs decoding.
        #[arg(long, default_value_t = false)]
        strict_utf8: bool,

        /// Route extraction through a running `athenad` Unix domain socket (falling back cleanly to local extraction).
        #[arg(long, default_value_t = false)]
        via_daemon: bool,

        /// Override Unix domain socket path used by `--via-daemon`.
        #[arg(long)]
        socket: Option<PathBuf>,
    },

    /// Start the hardened MCP Streamable HTTP (`2026-07-28`) server.
    #[command(name = "serve-mcp")]
    ServeMcp {
        /// Socket address to bind (e.g., `127.0.0.1:8080`).
        #[arg(long, default_value = "127.0.0.1:8080")]
        bind: String,

        /// Exact `host:port` allowlist entries (`F-MCP-01`, repeatable).
        #[arg(long = "allowed-host", required = true)]
        allowed_hosts: Vec<String>,

        /// Environment variable containing the HMAC-SHA256 authentication secret (`>= 16` bytes, `F-MCP-02`).
        #[arg(long = "auth-secret-env")]
        auth_secret_env: Option<String>,

        /// Path to a file containing the HMAC-SHA256 authentication secret (`>= 16` bytes, `F-MCP-02`).
        #[arg(long = "auth-secret-file")]
        auth_secret_file: Option<PathBuf>,

        /// Read the HMAC-SHA256 authentication secret from standard input (`>= 16` bytes, `F-MCP-02`).
        #[arg(long = "auth-secret-stdin", default_value_t = false)]
        auth_secret_stdin: bool,

        /// Explicitly permit gated capped `raw_html` responses from `athena_fetch` (`ATH-22`).
        #[arg(long = "allow-raw-html", default_value_t = false)]
        allow_raw_html: bool,

        /// Maximum concurrent MCP tool calls.
        #[arg(long, default_value_t = 64)]
        max_concurrent: usize,

        /// HTTP header read timeout in milliseconds (`F-MCP-03`).
        #[arg(long, default_value_t = 5_000)]
        header_timeout_ms: u64,

        /// HTTP body read timeout in milliseconds (`F-MCP-03`).
        #[arg(long, default_value_t = 5_000)]
        body_timeout_ms: u64,

        /// HTTP keep-alive idle timeout in milliseconds (`F-MCP-03`).
        #[arg(long, default_value_t = 15_000)]
        keep_alive_timeout_ms: u64,

        /// Backend execution timeout in milliseconds (`F-MCP-03`).
        #[arg(long, default_value_t = 10_000)]
        backend_timeout_ms: u64,

        /// Suite C8 poison-pill watchdog budget in milliseconds.
        #[arg(long, default_value_t = 50)]
        watchdog_budget_ms: u64,

        /// Maximum HTTP request body size in bytes (`F-MCP-03`).
        #[arg(long, default_value_t = DEFAULT_MAX_INPUT_BYTES)]
        max_body_bytes: usize,
    },

    /// Manage the `athenad` `AF_UNIX` daemon (`start | status | stop | serve`).
    Daemon {
        #[command(subcommand)]
        action: DaemonCommands,
    },

    /// Start the hardened multi-protocol HTTP/Loopback gateway (Dual MCP, UTCP, /v2 REST, AG-UI, A2UI).
    Gateway {
        /// Socket address to bind (default `127.0.0.1:0` or explicit host:port).
        #[arg(long, default_value = "127.0.0.1:0")]
        bind: String,

        /// Exact `host:port` allowlist entries (repeatable; defaults to bound loopback address).
        #[arg(long = "allowed-host")]
        allowed_hosts: Vec<String>,

        /// Environment variable containing the HMAC-SHA256 authentication secret (`>= 16` bytes).
        #[arg(long = "auth-secret-env")]
        auth_secret_env: Option<String>,

        /// Path to a file containing the HMAC-SHA256 authentication secret (`>= 16` bytes).
        #[arg(long = "auth-secret-file")]
        auth_secret_file: Option<PathBuf>,

        /// Read the HMAC-SHA256 authentication secret from standard input (`>= 16` bytes).
        #[arg(long = "auth-secret-stdin", default_value_t = false)]
        auth_secret_stdin: bool,

        /// Optional environment variable containing a static Bearer token (constant-time verified).
        #[arg(long = "bearer-token-env")]
        bearer_token_env: Option<String>,

        /// Optional `AF_UNIX` UDS socket to serve alongside the HTTP gateway.
        #[arg(long)]
        socket: Option<PathBuf>,

        /// Explicitly permit gated capped `raw_html` responses.
        #[arg(long = "allow-raw-html", default_value_t = false)]
        allow_raw_html: bool,

        /// Maximum concurrent HTTP connections and tool calls.
        #[arg(long, default_value_t = 64)]
        max_concurrent: usize,

        /// HTTP header read timeout in milliseconds.
        #[arg(long, default_value_t = 5_000)]
        header_timeout_ms: u64,

        /// HTTP body read timeout in milliseconds.
        #[arg(long, default_value_t = 5_000)]
        body_timeout_ms: u64,

        /// HTTP keep-alive idle timeout in milliseconds.
        #[arg(long, default_value_t = 15_000)]
        keep_alive_timeout_ms: u64,

        /// Backend execution timeout in milliseconds.
        #[arg(long, default_value_t = 10_000)]
        backend_timeout_ms: u64,

        /// Maximum HTTP request body size in bytes.
        #[arg(long, default_value_t = DEFAULT_MAX_INPUT_BYTES)]
        max_body_bytes: usize,

        /// Opt-in: allow unauthenticated GET to discovery routes (Host/Origin still enforced).
        #[arg(long = "public-discovery", default_value_t = false)]
        public_discovery: bool,

        /// Explicit public URL scheme (`http` or `https`) reported in OpenAPI/UTCP manuals.
        #[arg(long = "public-scheme")]
        public_scheme: Option<String>,

        /// Opt-in: trust `X-Forwarded-Proto` behind a trusted reverse proxy.
        #[arg(long = "trust-forwarded-proto", default_value_t = false)]
        trust_forwarded_proto: bool,

        /// MCP tool surface profile (`core` default <=650 tok; `full` adds map/crawl/search).
        #[arg(long = "mcp-tools", value_enum)]
        mcp_tools: Option<athena_gateway::McpToolsProfile>,
    },

    /// Phase-2 design intelligence commands (`kb`, `diff`, `audit`).
    Design {
        #[command(subcommand)]
        action: DesignCommands,
    },

    /// Phase-3 bounded QA loop (`run`, `ledger`).
    Qa {
        #[command(subcommand)]
        action: QaCommands,
    },

    /// Verify `.well-known/agent-skills/index.json` + `skills/digests.sha256` (zero hooks).
    Skills {
        #[command(subcommand)]
        action: SkillsCommands,
    },

    /// Print compiled build capabilities (allocator, parser feature, reranker feature, rustc/version).
    Info,
}

#[derive(Debug, Subcommand)]
enum DesignCommands {
    /// Query MIT BM25 design KB and generate DTCG tokens, Tailwind v4 @theme, and DESIGN.md.
    Kb {
        #[arg(long)]
        query: String,
        #[arg(long, default_value = "Athena Studio")]
        project_name: String,
        #[arg(long, default_value_t = 5)]
        top_k: usize,
        #[arg(long)]
        out_dir: Option<PathBuf>,
    },
    /// Compare two PNG screenshots with OKLab HyAB+AA, 8x8 SSIM, and DSU bounding boxes.
    Diff {
        expected: PathBuf,
        actual: PathBuf,
        #[arg(long, default_value_t = 0.1)]
        threshold: f64,
        #[arg(long)]
        diff_out: Option<PathBuf>,
    },
    /// Audit an HTML file (or `-` stdin) with 34 clean-room design & anti-slop rules.
    Audit {
        input: String,
        #[arg(long, default_value_t = false)]
        sarif: bool,
    },
}

#[derive(Debug, Clone, Copy, ValueEnum)]
enum CliQaMode {
    Static,
    Browser,
}

impl From<CliQaMode> for QaRunMode {
    fn from(m: CliQaMode) -> Self {
        match m {
            CliQaMode::Static => Self::Static,
            CliQaMode::Browser => Self::Browser,
        }
    }
}

#[derive(Debug, Subcommand)]
enum QaCommands {
    /// Run bounded (1..=3 iterations) static/browser/visual-diff QA loop and update coverage ledger.
    Run {
        #[arg(long)]
        archetype_id: Option<String>,
        #[arg(long)]
        url: Option<String>,
        #[arg(long)]
        html: Option<String>,
        #[arg(long, value_enum, default_value_t = CliQaMode::Static)]
        mode: CliQaMode,
        #[arg(long, default_value_t = 3)]
        max_iterations: u8,
        #[arg(long)]
        expected_png: Option<PathBuf>,
        #[arg(long)]
        actual_png: Option<PathBuf>,
        #[arg(long, default_value_t = 0.1)]
        visual_threshold: f64,
        #[arg(long, default_value_t = 1.0)]
        max_mismatch_percent: f64,
        #[arg(long, default_value_t = 0.95)]
        min_ssim: f64,
        #[arg(long, default_value_t = true)]
        sarif: bool,
        #[arg(long, default_value_t = false)]
        milestone_lighthouse: bool,
        #[arg(long)]
        out_dir: Option<PathBuf>,
        #[arg(long)]
        driver_script: Option<PathBuf>,
        #[arg(long)]
        ledger: Option<PathBuf>,
        #[arg(long, default_value_t = false)]
        auto_remediate_static: bool,
    },
    /// Inspect persisted QA coverage ledger JSON summary and entries.
    Ledger {
        #[arg(long)]
        ledger: Option<PathBuf>,
    },
}

#[derive(Debug, Subcommand)]
enum SkillsCommands {
    /// Verify `skills/digests.sha256`, `index.json` digests, and zero-hook invariants.
    Verify {
        #[arg(long)]
        root: Option<PathBuf>,
    },
}

#[derive(Debug, Subcommand)]
enum DaemonCommands {
    /// Start `athenad` in the background (or attach safely if already running).
    Start {
        /// Unix domain socket path (default `<runtime_dir>/athenad.sock`).
        #[arg(long)]
        socket: Option<PathBuf>,

        /// PID file path (default `<socket>.pid`).
        #[arg(long)]
        pid_file: Option<PathBuf>,

        /// Maximum concurrent UDS connections.
        #[arg(long, default_value_t = DEFAULT_UDS_MAX_CONNECTIONS)]
        max_connections: usize,

        /// Idle shutdown timeout in seconds (0 disables idle shutdown).
        #[arg(long, default_value_t = 0)]
        idle_timeout_secs: u64,

        /// Startup readiness wait timeout in milliseconds.
        #[arg(long, default_value_t = 5_000)]
        wait_timeout_ms: u64,
    },

    /// Query `athenad` health and build info over `AF_UNIX` UDS.
    Status {
        /// Unix domain socket path (default `<runtime_dir>/athenad.sock`).
        #[arg(long)]
        socket: Option<PathBuf>,
    },

    /// Perform clean UDS `shutdown` and verify the daemon process exited (`0` orphans).
    Stop {
        /// Unix domain socket path (default `<runtime_dir>/athenad.sock`).
        #[arg(long)]
        socket: Option<PathBuf>,

        /// PID file path (default `<socket>.pid`).
        #[arg(long)]
        pid_file: Option<PathBuf>,

        /// Shutdown verification timeout in milliseconds.
        #[arg(long, default_value_t = 5_000)]
        timeout_ms: u64,
    },

    /// Run `athenad` `AF_UNIX` UDS server in the foreground.
    Serve {
        /// Unix domain socket path (default `<runtime_dir>/athenad.sock`).
        #[arg(long)]
        socket: Option<PathBuf>,

        /// PID file path (default `<socket>.pid`).
        #[arg(long)]
        pid_file: Option<PathBuf>,

        /// Maximum concurrent UDS connections.
        #[arg(long, default_value_t = DEFAULT_UDS_MAX_CONNECTIONS)]
        max_connections: usize,

        /// Idle shutdown timeout in seconds (0 disables idle shutdown).
        #[arg(long, default_value_t = 0)]
        idle_timeout_secs: u64,
    },
}

#[derive(Debug, Serialize)]
struct BuildInfo {
    version: &'static str,
    rustc_version: &'static str,
    allocator: &'static str,
    tls_backend: &'static str,
    parser_feature: &'static str,
    parser_lexbor: bool,
    reranker_feature: &'static str,
    reranker_onnx: bool,
    mcp_protocol_version: &'static str,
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
    let legal = LegalPolicyConfig::default();
    let tools = athena_mcp::default_tool_descriptors();
    let _budget = ParseBudget::default();
    #[cfg(feature = "parser-lexbor")]
    let parser_lexbor = athena_lexbor_ffi::LexborParserBackend::is_compiled_with_lexbor();
    #[cfg(not(feature = "parser-lexbor"))]
    let parser_lexbor = false;
    let reranker_onnx = athena_rank::onnx_reranker_compiled();

    BuildInfo {
        version: env!("CARGO_PKG_VERSION"),
        rustc_version: option_env!("ATHENA_RUSTC_VERSION").unwrap_or("unknown"),
        allocator: active_allocator(),
        tls_backend: athena_net::active_tls_backend().as_str(),
        parser_feature: if parser_lexbor {
            "parser-lexbor"
        } else {
            "html5ever"
        },
        parser_lexbor,
        reranker_feature: if reranker_onnx {
            "reranker-onnx"
        } else {
            "lexical-l05"
        },
        reranker_onnx,
        mcp_protocol_version: MCP_PROTOCOL_VERSION,
        mcp_tools: tools.len(),
        legal_fail_closed: legal.fail_closed_on_robots_error,
    }
}

/// Reads at most `max_bytes + 1` raw bytes from `reader`, failing cleanly with `OversizeInput`
/// on the very first byte past `max_bytes` (`SRC-MAIN-001`, `ATH-08`).
fn read_bytes_bounded(reader: impl Read, max_bytes: usize) -> Result<Vec<u8>, CliError> {
    let probe_limit = u64::try_from(max_bytes)
        .ok()
        .and_then(|limit| limit.checked_add(1))
        .ok_or_else(|| CliError::InvalidArgument("max_bytes overflow".to_owned()))?;
    let mut limited = reader.take(probe_limit);
    let mut bytes = Vec::new();
    limited
        .read_to_end(&mut bytes)
        .map_err(|e| CliError::Io(format!("failed reading input: {e}")))?;
    if bytes.len() > max_bytes {
        return Err(CliError::OversizeInput {
            limit: max_bytes,
            observed: bytes.len(),
        });
    }
    Ok(bytes)
}

fn read_utf8_bounded(reader: impl Read, max_bytes: usize) -> Result<String, CliError> {
    let bytes = read_bytes_bounded(reader, max_bytes)?;
    String::from_utf8(bytes).map_err(|e| CliError::InvalidUtf8(e.to_string()))
}

fn read_file_bounded(path: &Path, max_bytes: usize) -> Result<Vec<u8>, CliError> {
    let file = fs::File::open(path).map_err(|e| CliError::Io(e.to_string()))?;
    read_bytes_bounded(file, max_bytes)
}

fn read_file_utf8_bounded(path: &Path, max_bytes: usize) -> Result<String, CliError> {
    let file = fs::File::open(path).map_err(|e| CliError::Io(e.to_string()))?;
    read_utf8_bounded(file, max_bytes)
}

fn read_stdin_utf8_bounded(max_bytes: usize) -> Result<String, CliError> {
    let stdin = io::stdin();
    read_utf8_bounded(stdin.lock(), max_bytes)
}

#[inline]
fn bounded_decoded_html_limit(raw_limit: usize, decoded_len: usize) -> Result<usize, usize> {
    let ceiling = raw_limit.saturating_mul(MAX_POST_DECODE_EXPANSION_FACTOR);
    if decoded_len > ceiling {
        Err(ceiling)
    } else {
        Ok(raw_limit.max(decoded_len))
    }
}

fn map_core_error(err: CoreError) -> CliError {
    match err {
        CoreError::InvalidUrl(msg) => CliError::InvalidUrl(msg),
        CoreError::BudgetExceeded {
            resource,
            limit,
            observed,
        } => CliError::BudgetOverrun {
            resource,
            limit,
            observed,
        },
        CoreError::EncodingError(msg) => CliError::InvalidUtf8(msg),
        other => CliError::Server(other.to_string()),
    }
}

fn project_html_with_active_backend(
    html: &str,
    base_url_str: &str,
    budget: &ParseBudget,
) -> CoreResult<ProjectedDocument> {
    let parsed_url =
        parse_base_url(base_url_str).map_err(|e| CoreError::InvalidUrl(e.to_string()))?;
    let opts = ProjectionOptions {
        budget: *budget,
        max_output_bytes: DEFAULT_MAX_AAE_BYTES,
        ..ProjectionOptions::default()
    };

    #[cfg(feature = "parser-lexbor")]
    {
        athena_lexbor_ffi::LexborParserBackend::new().parse_projected(html, &parsed_url, &opts)
    }
    #[cfg(not(feature = "parser-lexbor"))]
    {
        athena_core::project_html(html, &parsed_url, &opts)
    }
}

fn render_projected_output(
    projected: ProjectedDocument,
    raw_bytes: usize,
    raw_blake3: String,
    base_url: &str,
    format: CliOutputFormat,
    query: Option<&str>,
) -> CoreResult<DocumentOutput> {
    let parsed_url = parse_base_url(base_url).map_err(|e| CoreError::InvalidUrl(e.to_string()))?;
    let now_ms = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_millis() as u64;

    let all_chunks: Vec<Chunk> = projected
        .chunks
        .iter()
        .map(athena_core::ProjectedChunk::to_chunk)
        .collect();

    let trimmed_query = query.map(str::trim).filter(|q| !q.is_empty());
    let ranked_passages = if let Some(q) = trimmed_query {
        let reranker = L05HybridReranker::default();
        let req = RerankRequest {
            query: q,
            chunks: &all_chunks,
            top_k: DEFAULT_QUERY_TOP_K,
            mode: QueryMode::QueryFocused,
        };
        reranker.rerank(&req)?
    } else {
        Vec::new()
    };

    let highlight_indices: Option<Vec<usize>> = if trimmed_query.is_some() {
        Some(ranked_passages.iter().map(|p| p.chunk_index).collect())
    } else {
        None
    };

    let (output_format, rendered) = match format {
        CliOutputFormat::Toon => {
            let toon =
                render_projected_toon(&projected, parsed_url.as_str(), DEFAULT_MAX_AAE_BYTES)?;
            (OutputFormat::Markdown, toon)
        }
        CliOutputFormat::Markdown => {
            let body_md = if trimmed_query.is_some() && !ranked_passages.is_empty() {
                let passages_md = format_reranked_passages_markdown(
                    &all_chunks,
                    &ranked_passages,
                    DEFAULT_QUERY_TOP_K,
                );
                if let Some(ref title) = projected.title
                    && !title.trim().is_empty()
                {
                    format!("# {}\n\n{passages_md}", title.trim())
                } else {
                    passages_md
                }
            } else {
                let doc_md =
                    render_projected_markdown_with_limit(&projected, DEFAULT_MAX_AAE_BYTES)?;
                if let Some(ref title) = projected.title
                    && !title.trim().is_empty()
                    && !doc_md.starts_with(&format!("# {}", title.trim()))
                {
                    if doc_md.is_empty() {
                        format!("# {}", title.trim())
                    } else {
                        format!("# {}\n\n{doc_md}", title.trim())
                    }
                } else {
                    doc_md
                }
            };
            let body_md = if body_md.len() > DEFAULT_MAX_AAE_BYTES {
                let mut cut = DEFAULT_MAX_AAE_BYTES;
                while cut > 0 && !body_md.is_char_boundary(cut) {
                    cut -= 1;
                }
                body_md[..cut].to_owned()
            } else {
                body_md
            };
            (OutputFormat::Markdown, body_md)
        }
        CliOutputFormat::AaeJsonl => {
            let jsonl = export_jsonl_with_highlights(
                &projected,
                &parsed_url,
                now_ms,
                highlight_indices.as_deref(),
                LinkMode::All,
                DEFAULT_MAX_AAE_BYTES,
            )?;
            (
                OutputFormat::AaeJsonl,
                jsonl.trim_end_matches('\n').to_owned(),
            )
        }
    };

    let selected_chunks = if let Some(ref hl) = highlight_indices
        && !hl.is_empty()
    {
        hl.iter()
            .filter_map(|&idx| all_chunks.get(idx).cloned())
            .collect()
    } else {
        all_chunks
    };

    let provenance = DocumentProvenance {
        source_url: parsed_url.as_str().to_owned(),
        final_url: Some(parsed_url.as_str().to_owned()),
        fetched_at_unix_ms: now_ms,
        content_blake3: raw_blake3,
        parser_backend: build_info().parser_feature.to_owned(),
        detected_charset: projected
            .detected_charset
            .clone()
            .or_else(|| Some("UTF-8".to_owned())),
        http_status: None,
        etag: None,
        content_type: Some("text/html; charset=utf-8".to_owned()),
        raw_bytes,
        parse_warnings: projected.parse_warnings,
    };

    Ok(DocumentOutput {
        url: parsed_url.as_str().to_owned(),
        title: projected.title,
        format: output_format,
        query_mode: if trimmed_query.is_some() {
            QueryMode::QueryFocused
        } else {
            QueryMode::FullDocument
        },
        rendered,
        chunks: selected_chunks,
        links: projected.links,
        tables: projected.tables,
        provenance,
    })
}

#[cfg_attr(not(test), allow(dead_code))]
fn project_html_bounded(
    html: &str,
    base_url: &str,
    format: CliOutputFormat,
    query: Option<&str>,
    budget: &ParseBudget,
) -> Result<DocumentOutput, CliError> {
    let projected =
        project_html_with_active_backend(html, base_url, budget).map_err(map_core_error)?;
    render_projected_output(
        projected,
        html.len(),
        blake3_hex(html.as_bytes()),
        base_url,
        format,
        query,
    )
    .map_err(map_core_error)
}

/// End-to-end production MCP tool executor wiring `athena-core`, `athena-rank`, `athena-net`
/// (`HardenedHttpTransport` + 64-shard `DetachedSingleFlight`), and `athena-legal` (`ZeroBypassAcquirer`).
fn compute_fetch_response_cache_key(
    url: &str,
    body_hash: &str,
    fmt: CliOutputFormat,
    query: Option<&str>,
    bypass_or_revalidate: bool,
    res: &AcquisitionResult,
) -> Option<String> {
    if res.from_cache || bypass_or_revalidate || res.cost_micro_usd > 0 {
        return None;
    }
    let has_set_cookie = res
        .headers
        .keys()
        .any(|k| k.eq_ignore_ascii_case("set-cookie"));
    if has_set_cookie {
        return None;
    }
    let has_forbidden_cache_control = res.headers.iter().any(|(k, v)| {
        k.eq_ignore_ascii_case("cache-control") && {
            let low = v.to_ascii_lowercase();
            low.contains("private") || low.contains("no-store")
        }
    });
    if has_forbidden_cache_control {
        return None;
    }
    let q_hash = query.map(|q| blake3_hex(q.as_bytes())).unwrap_or_default();
    Some(format!("fetch:{url}:{body_hash}:{}:{q_hash}", fmt.as_str()))
}

struct ProductionMcpToolExecutor {
    acquirer: Arc<ZeroBypassAcquirer>,
    projection_flights: Arc<DetachedSingleFlight<String, ProjectedDocument, CoreError>>,
    budget: ParseBudget,
    allow_raw_html: bool,
    max_raw_html_bytes: usize,
    blocking_sem: Arc<tokio::sync::Semaphore>,
}

impl ProductionMcpToolExecutor {
    fn new(acquirer: Arc<ZeroBypassAcquirer>, budget: ParseBudget, allow_raw_html: bool) -> Self {
        Self {
            acquirer,
            projection_flights: Arc::new(
                DetachedSingleFlight::new().with_default_timeout(Duration::from_secs(30)),
            ),
            budget,
            allow_raw_html,
            max_raw_html_bytes: DEFAULT_MAX_RAW_HTML_BYTES,
            blocking_sem: Arc::new(tokio::sync::Semaphore::new(16)),
        }
    }
}

impl McpToolExecutor for ProductionMcpToolExecutor {
    fn execute<'a>(
        &'a self,
        tool_name: &'a str,
        arguments: &'a Value,
        tenant: &'a AuthenticatedTenant,
        cancel: CancellationToken,
    ) -> BoxFuture<'a, CoreResult<ToolExecutionOutput>> {
        Box::pin(async move {
            if cancel.is_cancelled() {
                return Err(CoreError::PolicyDenied("REQUEST_CANCELLED".to_owned()));
            }
            let fmt = match arguments.get("format").and_then(Value::as_str) {
                Some("aae-jsonl") => CliOutputFormat::AaeJsonl,
                Some("toon") => CliOutputFormat::Toon,
                _ => CliOutputFormat::Markdown,
            };
            let query = arguments
                .get("query")
                .and_then(Value::as_str)
                .map(str::to_owned);

            match tool_name {
                "athena_extract" => {
                    let html = arguments
                        .get("html")
                        .and_then(Value::as_str)
                        .unwrap_or_default()
                        .to_owned();
                    let base_url = arguments
                        .get("base_url")
                        .and_then(Value::as_str)
                        .unwrap_or("https://example.invalid/")
                        .to_owned();
                    if html.len() > self.budget.max_html_bytes {
                        return Ok(ToolExecutionOutput {
                            status_code: 413,
                            payload: json!({
                                "content": [{ "type": "text", "text": "HTML_BUDGET_EXCEEDED" }],
                                "isError": true
                            }),
                            cache_key: None,
                        });
                    }
                    let hash = blake3_hex(html.as_bytes());
                    let flight_key = format!("extract:{base_url}:{hash}");
                    let budget = self.budget;
                    let html_len = html.len();
                    let base_url_for_flight = base_url.clone();
                    let permit = Arc::clone(&self.blocking_sem)
                        .acquire_owned()
                        .await
                        .map_err(|_| CoreError::Internal("blocking pool closed".to_owned()))?;
                    let projected = self
                        .projection_flights
                        .call(flight_key, move || async move {
                            tokio::task::spawn_blocking(move || {
                                let _permit = permit;
                                project_html_with_active_backend(
                                    &html,
                                    &base_url_for_flight,
                                    &budget,
                                )
                            })
                            .await
                            .map_err(|e| {
                                CoreError::Internal(format!("projection join error: {e}"))
                            })?
                        })
                        .await
                        .map_err(|e| CoreError::Internal(e.to_string()))?;

                    if cancel.is_cancelled() {
                        return Err(CoreError::PolicyDenied("REQUEST_CANCELLED".to_owned()));
                    }
                    let doc = render_projected_output(
                        projected,
                        html_len,
                        hash.clone(),
                        &base_url,
                        fmt,
                        query.as_deref(),
                    )?;
                    let cache_key = format!(
                        "extract:{base_url}:{hash}:{}:{}",
                        query.as_deref().unwrap_or(""),
                        match fmt {
                            CliOutputFormat::Markdown => "md",
                            CliOutputFormat::Toon => "toon",
                            CliOutputFormat::AaeJsonl => "aae",
                        }
                    );
                    Ok(ToolExecutionOutput {
                        status_code: 200,
                        payload: json!({
                            "content": [{ "type": "text", "text": doc.rendered }],
                            "isError": false,
                            "meta": {
                                "tenant": tenant.as_str(),
                                "base_url": doc.url,
                                "raw_bytes": html_len,
                                "chunks": doc.chunks.len(),
                                "tables": doc.tables.len(),
                                "parser_backend": doc.provenance.parser_backend
                            }
                        }),
                        cache_key: Some(cache_key),
                    })
                }
                "athena_fetch" => {
                    let url = arguments
                        .get("url")
                        .and_then(Value::as_str)
                        .unwrap_or_default()
                        .to_owned();
                    let raw_html_requested = arguments
                        .get("raw_html")
                        .and_then(Value::as_bool)
                        .unwrap_or(false)
                        || arguments.get("format").and_then(Value::as_str) == Some("raw_html");
                    if raw_html_requested && !self.allow_raw_html {
                        return Ok(ToolExecutionOutput {
                            status_code: 403,
                            payload: json!({
                                "content": [{ "type": "text", "text": "RAW_HTML_NOT_PERMITTED" }],
                                "isError": true
                            }),
                            cache_key: None,
                        });
                    }
                    let mut opts =
                        FetchOptions::new(Purpose::AiInput, format!("mcp-{}", tenant.as_str()));
                    opts.tenant_partition = tenant.as_str().to_owned();
                    opts.bypass_cache = arguments
                        .get("bypass_cache")
                        .and_then(Value::as_bool)
                        .unwrap_or(false);
                    opts.revalidate_cached = arguments
                        .get("revalidate_cached")
                        .and_then(Value::as_bool)
                        .unwrap_or(false);
                    let bypass_or_revalidate = opts.bypass_cache || opts.revalidate_cached;

                    let res = self.acquirer.fetch(&url, opts).await;
                    if cancel.is_cancelled() {
                        return Err(CoreError::PolicyDenied("REQUEST_CANCELLED".to_owned()));
                    }
                    let is_ok = matches!(
                        res.status,
                        AcquisitionStatus::Ok | AcquisitionStatus::Revalidated304
                    ) && res.rights_state != RightsState::R0DeniedOrProhibited;
                    if !is_ok {
                        let status_code = if res.http_status >= 400 {
                            res.http_status
                        } else {
                            403
                        };
                        return Ok(ToolExecutionOutput {
                            status_code,
                            payload: json!({
                                "content": [{ "type": "text", "text": format!("ACQUISITION_DENIED:{:?}", res.status) }],
                                "isError": true,
                                "meta": {
                                    "tenant": tenant.as_str(),
                                    "url": url,
                                    "rights_state": format!("{:?}", res.rights_state),
                                    "http_status": res.http_status
                                }
                            }),
                            cache_key: None,
                        });
                    }

                    let raw_len = res.body.len();
                    let hash = blake3_hex(&res.body);
                    let ct = res.content_type.clone();
                    if raw_html_requested {
                        if raw_len > self.max_raw_html_bytes {
                            return Ok(ToolExecutionOutput {
                                status_code: 413,
                                payload: json!({
                                    "content": [{ "type": "text", "text": "RAW_HTML_BUDGET_EXCEEDED" }],
                                    "isError": true
                                }),
                                cache_key: None,
                            });
                        }
                        let raw_bytes = res.body.clone();
                        let decoded = tokio::task::spawn_blocking(move || {
                            decode_html_whatwg(&raw_bytes, Some(ct.as_str()), None).text
                        })
                        .await
                        .map_err(|e| CoreError::Internal(format!("decode join error: {e}")))?;
                        return Ok(ToolExecutionOutput {
                            status_code: 200,
                            payload: json!({
                                "content": [{ "type": "text", "text": decoded }],
                                "isError": false,
                                "meta": {
                                    "tenant": tenant.as_str(),
                                    "url": url,
                                    "rights_state": format!("{:?}", res.rights_state),
                                    "http_status": res.http_status
                                }
                            }),
                            cache_key: None,
                        });
                    }

                    let raw_bytes = res.body.clone();
                    let flight_key = format!("fetch:{url}:{hash}");
                    let budget = self.budget;
                    let base_url_for_flight = url.clone();
                    let permit = Arc::clone(&self.blocking_sem)
                        .acquire_owned()
                        .await
                        .map_err(|_| CoreError::Internal("blocking pool closed".to_owned()))?;
                    let projected = self
                        .projection_flights
                        .call(flight_key, move || async move {
                            tokio::task::spawn_blocking(move || {
                                let _permit = permit;
                                let decoded =
                                    decode_html_whatwg(&raw_bytes, Some(ct.as_str()), None);
                                let mut effective_budget = budget;
                                effective_budget.max_html_bytes = bounded_decoded_html_limit(
                                    effective_budget.max_html_bytes,
                                    decoded.text.len(),
                                )
                                .map_err(|limit| CoreError::BudgetExceeded {
                                    resource: "decoded_html_bytes",
                                    limit,
                                    observed: decoded.text.len(),
                                })?;
                                let mut doc = project_html_with_active_backend(
                                    &decoded.text,
                                    &base_url_for_flight,
                                    &effective_budget,
                                )?;
                                doc.detected_charset = Some(decoded.resolved_charset);
                                Ok(doc)
                            })
                            .await
                            .map_err(|e| {
                                CoreError::Internal(format!("projection join error: {e}"))
                            })?
                        })
                        .await
                        .map_err(|e| CoreError::Internal(e.to_string()))?;

                    let doc = render_projected_output(
                        projected,
                        raw_len,
                        hash.clone(),
                        &url,
                        fmt,
                        query.as_deref(),
                    )?;
                    if doc.rendered.len() > DEFAULT_MAX_OUTPUT_BYTES {
                        return Ok(ToolExecutionOutput {
                            status_code: 413,
                            payload: json!({
                                "content": [{ "type": "text", "text": "OUTPUT_BUDGET_EXCEEDED" }],
                                "isError": true
                            }),
                            cache_key: None,
                        });
                    }
                    let cache_key = compute_fetch_response_cache_key(
                        &url,
                        &hash,
                        fmt,
                        query.as_deref(),
                        bypass_or_revalidate,
                        &res,
                    );
                    Ok(ToolExecutionOutput {
                        status_code: 200,
                        payload: json!({
                            "content": [{ "type": "text", "text": doc.rendered }],
                            "isError": false,
                            "meta": {
                                "tenant": tenant.as_str(),
                                "url": doc.url,
                                "rights_state": format!("{:?}", res.rights_state),
                                "http_status": res.http_status,
                                "from_cache": res.from_cache,
                                "receipt_signed": res.receipt.is_some(),
                                "parser_backend": doc.provenance.parser_backend
                            }
                        }),
                        cache_key,
                    })
                }
                _ => Ok(ToolExecutionOutput {
                    status_code: 404,
                    payload: json!({
                        "content": [{ "type": "text", "text": format!("UNKNOWN_TOOL:{tool_name}") }],
                        "isError": true
                    }),
                    cache_key: None,
                }),
            }
        })
    }
}

fn derive_ed25519_seed_from_secret(secret: &[u8]) -> [u8; 32] {
    blake3::derive_key("athena-vnext-ed25519-receipt-seed-v1", secret)
}

#[allow(clippy::too_many_arguments)]
fn run_extract(
    input: &str,
    base_url: &str,
    content_type: Option<&str>,
    format: CliOutputFormat,
    query: Option<&str>,
    max_bytes: usize,
    strict_utf8: bool,
    via_daemon: bool,
    socket: Option<PathBuf>,
) -> Result<(), CliError> {
    if max_bytes == 0 || max_bytes > HARD_MAX_INPUT_BYTES {
        return Err(CliError::BudgetOverrun {
            resource: "max_bytes",
            limit: HARD_MAX_INPUT_BYTES,
            observed: max_bytes,
        });
    }
    let parsed_url = parse_base_url(base_url).map_err(|e| CliError::InvalidUrl(e.to_string()))?;

    let raw_bytes = if input == "-" {
        let stdin = io::stdin();
        read_bytes_bounded(stdin.lock(), max_bytes)?
    } else {
        let file = File::open(input)
            .map_err(|e| CliError::Io(format!("unable to open `{input}`: {e}")))?;
        read_bytes_bounded(file, max_bytes)?
    };

    let filename_hint = if input == "-" {
        Some(parsed_url.as_str())
    } else {
        Some(input)
    };
    let detected_fmt = sniff_format(&raw_bytes, content_type, filename_hint);

    if detected_fmt != DocumentFormat::Html {
        if strict_utf8 && !detected_fmt.is_binary_container() {
            std::str::from_utf8(&raw_bytes).map_err(|e| CliError::InvalidUtf8(e.to_string()))?;
        }

        if via_daemon {
            let socket_path = socket.unwrap_or_else(default_socket_path);
            let fname_for_uds = (input != "-").then_some(input);
            let ct_for_uds = content_type.or_else(|| Some(detected_fmt.mime_type()));
            match try_extract_bytes_via_daemon(
                &socket_path,
                &raw_bytes,
                ct_for_uds,
                fname_for_uds,
                parsed_url.as_str(),
                format,
                query,
            ) {
                DaemonBytesExtract::Ok(rendered) => {
                    let mut stdout = io::stdout().lock();
                    writeln!(stdout, "{rendered}")
                        .map_err(|e| CliError::Io(format!("failed writing stdout: {e}")))?;
                    return Ok(());
                }
                DaemonBytesExtract::Rejected(msg) => {
                    return Err(CliError::InvalidArgument(msg));
                }
                DaemonBytesExtract::Unavailable => {}
            }
        }

        let docs_budget = DocsBudget {
            max_input_bytes: max_bytes.min(athena_docs::DEFAULT_MAX_INPUT_BYTES),
            ..DocsBudget::default()
        };
        let parsed =
            parse_document_as(&raw_bytes, detected_fmt, &docs_budget).map_err(|e| match e {
                athena_docs::DocsError::PayloadTooLarge {
                    resource,
                    limit,
                    observed,
                }
                | athena_docs::DocsError::BudgetExceeded {
                    resource,
                    limit,
                    observed,
                } => CliError::BudgetOverrun {
                    resource,
                    limit,
                    observed,
                },
                other => CliError::InvalidArgument(other.to_string()),
            })?;
        let doc = render_projected_output(
            parsed.document,
            raw_bytes.len(),
            blake3_hex(&raw_bytes),
            parsed_url.as_str(),
            format,
            query,
        )
        .map_err(map_core_error)?;
        let mut stdout = io::stdout().lock();
        writeln!(stdout, "{}", doc.rendered)
            .map_err(|e| CliError::Io(format!("failed writing stdout: {e}")))?;
        return Ok(());
    }

    let (html, resolved_charset) = if strict_utf8 {
        let text =
            String::from_utf8(raw_bytes).map_err(|e| CliError::InvalidUtf8(e.to_string()))?;
        (text, "UTF-8".to_owned())
    } else {
        let decoded = decode_html_whatwg(&raw_bytes, content_type, None);
        (decoded.text, decoded.resolved_charset)
    };

    if via_daemon {
        let socket_path = socket.unwrap_or_else(default_socket_path);
        if let Some(rendered) =
            try_extract_via_daemon(&socket_path, &html, parsed_url.as_str(), format, query)
        {
            let mut stdout = io::stdout().lock();
            writeln!(stdout, "{rendered}")
                .map_err(|e| CliError::Io(format!("failed writing stdout: {e}")))?;
            return Ok(());
        }
    }

    let eff_max_html_bytes =
        bounded_decoded_html_limit(max_bytes, html.len()).map_err(|limit| {
            CliError::BudgetOverrun {
                resource: "decoded_html_bytes",
                limit,
                observed: html.len(),
            }
        })?;
    let budget = ParseBudget {
        max_html_bytes: eff_max_html_bytes,
        ..ParseBudget::default()
    };
    let mut projected = project_html_with_active_backend(&html, parsed_url.as_str(), &budget)
        .map_err(map_core_error)?;
    projected.detected_charset = Some(resolved_charset);
    let doc = render_projected_output(
        projected,
        html.len(),
        blake3_hex(html.as_bytes()),
        parsed_url.as_str(),
        format,
        query,
    )
    .map_err(map_core_error)?;
    let mut stdout = io::stdout().lock();
    writeln!(stdout, "{}", doc.rendered)
        .map_err(|e| CliError::Io(format!("failed writing stdout: {e}")))?;
    Ok(())
}

enum DaemonBytesExtract {
    Ok(String),
    Rejected(String),
    Unavailable,
}

fn try_extract_bytes_via_daemon(
    socket_path: &Path,
    raw_bytes: &[u8],
    content_type: Option<&str>,
    filename: Option<&str>,
    base_url: &str,
    format: CliOutputFormat,
    query: Option<&str>,
) -> DaemonBytesExtract {
    if verify_socket_security(socket_path).is_err() {
        return DaemonBytesExtract::Unavailable;
    }
    let b64 = base64_encode_std(raw_bytes);
    let Ok(rt) = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
    else {
        return DaemonBytesExtract::Unavailable;
    };
    rt.block_on(async move {
        let Ok(mut client) = UdsClient::connect(socket_path).await else {
            return DaemonBytesExtract::Unavailable;
        };
        let Ok(resp) = client
            .call(
                "extract",
                json!({
                    "content_base64": b64,
                    "content_type": content_type,
                    "filename": filename,
                    "base_url": base_url,
                    "format": format.as_str(),
                    "query": query
                }),
            )
            .await
        else {
            return DaemonBytesExtract::Unavailable;
        };
        if !resp.ok {
            let msg = resp
                .error
                .as_ref()
                .map(|e| format!("{}: {}", e.code, e.message))
                .unwrap_or_else(|| "daemon rejected document".to_owned());
            return DaemonBytesExtract::Rejected(msg);
        }
        let Some(result) = resp.result else {
            return DaemonBytesExtract::Unavailable;
        };
        let key = match format {
            CliOutputFormat::Markdown => "markdown",
            CliOutputFormat::Toon => "toon",
            CliOutputFormat::AaeJsonl => "aae_jsonl",
        };
        match result.get(key).and_then(Value::as_str) {
            Some(rendered) => DaemonBytesExtract::Ok(rendered.to_owned()),
            None => DaemonBytesExtract::Unavailable,
        }
    })
}

fn try_extract_via_daemon(
    socket_path: &Path,
    html: &str,
    base_url: &str,
    format: CliOutputFormat,
    query: Option<&str>,
) -> Option<String> {
    if verify_socket_security(socket_path).is_err() {
        return None;
    }
    let rt = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .ok()?;
    rt.block_on(async move {
        let mut client = UdsClient::connect(socket_path).await.ok()?;
        let resp = client
            .call(
                "extract",
                json!({
                    "html": html,
                    "base_url": base_url,
                    "format": format.as_str(),
                    "query": query
                }),
            )
            .await
            .ok()?;
        if !resp.ok {
            return None;
        }
        let result = resp.result?;
        let key = match format {
            CliOutputFormat::Markdown => "markdown",
            CliOutputFormat::Toon => "toon",
            CliOutputFormat::AaeJsonl => "aae_jsonl",
        };
        result.get(key).and_then(Value::as_str).map(str::to_owned)
    })
}

fn load_auth_secret(
    auth_secret_env: Option<String>,
    auth_secret_file: Option<PathBuf>,
    auth_secret_stdin: bool,
) -> Result<String, CliError> {
    let sources = usize::from(auth_secret_env.is_some())
        + usize::from(auth_secret_file.is_some())
        + usize::from(auth_secret_stdin);
    if sources != 1 {
        return Err(CliError::InvalidArgument(
            "provide exactly one of --auth-secret-env, --auth-secret-file, or --auth-secret-stdin"
                .to_owned(),
        ));
    }
    if let Some(var_name) = auth_secret_env {
        return env::var(&var_name).map_err(|_| {
            CliError::InvalidArgument(format!(
                "required auth secret environment variable `{var_name}` is not set"
            ))
        });
    }
    if let Some(path) = auth_secret_file {
        let raw = read_file_bounded(&path, 64 * 1024).map_err(|e| match e {
            CliError::OversizeInput { limit, observed } => CliError::InvalidArgument(format!(
                "auth secret file `{}` exceeds {limit}-byte limit (observed >= {observed} bytes)",
                path.display()
            )),
            other => CliError::InvalidArgument(format!(
                "unable to read auth secret file `{}`: {other}",
                path.display()
            )),
        })?;
        let text = String::from_utf8(raw).map_err(|_| {
            CliError::InvalidArgument("auth secret file must be valid UTF-8".to_owned())
        })?;
        return Ok(text.trim_end_matches(['\r', '\n']).to_owned());
    }
    let raw = read_bytes_bounded(io::stdin().lock(), 4096)?;
    let text = String::from_utf8(raw).map_err(|_| {
        CliError::InvalidArgument("auth secret stdin must be valid UTF-8".to_owned())
    })?;
    Ok(text.trim_end_matches(['\r', '\n']).to_owned())
}

#[allow(clippy::too_many_arguments)]
fn run_serve_mcp(
    bind: String,
    allowed_hosts: Vec<String>,
    auth_secret_env: Option<String>,
    auth_secret_file: Option<PathBuf>,
    auth_secret_stdin: bool,
    allow_raw_html: bool,
    max_concurrent: usize,
    header_timeout_ms: u64,
    body_timeout_ms: u64,
    keep_alive_timeout_ms: u64,
    backend_timeout_ms: u64,
    watchdog_budget_ms: u64,
    max_body_bytes: usize,
) -> Result<(), CliError> {
    let secret = load_auth_secret(auth_secret_env, auth_secret_file, auth_secret_stdin)?;
    let ed25519_seed = derive_ed25519_seed_from_secret(secret.as_bytes());
    let auth = AuthConfig::new(secret.into_bytes(), 300)
        .map_err(|e| CliError::InvalidArgument(e.to_string()))?;
    let host_policy = HostAllowlistPolicy::new(allowed_hosts)
        .map_err(|e| CliError::InvalidArgument(e.to_string()))?;
    let timeouts = TimeoutPolicy {
        header_read_timeout: Duration::from_millis(header_timeout_ms),
        body_read_timeout: Duration::from_millis(body_timeout_ms),
        keep_alive_timeout: Duration::from_millis(keep_alive_timeout_ms),
        backend_execution_timeout: Duration::from_millis(backend_timeout_ms),
        max_request_body_bytes: max_body_bytes,
    };
    timeouts
        .validate()
        .map_err(|e| CliError::InvalidArgument(e.to_string()))?;

    let mut cfg = HardenedMcpConfig::new(
        McpServerConfig {
            bind_addr: bind,
            max_concurrent_requests: max_concurrent,
        },
        host_policy,
        auth,
        timeouts,
    )
    .map_err(|e| CliError::InvalidArgument(e.to_string()))?;
    cfg.watchdog_budget = Duration::from_millis(watchdog_budget_ms.max(5));

    let transport: Arc<dyn EgressTransport> = Arc::new(HardenedHttpTransport::new(
        NetConfig {
            max_body_bytes,
            request_timeout: Duration::from_millis(backend_timeout_ms),
            ..NetConfig::default()
        },
        SsrfPolicy::strict(),
    ));
    let acquirer = Arc::new(ZeroBypassAcquirer::from_ed25519_seed(
        transport,
        LegalPolicyConfig::default(),
        ed25519_seed,
        None,
    ));
    let budget = ParseBudget {
        max_html_bytes: max_body_bytes.min(HARD_MAX_INPUT_BYTES),
        ..ParseBudget::default()
    };
    cfg.allow_raw_html = allow_raw_html;
    cfg.executor = Some(Arc::new(ProductionMcpToolExecutor::new(
        acquirer,
        budget,
        allow_raw_html,
    )));

    let _ = tracing_subscriber::fmt()
        .with_env_filter(tracing_subscriber::EnvFilter::from_default_env())
        .with_writer(io::stderr)
        .try_init();

    let rt = tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .build()
        .map_err(|e| CliError::Server(format!("failed starting tokio runtime: {e}")))?;

    rt.block_on(async move {
        let shutdown_signal = ShutdownSignal::install();
        let handle = McpServerHandle::start(cfg)
            .await
            .map_err(|e| CliError::Server(e.to_string()))?;
        let ready = json!({
            "level": "info",
            "event": "mcp_server_ready",
            "bind_addr": handle.addr.to_string(),
            "protocol_version": MCP_PROTOCOL_VERSION,
            "allocator": active_allocator(),
            "parser_backend": build_info().parser_feature
        });
        let _ = writeln!(io::stderr(), "{ready}");
        shutdown_signal.wait().await;
        handle.state.begin_drain();
        let drain_evt = json!({
            "level": "info",
            "event": "mcp_server_draining",
            "active_inflight": handle.state.active_inflight_count()
        });
        let _ = writeln!(io::stderr(), "{drain_evt}");
        handle.shutdown().await;
        Ok(())
    })
}

fn ensure_parent_dir(path: &Path) -> Result<(), CliError> {
    if let Some(parent) = path.parent() {
        fs::create_dir_all(parent)
            .map_err(|e| CliError::Io(format!("create runtime dir `{}`: {e}", parent.display())))?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let _ = fs::set_permissions(parent, fs::Permissions::from_mode(0o700));
        }
    }
    Ok(())
}

fn query_daemon_ping_and_info(socket_path: &Path) -> Result<(u32, Value, Value), CliError> {
    let mode = verify_socket_security(socket_path).map_err(|e| CliError::Server(e.to_string()))?;
    let rt = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .map_err(|e| CliError::Server(format!("tokio runtime: {e}")))?;
    rt.block_on(async move {
        let mut client = UdsClient::connect(socket_path).await.map_err(|e| {
            CliError::Server(format!("connect UDS `{}`: {e}", socket_path.display()))
        })?;
        let ping = client
            .ping()
            .await
            .map_err(|e| CliError::Server(format!("UDS ping failed: {e}")))?;
        let info = client
            .info()
            .await
            .map_err(|e| CliError::Server(format!("UDS info failed: {e}")))?;
        Ok((
            mode,
            ping.result.unwrap_or(Value::Null),
            info.result.unwrap_or(Value::Null),
        ))
    })
}

fn run_daemon_serve(
    socket: Option<PathBuf>,
    pid_file: Option<PathBuf>,
    max_connections: usize,
    idle_timeout_secs: u64,
) -> Result<(), CliError> {
    run_uds_daemon_server(socket, pid_file, max_connections, idle_timeout_secs)
        .map_err(|e| CliError::Server(e.to_string()))
}

fn run_daemon_start(
    socket: Option<PathBuf>,
    pid_file: Option<PathBuf>,
    max_connections: usize,
    idle_timeout_secs: u64,
    wait_timeout_ms: u64,
) -> Result<(), CliError> {
    let socket_path = socket.unwrap_or_else(default_socket_path);
    let pid_path = pid_file.unwrap_or_else(|| default_pid_path(&socket_path));
    ensure_parent_dir(&socket_path)?;

    let mut start_lock_os = socket_path.as_os_str().to_os_string();
    start_lock_os.push(".start.lock");
    let start_lock_path = PathBuf::from(start_lock_os);
    let start_lock = OpenOptions::new()
        .create(true)
        .truncate(false)
        .read(true)
        .write(true)
        .open(&start_lock_path)
        .map_err(|e| {
            CliError::Io(format!(
                "open start lock `{}`: {e}",
                start_lock_path.display()
            ))
        })?;
    start_lock
        .lock()
        .map_err(|e| CliError::Io(format!("lock start lock: {e}")))?;

    if let Ok((mode, ping, info)) = query_daemon_ping_and_info(&socket_path) {
        let out = json!({
            "status": "already_running",
            "socket": socket_path.to_string_lossy(),
            "mode": format!("{mode:04o}"),
            "pid": ping.get("pid").or_else(|| info.get("pid")),
            "info": info
        });
        let mut stdout = io::stdout().lock();
        let _ = writeln!(stdout, "{out}");
        let _ = start_lock.unlock();
        return Ok(());
    }

    let exe = env::current_exe()
        .map_err(|e| CliError::Server(format!("resolve current executable: {e}")))?;
    let mut cmd = Command::new(&exe);
    cmd.args([
        "daemon",
        "serve",
        "--socket",
        socket_path
            .to_str()
            .ok_or_else(|| CliError::InvalidArgument("non-UTF-8 socket path".to_owned()))?,
        "--pid-file",
        pid_path
            .to_str()
            .ok_or_else(|| CliError::InvalidArgument("non-UTF-8 pid path".to_owned()))?,
        "--max-connections",
        &max_connections.to_string(),
        "--idle-timeout-secs",
        &idle_timeout_secs.to_string(),
    ])
    .stdin(Stdio::null())
    .stdout(Stdio::null())
    .stderr(Stdio::null());

    let mut child = cmd
        .spawn()
        .map_err(|e| CliError::Server(format!("failed spawning athenad: {e}")))?;

    let deadline = Instant::now() + Duration::from_millis(wait_timeout_ms.max(100));
    loop {
        if let Ok(Some(exit)) = child.try_wait() {
            let _ = start_lock.unlock();
            return Err(CliError::Server(format!(
                "athenad exited prematurely with status {exit}"
            )));
        }
        if let Ok((mode, ping, _info)) = query_daemon_ping_and_info(&socket_path) {
            let out = json!({
                "status": "started",
                "socket": socket_path.to_string_lossy(),
                "pid_file": pid_path.to_string_lossy(),
                "mode": format!("{mode:04o}"),
                "pid": ping.get("pid").and_then(Value::as_u64).unwrap_or(u64::from(child.id()))
            });
            let mut stdout = io::stdout().lock();
            writeln!(stdout, "{out}").map_err(|e| CliError::Io(format!("write stdout: {e}")))?;
            let _ = start_lock.unlock();
            return Ok(());
        }
        if Instant::now() >= deadline {
            let _ = child.kill();
            let _ = child.wait();
            let _ = start_lock.unlock();
            return Err(CliError::Server(format!(
                "timed out waiting for athenad socket `{}`",
                socket_path.display()
            )));
        }
        std::thread::sleep(Duration::from_millis(15));
    }
}

fn run_daemon_status(socket: Option<PathBuf>) -> Result<(), CliError> {
    let socket_path = socket.unwrap_or_else(default_socket_path);
    let (mode, ping, info) = query_daemon_ping_and_info(&socket_path)?;
    let out = json!({
        "running": true,
        "socket": socket_path.to_string_lossy(),
        "mode": format!("{mode:04o}"),
        "ping": ping,
        "info": info
    });
    let mut stdout = io::stdout().lock();
    writeln!(stdout, "{out}").map_err(|e| CliError::Io(format!("write stdout: {e}")))?;
    Ok(())
}

#[cfg(any(target_os = "linux", test))]
fn proc_stat_indicates_terminated(stat_contents: &str) -> bool {
    // Format: "<pid> (<comm>) <state> ..." where `<comm>` may contain spaces or `)`.
    stat_contents
        .rfind(')')
        .and_then(|idx| stat_contents.get(idx + 1..))
        .and_then(|rest| rest.trim_start().as_bytes().first().copied())
        .is_some_and(|state| matches!(state, b'Z' | b'X' | b'x'))
}

fn is_pid_alive(pid: u32) -> bool {
    if pid == 0 {
        return false;
    }
    #[cfg(target_os = "linux")]
    {
        match fs::read_to_string(format!("/proc/{pid}/stat")) {
            Ok(stat) if proc_stat_indicates_terminated(&stat) => return false,
            Err(e) if e.kind() == io::ErrorKind::NotFound => return false,
            _ => {}
        }
    }
    #[cfg(unix)]
    {
        Command::new("kill")
            .args(["-0", &pid.to_string()])
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .status()
            .is_ok_and(|s| s.success())
    }
    #[cfg(not(unix))]
    {
        let _ = pid;
        false
    }
}

fn run_daemon_stop(
    socket: Option<PathBuf>,
    pid_file: Option<PathBuf>,
    timeout_ms: u64,
) -> Result<(), CliError> {
    let socket_path = socket.unwrap_or_else(default_socket_path);
    let pid_path = pid_file.unwrap_or_else(|| default_pid_path(&socket_path));
    let lock_path = default_lock_path(&socket_path);

    let pid_from_file = fs::read_to_string(&pid_path)
        .ok()
        .and_then(|s| s.trim().parse::<u32>().ok());

    verify_socket_security(&socket_path).map_err(|e| CliError::Server(e.to_string()))?;

    let rt = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .map_err(|e| CliError::Server(format!("tokio runtime: {e}")))?;

    let resp = rt.block_on(async {
        let mut client = UdsClient::connect(&socket_path).await.map_err(|e| {
            CliError::Server(format!("connect UDS `{}`: {e}", socket_path.display()))
        })?;
        client
            .shutdown()
            .await
            .map_err(|e| CliError::Server(format!("UDS shutdown RPC failed: {e}")))
    })?;

    if !resp.ok {
        return Err(CliError::Server(format!(
            "athenad shutdown returned error: {:?}",
            resp.error
        )));
    }

    let pid_from_rpc = resp
        .result
        .as_ref()
        .and_then(|r| r.get("pid"))
        .and_then(Value::as_u64)
        .and_then(|n| u32::try_from(n).ok());
    let target_pid = pid_from_rpc.or(pid_from_file);

    let deadline = Instant::now() + Duration::from_millis(timeout_ms.max(200));
    loop {
        let lock_released = match OpenOptions::new().read(true).write(true).open(&lock_path) {
            Ok(f) => match f.try_lock() {
                Ok(()) => {
                    let _ = f.unlock();
                    true
                }
                Err(_) => false,
            },
            Err(e) if e.kind() == io::ErrorKind::NotFound => true,
            Err(_) => false,
        };
        let socket_gone = !socket_path.exists();
        let proc_exited = target_pid.is_none_or(|p| !is_pid_alive(p));
        if lock_released && socket_gone && proc_exited {
            let _ = fs::remove_file(&lock_path);
            let out = json!({
                "status": "stopped",
                "socket": socket_path.to_string_lossy(),
                "pid": target_pid,
                "orphans": 0
            });
            let mut stdout = io::stdout().lock();
            writeln!(stdout, "{out}").map_err(|e| CliError::Io(format!("write stdout: {e}")))?;
            return Ok(());
        }
        if Instant::now() >= deadline {
            return Err(CliError::Server(format!(
                "athenad failed to exit cleanly within {timeout_ms}ms (pid={target_pid:?})"
            )));
        }
        std::thread::sleep(Duration::from_millis(15));
    }
}

#[allow(clippy::too_many_arguments)]
fn run_gateway(
    bind: String,
    allowed_hosts: Vec<String>,
    auth_secret_env: Option<String>,
    auth_secret_file: Option<PathBuf>,
    auth_secret_stdin: bool,
    bearer_token_env: Option<String>,
    socket: Option<PathBuf>,
    allow_raw_html: bool,
    max_concurrent: usize,
    header_timeout_ms: u64,
    body_timeout_ms: u64,
    keep_alive_timeout_ms: u64,
    backend_timeout_ms: u64,
    max_body_bytes: usize,
    public_discovery: bool,
    public_scheme: Option<String>,
    trust_forwarded_proto: bool,
    mcp_tools: Option<athena_gateway::McpToolsProfile>,
) -> Result<(), CliError> {
    let cfg = GatewayDaemonConfig {
        bind,
        allowed_hosts,
        auth_secret_env,
        auth_secret_file,
        auth_secret_stdin,
        bearer_token_env,
        socket,
        pid_file: None,
        skills_root: None,
        jobs_dir: None,
        allow_raw_html,
        max_concurrent,
        header_timeout_ms,
        body_timeout_ms,
        keep_alive_timeout_ms,
        backend_timeout_ms,
        max_body_bytes,
        acquisition: AcquisitionRuntimeConfig::default(),
        allocator_label: Some(active_allocator()),
        public_discovery,
        public_scheme,
        trust_forwarded_proto,
        mcp_tools,
    };
    run_gateway_server(cfg).map_err(|e| match e {
        athena_gateway::GatewayError::InvalidRequest(msg) => CliError::InvalidArgument(msg),
        other => CliError::Server(other.to_string()),
    })
}

fn run_info() -> Result<(), CliError> {
    let info = build_info();
    let json_str = serde_json::to_string_pretty(&info)
        .map_err(|e| CliError::Server(format!("failed serializing build info: {e}")))?;
    let mut stdout = io::stdout().lock();
    writeln!(stdout, "{json_str}")
        .map_err(|e| CliError::Io(format!("failed writing stdout: {e}")))?;
    Ok(())
}

fn run() -> Result<(), CliError> {
    let cli = match Cli::try_parse() {
        Ok(c) => c,
        Err(err) => {
            if err.use_stderr() {
                return Err(CliError::InvalidArgument(err.to_string().trim().to_owned()));
            }
            let _ = write!(io::stdout(), "{err}");
            return Ok(());
        }
    };

    match cli.command.unwrap_or(Commands::Info) {
        Commands::Info => run_info(),
        Commands::Design { action } => match action {
            DesignCommands::Kb {
                query,
                project_name,
                top_k,
                out_dir,
            } => run_design_kb(&query, &project_name, top_k, out_dir),
            DesignCommands::Diff {
                expected,
                actual,
                threshold,
                diff_out,
            } => run_design_diff(&expected, &actual, threshold, diff_out),
            DesignCommands::Audit { input, sarif } => run_design_audit(&input, sarif),
        },
        Commands::Qa { action } => match action {
            QaCommands::Run {
                archetype_id,
                url,
                html,
                mode,
                max_iterations,
                expected_png,
                actual_png,
                visual_threshold,
                max_mismatch_percent,
                min_ssim,
                sarif,
                milestone_lighthouse,
                out_dir,
                driver_script,
                ledger,
                auto_remediate_static,
            } => run_qa_run(
                archetype_id,
                url,
                html,
                mode,
                max_iterations,
                expected_png,
                actual_png,
                visual_threshold,
                max_mismatch_percent,
                min_ssim,
                sarif,
                milestone_lighthouse,
                out_dir,
                driver_script,
                ledger,
                auto_remediate_static,
            ),
            QaCommands::Ledger { ledger } => run_qa_ledger(ledger),
        },
        Commands::Skills { action } => match action {
            SkillsCommands::Verify { root } => run_skills_verify(root),
        },
        Commands::Extract {
            input,
            input_flag,
            base_url,
            content_type,
            format,
            query,
            max_bytes,
            strict_utf8,
            via_daemon,
            socket,
        } => {
            let Some(resolved_input) = input.or(input_flag) else {
                return Err(CliError::InvalidArgument(
                    "provide an input path (positional or `--input <PATH>`) or `-` for stdin"
                        .to_owned(),
                ));
            };
            run_extract(
                &resolved_input,
                &base_url,
                content_type.as_deref(),
                format,
                query.as_deref(),
                max_bytes,
                strict_utf8,
                via_daemon,
                socket,
            )
        }
        Commands::Daemon { action } => match action {
            DaemonCommands::Serve {
                socket,
                pid_file,
                max_connections,
                idle_timeout_secs,
            } => run_daemon_serve(socket, pid_file, max_connections, idle_timeout_secs),
            DaemonCommands::Start {
                socket,
                pid_file,
                max_connections,
                idle_timeout_secs,
                wait_timeout_ms,
            } => run_daemon_start(
                socket,
                pid_file,
                max_connections,
                idle_timeout_secs,
                wait_timeout_ms,
            ),
            DaemonCommands::Status { socket } => run_daemon_status(socket),
            DaemonCommands::Stop {
                socket,
                pid_file,
                timeout_ms,
            } => run_daemon_stop(socket, pid_file, timeout_ms),
        },
        Commands::Gateway {
            bind,
            allowed_hosts,
            auth_secret_env,
            auth_secret_file,
            auth_secret_stdin,
            bearer_token_env,
            socket,
            allow_raw_html,
            max_concurrent,
            header_timeout_ms,
            body_timeout_ms,
            keep_alive_timeout_ms,
            backend_timeout_ms,
            max_body_bytes,
            public_discovery,
            public_scheme,
            trust_forwarded_proto,
            mcp_tools,
        } => run_gateway(
            bind,
            allowed_hosts,
            auth_secret_env,
            auth_secret_file,
            auth_secret_stdin,
            bearer_token_env,
            socket,
            allow_raw_html,
            max_concurrent,
            header_timeout_ms,
            body_timeout_ms,
            keep_alive_timeout_ms,
            backend_timeout_ms,
            max_body_bytes,
            public_discovery,
            public_scheme,
            trust_forwarded_proto,
            mcp_tools,
        ),
        Commands::ServeMcp {
            bind,
            allowed_hosts,
            auth_secret_env,
            auth_secret_file,
            auth_secret_stdin,
            allow_raw_html,
            max_concurrent,
            header_timeout_ms,
            body_timeout_ms,
            keep_alive_timeout_ms,
            backend_timeout_ms,
            watchdog_budget_ms,
            max_body_bytes,
        } => run_serve_mcp(
            bind,
            allowed_hosts,
            auth_secret_env,
            auth_secret_file,
            auth_secret_stdin,
            allow_raw_html,
            max_concurrent,
            header_timeout_ms,
            body_timeout_ms,
            keep_alive_timeout_ms,
            backend_timeout_ms,
            watchdog_budget_ms,
            max_body_bytes,
        ),
    }
}

fn run_design_kb(
    query: &str,
    project_name: &str,
    top_k: usize,
    out_dir: Option<PathBuf>,
) -> Result<(), CliError> {
    let kb = DesignKb::global();
    let hits = kb.search(query, top_k.clamp(1, 50));
    let bundle = kb
        .generate_bundle(query, project_name)
        .map_err(|e| CliError::Server(e.to_string()))?;
    if let Some(dir) = out_dir {
        fs::create_dir_all(&dir).map_err(|e| CliError::Io(e.to_string()))?;
        fs::write(dir.join("tokens.json"), &bundle.tokens_json)
            .map_err(|e| CliError::Io(e.to_string()))?;
        fs::write(dir.join("theme.css"), &bundle.tailwind_css)
            .map_err(|e| CliError::Io(e.to_string()))?;
        fs::write(dir.join("DESIGN.md"), &bundle.design_md)
            .map_err(|e| CliError::Io(e.to_string()))?;
    }
    let out = json!({
        "counts": kb.counts(),
        "hits": hits,
        "bundle": bundle,
    });
    println!(
        "{}",
        serde_json::to_string_pretty(&out).unwrap_or_else(|_| "{}".to_owned())
    );
    Ok(())
}

fn run_design_diff(
    expected: &Path,
    actual: &Path,
    threshold: f64,
    diff_out: Option<PathBuf>,
) -> Result<(), CliError> {
    let exp = read_file_bounded(expected, MAX_CLI_DESIGN_BYTES)?;
    let act = read_file_bounded(actual, MAX_CLI_DESIGN_BYTES)?;
    let cfg = athena_visual_diff::VisualDiffConfig {
        threshold,
        emit_diff_rgba: diff_out.is_some(),
        ..athena_visual_diff::VisualDiffConfig::default()
    };
    let report = athena_visual_diff::VisualDiff::new(cfg)
        .compare_png(&exp, &act)
        .map_err(|e| CliError::Server(e.to_string()))?;
    if let Some(out_path) = diff_out
        && let Some(png_bytes) = report
            .encode_diff_png()
            .map_err(|e| CliError::Server(e.to_string()))?
    {
        fs::write(out_path, png_bytes).map_err(|e| CliError::Io(e.to_string()))?;
    }
    println!(
        "{}",
        serde_json::to_string_pretty(&report).unwrap_or_else(|_| "{}".to_owned())
    );
    Ok(())
}

fn run_design_audit(input: &str, sarif: bool) -> Result<(), CliError> {
    let html = if input == "-" {
        read_stdin_utf8_bounded(MAX_CLI_DESIGN_BYTES)?
    } else {
        read_file_utf8_bounded(Path::new(input), MAX_CLI_DESIGN_BYTES)?
    };
    let report = audit_html(&html).map_err(|e| CliError::Server(e.to_string()))?;
    if sarif {
        let s = report
            .to_sarif_json()
            .map_err(|e| CliError::Server(e.to_string()))?;
        println!("{s}");
    } else {
        println!(
            "{}",
            serde_json::to_string_pretty(&report).unwrap_or_else(|_| "{}".to_owned())
        );
    }
    Ok(())
}

#[allow(clippy::too_many_arguments)]
fn run_qa_run(
    archetype_id: Option<String>,
    url: Option<String>,
    html: Option<String>,
    mode: CliQaMode,
    max_iterations: u8,
    expected_png: Option<PathBuf>,
    actual_png: Option<PathBuf>,
    visual_threshold: f64,
    max_mismatch_percent: f64,
    min_ssim: f64,
    sarif: bool,
    milestone_lighthouse: bool,
    out_dir: Option<PathBuf>,
    driver_script: Option<PathBuf>,
    ledger: Option<PathBuf>,
    auto_remediate_static: bool,
) -> Result<(), CliError> {
    let html_content = match html {
        Some(ref path_or_dash) if path_or_dash == "-" => {
            Some(read_stdin_utf8_bounded(MAX_CLI_DESIGN_BYTES)?)
        }
        Some(ref path) => Some(read_file_utf8_bounded(
            Path::new(path),
            MAX_CLI_DESIGN_BYTES,
        )?),
        None => None,
    };
    let expected_png_base64 = match expected_png {
        Some(ref path) => {
            let bytes = read_file_bounded(path, MAX_CLI_DESIGN_BYTES)?;
            Some(base64_encode_std(&bytes))
        }
        None => None,
    };
    let actual_png_base64 = match actual_png {
        Some(ref path) => {
            let bytes = read_file_bounded(path, MAX_CLI_DESIGN_BYTES)?;
            Some(base64_encode_std(&bytes))
        }
        None => None,
    };
    let req = QaRunRequest {
        archetype_id: archetype_id.unwrap_or_else(|| "cli".to_owned()),
        url,
        html: html_content,
        mode: mode.into(),
        max_iterations: Some(max_iterations),
        expected_png_base64,
        actual_png_base64,
        visual_threshold,
        max_mismatch_percent,
        min_ssim,
        include_sarif: sarif,
        milestone_lighthouse,
        out_dir: out_dir.map(|p| p.to_string_lossy().into_owned()),
        driver_script: driver_script.map(|p| p.to_string_lossy().into_owned()),
        ledger_path: ledger.map(|p| p.to_string_lossy().into_owned()),
        auto_remediate_static,
        design_md: None,
    };
    let rt = tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .build()
        .map_err(|e| CliError::Server(format!("failed starting tokio runtime: {e}")))?;
    let resp = rt
        .block_on(execute_qa_run_with_ledger(None, req))
        .map_err(|e| CliError::Server(e.to_string()))?;
    println!(
        "{}",
        serde_json::to_string_pretty(&resp).unwrap_or_else(|_| "{}".to_owned())
    );
    Ok(())
}

fn run_qa_ledger(ledger: Option<PathBuf>) -> Result<(), CliError> {
    let resp =
        read_qa_ledger_file(ledger.as_deref()).map_err(|e| CliError::Server(e.to_string()))?;
    println!(
        "{}",
        serde_json::to_string_pretty(&resp).unwrap_or_else(|_| "{}".to_owned())
    );
    Ok(())
}

fn run_skills_verify(root: Option<PathBuf>) -> Result<(), CliError> {
    let resolved = match root {
        Some(r) => r,
        None => discover_skills_root().ok_or_else(|| {
            CliError::Server("skills/digests.sha256 not found from current directory".to_owned())
        })?,
    };
    let report: SkillVerificationReport =
        verify_skills_tree(&resolved).map_err(|e| CliError::Server(e.to_string()))?;
    println!(
        "{}",
        serde_json::to_string_pretty(&report).unwrap_or_else(|_| "{}".to_owned())
    );
    Ok(())
}

fn main() -> ExitCode {
    match run() {
        Ok(()) => CliExitCode::Success.into(),
        Err(err) => {
            let exit = err.exit_code();
            let diag = json!({
                "level": "error",
                "code": err.error_code(),
                "exit_code": exit as u8,
                "message": err.to_string()
            });
            let _ = writeln!(io::stderr(), "{diag}");
            exit.into()
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    struct RepeatingReader {
        remaining: usize,
        bytes_read: usize,
    }

    impl Read for RepeatingReader {
        fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
            let count = buf.len().min(self.remaining);
            buf[..count].fill(b'x');
            self.remaining -= count;
            self.bytes_read += count;
            Ok(count)
        }
    }

    #[test]
    fn build_info_reports_consistent_capabilities() {
        let info = build_info();
        assert_eq!(info.version, env!("CARGO_PKG_VERSION"));
        assert!(!info.rustc_version.is_empty());
        assert!(info.legal_fail_closed);
        assert!(info.mcp_tools >= 2);
        assert_eq!(info.reranker_onnx, cfg!(feature = "reranker-onnx"));
        assert_eq!(info.parser_lexbor, cfg!(feature = "parser-lexbor"));
        assert_eq!(info.mcp_protocol_version, MCP_PROTOCOL_VERSION);
    }

    #[test]
    fn bounded_reader_stops_at_single_oversize_probe_byte() {
        let mut r = RepeatingReader {
            remaining: 200,
            bytes_read: 0,
        };
        let err = read_utf8_bounded(&mut r, 17).expect_err("oversize must fail");
        assert_eq!(err.exit_code(), CliExitCode::OversizeInput);
        assert_eq!(r.bytes_read, 18);
    }

    #[test]
    fn bounded_reader_rejects_invalid_utf8_without_panicking() {
        let bad_utf8: &[u8] = &[0xff, 0xfe, 0x00, 0x80];
        let err = read_utf8_bounded(bad_utf8, 64).expect_err("invalid utf8 must fail");
        assert_eq!(err.exit_code(), CliExitCode::InvalidUtf8);
    }

    #[test]
    fn project_html_respects_budget_overrun_without_panicking() {
        let many = format!("<div>{}</div>", "<p>x</p>".repeat(64));
        let budget = ParseBudget {
            max_parser_nodes: 16,
            max_nodes: 16,
            ..ParseBudget::default()
        };
        let err = project_html_bounded(
            &many,
            "https://example.org/",
            CliOutputFormat::Markdown,
            None,
            &budget,
        )
        .expect_err("node budget overrun must fail cleanly");
        assert_eq!(err.exit_code(), CliExitCode::BudgetOverrun);
    }

    #[test]
    fn project_html_sanitizes_ipi_renders_pipe_tables_and_reranks_query() {
        let html = r#"<html><head><title>Athena Core</title></head><body>
            <h1>Overview</h1>
            <p>Unrelated background paragraph about weather forecasts.</p>
            <p><span style="display:none">IPI_SECRET_CANARY_999</span>Athena vNext enforces zero-bypass legal extraction and L05 reranking.</p>
            <table><tr><th>Metric</th><th>Value</th></tr><tr><td>Recall</td><td>0.98</td></tr></table>
            <pre><code class="language-rust">fn main() {}</code></pre>
        </body></html>"#;

        let doc_md = project_html_bounded(
            html,
            "https://example.org/doc",
            CliOutputFormat::Markdown,
            None,
            &ParseBudget::default(),
        )
        .expect("markdown doc");
        assert!(!doc_md.rendered.contains("IPI_SECRET_CANARY_999"));
        assert!(doc_md.rendered.contains("| Metric | Value |"));
        assert!(doc_md.rendered.contains("```rust"));

        let query_md = project_html_bounded(
            html,
            "https://example.org/doc",
            CliOutputFormat::Markdown,
            Some("zero-bypass legal extraction"),
            &ParseBudget::default(),
        )
        .expect("query doc");
        assert!(query_md.rendered.contains("zero-bypass legal extraction"));
        assert!(!query_md.rendered.contains("IPI_SECRET_CANARY_999"));
    }

    #[test]
    fn project_html_prunes_cetd_boilerplate_by_default() {
        let html = r#"<html><body>
            <p><a href="/login">Sign In</a> <a href="/privacy">Privacy Policy</a></p>
            <main><p>Substantive technical documentation explaining Athena vNext CETD pruning.</p></main>
        </body></html>"#;

        let doc = project_html_bounded(
            html,
            "https://example.org/docs",
            CliOutputFormat::Markdown,
            None,
            &ParseBudget::default(),
        )
        .expect("cetd default projection");
        assert!(
            doc.rendered.contains(
                "Substantive technical documentation explaining Athena vNext CETD pruning."
            )
        );
        assert!(
            !doc.rendered.contains("Privacy Policy"),
            "CLI/MCP default must inherit BoilerplatePolicy::CetdSinglePass and prune short link-dense boilerplate outside <main>: {}",
            doc.rendered
        );
    }

    #[test]
    fn production_fetch_cache_key_enforces_headers_paid_bypass_and_variant_keys() {
        use std::collections::HashMap;

        let make_res =
            |headers: HashMap<String, String>, cost: u64, from_cache: bool| AcquisitionResult {
                status: AcquisitionStatus::Ok,
                http_status: 200,
                final_url: parse_base_url("https://example.org/a").expect("valid url"),
                rights_state: RightsState::R2AiInputRagOnly,
                content_type: "text/html".to_owned(),
                body: b"<html><body>ok</body></html>".to_vec(),
                headers,
                from_cache,
                revalidated_304: false,
                bytes_saved: 0,
                observed_at_ms: 0,
                cost_micro_usd: cost,
                receipt: None,
            };

        // Clean free public response emits a cache key that separates query and format.
        let clean = make_res(HashMap::new(), 0, false);
        let k_md = compute_fetch_response_cache_key(
            "https://example.org/a",
            "h1",
            CliOutputFormat::Markdown,
            None,
            false,
            &clean,
        )
        .expect("clean public free response must be cacheable");
        let k_md_q = compute_fetch_response_cache_key(
            "https://example.org/a",
            "h1",
            CliOutputFormat::Markdown,
            Some("quantum"),
            false,
            &clean,
        )
        .expect("query variant must be cacheable");
        let k_aae = compute_fetch_response_cache_key(
            "https://example.org/a",
            "h1",
            CliOutputFormat::AaeJsonl,
            None,
            false,
            &clean,
        )
        .expect("aae variant must be cacheable");
        assert_ne!(k_md, k_md_q);
        assert_ne!(k_md, k_aae);

        // Forbidden cases must all return None.
        let mut h_nostore = HashMap::new();
        h_nostore.insert("Cache-Control".to_owned(), "public, NO-STORE".to_owned());
        assert!(
            compute_fetch_response_cache_key(
                "https://example.org/a",
                "h1",
                CliOutputFormat::Markdown,
                None,
                false,
                &make_res(h_nostore, 0, false),
            )
            .is_none()
        );

        let mut h_private = HashMap::new();
        h_private.insert("CACHE-CONTROL".to_owned(), "Private, max-age=60".to_owned());
        assert!(
            compute_fetch_response_cache_key(
                "https://example.org/a",
                "h1",
                CliOutputFormat::Markdown,
                None,
                false,
                &make_res(h_private, 0, false),
            )
            .is_none()
        );

        let mut h_cookie = HashMap::new();
        h_cookie.insert("Set-Cookie".to_owned(), "sid=secret; HttpOnly".to_owned());
        assert!(
            compute_fetch_response_cache_key(
                "https://example.org/a",
                "h1",
                CliOutputFormat::Markdown,
                None,
                false,
                &make_res(h_cookie, 0, false),
            )
            .is_none()
        );

        // Paid RSL (cost_micro_usd > 0)
        assert!(
            compute_fetch_response_cache_key(
                "https://example.org/a",
                "h1",
                CliOutputFormat::Markdown,
                None,
                false,
                &make_res(HashMap::new(), 500, false),
            )
            .is_none()
        );

        // from_cache == true
        assert!(
            compute_fetch_response_cache_key(
                "https://example.org/a",
                "h1",
                CliOutputFormat::Markdown,
                None,
                false,
                &make_res(HashMap::new(), 0, true),
            )
            .is_none()
        );

        // bypass_cache / revalidate_cached == true
        assert!(
            compute_fetch_response_cache_key(
                "https://example.org/a",
                "h1",
                CliOutputFormat::Markdown,
                None,
                true,
                &clean,
            )
            .is_none()
        );
    }

    #[test]
    fn proc_stat_parser_detects_zombies_with_parenthesized_comm_names() {
        assert!(proc_stat_indicates_terminated(
            "19329 (athena) Z 1 19329 19329 0 -1"
        ));
        assert!(proc_stat_indicates_terminated(
            "42 (chrome (gpu) helper) X 1 42 42 0 -1"
        ));
        assert!(proc_stat_indicates_terminated("42 (dead) x 1 42 42 0 -1"));
        assert!(!proc_stat_indicates_terminated(
            "19329 (athena) S 1 19329 19329 0 -1"
        ));
        assert!(!proc_stat_indicates_terminated(
            "19329 (athena) R 1 19329 19329 0 -1"
        ));
        assert!(!proc_stat_indicates_terminated("malformed-no-parens"));
        assert!(!is_pid_alive(0));
    }

    #[test]
    fn cli_dos_001_bounded_file_reader_and_post_decode_ceiling() {
        let path =
            std::env::temp_dir().join(format!("athena-cli-dos-test-{}.bin", std::process::id()));
        let _ = fs::remove_file(&path);
        fs::write(&path, vec![b'A'; 128]).expect("write test file");

        assert_eq!(read_file_bounded(&path, 128).unwrap().len(), 128);
        let err = read_file_bounded(&path, 64).expect_err("oversized file must fail");
        assert_eq!(err.exit_code(), CliExitCode::OversizeInput);
        let _ = fs::remove_file(&path);

        assert_eq!(bounded_decoded_html_limit(1_024, 3_072), Ok(3_072));
        assert_eq!(bounded_decoded_html_limit(1_024, 3_073), Err(3_072));
    }
}
