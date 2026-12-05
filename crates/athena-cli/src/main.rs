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
    Chunk, ChunkRole, DocumentOutput, DocumentProvenance, OutputFormat, ParseBudget, QueryMode,
};
use athena_legal::crypto::blake3_hex;
use athena_legal::parse_base_url;
use athena_mcp::{
    AuthConfig, HardenedMcpConfig, HostAllowlistPolicy, MCP_PROTOCOL_VERSION, McpServerConfig,
    McpServerHandle, TimeoutPolicy,
};
use clap::{Parser, Subcommand, ValueEnum};
use serde::Serialize;
use serde_json::json;
use std::env;
use std::fs::File;
use std::io::{self, Read, Write};
use std::process::ExitCode;
use std::time::{Duration, SystemTime, UNIX_EPOCH};
use thiserror::Error;

/// Default maximum input HTML size (`4 MiB`), matching `ParseBudget::default().max_html_bytes`.
const DEFAULT_MAX_INPUT_BYTES: usize = 4 * 1024 * 1024;
/// Hard ceiling for `--max-bytes` (`4 MiB`) enforcing bounded CLI memory (`SRC-MAIN-001`).
const HARD_MAX_INPUT_BYTES: usize = 4 * 1024 * 1024;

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
    #[value(name = "aae-jsonl")]
    AaeJsonl,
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
    /// Extract structured Markdown or AAE JSONL from an HTML file or stdin (`-`).
    Extract {
        /// Path to an HTML file, or `-` to read from standard input.
        input: String,

        /// Canonical `http://` or `https://` base URL for provenance and link resolution.
        #[arg(long)]
        base_url: String,

        /// Wire output format (`markdown` or `aae-jsonl`).
        #[arg(long, value_enum, default_value_t = CliOutputFormat::Markdown)]
        format: CliOutputFormat,

        /// Optional retrieval query for passage scoring and focused extraction.
        #[arg(long)]
        query: Option<String>,

        /// Maximum input bytes accepted (default & hard cap: 4194304 = 4 MiB).
        #[arg(long, default_value_t = DEFAULT_MAX_INPUT_BYTES)]
        max_bytes: usize,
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
        auth_secret_env: String,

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

    /// Print compiled build capabilities (allocator, parser feature, reranker feature, rustc/version).
    Info,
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
    let legal = athena_legal::LegalPolicyConfig::default();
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

/// Reads at most `max_bytes + 1` bytes from `reader`, failing cleanly with `OversizeInput`
/// on the very first byte past `max_bytes` (`SRC-MAIN-001`).
fn read_utf8_bounded(reader: impl Read, max_bytes: usize) -> Result<String, CliError> {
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
    String::from_utf8(bytes).map_err(|e| CliError::InvalidUtf8(e.to_string()))
}

fn project_html_bounded(
    html: &str,
    base_url: &str,
    format: CliOutputFormat,
    query: Option<&str>,
    budget: &ParseBudget,
) -> Result<DocumentOutput, CliError> {
    if html.len() > budget.max_html_bytes {
        return Err(CliError::BudgetOverrun {
            resource: "html_bytes",
            limit: budget.max_html_bytes,
            observed: html.len(),
        });
    }

    let mut chunks: Vec<Chunk> = Vec::new();
    let mut links: Vec<String> = Vec::new();
    let mut title: Option<String> = None;
    let mut node_count = 0usize;
    let mut total_text_bytes = 0usize;
    let mut depth = 0usize;
    let mut skip_depth = 0usize;
    let mut in_title = false;
    let mut title_buf = String::new();
    let mut current_role = ChunkRole::Paragraph;
    let mut current_heading_path: Vec<String> = Vec::new();
    let mut text_buf = String::new();

    let flush_chunk = |chunks: &mut Vec<Chunk>,
                       text_buf: &mut String,
                       role: ChunkRole,
                       heading_path: &mut Vec<String>,
                       total_text_bytes: &mut usize,
                       max_text_bytes: usize|
     -> Result<(), CliError> {
        let collapsed: String = text_buf.split_whitespace().collect::<Vec<_>>().join(" ");
        text_buf.clear();
        if collapsed.is_empty() {
            return Ok(());
        }
        *total_text_bytes = total_text_bytes.saturating_add(collapsed.len());
        if *total_text_bytes > max_text_bytes {
            return Err(CliError::BudgetOverrun {
                resource: "text_bytes",
                limit: max_text_bytes,
                observed: *total_text_bytes,
            });
        }
        if role == ChunkRole::Heading {
            if heading_path.len() >= 6 {
                heading_path.pop();
            }
            heading_path.push(collapsed.clone());
        }
        let node_id = u32::try_from(chunks.len()).unwrap_or(u32::MAX);
        chunks.push(Chunk {
            node_id,
            role,
            text: collapsed,
            links: Vec::new(),
            heading_path: heading_path.clone(),
            table_index: None,
        });
        Ok(())
    };

    let bytes = html.as_bytes();
    let mut i = 0usize;
    while i < bytes.len() {
        if bytes[i] == b'<' {
            // Skip HTML comments cleanly.
            if html[i..].starts_with("<!--") {
                if let Some(end) = html[i + 4..].find("-->") {
                    i += 4 + end + 3;
                    continue;
                }
                break;
            }
            let Some(rel_gt) = html[i..].find('>') else {
                break;
            };
            let tag_inner = html[i + 1..i + rel_gt].trim();
            i += rel_gt + 1;

            if tag_inner.is_empty() || tag_inner.starts_with('!') || tag_inner.starts_with('?') {
                continue;
            }

            let is_closing = tag_inner.starts_with('/');
            let is_self_closing = tag_inner.ends_with('/');
            let name_src = tag_inner
                .trim_start_matches('/')
                .trim_end_matches('/')
                .trim();
            let tag_name = name_src
                .split(|c: char| c.is_ascii_whitespace() || c == '/')
                .next()
                .unwrap_or_default()
                .to_ascii_lowercase();

            if !is_closing {
                node_count += 1;
                if node_count > budget.max_nodes {
                    return Err(CliError::BudgetOverrun {
                        resource: "dom_nodes",
                        limit: budget.max_nodes,
                        observed: node_count,
                    });
                }
                if !is_self_closing && !is_void_html_tag(&tag_name) {
                    depth = depth.saturating_add(1);
                    if depth > budget.max_dom_depth {
                        return Err(CliError::BudgetOverrun {
                            resource: "dom_depth",
                            limit: budget.max_dom_depth,
                            observed: depth,
                        });
                    }
                }
            } else {
                depth = depth.saturating_sub(1);
            }

            if matches!(
                tag_name.as_str(),
                "script" | "style" | "noscript" | "template" | "svg"
            ) {
                if !is_closing && !is_self_closing {
                    skip_depth = skip_depth.saturating_add(1);
                } else if is_closing {
                    skip_depth = skip_depth.saturating_sub(1);
                }
                continue;
            }

            if tag_name == "title" {
                if !is_closing {
                    in_title = true;
                    title_buf.clear();
                } else {
                    in_title = false;
                    let t = title_buf.split_whitespace().collect::<Vec<_>>().join(" ");
                    if !t.is_empty() {
                        title = Some(t);
                    }
                }
                continue;
            }

            if skip_depth > 0 {
                continue;
            }

            if !is_closing
                && tag_name == "a"
                && budget.include_links
                && let Some(href) = extract_href_attr(name_src)
                && href.len() <= budget.max_link_url_bytes
            {
                links.push(href);
            }

            if is_block_tag(&tag_name) {
                flush_chunk(
                    &mut chunks,
                    &mut text_buf,
                    current_role,
                    &mut current_heading_path,
                    &mut total_text_bytes,
                    budget.max_text_bytes,
                )?;
                if !is_closing {
                    current_role = role_for_tag(&tag_name);
                } else {
                    current_role = ChunkRole::Paragraph;
                }
            }
        } else {
            let next_lt = html[i..].find('<').map_or(bytes.len(), |p| i + p);
            let segment = &html[i..next_lt];
            i = next_lt;
            if in_title {
                title_buf.push_str(segment);
            } else if skip_depth == 0 {
                text_buf.push_str(segment);
            }
        }
    }

    flush_chunk(
        &mut chunks,
        &mut text_buf,
        current_role,
        &mut current_heading_path,
        &mut total_text_bytes,
        budget.max_text_bytes,
    )?;

    let selected_chunks: Vec<Chunk> = if let Some(q) = query
        && !q.trim().is_empty()
    {
        let q_terms: Vec<String> = q
            .split_whitespace()
            .map(|t| t.to_ascii_lowercase())
            .collect();
        let mut scored: Vec<(usize, &Chunk)> = chunks
            .iter()
            .map(|ch| {
                let low = ch.text.to_ascii_lowercase();
                let score: usize = q_terms
                    .iter()
                    .map(|term| low.matches(term.as_str()).count())
                    .sum();
                (score, ch)
            })
            .filter(|(s, _)| *s > 0)
            .collect();
        scored.sort_by_key(|a| std::cmp::Reverse(a.0));
        if scored.is_empty() {
            chunks.clone()
        } else {
            scored.into_iter().take(5).map(|(_, c)| c.clone()).collect()
        }
    } else {
        chunks.clone()
    };

    let now_ms = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_millis() as u64;
    let provenance = DocumentProvenance {
        source_url: base_url.to_owned(),
        final_url: Some(base_url.to_owned()),
        fetched_at_unix_ms: now_ms,
        content_blake3: blake3_hex(html.as_bytes()),
        parser_backend: build_info().parser_feature.to_owned(),
        detected_charset: Some("UTF-8".to_owned()),
        http_status: None,
        etag: None,
        content_type: Some("text/html; charset=utf-8".to_owned()),
        raw_bytes: html.len(),
        parse_warnings: 0,
    };

    let (output_format, rendered) = match format {
        CliOutputFormat::Markdown => {
            let mut parts: Vec<String> = Vec::new();
            if let Some(ref t) = title {
                parts.push(format!("# {t}"));
            }
            for ch in &selected_chunks {
                match ch.role {
                    ChunkRole::Heading => parts.push(format!("## {}", ch.text)),
                    ChunkRole::ListItem => parts.push(format!("- {}", ch.text)),
                    ChunkRole::Preformatted => parts.push(format!("```\n{}\n```", ch.text)),
                    ChunkRole::Quote => parts.push(format!("> {}", ch.text)),
                    _ => parts.push(ch.text.clone()),
                }
            }
            (OutputFormat::Markdown, parts.join("\n\n"))
        }
        CliOutputFormat::AaeJsonl => {
            let mut lines = Vec::with_capacity(selected_chunks.len() + 1);
            let meta_line = serde_json::to_string(&json!({
                "type": "doc_meta",
                "url": base_url,
                "title": title,
                "query": query,
                "content_blake3": provenance.content_blake3,
                "raw_bytes": provenance.raw_bytes,
                "chunk_count": selected_chunks.len()
            }))
            .map_err(|e| CliError::Server(format!("JSONL serialization error: {e}")))?;
            lines.push(meta_line);
            for ch in &selected_chunks {
                let line = serde_json::to_string(&json!({
                    "type": "chunk",
                    "node_id": ch.node_id,
                    "role": ch.role.as_str(),
                    "text": ch.text,
                    "heading_path": ch.heading_path
                }))
                .map_err(|e| CliError::Server(format!("JSONL chunk serialization error: {e}")))?;
                lines.push(line);
            }
            (OutputFormat::AaeJsonl, lines.join("\n"))
        }
    };

    Ok(DocumentOutput {
        url: base_url.to_owned(),
        title,
        format: output_format,
        query_mode: if query.is_some() {
            QueryMode::QueryFocused
        } else {
            QueryMode::FullDocument
        },
        rendered,
        chunks: selected_chunks,
        links,
        tables: Vec::new(),
        provenance,
    })
}

fn is_void_html_tag(tag: &str) -> bool {
    matches!(
        tag,
        "area"
            | "base"
            | "br"
            | "col"
            | "embed"
            | "hr"
            | "img"
            | "input"
            | "link"
            | "meta"
            | "param"
            | "source"
            | "track"
            | "wbr"
    )
}

fn is_block_tag(tag: &str) -> bool {
    matches!(
        tag,
        "h1" | "h2"
            | "h3"
            | "h4"
            | "h5"
            | "h6"
            | "p"
            | "div"
            | "section"
            | "article"
            | "main"
            | "li"
            | "pre"
            | "blockquote"
            | "tr"
            | "td"
            | "th"
            | "br"
            | "header"
            | "footer"
            | "nav"
    )
}

fn role_for_tag(tag: &str) -> ChunkRole {
    match tag {
        "h1" | "h2" | "h3" | "h4" | "h5" | "h6" => ChunkRole::Heading,
        "li" => ChunkRole::ListItem,
        "pre" => ChunkRole::Preformatted,
        "blockquote" => ChunkRole::Quote,
        "th" => ChunkRole::TableHeader,
        "td" => ChunkRole::TableCell,
        _ => ChunkRole::Paragraph,
    }
}

fn extract_href_attr(tag_body: &str) -> Option<String> {
    let lower = tag_body.to_ascii_lowercase();
    let pos = lower.find("href=")?;
    let rest = tag_body[pos + 5..].trim_start();
    if let Some(after) = rest.strip_prefix('"') {
        let end = after.find('"')?;
        Some(after[..end].to_owned())
    } else if let Some(after) = rest.strip_prefix('\'') {
        let end = after.find('\'')?;
        Some(after[..end].to_owned())
    } else {
        let end = rest
            .find(|c: char| c.is_ascii_whitespace() || c == '>')
            .unwrap_or(rest.len());
        Some(rest[..end].to_owned())
    }
}

fn run_extract(
    input: &str,
    base_url: &str,
    format: CliOutputFormat,
    query: Option<&str>,
    max_bytes: usize,
) -> Result<(), CliError> {
    if max_bytes == 0 || max_bytes > HARD_MAX_INPUT_BYTES {
        return Err(CliError::BudgetOverrun {
            resource: "max_bytes",
            limit: HARD_MAX_INPUT_BYTES,
            observed: max_bytes,
        });
    }
    let parsed_url = parse_base_url(base_url).map_err(|e| CliError::InvalidUrl(e.to_string()))?;

    let html = if input == "-" {
        let stdin = io::stdin();
        read_utf8_bounded(stdin.lock(), max_bytes)?
    } else {
        let file = File::open(input)
            .map_err(|e| CliError::Io(format!("unable to open `{input}`: {e}")))?;
        read_utf8_bounded(file, max_bytes)?
    };

    let budget = ParseBudget {
        max_html_bytes: max_bytes,
        ..ParseBudget::default()
    };
    let doc = project_html_bounded(&html, parsed_url.as_str(), format, query, &budget)?;
    let mut stdout = io::stdout().lock();
    writeln!(stdout, "{}", doc.rendered)
        .map_err(|e| CliError::Io(format!("failed writing stdout: {e}")))?;
    Ok(())
}

#[allow(clippy::too_many_arguments)]
fn run_serve_mcp(
    bind: String,
    allowed_hosts: Vec<String>,
    auth_secret_env: String,
    max_concurrent: usize,
    header_timeout_ms: u64,
    body_timeout_ms: u64,
    keep_alive_timeout_ms: u64,
    backend_timeout_ms: u64,
    watchdog_budget_ms: u64,
    max_body_bytes: usize,
) -> Result<(), CliError> {
    let secret = env::var(&auth_secret_env).map_err(|_| {
        CliError::InvalidArgument(format!(
            "required auth secret environment variable `{auth_secret_env}` is not set"
        ))
    })?;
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

    let _ = tracing_subscriber::fmt()
        .with_env_filter(tracing_subscriber::EnvFilter::from_default_env())
        .with_writer(io::stderr)
        .try_init();

    let rt = tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .build()
        .map_err(|e| CliError::Server(format!("failed starting tokio runtime: {e}")))?;

    rt.block_on(async move {
        let handle = McpServerHandle::start(cfg)
            .await
            .map_err(|e| CliError::Server(e.to_string()))?;
        let ready = json!({
            "level": "info",
            "event": "mcp_server_ready",
            "bind_addr": handle.addr.to_string(),
            "protocol_version": MCP_PROTOCOL_VERSION,
            "allocator": active_allocator()
        });
        let _ = writeln!(io::stderr(), "{ready}");
        let _ = tokio::signal::ctrl_c().await;
        handle.shutdown().await;
        Ok(())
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
        Commands::Extract {
            input,
            base_url,
            format,
            query,
            max_bytes,
        } => run_extract(&input, &base_url, format, query.as_deref(), max_bytes),
        Commands::ServeMcp {
            bind,
            allowed_hosts,
            auth_secret_env,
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
        let deep = format!("{}text{}", "<div>".repeat(200), "</div>".repeat(200));
        let budget = ParseBudget {
            max_dom_depth: 32,
            ..ParseBudget::default()
        };
        let err = project_html_bounded(
            &deep,
            "https://example.org/",
            CliOutputFormat::Markdown,
            None,
            &budget,
        )
        .expect_err("depth overrun must fail cleanly");
        assert_eq!(err.exit_code(), CliExitCode::BudgetOverrun);
    }
}
