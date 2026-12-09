#![forbid(unsafe_code)]
//! Shared `athenad` daemon & multi-protocol HTTP/UDS gateway startup runtime.
//!
//! Used by both the standalone `athenad` binary (`crates/athena-gateway/src/bin/athenad.rs`)
//! and `athena gateway` / `athena daemon serve` in `athena-cli` to eliminate startup duplication.

use crate::engine::{AcquirerPageFetcher, GatewayEngine, active_parser_backend};
use crate::error::{GatewayError, GatewayResult};
use crate::http::{GatewayHttpConfig, GatewayHttpHandle};
use crate::uds::{UdsConfig, UdsServerHandle, default_socket_path};
use athena_core::ParseBudget;
use athena_mcp::{
    AuthConfig, CancellationToken, HostAllowlistPolicy, MIN_AUTH_SECRET_BYTES, TimeoutPolicy,
};
use clap::Parser;
use rand::RngCore;
use serde_json::json;
use std::env;
use std::fs;
use std::io::{self, Read, Write};
use std::path::PathBuf;
use std::process::ExitCode;
use std::sync::Arc;
use std::time::Duration;

/// Default maximum HTTP request / HTML body size (`4 MiB`).
pub const DEFAULT_GATEWAY_MAX_BODY_BYTES: usize = 4 * 1024 * 1024;
/// Hard ceiling for HTML/request body bytes (`4 MiB`).
pub const HARD_GATEWAY_MAX_BODY_BYTES: usize = 4 * 1024 * 1024;

/// CLI arguments for the standalone `athenad` gateway & UDS daemon binary.
#[derive(Debug, Parser)]
#[command(
    name = "athenad",
    version,
    about = "Athena Omega standalone multi-protocol HTTP & AF_UNIX UDS gateway daemon"
)]
pub struct AthenadCli {
    /// Loopback bind address (`127.0.0.1:0` or explicit `host:port`).
    #[arg(long, default_value = "127.0.0.1:8787")]
    pub bind: String,

    /// Exact `host:port` allowlist entries (repeatable; defaults to bound loopback address).
    #[arg(long = "allowed-host")]
    pub allowed_hosts: Vec<String>,

    /// Environment variable containing the HMAC-SHA256 authentication secret (`>= 16` bytes).
    #[arg(long = "auth-secret-env")]
    pub auth_secret_env: Option<String>,

    /// Path to a file containing the HMAC-SHA256 authentication secret (`>= 16` bytes).
    #[arg(long = "auth-secret-file")]
    pub auth_secret_file: Option<PathBuf>,

    /// Read the HMAC-SHA256 authentication secret from standard input (`>= 16` bytes).
    #[arg(long = "auth-secret-stdin", default_value_t = false)]
    pub auth_secret_stdin: bool,

    /// Optional environment variable containing a static Bearer token (constant-time verified).
    #[arg(long = "bearer-token-env")]
    pub bearer_token_env: Option<String>,

    /// Optional `AF_UNIX` UDS socket path (served alongside HTTP, or standalone with `--uds-only`).
    #[arg(long)]
    pub socket: Option<PathBuf>,

    /// Optional PID file path for UDS daemon mode.
    #[arg(long = "pid-file")]
    pub pid_file: Option<PathBuf>,

    /// Server-configured root directory for `/v2/skills` and `/v2/skills/verify`.
    #[arg(long = "skills-root")]
    pub skills_root: Option<PathBuf>,

    /// Serve ONLY the `AF_UNIX` UDS NDJSON RPC daemon without binding an HTTP listener.
    #[arg(long = "uds-only", default_value_t = false)]
    pub uds_only: bool,

    /// Optional idle shutdown timeout in seconds (`0` disables idle shutdown, UDS-only mode).
    #[arg(long = "idle-timeout-secs", default_value_t = 0)]
    pub idle_timeout_secs: u64,

    /// Explicitly permit gated capped `raw_html` responses.
    #[arg(long = "allow-raw-html", default_value_t = false)]
    pub allow_raw_html: bool,

    /// Maximum concurrent HTTP/UDS connections and tool calls.
    #[arg(long, default_value_t = 64)]
    pub max_concurrent: usize,

    /// HTTP header read timeout in milliseconds.
    #[arg(long, default_value_t = 5_000)]
    pub header_timeout_ms: u64,

    /// HTTP body read timeout in milliseconds.
    #[arg(long, default_value_t = 5_000)]
    pub body_timeout_ms: u64,

    /// HTTP keep-alive idle timeout in milliseconds.
    #[arg(long, default_value_t = 15_000)]
    pub keep_alive_timeout_ms: u64,

    /// Backend execution timeout in milliseconds.
    #[arg(long, default_value_t = 10_000)]
    pub backend_timeout_ms: u64,

    /// Maximum HTTP request body size in bytes.
    #[arg(long, default_value_t = DEFAULT_GATEWAY_MAX_BODY_BYTES)]
    pub max_body_bytes: usize,
}

/// Shared configuration for launching the HTTP + optional UDS gateway server.
#[derive(Debug, Clone)]
pub struct GatewayDaemonConfig {
    pub bind: String,
    pub allowed_hosts: Vec<String>,
    pub auth_secret_env: Option<String>,
    pub auth_secret_file: Option<PathBuf>,
    pub auth_secret_stdin: bool,
    pub bearer_token_env: Option<String>,
    pub socket: Option<PathBuf>,
    pub pid_file: Option<PathBuf>,
    pub skills_root: Option<PathBuf>,
    pub allow_raw_html: bool,
    pub max_concurrent: usize,
    pub header_timeout_ms: u64,
    pub body_timeout_ms: u64,
    pub keep_alive_timeout_ms: u64,
    pub backend_timeout_ms: u64,
    pub max_body_bytes: usize,
    pub allocator_label: Option<&'static str>,
}

impl From<AthenadCli> for GatewayDaemonConfig {
    fn from(cli: AthenadCli) -> Self {
        Self {
            bind: cli.bind,
            allowed_hosts: cli.allowed_hosts,
            auth_secret_env: cli.auth_secret_env,
            auth_secret_file: cli.auth_secret_file,
            auth_secret_stdin: cli.auth_secret_stdin,
            bearer_token_env: cli.bearer_token_env,
            socket: cli.socket,
            pid_file: cli.pid_file,
            skills_root: cli.skills_root,
            allow_raw_html: cli.allow_raw_html,
            max_concurrent: cli.max_concurrent,
            header_timeout_ms: cli.header_timeout_ms,
            body_timeout_ms: cli.body_timeout_ms,
            keep_alive_timeout_ms: cli.keep_alive_timeout_ms,
            backend_timeout_ms: cli.backend_timeout_ms,
            max_body_bytes: cli.max_body_bytes,
            allocator_label: None,
        }
    }
}

/// Fail-closed 1-of-3 HMAC authentication secret loader (never echoes secret material).
pub fn load_auth_secret(
    auth_secret_env: Option<String>,
    auth_secret_file: Option<PathBuf>,
    auth_secret_stdin: bool,
) -> GatewayResult<String> {
    let sources = usize::from(auth_secret_env.is_some())
        + usize::from(auth_secret_file.is_some())
        + usize::from(auth_secret_stdin);
    if sources != 1 {
        return Err(GatewayError::InvalidRequest(
            "provide exactly one of --auth-secret-env, --auth-secret-file, or --auth-secret-stdin"
                .to_owned(),
        ));
    }
    if let Some(var_name) = auth_secret_env {
        return env::var(&var_name).map_err(|_| {
            GatewayError::InvalidRequest(format!(
                "required auth secret environment variable `{var_name}` is not set"
            ))
        });
    }
    if let Some(path) = auth_secret_file {
        let content = fs::read_to_string(&path).map_err(|e| {
            GatewayError::InvalidRequest(format!(
                "failed reading auth secret file `{}`: {e}",
                path.display()
            ))
        })?;
        return Ok(content.trim_end_matches(['\r', '\n']).to_owned());
    }
    let mut buf = String::new();
    io::stdin()
        .take(4096)
        .read_to_string(&mut buf)
        .map_err(|e| {
            GatewayError::InvalidRequest(format!("failed reading auth secret stdin: {e}"))
        })?;
    Ok(buf.trim_end_matches(['\r', '\n']).to_owned())
}

#[must_use]
pub fn derive_ed25519_seed_from_secret(secret: &[u8]) -> [u8; 32] {
    blake3::derive_key("athena-vnext-ed25519-receipt-seed-v1", secret)
}

#[must_use]
pub fn build_default_gateway_engine(
    seed: [u8; 32],
    max_body_bytes: usize,
    backend_timeout_ms: u64,
    allow_raw_html: bool,
) -> Arc<GatewayEngine> {
    let fetcher = Arc::new(AcquirerPageFetcher::default_production(
        seed,
        max_body_bytes,
        Duration::from_millis(backend_timeout_ms),
    ));
    let budget = ParseBudget {
        max_html_bytes: max_body_bytes.min(HARD_GATEWAY_MAX_BODY_BYTES),
        ..ParseBudget::default()
    };
    Arc::new(
        GatewayEngine::new(fetcher)
            .with_budget(budget)
            .with_raw_html(allow_raw_html),
    )
}

/// Waits cleanly for `SIGINT` or Unix `SIGTERM`.
pub async fn wait_for_shutdown_signal() {
    #[cfg(unix)]
    {
        match tokio::signal::unix::signal(tokio::signal::unix::SignalKind::terminate()) {
            Ok(mut sigterm) => {
                tokio::select! {
                    _ = tokio::signal::ctrl_c() => {}
                    _ = sigterm.recv() => {}
                }
            }
            Err(_) => {
                let _ = tokio::signal::ctrl_c().await;
            }
        }
    }
    #[cfg(not(unix))]
    {
        let _ = tokio::signal::ctrl_c().await;
    }
}

fn init_stderr_tracing() {
    let _ = tracing_subscriber::fmt()
        .with_env_filter(tracing_subscriber::EnvFilter::from_default_env())
        .with_writer(io::stderr)
        .try_init();
}

/// Launches the UDS-only `athenad` daemon and blocks until shutdown or idle timeout.
pub fn run_uds_daemon_server(
    socket: Option<PathBuf>,
    pid_file: Option<PathBuf>,
    max_connections: usize,
    idle_timeout_secs: u64,
) -> GatewayResult<()> {
    run_uds_daemon_server_with_options(
        socket,
        pid_file,
        max_connections,
        idle_timeout_secs,
        DEFAULT_GATEWAY_MAX_BODY_BYTES,
        10_000,
        false,
    )
}

fn run_uds_daemon_server_with_options(
    socket: Option<PathBuf>,
    pid_file: Option<PathBuf>,
    max_connections: usize,
    idle_timeout_secs: u64,
    max_body_bytes: usize,
    backend_timeout_ms: u64,
    allow_raw_html: bool,
) -> GatewayResult<()> {
    let socket_path = socket.unwrap_or_else(default_socket_path);
    let mut cfg = UdsConfig::new(socket_path);
    if let Some(pf) = pid_file {
        cfg.pid_file = Some(pf);
    }
    cfg.max_connections = max_connections.max(1);
    cfg.idle_timeout = if idle_timeout_secs > 0 {
        Some(Duration::from_secs(idle_timeout_secs))
    } else {
        None
    };

    init_stderr_tracing();

    let mut ephemeral_seed = [0u8; 32];
    rand::rng().fill_bytes(&mut ephemeral_seed);
    let engine = build_default_gateway_engine(
        ephemeral_seed,
        max_body_bytes.clamp(1024, HARD_GATEWAY_MAX_BODY_BYTES),
        backend_timeout_ms.max(1),
        allow_raw_html,
    );

    let rt = tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .build()
        .map_err(|e| GatewayError::Internal(format!("failed starting tokio runtime: {e}")))?;

    rt.block_on(async move {
        let mut handle = UdsServerHandle::start(cfg, engine).await?;
        let ready = json!({
            "level": "info",
            "event": "athenad_ready",
            "socket": handle.socket_path.to_string_lossy(),
            "pid_file": handle.pid_file.as_ref().map(|p| p.to_string_lossy().into_owned()),
            "mode": format!("{:04o}", handle.socket_mode),
            "pid": std::process::id()
        });
        let _ = writeln!(io::stderr(), "{ready}");
        tokio::select! {
            _ = handle.wait() => {}
            _ = wait_for_shutdown_signal() => {
                handle.shutdown().await;
            }
        }
        Ok(())
    })
}

/// Launches the full multi-protocol HTTP gateway (+ optional `AF_UNIX` UDS socket) and blocks
/// until `SIGINT`/`SIGTERM`, shutting down cleanly with zero orphan sockets/tasks.
pub fn run_gateway_server(cfg: GatewayDaemonConfig) -> GatewayResult<()> {
    let secret = load_auth_secret(
        cfg.auth_secret_env,
        cfg.auth_secret_file,
        cfg.auth_secret_stdin,
    )?;
    let ed25519_seed = derive_ed25519_seed_from_secret(secret.as_bytes());
    let auth = AuthConfig::new(secret.into_bytes(), 300)
        .map_err(|e| GatewayError::InvalidRequest(e.to_string()))?;
    let static_bearer_token = match cfg.bearer_token_env {
        Some(var) => {
            let tok = env::var(&var).map_err(|_| {
                GatewayError::InvalidRequest(format!(
                    "required bearer token env `{var}` is not set"
                ))
            })?;
            if tok.trim().len() < MIN_AUTH_SECRET_BYTES
                || tok.trim() != tok
                || tok.bytes().any(|b| b.is_ascii_control())
            {
                return Err(GatewayError::InvalidRequest(format!(
                    "bearer token env `{var}` must be at least {MIN_AUTH_SECRET_BYTES} non-whitespace bytes without control characters"
                )));
            }
            Some(tok)
        }
        None => None,
    };

    let timeouts = TimeoutPolicy {
        header_read_timeout: Duration::from_millis(cfg.header_timeout_ms),
        body_read_timeout: Duration::from_millis(cfg.body_timeout_ms),
        keep_alive_timeout: Duration::from_millis(cfg.keep_alive_timeout_ms),
        backend_execution_timeout: Duration::from_millis(cfg.backend_timeout_ms),
        max_request_body_bytes: cfg.max_body_bytes,
    };
    timeouts
        .validate()
        .map_err(|e| GatewayError::InvalidRequest(e.to_string()))?;

    init_stderr_tracing();

    let engine = build_default_gateway_engine(
        ed25519_seed,
        cfg.max_body_bytes,
        cfg.backend_timeout_ms,
        cfg.allow_raw_html,
    );

    let rt = tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .build()
        .map_err(|e| GatewayError::Internal(format!("failed starting tokio runtime: {e}")))?;

    rt.block_on(async move {
        let listener = tokio::net::TcpListener::bind(&cfg.bind).await?;
        let bound_addr = listener.local_addr()?;

        let host_entries = if cfg.allowed_hosts.is_empty() {
            vec![bound_addr.to_string()]
        } else {
            cfg.allowed_hosts
        };
        let host_policy = HostAllowlistPolicy::new(host_entries)
            .map_err(|e| GatewayError::InvalidRequest(e.to_string()))?;

        let shutdown_token = CancellationToken::new();
        let mut uds_handle = if let Some(ref sock_path) = cfg.socket {
            let mut uds_cfg = UdsConfig::new(sock_path.clone());
            if let Some(ref pf) = cfg.pid_file {
                uds_cfg.pid_file = Some(pf.clone());
            }
            uds_cfg.max_connections = cfg.max_concurrent.max(1);
            Some(
                UdsServerHandle::start_with_shutdown(
                    uds_cfg,
                    Arc::clone(&engine),
                    shutdown_token.clone(),
                )
                .await?,
            )
        } else {
            None
        };

        let mut gw_cfg = GatewayHttpConfig::new(bound_addr.to_string(), host_policy, auth, timeouts)?;
        gw_cfg.static_bearer_token = static_bearer_token;
        gw_cfg.max_connections = cfg.max_concurrent.max(1);
        gw_cfg.uds_socket_path = cfg.socket.clone();
        gw_cfg.skills_root = cfg.skills_root;

        let http_handle = GatewayHttpHandle::start_with_listener_and_shutdown(
            listener,
            gw_cfg,
            engine,
            shutdown_token.clone(),
        )?;

        let ready = json!({
            "level": "info",
            "event": "gateway_ready",
            "binary": "athenad",
            "bind_addr": http_handle.addr.to_string(),
            "uds_socket": cfg.socket.as_ref().map(|p| p.to_string_lossy().into_owned()),
            "protocols": ["mcp-2026-07-28", "mcp-2025-11-25", "utcp-1.0", "firecrawl-v2", "ag-ui-sse", "a2ui-0.8"],
            "allocator": cfg.allocator_label.unwrap_or("system"),
            "parser_backend": active_parser_backend(),
            "pid": std::process::id()
        });
        let _ = writeln!(io::stderr(), "{ready}");

        tokio::select! {
            _ = wait_for_shutdown_signal() => {
                shutdown_token.cancel();
            }
            _ = shutdown_token.cancelled() => {}
        }
        http_handle.shutdown().await;
        if let Some(uds) = uds_handle.take() {
            uds.shutdown().await;
        }
        Ok(())
    })
}

/// Entry point invoked by the standalone `athenad` binary.
pub fn run_athenad_cli() -> ExitCode {
    let cli = match AthenadCli::try_parse() {
        Ok(c) => c,
        Err(err) => {
            if err.use_stderr() {
                let diag = json!({
                    "error": true,
                    "code": "INVALID_ARGUMENT",
                    "message": err.to_string().trim()
                });
                let _ = writeln!(io::stderr(), "{diag}");
                return ExitCode::from(2);
            }
            let _ = write!(io::stdout(), "{err}");
            return ExitCode::SUCCESS;
        }
    };

    let res = if cli.uds_only {
        run_uds_daemon_server_with_options(
            cli.socket,
            cli.pid_file,
            cli.max_concurrent,
            cli.idle_timeout_secs,
            cli.max_body_bytes,
            cli.backend_timeout_ms,
            cli.allow_raw_html,
        )
    } else {
        run_gateway_server(GatewayDaemonConfig::from(cli))
    };

    match res {
        Ok(()) => ExitCode::SUCCESS,
        Err(err) => {
            let code = match err {
                GatewayError::InvalidRequest(_) => 2u8,
                _ => 7u8,
            };
            let diag = json!({
                "error": true,
                "code": err.error_code(),
                "message": err.to_string()
            });
            let _ = writeln!(io::stderr(), "{diag}");
            ExitCode::from(code)
        }
    }
}
