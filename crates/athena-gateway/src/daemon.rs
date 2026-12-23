#![forbid(unsafe_code)]
//! Shared `athenad` daemon & multi-protocol HTTP/UDS gateway startup runtime.
//!
//! Used by both the standalone `athenad` binary (`crates/athena-gateway/src/bin/athenad.rs`)
//! and `athena gateway` / `athena daemon serve` in `athena-cli` to eliminate startup duplication.

use crate::discovery::validate_public_scheme;
use crate::engine::{GatewayEngine, active_parser_backend};
use crate::error::{GatewayError, GatewayResult};
use crate::extract_schema::{LlmExtractorConfig, LlmStructuredExtractor};
use crate::http::{GatewayHttpConfig, GatewayHttpHandle, McpToolsProfile};
use crate::router::{
    RouterCostPolicy, Tier2BrowserProvider, Tier3ExternalProvider, TieredAcquisitionRouter,
};
use crate::search_providers::{
    BraveSearchConfig, BraveSearchProvider, ExaSearchConfig, ExaSearchProvider, SearchProviderKind,
    SearxngSearchConfig, SearxngSearchProvider, TavilySearchConfig, TavilySearchProvider,
};
use crate::tier2_cdp::{
    DEFAULT_TIER2_MAX_BROWSERS, MAX_TIER2_BROWSERS, Tier2CdpConfig, Tier2CdpProvider,
};
use crate::tier3_providers::{
    BrightDataScraperConfig, BrightDataScraperProvider, BrightDataUnlockerConfig,
    BrightDataUnlockerProvider, DEFAULT_BRIGHTDATA_API_BASE, DEFAULT_BRIGHTDATA_UNLOCKER_ENDPOINT,
    DEFAULT_HTTP_PROXY_COST_USD_MICRO, HttpProxyExternalConfig, HttpProxyExternalProvider,
    RedactedSecret, Tier3ProviderKind,
};
use crate::uds::{UdsConfig, UdsServerHandle, default_socket_path};
use athena_core::{EgressTransport, ParseBudget, SearchProvider};
use athena_legal::{LegalPolicyConfig, ZeroBypassAcquirer};
use athena_mcp::{
    AuthConfig, CancellationToken, HostAllowlistPolicy, MIN_AUTH_SECRET_BYTES, TimeoutPolicy,
};
use athena_net::NetConfig;
use athena_net::cache::CacheConfig;
use athena_net::http::HardenedHttpTransport;
use athena_net::ip_policy::SsrfPolicy;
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

    /// Optional explicit path to local Chrome/Chromium binary for Tier-2 CDP fallback.
    #[arg(long = "tier2-chrome-bin")]
    pub tier2_chrome_bin: Option<PathBuf>,

    /// Optional remote CDP WebSocket URL (`ws://` or `wss://`) for Tier-2 headless rendering.
    #[arg(long = "tier2-cdp-ws")]
    pub tier2_cdp_ws: Option<String>,

    /// Maximum concurrent Tier-2 headless Chromium sessions (default `2`, max `16`).
    #[arg(long = "tier2-max-browsers", default_value_t = DEFAULT_TIER2_MAX_BROWSERS)]
    pub tier2_max_browsers: usize,

    /// Optional Tier-3 external provider (`brightdata-unlocker` | `brightdata-scraper` | `http-proxy`).
    #[arg(long = "tier3-provider")]
    pub tier3_provider: Option<String>,

    /// Environment variable name holding the Tier-3 provider Bearer API key.
    #[arg(long = "tier3-api-key-env")]
    pub tier3_api_key_env: Option<String>,

    /// Bright Data zone / dataset ID (or optional zone tag for `http-proxy`).
    #[arg(long = "tier3-zone")]
    pub tier3_zone: Option<String>,

    /// Optional explicit Tier-3 endpoint URL (required for `http-proxy`; optional override for Bright Data).
    #[arg(long = "tier3-endpoint")]
    pub tier3_endpoint: Option<String>,

    /// Maximum per-request acquisition spend in micro-USD (`1 USD = 1_000_000` micro-USD).
    #[arg(long = "max-request-cost-micro-usd", default_value_t = 10_000)]
    pub max_request_cost_micro_usd: u64,

    /// Optional cumulative session acquisition budget cap in micro-USD.
    #[arg(long = "max-session-budget-micro-usd")]
    pub max_session_budget_micro_usd: Option<u64>,

    /// Optional pluggable SearchProvider (`exa` | `brave` | `searxng` | `tavily`).
    #[arg(long = "search-provider")]
    pub search_provider: Option<String>,

    /// Environment variable name holding the SearchProvider API key (required for exa/brave/tavily).
    #[arg(long = "search-api-key-env")]
    pub search_api_key_env: Option<String>,

    /// Explicit SSRF-allowlisted URL for self-hosted SearXNG (required for `--search-provider searxng`).
    #[arg(long = "searxng-url")]
    pub searxng_url: Option<String>,

    /// Optional explicit endpoint override for Exa/Brave/Tavily search providers.
    #[arg(long = "search-endpoint")]
    pub search_endpoint: Option<String>,

    /// Optional OpenAI-compatible BYO LLM base/completions URL for schema-constrained `/v2/extract`.
    #[arg(long = "extract-llm-url")]
    pub extract_llm_url: Option<String>,

    /// Model name for the BYO OpenAI-compatible `/v2/extract` LLM extractor.
    #[arg(long = "extract-llm-model")]
    pub extract_llm_model: Option<String>,

    /// Optional environment variable name holding the Bearer API key for `--extract-llm-url`.
    #[arg(long = "extract-llm-key-env")]
    pub extract_llm_key_env: Option<String>,

    /// Optional persistent atomic snapshot directory (`0700`/`0600`) for async `/v2/crawl` jobs.
    #[arg(long = "jobs-dir")]
    pub jobs_dir: Option<PathBuf>,

    /// Opt-in: allow unauthenticated GET to `/openapi.json`, `/llms.txt`, `/auth.md`,
    /// `/.well-known/utcp.json`, and `/.well-known/agent-skills/index.json` (Host/Origin still enforced).
    #[arg(long = "public-discovery", default_value_t = false)]
    pub public_discovery: bool,

    /// Explicit public URL scheme (`http` or `https`) reported by `/openapi.json` and UTCP manuals.
    #[arg(long = "public-scheme")]
    pub public_scheme: Option<String>,

    /// Opt-in: trust `X-Forwarded-Proto` when `--public-scheme` is not set (use only behind trusted proxies).
    #[arg(long = "trust-forwarded-proto", default_value_t = false)]
    pub trust_forwarded_proto: bool,

    /// MCP tool surface profile (`core` = 4 tools <=650 o200k tok default; `full` adds map/crawl/search).
    #[arg(long = "mcp-tools", value_enum)]
    pub mcp_tools: Option<McpToolsProfile>,
}

/// Runtime Tier-0/1/2/3 acquisition configuration wired into `athenad`'s `TieredAcquisitionRouter`.
#[derive(Debug, Clone)]
pub struct AcquisitionRuntimeConfig {
    pub tier2_chrome_bin: Option<PathBuf>,
    pub tier2_cdp_ws: Option<String>,
    pub tier2_max_browsers: usize,
    pub tier3_provider: Option<String>,
    pub tier3_api_key_env: Option<String>,
    pub tier3_zone: Option<String>,
    pub tier3_endpoint: Option<String>,
    pub max_request_cost_micro_usd: u64,
    pub max_session_budget_micro_usd: Option<u64>,
    pub search_provider: Option<String>,
    pub search_api_key_env: Option<String>,
    pub searxng_url: Option<String>,
    pub search_endpoint: Option<String>,
    pub extract_llm_url: Option<String>,
    pub extract_llm_model: Option<String>,
    pub extract_llm_key_env: Option<String>,
}

impl Default for AcquisitionRuntimeConfig {
    fn default() -> Self {
        Self {
            tier2_chrome_bin: None,
            tier2_cdp_ws: None,
            tier2_max_browsers: DEFAULT_TIER2_MAX_BROWSERS,
            tier3_provider: None,
            tier3_api_key_env: None,
            tier3_zone: None,
            tier3_endpoint: None,
            max_request_cost_micro_usd: RouterCostPolicy::default().max_request_cost_usd_micro,
            max_session_budget_micro_usd: None,
            search_provider: None,
            search_api_key_env: None,
            searxng_url: None,
            search_endpoint: None,
            extract_llm_url: None,
            extract_llm_model: None,
            extract_llm_key_env: None,
        }
    }
}

impl AcquisitionRuntimeConfig {
    /// Applies environment variable defaults for unset CLI flags without echoing secrets.
    #[must_use]
    pub fn with_env_fallbacks(mut self) -> Self {
        if self.tier2_chrome_bin.is_none()
            && let Ok(v) = env::var("ATHENA_TIER2_CHROME_BIN")
            && !v.trim().is_empty()
        {
            self.tier2_chrome_bin = Some(PathBuf::from(v.trim()));
        }
        if self.tier2_max_browsers == DEFAULT_TIER2_MAX_BROWSERS
            && let Ok(v) = env::var("ATHENA_TIER2_MAX_BROWSERS")
            && let Ok(parsed) = v.trim().parse::<usize>()
        {
            self.tier2_max_browsers = parsed.clamp(1, MAX_TIER2_BROWSERS);
        }
        if self.max_request_cost_micro_usd == RouterCostPolicy::default().max_request_cost_usd_micro
            && let Ok(v) = env::var("ATHENA_MAX_REQUEST_COST_MICRO_USD")
            && let Ok(parsed) = v.trim().parse::<u64>()
        {
            self.max_request_cost_micro_usd = parsed;
        }
        if self.tier2_cdp_ws.is_none()
            && let Ok(v) = env::var("ATHENA_TIER2_CDP_WS")
            && !v.trim().is_empty()
        {
            self.tier2_cdp_ws = Some(v.trim().to_owned());
        }
        if self.tier3_provider.is_none()
            && let Ok(v) = env::var("ATHENA_TIER3_PROVIDER")
            && !v.trim().is_empty()
        {
            self.tier3_provider = Some(v.trim().to_owned());
        }
        if self.tier3_api_key_env.is_none()
            && let Ok(v) = env::var("ATHENA_TIER3_API_KEY_ENV")
            && !v.trim().is_empty()
        {
            self.tier3_api_key_env = Some(v.trim().to_owned());
        }
        if self.tier3_zone.is_none()
            && let Ok(v) = env::var("ATHENA_TIER3_ZONE")
            && !v.trim().is_empty()
        {
            self.tier3_zone = Some(v.trim().to_owned());
        }
        if self.tier3_endpoint.is_none()
            && let Ok(v) = env::var("ATHENA_TIER3_ENDPOINT")
            && !v.trim().is_empty()
        {
            self.tier3_endpoint = Some(v.trim().to_owned());
        }
        if self.max_session_budget_micro_usd.is_none()
            && let Ok(v) = env::var("ATHENA_MAX_SESSION_BUDGET_MICRO_USD")
            && let Ok(parsed) = v.trim().parse::<u64>()
        {
            self.max_session_budget_micro_usd = Some(parsed);
        }
        if self.search_provider.is_none()
            && let Ok(v) = env::var("ATHENA_SEARCH_PROVIDER")
            && !v.trim().is_empty()
        {
            self.search_provider = Some(v.trim().to_owned());
        }
        if self.search_api_key_env.is_none()
            && let Ok(v) = env::var("ATHENA_SEARCH_API_KEY_ENV")
            && !v.trim().is_empty()
        {
            self.search_api_key_env = Some(v.trim().to_owned());
        }
        if self.searxng_url.is_none()
            && let Ok(v) = env::var("ATHENA_SEARXNG_URL")
            && !v.trim().is_empty()
        {
            self.searxng_url = Some(v.trim().to_owned());
        }
        if self.search_endpoint.is_none()
            && let Ok(v) = env::var("ATHENA_SEARCH_ENDPOINT")
            && !v.trim().is_empty()
        {
            self.search_endpoint = Some(v.trim().to_owned());
        }
        if self.extract_llm_url.is_none()
            && let Ok(v) = env::var("ATHENA_EXTRACT_LLM_URL")
            && !v.trim().is_empty()
        {
            self.extract_llm_url = Some(v.trim().to_owned());
        }
        if self.extract_llm_model.is_none()
            && let Ok(v) = env::var("ATHENA_EXTRACT_LLM_MODEL")
            && !v.trim().is_empty()
        {
            self.extract_llm_model = Some(v.trim().to_owned());
        }
        if self.extract_llm_key_env.is_none()
            && let Ok(v) = env::var("ATHENA_EXTRACT_LLM_KEY_ENV")
            && !v.trim().is_empty()
        {
            self.extract_llm_key_env = Some(v.trim().to_owned());
        }
        self
    }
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
    pub jobs_dir: Option<PathBuf>,
    pub allow_raw_html: bool,
    pub max_concurrent: usize,
    pub header_timeout_ms: u64,
    pub body_timeout_ms: u64,
    pub keep_alive_timeout_ms: u64,
    pub backend_timeout_ms: u64,
    pub max_body_bytes: usize,
    pub acquisition: AcquisitionRuntimeConfig,
    pub allocator_label: Option<&'static str>,
    pub public_discovery: bool,
    pub public_scheme: Option<String>,
    pub trust_forwarded_proto: bool,
    pub mcp_tools: Option<McpToolsProfile>,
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
            jobs_dir: cli.jobs_dir,
            allow_raw_html: cli.allow_raw_html,
            max_concurrent: cli.max_concurrent,
            header_timeout_ms: cli.header_timeout_ms,
            body_timeout_ms: cli.body_timeout_ms,
            keep_alive_timeout_ms: cli.keep_alive_timeout_ms,
            backend_timeout_ms: cli.backend_timeout_ms,
            max_body_bytes: cli.max_body_bytes,
            acquisition: AcquisitionRuntimeConfig {
                tier2_chrome_bin: cli.tier2_chrome_bin,
                tier2_cdp_ws: cli.tier2_cdp_ws,
                tier2_max_browsers: cli.tier2_max_browsers,
                tier3_provider: cli.tier3_provider,
                tier3_api_key_env: cli.tier3_api_key_env,
                tier3_zone: cli.tier3_zone,
                tier3_endpoint: cli.tier3_endpoint,
                max_request_cost_micro_usd: cli.max_request_cost_micro_usd,
                max_session_budget_micro_usd: cli.max_session_budget_micro_usd,
                search_provider: cli.search_provider,
                search_api_key_env: cli.search_api_key_env,
                searxng_url: cli.searxng_url,
                search_endpoint: cli.search_endpoint,
                extract_llm_url: cli.extract_llm_url,
                extract_llm_model: cli.extract_llm_model,
                extract_llm_key_env: cli.extract_llm_key_env,
            },
            allocator_label: None,
            public_discovery: cli.public_discovery,
            public_scheme: cli.public_scheme,
            trust_forwarded_proto: cli.trust_forwarded_proto,
            mcp_tools: cli.mcp_tools,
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

/// Builds the live production [`TieredAcquisitionRouter`] wired with:
/// - Tier-0: `TrackedSourceCache` (authoritative single cache; acquirer internal body cache disabled)
/// - Tier-1: `ZeroBypassAcquirer` over `HardenedHttpTransport` (`SsrfPolicy::strict()`)
/// - Tier-2: `Tier2CdpProvider` (remote `ws(s)://`, explicit `--tier2-chrome-bin`, or auto-discovered local Chrome)
/// - Tier-3: optional `BrightDataUnlockerProvider` / `BrightDataScraperProvider` / `HttpProxyExternalProvider`
pub fn build_tiered_router_from_config(
    seed: [u8; 32],
    max_body_bytes: usize,
    backend_timeout_ms: u64,
    acquisition: &AcquisitionRuntimeConfig,
) -> GatewayResult<Arc<TieredAcquisitionRouter>> {
    let eff_acq = acquisition.clone().with_env_fallbacks();
    let ssrf_policy = SsrfPolicy::strict();
    let timeout = Duration::from_millis(backend_timeout_ms.max(100));
    let capped_bytes = max_body_bytes.clamp(1024, HARD_GATEWAY_MAX_BODY_BYTES);
    let transport: Arc<dyn EgressTransport> = Arc::new(HardenedHttpTransport::new(
        NetConfig {
            max_body_bytes: capped_bytes,
            request_timeout: timeout,
            ..NetConfig::default()
        },
        ssrf_policy.clone(),
    ));
    // Deduplicate RAM caching: TieredAcquisitionRouter owns the authoritative Tier-0 cache.
    let acquirer = Arc::new(
        ZeroBypassAcquirer::from_ed25519_seed(transport, LegalPolicyConfig::default(), seed, None)
            .without_internal_cache(),
    );
    let cost_policy = RouterCostPolicy {
        max_request_cost_usd_micro: eff_acq.max_request_cost_micro_usd,
        max_session_budget_usd_micro: eff_acq.max_session_budget_micro_usd,
        ..RouterCostPolicy::default()
    };
    let mut router = TieredAcquisitionRouter::new(
        Arc::clone(&acquirer),
        ssrf_policy,
        CacheConfig::default(),
        cost_policy,
    );

    let max_browsers = eff_acq.tier2_max_browsers.clamp(1, MAX_TIER2_BROWSERS);
    if let Some(ref ws_raw) = eff_acq.tier2_cdp_ws {
        let ws_url = url::Url::parse(ws_raw).map_err(|e| {
            GatewayError::InvalidRequest(format!("invalid --tier2-cdp-ws URL: {e}"))
        })?;
        let mut cfg = Tier2CdpConfig::remote(ws_url);
        cfg.max_concurrent_browsers = max_browsers;
        cfg.gated_hosts = Some(Arc::clone(&acquirer));
        let provider: Arc<dyn Tier2BrowserProvider> = Arc::new(Tier2CdpProvider::new(cfg)?);
        router = router.with_tier2_browser(provider);
    } else if let Some(ref bin) = eff_acq.tier2_chrome_bin {
        let mut cfg = Tier2CdpConfig::local(bin.clone());
        cfg.max_concurrent_browsers = max_browsers;
        cfg.gated_hosts = Some(Arc::clone(&acquirer));
        let provider: Arc<dyn Tier2BrowserProvider> = Arc::new(Tier2CdpProvider::new(cfg)?);
        router = router.with_tier2_browser(provider);
    } else if let Some(provider) =
        Tier2CdpProvider::local_auto(max_browsers, Some(Arc::clone(&acquirer)))
    {
        router = router.with_tier2_browser(Arc::new(provider));
    }

    if let Some(ref raw_provider) = eff_acq.tier3_provider {
        let kind = Tier3ProviderKind::parse(raw_provider)?;
        let provider: Arc<dyn Tier3ExternalProvider> = match kind {
            Tier3ProviderKind::BrightDataUnlocker => {
                let key_env = eff_acq.tier3_api_key_env.as_deref().ok_or_else(|| {
                    GatewayError::InvalidRequest(
                        "--tier3-provider brightdata-unlocker requires --tier3-api-key-env"
                            .to_owned(),
                    )
                })?;
                let zone = eff_acq.tier3_zone.as_deref().ok_or_else(|| {
                    GatewayError::InvalidRequest(
                        "--tier3-provider brightdata-unlocker requires --tier3-zone".to_owned(),
                    )
                })?;
                let mut cfg = BrightDataUnlockerConfig::from_env(key_env, zone)?;
                cfg.max_body_bytes = capped_bytes;
                cfg.timeout = timeout.max(Duration::from_secs(10));
                if let Some(ref ep) = eff_acq.tier3_endpoint {
                    cfg.endpoint_url = url::Url::parse(ep).map_err(|e| {
                        GatewayError::InvalidRequest(format!("invalid --tier3-endpoint: {e}"))
                    })?;
                } else {
                    cfg.endpoint_url = url::Url::parse(DEFAULT_BRIGHTDATA_UNLOCKER_ENDPOINT)
                        .map_err(|e| GatewayError::Internal(e.to_string()))?;
                }
                Arc::new(BrightDataUnlockerProvider::new(cfg)?)
            }
            Tier3ProviderKind::BrightDataScraper => {
                let key_env = eff_acq.tier3_api_key_env.as_deref().ok_or_else(|| {
                    GatewayError::InvalidRequest(
                        "--tier3-provider brightdata-scraper requires --tier3-api-key-env"
                            .to_owned(),
                    )
                })?;
                let dataset_id = eff_acq.tier3_zone.as_deref().ok_or_else(|| {
                    GatewayError::InvalidRequest(
                        "--tier3-provider brightdata-scraper requires --tier3-zone (dataset_id)"
                            .to_owned(),
                    )
                })?;
                let mut cfg = BrightDataScraperConfig::from_env(key_env, dataset_id)?;
                cfg.max_body_bytes = capped_bytes;
                cfg.timeout = timeout.max(Duration::from_secs(15));
                if let Some(ref ep) = eff_acq.tier3_endpoint {
                    cfg.api_base_url = url::Url::parse(ep).map_err(|e| {
                        GatewayError::InvalidRequest(format!("invalid --tier3-endpoint: {e}"))
                    })?;
                } else {
                    cfg.api_base_url = url::Url::parse(DEFAULT_BRIGHTDATA_API_BASE)
                        .map_err(|e| GatewayError::Internal(e.to_string()))?;
                }
                Arc::new(BrightDataScraperProvider::new(cfg)?)
            }
            Tier3ProviderKind::HttpProxy => {
                let ep_raw = eff_acq.tier3_endpoint.as_deref().ok_or_else(|| {
                    GatewayError::InvalidRequest(
                        "--tier3-provider http-proxy requires --tier3-endpoint".to_owned(),
                    )
                })?;
                let endpoint_url = url::Url::parse(ep_raw).map_err(|e| {
                    GatewayError::InvalidRequest(format!("invalid --tier3-endpoint: {e}"))
                })?;
                let api_key = match eff_acq.tier3_api_key_env.as_deref() {
                    Some(var) => Some(RedactedSecret::from_env(var)?),
                    None => None,
                };
                Arc::new(HttpProxyExternalProvider::new(HttpProxyExternalConfig {
                    endpoint_url,
                    api_key,
                    zone: eff_acq.tier3_zone.clone(),
                    cost_usd_micro: DEFAULT_HTTP_PROXY_COST_USD_MICRO,
                    max_body_bytes: capped_bytes,
                    timeout: timeout.max(Duration::from_secs(10)),
                    ssrf_policy: None,
                })?)
            }
        };
        router = router.with_tier3_external(provider);
    }

    Ok(Arc::new(router))
}

/// Builds an optional pluggable [`SearchProvider`] from runtime CLI/env flags.
pub fn build_search_provider_from_config(
    acquisition: &AcquisitionRuntimeConfig,
    timeout: Duration,
) -> GatewayResult<Option<Arc<dyn SearchProvider>>> {
    let eff = acquisition.clone().with_env_fallbacks();
    let Some(ref raw_provider) = eff.search_provider else {
        return Ok(None);
    };
    let kind = SearchProviderKind::parse(raw_provider)?;
    let eff_timeout = timeout.max(Duration::from_secs(5));
    let provider: Arc<dyn SearchProvider> = match kind {
        SearchProviderKind::Exa => {
            let key_env = eff.search_api_key_env.as_deref().ok_or_else(|| {
                GatewayError::InvalidRequest(
                    "--search-provider exa requires --search-api-key-env".to_owned(),
                )
            })?;
            let mut cfg = ExaSearchConfig::from_env(key_env)?;
            cfg.timeout = eff_timeout;
            if let Some(ref ep) = eff.search_endpoint {
                let mut parsed = url::Url::parse(ep).map_err(|e| {
                    GatewayError::InvalidRequest(format!("invalid --search-endpoint: {e}"))
                })?;
                parsed.set_fragment(None);
                cfg.endpoint_url = parsed;
            }
            Arc::new(ExaSearchProvider::new(cfg)?)
        }
        SearchProviderKind::Brave => {
            let key_env = eff.search_api_key_env.as_deref().ok_or_else(|| {
                GatewayError::InvalidRequest(
                    "--search-provider brave requires --search-api-key-env".to_owned(),
                )
            })?;
            let mut cfg = BraveSearchConfig::from_env(key_env)?;
            cfg.timeout = eff_timeout;
            if let Some(ref ep) = eff.search_endpoint {
                let mut parsed = url::Url::parse(ep).map_err(|e| {
                    GatewayError::InvalidRequest(format!("invalid --search-endpoint: {e}"))
                })?;
                parsed.set_fragment(None);
                cfg.endpoint_url = parsed;
            }
            Arc::new(BraveSearchProvider::new(cfg)?)
        }
        SearchProviderKind::Searxng => {
            let raw_url = eff.searxng_url.as_deref().ok_or_else(|| {
                GatewayError::InvalidRequest(
                    "--search-provider searxng requires --searxng-url".to_owned(),
                )
            })?;
            let parsed = url::Url::parse(raw_url)
                .map_err(|e| GatewayError::InvalidRequest(format!("invalid --searxng-url: {e}")))?;
            let mut cfg = SearxngSearchConfig::new(parsed)?;
            cfg.timeout = eff_timeout;
            if let Some(ref key_env) = eff.search_api_key_env {
                cfg = cfg.with_api_key(RedactedSecret::from_env_labeled(
                    key_env,
                    "searxng API key",
                )?);
            }
            Arc::new(SearxngSearchProvider::new(cfg)?)
        }
        SearchProviderKind::Tavily => {
            let key_env = eff.search_api_key_env.as_deref().ok_or_else(|| {
                GatewayError::InvalidRequest(
                    "--search-provider tavily requires --search-api-key-env".to_owned(),
                )
            })?;
            let mut cfg = TavilySearchConfig::from_env(key_env)?;
            cfg.timeout = eff_timeout;
            if let Some(ref ep) = eff.search_endpoint {
                let mut parsed = url::Url::parse(ep).map_err(|e| {
                    GatewayError::InvalidRequest(format!("invalid --search-endpoint: {e}"))
                })?;
                parsed.set_fragment(None);
                cfg.endpoint_url = parsed;
            }
            Arc::new(TavilySearchProvider::new(cfg)?)
        }
    };
    Ok(Some(provider))
}

/// Builds an optional BYO OpenAI-compatible [`LlmStructuredExtractor`] from runtime CLI/env flags.
pub fn build_llm_extractor_from_config(
    acquisition: &AcquisitionRuntimeConfig,
    timeout: Duration,
) -> GatewayResult<Option<Arc<LlmStructuredExtractor>>> {
    let eff = acquisition.clone().with_env_fallbacks();
    let Some(ref raw_url) = eff.extract_llm_url else {
        return Ok(None);
    };
    let model = eff.extract_llm_model.as_deref().ok_or_else(|| {
        GatewayError::InvalidRequest("--extract-llm-url requires --extract-llm-model".to_owned())
    })?;
    let mut cfg = LlmExtractorConfig::new(raw_url, model)?;
    cfg.timeout = timeout.max(Duration::from_secs(10));
    if let Some(ref key_env) = eff.extract_llm_key_env {
        cfg = cfg.with_api_key(RedactedSecret::from_env_labeled(
            key_env,
            "extract LLM API key",
        )?);
    }
    Ok(Some(Arc::new(LlmStructuredExtractor::new(cfg)?)))
}

/// Builds a live [`GatewayEngine`] backed by [`TieredAcquisitionRouter`] with explicit acquisition flags.
pub fn build_gateway_engine_with_acquisition(
    seed: [u8; 32],
    max_body_bytes: usize,
    backend_timeout_ms: u64,
    allow_raw_html: bool,
    acquisition: &AcquisitionRuntimeConfig,
) -> GatewayResult<Arc<GatewayEngine>> {
    let router =
        build_tiered_router_from_config(seed, max_body_bytes, backend_timeout_ms, acquisition)?;
    let budget = ParseBudget {
        max_html_bytes: max_body_bytes.clamp(1024, HARD_GATEWAY_MAX_BODY_BYTES),
        ..ParseBudget::default()
    };
    let timeout = Duration::from_millis(backend_timeout_ms.max(100));
    let mut engine = GatewayEngine::new(router)
        .with_budget(budget)
        .with_raw_html(allow_raw_html)
        .with_request_timeout_ms(backend_timeout_ms);
    if let Some(search_provider) = build_search_provider_from_config(acquisition, timeout)? {
        engine = engine.with_search_provider(search_provider);
    }
    if let Some(llm_extractor) = build_llm_extractor_from_config(acquisition, timeout)? {
        engine = engine.with_llm_extractor(llm_extractor);
    }
    Ok(Arc::new(engine))
}

#[must_use]
pub fn build_default_gateway_engine(
    seed: [u8; 32],
    max_body_bytes: usize,
    backend_timeout_ms: u64,
    allow_raw_html: bool,
) -> Arc<GatewayEngine> {
    let acq = AcquisitionRuntimeConfig::default();
    match build_gateway_engine_with_acquisition(
        seed,
        max_body_bytes,
        backend_timeout_ms,
        allow_raw_html,
        &acq,
    ) {
        Ok(engine) => engine,
        Err(_) => {
            // Fallback with default Tier-0/Tier-1 router if env overrides are invalid.
            let ssrf_policy = SsrfPolicy::strict();
            let capped = max_body_bytes.clamp(1024, HARD_GATEWAY_MAX_BODY_BYTES);
            let transport: Arc<dyn EgressTransport> = Arc::new(HardenedHttpTransport::new(
                NetConfig {
                    max_body_bytes: capped,
                    request_timeout: Duration::from_millis(backend_timeout_ms.max(100)),
                    ..NetConfig::default()
                },
                ssrf_policy.clone(),
            ));
            let acquirer = Arc::new(
                ZeroBypassAcquirer::from_ed25519_seed(
                    transport,
                    LegalPolicyConfig::default(),
                    seed,
                    None,
                )
                .without_internal_cache(),
            );
            let router = Arc::new(TieredAcquisitionRouter::new(
                acquirer,
                ssrf_policy,
                CacheConfig::default(),
                RouterCostPolicy::default(),
            ));
            let budget = ParseBudget {
                max_html_bytes: capped,
                ..ParseBudget::default()
            };
            Arc::new(
                GatewayEngine::new(router)
                    .with_budget(budget)
                    .with_raw_html(allow_raw_html)
                    .with_request_timeout_ms(backend_timeout_ms),
            )
        }
    }
}

/// Pre-registered `SIGINT`/`SIGTERM` waiter so callers can install OS signal handlers
/// *before* binding listeners or emitting readiness events (eliminating startup SIGTERM races).
pub struct ShutdownSignal {
    #[cfg(unix)]
    sigterm: Option<tokio::signal::unix::Signal>,
}

impl ShutdownSignal {
    /// Installs the Unix `SIGTERM` signal listener eagerly within the active Tokio runtime.
    #[must_use]
    pub fn install() -> Self {
        #[cfg(unix)]
        {
            let sigterm =
                tokio::signal::unix::signal(tokio::signal::unix::SignalKind::terminate()).ok();
            Self { sigterm }
        }
        #[cfg(not(unix))]
        {
            Self {}
        }
    }

    /// Waits cleanly for `SIGINT` or Unix `SIGTERM`.
    pub async fn wait(mut self) {
        #[cfg(unix)]
        {
            if let Some(mut sigterm) = self.sigterm.take() {
                tokio::select! {
                    _ = tokio::signal::ctrl_c() => {}
                    _ = sigterm.recv() => {}
                }
            } else {
                let _ = tokio::signal::ctrl_c().await;
            }
        }
        #[cfg(not(unix))]
        {
            let _ = tokio::signal::ctrl_c().await;
        }
    }
}

/// Waits cleanly for `SIGINT` or Unix `SIGTERM`.
pub async fn wait_for_shutdown_signal() {
    ShutdownSignal::install().wait().await;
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
        &AcquisitionRuntimeConfig::default(),
    )
}

#[allow(clippy::too_many_arguments)]
fn run_uds_daemon_server_with_options(
    socket: Option<PathBuf>,
    pid_file: Option<PathBuf>,
    max_connections: usize,
    idle_timeout_secs: u64,
    max_body_bytes: usize,
    backend_timeout_ms: u64,
    allow_raw_html: bool,
    acquisition: &AcquisitionRuntimeConfig,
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
    let engine = build_gateway_engine_with_acquisition(
        ephemeral_seed,
        max_body_bytes.clamp(1024, HARD_GATEWAY_MAX_BODY_BYTES),
        backend_timeout_ms.max(1),
        allow_raw_html,
        acquisition,
    )?;

    let rt = tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .build()
        .map_err(|e| GatewayError::Internal(format!("failed starting tokio runtime: {e}")))?;

    rt.block_on(async move {
        let shutdown_signal = ShutdownSignal::install();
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
            _ = shutdown_signal.wait() => {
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

    let engine = build_gateway_engine_with_acquisition(
        ed25519_seed,
        cfg.max_body_bytes,
        cfg.backend_timeout_ms,
        cfg.allow_raw_html,
        &cfg.acquisition,
    )?;

    let rt = tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .build()
        .map_err(|e| GatewayError::Internal(format!("failed starting tokio runtime: {e}")))?;

    rt.block_on(async move {
        let listener = tokio::net::TcpListener::bind(&cfg.bind).await?;
        let bound_addr = listener.local_addr()?;

        let raw_public_scheme = cfg.public_scheme.or_else(|| {
            env::var("ATHENA_PUBLIC_SCHEME")
                .ok()
                .map(|v| v.trim().to_owned())
                .filter(|v| !v.is_empty())
        });
        let public_scheme = raw_public_scheme
            .as_deref()
            .map(validate_public_scheme)
            .transpose()?;

        let host_entries = if cfg.allowed_hosts.is_empty() {
            vec![bound_addr.to_string()]
        } else {
            cfg.allowed_hosts
        };
        let mut host_policy = HostAllowlistPolicy::new(host_entries)
            .map_err(|e| GatewayError::InvalidRequest(e.to_string()))?;
        if let Some(ref scheme) = public_scheme {
            host_policy = host_policy
                .with_scheme(scheme)
                .map_err(|e| GatewayError::InvalidRequest(e.to_string()))?;
        }

        let shutdown_signal = ShutdownSignal::install();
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
        gw_cfg.jobs_dir = cfg.jobs_dir.or_else(|| {
            env::var("ATHENA_JOBS_DIR")
                .ok()
                .map(|v| v.trim().to_owned())
                .filter(|v| !v.is_empty())
                .map(PathBuf::from)
        });
        let env_bool = |name: &str| -> bool {
            env::var(name)
                .ok()
                .map(|v| matches!(v.trim().to_ascii_lowercase().as_str(), "1" | "true" | "yes"))
                .unwrap_or(false)
        };
        gw_cfg.public_discovery = cfg.public_discovery || env_bool("ATHENA_PUBLIC_DISCOVERY");
        gw_cfg.public_scheme = public_scheme;
        gw_cfg.trust_forwarded_proto =
            cfg.trust_forwarded_proto || env_bool("ATHENA_TRUST_FORWARDED_PROTO");
        gw_cfg.mcp_tools_profile = if let Some(explicit) = cfg.mcp_tools {
            explicit
        } else if let Ok(raw_profile) = env::var("ATHENA_MCP_TOOLS")
            && !raw_profile.trim().is_empty()
        {
            McpToolsProfile::parse(&raw_profile)?
        } else {
            McpToolsProfile::Core
        };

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
            _ = shutdown_signal.wait() => {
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
        let acq = AcquisitionRuntimeConfig {
            tier2_chrome_bin: cli.tier2_chrome_bin,
            tier2_cdp_ws: cli.tier2_cdp_ws,
            tier2_max_browsers: cli.tier2_max_browsers,
            tier3_provider: cli.tier3_provider,
            tier3_api_key_env: cli.tier3_api_key_env,
            tier3_zone: cli.tier3_zone,
            tier3_endpoint: cli.tier3_endpoint,
            max_request_cost_micro_usd: cli.max_request_cost_micro_usd,
            max_session_budget_micro_usd: cli.max_session_budget_micro_usd,
            search_provider: cli.search_provider,
            search_api_key_env: cli.search_api_key_env,
            searxng_url: cli.searxng_url,
            search_endpoint: cli.search_endpoint,
            extract_llm_url: cli.extract_llm_url,
            extract_llm_model: cli.extract_llm_model,
            extract_llm_key_env: cli.extract_llm_key_env,
        };
        run_uds_daemon_server_with_options(
            cli.socket,
            cli.pid_file,
            cli.max_concurrent,
            cli.idle_timeout_secs,
            cli.max_body_bytes,
            cli.backend_timeout_ms,
            cli.allow_raw_html,
            &acq,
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
