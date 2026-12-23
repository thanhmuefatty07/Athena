#![forbid(unsafe_code)]
//! Pure-Rust Zero-TOCTOU Tier-2 Headless Chromium CDP acquisition provider.
//!
//! Architecture (`FLAW-A` & `FLAW-C` zero-tradeoff design):
//! - Zero Node.js dependency: speaks Chrome DevTools Protocol (CDP) directly over
//!   `tokio-tungstenite 0.30` (with workspace `rustls 0.23` + `webpki-roots 1.0` + `tokio-rustls`
//!   for remote `wss://` endpoints over DNS-pinned TCP streams — zero `webpki-roots 0.26` duplication).
//! - **Zero-TOCTOU SSRF Isolation**: local Chrome is launched with
//!   `--proxy-server=http://127.0.0.1:<ephemeral_port> --proxy-bypass-list=<-loopback>` and
//!   `--host-resolver-rules=MAP * ~NOTFOUND , EXCLUDE 127.0.0.1` so Chromium NEVER performs
//!   unpinned OS DNS lookups or direct TCP dials. Every outbound HTTP request and HTTPS `CONNECT`
//!   tunnel is validated once inside our in-process ephemeral proxy using
//!   `resolve_and_pin_target_with_deadline` + `SsrfPolicy` + `ZeroBypassAcquirer::is_gated_host`,
//!   and dialed exclusively to the pinned `SocketAddr`.
//! - Defense-in-depth CDP `Fetch.enable` rejects non-`http(s)` schemes (`file://`, `chrome://`,
//!   `javascript:`, etc.), detects proxy SSRF blocks on top-level navigations, enforces response
//!   byte ceilings, and captures main-document HTTP status + response headers (`X-Robots-Tag`,
//!   `Content-Signal`, `Cache-Control`, `tdm-reservation`).
//! - Isolated `Target.createBrowserContext` per request, bounded `Semaphore` concurrency,
//!   `ProcessGroupGuard` (`process_group(0)` + `kill_on_drop(true)` + `/bin/kill -KILL -pgid`)
//!   and RAII `EphemeralDirGuard` guaranteeing `0` orphan Chrome PIDs and `0` leftover temp
//!   profiles on success, error, timeout, or future cancellation.

use crate::engine::format_probe_url;
use crate::error::{GatewayError, GatewayResult};
use crate::router::{Tier2BrowserProvider, Tier2BrowserRequest, Tier2BrowserResponse};
use athena_core::BoxFuture;
use athena_legal::ZeroBypassAcquirer;
use athena_net::http::build_rustls_client_config;
use athena_net::ip_policy::{
    BoundedDnsCache, SsrfPolicy, ValidatedTarget, resolve_and_pin_target_with_deadline,
    validate_and_canonicalize_url,
};
use futures_util::{SinkExt, StreamExt};
use rustls::pki_types::ServerName;
use serde_json::{Value, json};
use std::collections::{HashMap, HashSet};
use std::fs;
use std::net::SocketAddr;
use std::path::{Path, PathBuf};
use std::pin::Pin;
use std::process::Stdio;
use std::sync::atomic::{AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::task::{Context, Poll};
use std::time::{Duration, Instant};
use tokio::io::{
    AsyncBufReadExt, AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, BufReader, ReadBuf,
};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::Semaphore;
use tokio_rustls::TlsConnector;
use tokio_tungstenite::tungstenite::Message;
use tokio_tungstenite::tungstenite::protocol::WebSocketConfig;
use tokio_tungstenite::{WebSocketStream, client_async_with_config};
use url::Url;

pub const DEFAULT_TIER2_MAX_BROWSERS: usize = 2;
pub const MAX_TIER2_BROWSERS: usize = 16;
pub const DEFAULT_TIER2_COST_USD_MICRO: u64 = 1_500;
pub const DEFAULT_NETWORK_IDLE_QUIET_MS: u64 = 350;
pub const MAX_NETWORK_IDLE_WAIT_MS: u64 = 2_000;
pub const PROXY_BLOCKED_HEADER: &str = "x-athena-proxy-blocked";

const MAX_PROXY_HEADER_BYTES: usize = 32 * 1024;
const MAX_PROXY_REQ_BODY_BYTES: usize = 1024 * 1024;
const MAX_BLOCKED_AUDIT_SAMPLES: usize = 64;
static PROFILE_SEQ: AtomicU64 = AtomicU64::new(1);

/// Auto-discovers a local Chrome/Chromium executable via `ATHENA_CHROME_BIN`,
/// standard macOS app bundles, and Linux `PATH`/system locations.
#[must_use]
pub fn discover_local_chrome_binary() -> Option<PathBuf> {
    if let Ok(env_bin) = std::env::var("ATHENA_CHROME_BIN") {
        let trimmed = env_bin.trim();
        if !trimmed.is_empty() {
            let p = PathBuf::from(trimmed);
            if p.is_file() {
                return Some(p);
            }
        }
    }

    let fixed_candidates = [
        "/Applications/Google Chrome.app/Contents/MacOS/Google Chrome",
        "/Applications/Chromium.app/Contents/MacOS/Chromium",
        "/Applications/Google Chrome Canary.app/Contents/MacOS/Google Chrome Canary",
        "/usr/bin/google-chrome",
        "/usr/bin/google-chrome-stable",
        "/usr/bin/chromium",
        "/usr/bin/chromium-browser",
        "/snap/bin/chromium",
    ];
    for candidate in fixed_candidates {
        let p = PathBuf::from(candidate);
        if p.is_file() {
            return Some(p);
        }
    }

    if let Ok(path_var) = std::env::var("PATH") {
        for dir in std::env::split_paths(&path_var) {
            for name in [
                "google-chrome",
                "google-chrome-stable",
                "chromium",
                "chromium-browser",
            ] {
                let candidate = dir.join(name);
                if candidate.is_file() {
                    return Some(candidate);
                }
            }
        }
    }

    None
}

/// Target mode for [`Tier2CdpProvider`].
#[derive(Debug, Clone)]
pub enum Tier2CdpTarget {
    LocalBinary(PathBuf),
    RemoteWs(Url),
}

/// Configuration for [`Tier2CdpProvider`].
#[derive(Clone)]
pub struct Tier2CdpConfig {
    pub target: Tier2CdpTarget,
    pub max_concurrent_browsers: usize,
    pub cost_usd_micro: u64,
    pub network_idle_quiet_ms: u64,
    pub max_network_idle_wait_ms: u64,
    /// Target egress SSRF policy enforced by the in-process Zero-TOCTOU proxy and CDP Fetch guard.
    /// Defaults to `SsrfPolicy::strict()` (strictly NO loopback in production).
    pub ssrf_policy: SsrfPolicy,
    /// SSRF policy used solely when dialing a configured remote CDP WebSocket (`ws://`/`wss://`).
    pub remote_cdp_ssrf_policy: SsrfPolicy,
    /// Optional explicit port denylist enforced inside the SSRF proxy (e.g. for loopback tests).
    pub blocked_ports: HashSet<u16>,
    /// Optional custom DER root CA certificates for `wss://` remote CDP connections.
    pub custom_root_certs_der: Vec<Vec<u8>>,
    /// Optional shared `ZeroBypassAcquirer` for checking `gated_hosts` before dialing any socket.
    pub gated_hosts: Option<Arc<ZeroBypassAcquirer>>,
}

impl std::fmt::Debug for Tier2CdpConfig {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Tier2CdpConfig")
            .field("target", &self.target)
            .field("max_concurrent_browsers", &self.max_concurrent_browsers)
            .field("cost_usd_micro", &self.cost_usd_micro)
            .field("network_idle_quiet_ms", &self.network_idle_quiet_ms)
            .field("max_network_idle_wait_ms", &self.max_network_idle_wait_ms)
            .field("ssrf_policy", &self.ssrf_policy)
            .field("blocked_ports", &self.blocked_ports)
            .field("has_gated_hosts", &self.gated_hosts.is_some())
            .finish()
    }
}

impl Tier2CdpConfig {
    #[must_use]
    pub fn local(chrome_bin: PathBuf) -> Self {
        Self {
            target: Tier2CdpTarget::LocalBinary(chrome_bin),
            max_concurrent_browsers: DEFAULT_TIER2_MAX_BROWSERS,
            cost_usd_micro: DEFAULT_TIER2_COST_USD_MICRO,
            network_idle_quiet_ms: DEFAULT_NETWORK_IDLE_QUIET_MS,
            max_network_idle_wait_ms: MAX_NETWORK_IDLE_WAIT_MS,
            ssrf_policy: SsrfPolicy::strict(),
            remote_cdp_ssrf_policy: default_remote_cdp_ssrf_policy(),
            blocked_ports: HashSet::new(),
            custom_root_certs_der: Vec::new(),
            gated_hosts: None,
        }
    }

    #[must_use]
    pub fn remote(ws_url: Url) -> Self {
        Self {
            target: Tier2CdpTarget::RemoteWs(ws_url),
            max_concurrent_browsers: DEFAULT_TIER2_MAX_BROWSERS,
            cost_usd_micro: DEFAULT_TIER2_COST_USD_MICRO,
            network_idle_quiet_ms: DEFAULT_NETWORK_IDLE_QUIET_MS,
            max_network_idle_wait_ms: MAX_NETWORK_IDLE_WAIT_MS,
            ssrf_policy: SsrfPolicy::strict(),
            remote_cdp_ssrf_policy: default_remote_cdp_ssrf_policy(),
            blocked_ports: HashSet::new(),
            custom_root_certs_der: Vec::new(),
            gated_hosts: None,
        }
    }
}

fn default_remote_cdp_ssrf_policy() -> SsrfPolicy {
    SsrfPolicy {
        https_only: false,
        allow_loopback_only: true,
        allow_private_ips: false,
        allow_ip_literals: true,
        allowed_hosts: None,
        allowed_host_suffixes: Vec::new(),
        max_dns_answers: 16,
    }
}

/// Telemetry emitted by the in-process Zero-TOCTOU SSRF proxy.
#[derive(Debug, Default)]
pub struct Tier2ProxyTelemetry {
    allowed_requests: AtomicU64,
    blocked_requests: AtomicU64,
    blocked_targets: Mutex<Vec<String>>,
    blocked_authorities: Mutex<HashSet<(String, u16)>>,
}

impl Tier2ProxyTelemetry {
    fn record_allowed(&self) {
        self.allowed_requests.fetch_add(1, Ordering::AcqRel);
    }

    fn record_blocked(&self, target: impl Into<String>) {
        self.blocked_requests.fetch_add(1, Ordering::AcqRel);
        let mut guard = self
            .blocked_targets
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if guard.len() < MAX_BLOCKED_AUDIT_SAMPLES {
            guard.push(target.into());
        }
    }

    fn record_blocked_authority(&self, host: &str, port: u16) {
        let norm = host
            .trim()
            .trim_start_matches('[')
            .trim_end_matches(']')
            .trim_end_matches('.')
            .to_ascii_lowercase();
        if norm.is_empty() {
            return;
        }
        let mut guard = self
            .blocked_authorities
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if guard.len() < MAX_BLOCKED_AUDIT_SAMPLES * 2 {
            guard.insert((norm, port));
        }
    }

    fn was_url_authority_blocked(&self, raw_url: &str) -> bool {
        let Ok(parsed) = Url::parse(raw_url) else {
            return false;
        };
        let Some(host) = parsed.host_str() else {
            return false;
        };
        let Some(port) = parsed.port_or_known_default() else {
            return false;
        };
        let norm = host
            .trim()
            .trim_start_matches('[')
            .trim_end_matches(']')
            .trim_end_matches('.')
            .to_ascii_lowercase();
        self.blocked_authorities
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .contains(&(norm, port))
    }

    #[must_use]
    pub fn snapshot(&self) -> (u64, u64, Vec<String>) {
        let allowed = self.allowed_requests.load(Ordering::Acquire);
        let blocked = self.blocked_requests.load(Ordering::Acquire);
        let samples = self
            .blocked_targets
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .clone();
        (allowed, blocked, samples)
    }
}

/// Pure-Rust Zero-TOCTOU Tier-2 Headless Chromium CDP acquisition provider.
pub struct Tier2CdpProvider {
    config: Tier2CdpConfig,
    sem: Arc<Semaphore>,
    dns_cache: Arc<BoundedDnsCache>,
    proxy_telemetry: Arc<Tier2ProxyTelemetry>,
}

impl Tier2CdpProvider {
    pub fn new(mut config: Tier2CdpConfig) -> GatewayResult<Self> {
        config.max_concurrent_browsers =
            config.max_concurrent_browsers.clamp(1, MAX_TIER2_BROWSERS);
        match &config.target {
            Tier2CdpTarget::LocalBinary(path) => {
                if !path.is_file() {
                    return Err(GatewayError::InvalidRequest(format!(
                        "tier2 chrome binary not found at `{}`",
                        path.display()
                    )));
                }
            }
            Tier2CdpTarget::RemoteWs(url) => {
                let _ = validate_cdp_ws_url(url, &config.remote_cdp_ssrf_policy)?;
            }
        }
        let permits = config.max_concurrent_browsers;
        Ok(Self {
            config,
            sem: Arc::new(Semaphore::new(permits)),
            dns_cache: Arc::new(BoundedDnsCache::default()),
            proxy_telemetry: Arc::new(Tier2ProxyTelemetry::default()),
        })
    }

    #[must_use]
    pub fn local_auto(
        max_concurrent_browsers: usize,
        gated_hosts: Option<Arc<ZeroBypassAcquirer>>,
    ) -> Option<Self> {
        let bin = discover_local_chrome_binary()?;
        let mut cfg = Tier2CdpConfig::local(bin);
        cfg.max_concurrent_browsers = max_concurrent_browsers.clamp(1, MAX_TIER2_BROWSERS);
        cfg.gated_hosts = gated_hosts;
        Self::new(cfg).ok()
    }

    #[must_use]
    pub fn proxy_telemetry(&self) -> (u64, u64, Vec<String>) {
        self.proxy_telemetry.snapshot()
    }

    #[must_use]
    pub fn dns_cache(&self) -> &Arc<BoundedDnsCache> {
        &self.dns_cache
    }

    #[must_use]
    pub fn config(&self) -> &Tier2CdpConfig {
        &self.config
    }

    #[must_use]
    pub fn available_permits(&self) -> usize {
        self.sem.available_permits()
    }

    async fn execute_render(
        &self,
        request: Tier2BrowserRequest,
    ) -> GatewayResult<Tier2BrowserResponse> {
        let validated =
            validate_and_canonicalize_url(request.url.as_str(), &self.config.ssrf_policy)?;
        if self.config.blocked_ports.contains(&validated.port) {
            return Err(GatewayError::Forbidden(format!(
                "TIER2_PROXY_SSRF_BLOCKED: target port {} denied",
                validated.port
            )));
        }
        if let Some(ref acq) = self.config.gated_hosts
            && acq.is_gated_host(&validated.host)
        {
            return Err(GatewayError::Forbidden(format!(
                "TIER2_GATED_HOST_BLOCKED: host `{}` is gated",
                validated.host
            )));
        }

        let total_timeout = Duration::from_millis(request.timeout_ms.clamp(500, 120_000));
        let deadline = tokio::time::Instant::now() + total_timeout;

        let _permit = tokio::time::timeout_at(deadline, Arc::clone(&self.sem).acquire_owned())
            .await
            .map_err(|_| {
                GatewayError::Timeout("tier2 browser concurrency semaphore timeout".to_owned())
            })?
            .map_err(|_| GatewayError::Internal("tier2 browser semaphore closed".to_owned()))?;

        match &self.config.target {
            Tier2CdpTarget::LocalBinary(bin) => {
                let session_tel = Arc::new(Tier2ProxyTelemetry::default());
                let proxy = EphemeralSsrfProxy::start(
                    self.config.ssrf_policy.clone(),
                    self.config.blocked_ports.clone(),
                    self.config.gated_hosts.clone(),
                    Arc::clone(&self.dns_cache),
                    Arc::clone(&self.proxy_telemetry),
                    Arc::clone(&session_tel),
                    request.max_body_bytes.max(64 * 1024),
                    deadline,
                )
                .await?;

                let chrome = LocalChromeProcess::launch(bin, proxy.addr(), deadline).await?;
                let ws_url = chrome.ws_url.clone();
                let nonce = proxy.block_nonce().to_owned();
                let res = self
                    .run_cdp_session(
                        &ws_url,
                        &request,
                        true,
                        Some(nonce),
                        Some(session_tel),
                        deadline,
                        &default_local_cdp_ssrf_policy(),
                    )
                    .await;
                chrome.shutdown().await;
                drop(proxy);
                res
            }
            Tier2CdpTarget::RemoteWs(ws_url) => {
                self.run_cdp_session(
                    ws_url,
                    &request,
                    false,
                    None,
                    None,
                    deadline,
                    &self.config.remote_cdp_ssrf_policy,
                )
                .await
            }
        }
    }

    #[allow(clippy::too_many_arguments)]
    async fn run_cdp_session(
        &self,
        ws_url: &Url,
        request: &Tier2BrowserRequest,
        is_local_proxied: bool,
        proxy_block_nonce: Option<String>,
        session_telemetry: Option<Arc<Tier2ProxyTelemetry>>,
        deadline: tokio::time::Instant,
        cdp_ws_ssrf_policy: &SsrfPolicy,
    ) -> GatewayResult<Tier2BrowserResponse> {
        let mut client = connect_cdp_ws(
            ws_url,
            cdp_ws_ssrf_policy,
            &self.dns_cache,
            &self.config.custom_root_certs_der,
            request.max_body_bytes,
            deadline,
        )
        .await?;

        let mut state = PageRenderState {
            main_frame_id: None,
            main_status: None,
            main_headers: HashMap::new(),
            load_event_fired: false,
            load_event_at: None,
            inflight_requests: 0,
            last_network_activity: Instant::now(),
            total_response_bytes: 0,
            max_body_bytes: request.max_body_bytes.max(1024),
            max_total_bytes: request
                .max_body_bytes
                .saturating_mul(4)
                .clamp(2 * 1024 * 1024, 32 * 1024 * 1024),
            ssrf_blocked_main_nav: None,
            oversized_main_nav: None,
            is_local_proxied,
            proxy_block_nonce,
            ssrf_policy: self.config.ssrf_policy.clone(),
            blocked_ports: self.config.blocked_ports.clone(),
            gated_hosts: self.config.gated_hosts.clone(),
            dns_cache: Arc::clone(&self.dns_cache),
            proxy_telemetry: Some(Arc::clone(&self.proxy_telemetry)),
            session_telemetry,
            deadline,
        };

        let ctx_res = client
            .send_cmd(
                None,
                "Target.createBrowserContext",
                json!({ "disposeOnDetach": true }),
                &mut state,
                deadline,
            )
            .await?;
        let browser_context_id = ctx_res
            .get("browserContextId")
            .and_then(Value::as_str)
            .ok_or_else(|| GatewayError::Internal("CDP missing browserContextId".to_owned()))?
            .to_owned();

        let target_res = client
            .send_cmd(
                None,
                "Target.createTarget",
                json!({
                    "url": "about:blank",
                    "browserContextId": browser_context_id
                }),
                &mut state,
                deadline,
            )
            .await;
        let target_id = match target_res {
            Ok(v) => match v.get("targetId").and_then(Value::as_str) {
                Some(id) => id.to_owned(),
                None => {
                    cleanup_cdp_context(&mut client, None, &browser_context_id).await;
                    return Err(GatewayError::Internal("CDP missing targetId".to_owned()));
                }
            },
            Err(err) => {
                cleanup_cdp_context(&mut client, None, &browser_context_id).await;
                return Err(err);
            }
        };

        let attach_res = client
            .send_cmd(
                None,
                "Target.attachToTarget",
                json!({
                    "targetId": target_id,
                    "flatten": true
                }),
                &mut state,
                deadline,
            )
            .await;
        let session_id = match attach_res {
            Ok(v) => match v.get("sessionId").and_then(Value::as_str) {
                Some(id) => id.to_owned(),
                None => {
                    cleanup_cdp_context(&mut client, Some(&target_id), &browser_context_id).await;
                    return Err(GatewayError::Internal("CDP missing sessionId".to_owned()));
                }
            },
            Err(err) => {
                cleanup_cdp_context(&mut client, Some(&target_id), &browser_context_id).await;
                return Err(err);
            }
        };

        let render_result = self
            .drive_target_render(&mut client, &session_id, request, &mut state, deadline)
            .await;

        cleanup_cdp_context(&mut client, Some(&target_id), &browser_context_id).await;
        if is_local_proxied {
            let _ = tokio::time::timeout(
                Duration::from_millis(250),
                client.send_cmd_raw(None, "Browser.close", json!({})),
            )
            .await;
        }
        render_result
    }
    async fn drive_target_render(
        &self,
        client: &mut CdpClient,
        session_id: &str,
        request: &Tier2BrowserRequest,
        state: &mut PageRenderState,
        deadline: tokio::time::Instant,
    ) -> GatewayResult<Tier2BrowserResponse> {
        client
            .send_cmd(Some(session_id), "Page.enable", json!({}), state, deadline)
            .await?;
        client
            .send_cmd(
                Some(session_id),
                "Network.enable",
                json!({
                    "maxTotalBufferSize": state.max_total_bytes,
                    "maxResourceBufferSize": state.max_body_bytes
                }),
                state,
                deadline,
            )
            .await?;
        client
            .send_cmd(
                Some(session_id),
                "Runtime.enable",
                json!({}),
                state,
                deadline,
            )
            .await?;
        client
            .send_cmd(
                Some(session_id),
                "Fetch.enable",
                json!({
                    "patterns": [
                        { "urlPattern": "*", "requestStage": "Request" },
                        { "urlPattern": "*", "requestStage": "Response" }
                    ]
                }),
                state,
                deadline,
            )
            .await?;

        let nav = client
            .send_cmd(
                Some(session_id),
                "Page.navigate",
                json!({ "url": request.url.as_str() }),
                state,
                deadline,
            )
            .await?;

        if let Some(cl) = state.oversized_main_nav {
            return Err(GatewayError::PayloadTooLarge(format!(
                "tier2 main document Content-Length {cl} bytes exceeds {} byte budget",
                request.max_body_bytes
            )));
        }
        if let Some(ref blocked) = state.ssrf_blocked_main_nav {
            return Err(GatewayError::Forbidden(format!(
                "TIER2_PROXY_SSRF_BLOCKED: blocked navigation target `{blocked}`"
            )));
        }
        if let Some(err_text) = nav.get("errorText").and_then(Value::as_str)
            && !err_text.is_empty()
        {
            let session_blocked = state
                .session_telemetry
                .as_ref()
                .is_some_and(|t| t.snapshot().1 > 0);
            if session_blocked
                && (err_text.contains("ERR_TUNNEL_CONNECTION_FAILED")
                    || err_text.contains("ERR_BLOCKED_BY_CLIENT"))
            {
                return Err(GatewayError::Forbidden(format!(
                    "TIER2_PROXY_SSRF_BLOCKED: navigation rejected ({err_text})"
                )));
            }
            return Err(GatewayError::Internal(format!(
                "tier2 navigation failed: {err_text}"
            )));
        }
        if let Some(fid) = nav.get("frameId").and_then(Value::as_str) {
            state.main_frame_id = Some(fid.to_owned());
        }

        // Wait for Page.loadEventFired + quiet network-idle window (or max_network_idle_wait_ms).
        let quiet_dur = Duration::from_millis(self.config.network_idle_quiet_ms);
        let max_post_load = Duration::from_millis(self.config.max_network_idle_wait_ms);

        loop {
            if let Some(cl) = state.oversized_main_nav {
                return Err(GatewayError::PayloadTooLarge(format!(
                    "tier2 main document Content-Length {cl} bytes exceeds {} byte budget",
                    request.max_body_bytes
                )));
            }
            if let Some(ref blocked) = state.ssrf_blocked_main_nav {
                return Err(GatewayError::Forbidden(format!(
                    "TIER2_PROXY_SSRF_BLOCKED: blocked navigation target `{blocked}`"
                )));
            }
            if state.load_event_fired {
                let now = Instant::now();
                let post_load_elapsed = state
                    .load_event_at
                    .map(|t| now.saturating_duration_since(t))
                    .unwrap_or_default();
                let idle_elapsed = now.saturating_duration_since(state.last_network_activity);
                if (state.inflight_requests == 0
                    && post_load_elapsed >= quiet_dur
                    && idle_elapsed >= quiet_dur)
                    || post_load_elapsed >= max_post_load
                {
                    break;
                }
            }
            let now_tokio = tokio::time::Instant::now();
            if now_tokio >= deadline {
                if state.load_event_fired {
                    break;
                }
                return Err(GatewayError::Timeout(
                    "tier2 page render timed out before loadEventFired".to_owned(),
                ));
            }
            let tick_until = (now_tokio + Duration::from_millis(50)).min(deadline);
            let _ = client.pump_one_event(session_id, state, tick_until).await?;
        }

        if let Some(ref blocked) = state.ssrf_blocked_main_nav {
            return Err(GatewayError::Forbidden(format!(
                "TIER2_PROXY_SSRF_BLOCKED: blocked navigation target `{blocked}`"
            )));
        }

        // Extract final rendered DOM capped at exact UTF-8 `request.max_body_bytes`.
        let eval_expr = format!(
            r#"(() => {{
                const html = document.documentElement ? document.documentElement.outerHTML : "";
                const byteLen = typeof TextEncoder !== "undefined"
                    ? new TextEncoder().encode(html).length
                    : html.length;
                return {{
                    href: String(window.location.href || ""),
                    contentType: String(document.contentType || "text/html"),
                    byteLen,
                    truncated: byteLen > {cap},
                    html: byteLen > {cap} ? "" : html
                }};
            }})()"#,
            cap = request.max_body_bytes
        );
        let eval_res = client
            .send_cmd(
                Some(session_id),
                "Runtime.evaluate",
                json!({
                    "expression": eval_expr,
                    "returnByValue": true,
                    "awaitPromise": false
                }),
                state,
                deadline,
            )
            .await?;

        if let Some(ref blocked) = state.ssrf_blocked_main_nav {
            return Err(GatewayError::Forbidden(format!(
                "TIER2_PROXY_SSRF_BLOCKED: blocked navigation target `{blocked}`"
            )));
        }

        if let Some(exc) = eval_res.get("exceptionDetails") {
            let msg = exc
                .pointer("/exception/description")
                .or_else(|| exc.get("text"))
                .and_then(Value::as_str)
                .unwrap_or("JS evaluation exception");
            return Err(GatewayError::Internal(format!(
                "CDP Runtime.evaluate exception: {msg}"
            )));
        }

        let val = eval_res.pointer("/result/value").ok_or_else(|| {
            GatewayError::Internal("CDP Runtime.evaluate missing value".to_owned())
        })?;
        let truncated = val
            .get("truncated")
            .and_then(Value::as_bool)
            .unwrap_or(false);
        let reported_len = val.get("byteLen").and_then(Value::as_u64).unwrap_or(0) as usize;
        let html = val.get("html").and_then(Value::as_str).unwrap_or_default();
        if truncated || html.len() > request.max_body_bytes {
            return Err(GatewayError::PayloadTooLarge(format!(
                "tier2 rendered DOM {} bytes exceeds {} byte budget",
                reported_len.max(html.len()),
                request.max_body_bytes
            )));
        }

        let href = val.get("href").and_then(Value::as_str).unwrap_or_default();
        let final_url = Url::parse(href)
            .map_err(|_| GatewayError::Forbidden(format!("TIER2_INVALID_FINAL_URL: `{href}`")))?;
        let final_scheme = final_url.scheme().to_ascii_lowercase();
        if final_scheme != "http" && final_scheme != "https" {
            return Err(GatewayError::Forbidden(format!(
                "TIER2_FORBIDDEN_FINAL_SCHEME: `{href}`"
            )));
        }

        let content_type = state
            .main_headers
            .get("content-type")
            .cloned()
            .filter(|s| !s.trim().is_empty())
            .unwrap_or_else(|| {
                let doc_ct = val
                    .get("contentType")
                    .and_then(Value::as_str)
                    .unwrap_or("text/html");
                format!("{doc_ct}; charset=utf-8")
            });

        Ok(Tier2BrowserResponse {
            final_url,
            status_code: state.main_status.unwrap_or(200),
            content_type,
            body: html.as_bytes().to_vec(),
            headers: state.main_headers.clone(),
            cost_usd_micro: Some(self.config.cost_usd_micro),
            provider_id: "athena-tier2-cdp".to_owned(),
        })
    }
}

impl Tier2BrowserProvider for Tier2CdpProvider {
    fn name(&self) -> &'static str {
        "athena-tier2-cdp"
    }

    fn estimated_cost_usd_micro(&self) -> u64 {
        self.config.cost_usd_micro
    }

    fn fetch_rendered<'a>(
        &'a self,
        request: Tier2BrowserRequest,
    ) -> BoxFuture<'a, GatewayResult<Tier2BrowserResponse>> {
        Box::pin(async move { self.execute_render(request).await })
    }
}

fn default_local_cdp_ssrf_policy() -> SsrfPolicy {
    SsrfPolicy::loopback_for_tests(false)
}

async fn cleanup_cdp_context(
    client: &mut CdpClient,
    target_id: Option<&str>,
    browser_context_id: &str,
) {
    if let Some(tid) = target_id {
        let _ = tokio::time::timeout(
            Duration::from_millis(250),
            client.send_cmd_raw(None, "Target.closeTarget", json!({ "targetId": tid })),
        )
        .await;
    }
    let _ = tokio::time::timeout(
        Duration::from_millis(250),
        client.send_cmd_raw(
            None,
            "Target.disposeBrowserContext",
            json!({ "browserContextId": browser_context_id }),
        ),
    )
    .await;
}

// ---------------------------------------------------------------------------
// Zero-TOCTOU Ephemeral Loopback SSRF-Pinning HTTP & HTTPS CONNECT Proxy
// ---------------------------------------------------------------------------

pub(crate) struct EphemeralSsrfProxy {
    addr: SocketAddr,
    block_nonce: String,
    shutdown: athena_mcp::CancellationToken,
    accept_task: tokio::task::JoinHandle<()>,
}

impl EphemeralSsrfProxy {
    #[allow(clippy::too_many_arguments)]
    pub(crate) async fn start(
        ssrf_policy: SsrfPolicy,
        blocked_ports: HashSet<u16>,
        gated_hosts: Option<Arc<ZeroBypassAcquirer>>,
        dns_cache: Arc<BoundedDnsCache>,
        telemetry: Arc<Tier2ProxyTelemetry>,
        session_telemetry: Arc<Tier2ProxyTelemetry>,
        max_body_bytes: usize,
        deadline: tokio::time::Instant,
    ) -> GatewayResult<Self> {
        let listener = TcpListener::bind("127.0.0.1:0")
            .await
            .map_err(|e| GatewayError::Internal(format!("tier2 proxy bind failed: {e}")))?;
        let addr = listener
            .local_addr()
            .map_err(|e| GatewayError::Internal(format!("tier2 proxy addr failed: {e}")))?;
        let block_nonce = format!(
            "{:016x}{:016x}",
            rand::random::<u64>(),
            rand::random::<u64>()
        );
        let shutdown = athena_mcp::CancellationToken::new();
        let shutdown_clone = shutdown.clone();
        let per_conn_cap = max_body_bytes
            .saturating_mul(2)
            .clamp(2 * 1024 * 1024, 32 * 1024 * 1024);
        let total_cap = max_body_bytes
            .saturating_mul(4)
            .clamp(4 * 1024 * 1024, 32 * 1024 * 1024);
        let shared = Arc::new(ProxySharedState {
            ssrf_policy,
            blocked_ports,
            gated_hosts,
            dns_cache,
            telemetry,
            session_telemetry,
            block_nonce: block_nonce.clone(),
            max_response_bytes: per_conn_cap,
            max_total_bytes: total_cap,
            total_proxied_bytes: AtomicUsize::new(0),
            deadline,
        });

        let accept_task = tokio::spawn(async move {
            loop {
                tokio::select! {
                    _ = shutdown_clone.cancelled() => break,
                    accepted = listener.accept() => {
                        let Ok((stream, _peer)) = accepted else {
                            break;
                        };
                        let st = Arc::clone(&shared);
                        let conn_cancel = shutdown_clone.clone();
                        tokio::spawn(async move {
                            tokio::select! {
                                _ = conn_cancel.cancelled() => {}
                                _ = handle_proxy_connection(stream, st) => {}
                            }
                        });
                    }
                }
            }
        });

        Ok(Self {
            addr,
            block_nonce,
            shutdown,
            accept_task,
        })
    }

    pub(crate) fn addr(&self) -> SocketAddr {
        self.addr
    }

    fn block_nonce(&self) -> &str {
        &self.block_nonce
    }
}

impl Drop for EphemeralSsrfProxy {
    fn drop(&mut self) {
        self.shutdown.cancel();
        self.accept_task.abort();
    }
}

struct ProxySharedState {
    ssrf_policy: SsrfPolicy,
    blocked_ports: HashSet<u16>,
    gated_hosts: Option<Arc<ZeroBypassAcquirer>>,
    dns_cache: Arc<BoundedDnsCache>,
    telemetry: Arc<Tier2ProxyTelemetry>,
    session_telemetry: Arc<Tier2ProxyTelemetry>,
    block_nonce: String,
    max_response_bytes: usize,
    max_total_bytes: usize,
    total_proxied_bytes: AtomicUsize,
    deadline: tokio::time::Instant,
}

impl ProxySharedState {
    fn record_blocked(&self, target: &str) {
        self.telemetry.record_blocked(target);
        self.session_telemetry.record_blocked(target);
    }

    fn record_blocked_authority(&self, host: &str, port: u16) {
        self.telemetry.record_blocked_authority(host, port);
        self.session_telemetry.record_blocked_authority(host, port);
    }

    fn record_allowed(&self) {
        self.telemetry.record_allowed();
        self.session_telemetry.record_allowed();
    }
    fn try_reserve_bytes(&self, conn_total: &mut usize, add: usize) -> bool {
        let next_conn = conn_total.saturating_add(add);
        if next_conn > self.max_response_bytes {
            return false;
        }
        let prev_global = self.total_proxied_bytes.fetch_add(add, Ordering::AcqRel);
        if prev_global.saturating_add(add) > self.max_total_bytes {
            return false;
        }
        *conn_total = next_conn;
        true
    }
}

fn is_valid_http_method_token(method: &str) -> bool {
    !method.is_empty()
        && method.len() <= 24
        && method.bytes().all(|b| {
            b.is_ascii_alphanumeric()
                || matches!(
                    b,
                    b'!' | b'#'
                        | b'$'
                        | b'%'
                        | b'&'
                        | b'\''
                        | b'*'
                        | b'+'
                        | b'-'
                        | b'.'
                        | b'^'
                        | b'_'
                        | b'`'
                        | b'|'
                        | b'~'
                )
        })
}

fn has_header_ctl(s: &str) -> bool {
    s.bytes().any(|b| b == b'\r' || b == b'\n' || b == 0)
}

async fn write_proxy_forbidden(client: &mut TcpStream, reason: &str, nonce: &str) {
    let body = format!("ATHENA_PROXY_SSRF_BLOCKED: {reason}");
    let resp = format!(
        "HTTP/1.1 403 Forbidden\r\n{PROXY_BLOCKED_HEADER}: {nonce}\r\nContent-Type: text/plain; charset=utf-8\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
        body.len()
    );
    let _ = client.write_all(resp.as_bytes()).await;
    let _ = client.flush().await;
    let _ = client.shutdown().await;
}

async fn write_proxy_bad_gateway(client: &mut TcpStream, msg: &str) {
    let resp = format!(
        "HTTP/1.1 502 Bad Gateway\r\nContent-Type: text/plain; charset=utf-8\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{msg}",
        msg.len()
    );
    let _ = client.write_all(resp.as_bytes()).await;
    let _ = client.flush().await;
    let _ = client.shutdown().await;
}

async fn read_http_head(
    stream: &mut TcpStream,
    deadline: tokio::time::Instant,
) -> Option<(Vec<u8>, usize)> {
    let mut buf = Vec::with_capacity(2048);
    let mut tmp = [0u8; 2048];
    loop {
        let n = tokio::time::timeout_at(deadline, stream.read(&mut tmp))
            .await
            .ok()?
            .ok()?;
        if n == 0 {
            return None;
        }
        buf.extend_from_slice(&tmp[..n]);
        if let Some(pos) = find_header_end(&buf) {
            return Some((buf, pos));
        }
        if buf.len() > MAX_PROXY_HEADER_BYTES {
            return None;
        }
    }
}

async fn read_http_head_buffered(
    stream: &mut TcpStream,
    buf: &mut Vec<u8>,
    deadline: tokio::time::Instant,
) -> Option<usize> {
    if let Some(pos) = find_header_end(buf) {
        return Some(pos);
    }
    let mut tmp = [0u8; 4096];
    loop {
        let n = tokio::time::timeout_at(deadline, stream.read(&mut tmp))
            .await
            .ok()?
            .ok()?;
        if n == 0 {
            return None;
        }
        buf.extend_from_slice(&tmp[..n]);
        if let Some(pos) = find_header_end(buf) {
            return Some(pos);
        }
        if buf.len() > MAX_PROXY_HEADER_BYTES {
            return None;
        }
    }
}

async fn read_crlf_line_buffered(
    stream: &mut TcpStream,
    buf: &mut Vec<u8>,
    max_len: usize,
    deadline: tokio::time::Instant,
) -> Option<Vec<u8>> {
    let mut tmp = [0u8; 1024];
    loop {
        if let Some(idx) = buf.windows(2).position(|w| w == b"\r\n") {
            let line: Vec<u8> = buf.drain(..idx + 2).collect();
            return Some(line);
        }
        if buf.len() > max_len {
            return None;
        }
        let n = tokio::time::timeout_at(deadline, stream.read(&mut tmp))
            .await
            .ok()?
            .ok()?;
        if n == 0 {
            return None;
        }
        buf.extend_from_slice(&tmp[..n]);
    }
}

fn find_header_end(buf: &[u8]) -> Option<usize> {
    buf.windows(4).position(|w| w == b"\r\n\r\n").map(|i| i + 4)
}

fn parse_connect_authority(authority: &str) -> Option<(String, u16)> {
    let trimmed = authority.trim();
    if let Some(rest) = trimmed.strip_prefix('[') {
        let end = rest.find(']')?;
        let host = &rest[..end];
        let port_str = rest[end + 1..].strip_prefix(':')?;
        let port = port_str.parse::<u16>().ok()?;
        Some((host.to_owned(), port))
    } else {
        let (host, port_str) = trimmed.rsplit_once(':')?;
        if host.is_empty() || host.contains(':') {
            return None;
        }
        let port = port_str.parse::<u16>().ok()?;
        Some((host.to_owned(), port))
    }
}

fn canonical_host_header(host: &str, port: u16, default_port: u16) -> String {
    let disp = if host.contains(':') && !host.starts_with('[') {
        format!("[{host}]")
    } else {
        host.to_owned()
    };
    if port == default_port {
        disp
    } else {
        format!("{disp}:{port}")
    }
}

async fn handle_proxy_connection(mut client: TcpStream, state: Arc<ProxySharedState>) {
    let Some((buf, header_end)) = read_http_head(&mut client, state.deadline).await else {
        return;
    };
    let head_str = match std::str::from_utf8(&buf[..header_end]) {
        Ok(s) => s,
        Err(_) => {
            write_proxy_forbidden(&mut client, "non-utf8 request headers", &state.block_nonce)
                .await;
            return;
        }
    };
    let mut lines = head_str.split("\r\n");
    let Some(req_line) = lines.next() else {
        return;
    };
    let mut parts = req_line.split_whitespace();
    let (Some(method), Some(raw_target), Some(_version)) =
        (parts.next(), parts.next(), parts.next())
    else {
        write_proxy_forbidden(&mut client, "malformed request line", &state.block_nonce).await;
        return;
    };
    if parts.next().is_some() || !is_valid_http_method_token(method) || has_header_ctl(raw_target) {
        state.record_blocked(raw_target);
        write_proxy_forbidden(
            &mut client,
            "invalid request line token",
            &state.block_nonce,
        )
        .await;
        return;
    }

    if method.eq_ignore_ascii_case("CONNECT") {
        let Some((host, port)) = parse_connect_authority(raw_target) else {
            state.record_blocked(raw_target);
            write_proxy_forbidden(&mut client, "invalid CONNECT authority", &state.block_nonce)
                .await;
            return;
        };
        let probe_url = format_probe_url(&host, port);
        let validated = match validate_and_canonicalize_url(&probe_url, &state.ssrf_policy) {
            Ok(v) => v,
            Err(e) => {
                state.record_blocked(raw_target);
                state.record_blocked_authority(&host, port);
                write_proxy_forbidden(&mut client, &e.to_string(), &state.block_nonce).await;
                return;
            }
        };
        if state.blocked_ports.contains(&validated.port) {
            state.record_blocked(raw_target);
            state.record_blocked_authority(&validated.host, validated.port);
            write_proxy_forbidden(&mut client, "blocked destination port", &state.block_nonce)
                .await;
            return;
        }
        if let Some(ref acq) = state.gated_hosts
            && acq.is_gated_host(&validated.host)
        {
            state.record_blocked(raw_target);
            state.record_blocked_authority(&validated.host, validated.port);
            write_proxy_forbidden(&mut client, "gated host denied", &state.block_nonce).await;
            return;
        }
        let pool_key = match resolve_and_pin_target_with_deadline(
            &validated,
            &state.ssrf_policy,
            state.deadline,
            Some(&state.dns_cache),
        )
        .await
        {
            Ok(k) => k,
            Err(e) => {
                state.record_blocked(raw_target);
                state
                    .telemetry
                    .record_blocked_authority(&validated.host, validated.port);
                write_proxy_forbidden(&mut client, &e.to_string(), &state.block_nonce).await;
                return;
            }
        };

        let Some(mut upstream) = dial_pinned_addrs(&pool_key.resolved_addrs, state.deadline).await
        else {
            write_proxy_bad_gateway(&mut client, "upstream connect failed").await;
            return;
        };
        state.record_allowed();
        if client
            .write_all(b"HTTP/1.1 200 Connection Established\r\n\r\n")
            .await
            .is_err()
        {
            return;
        }
        let pipelined = &buf[header_end..];
        if !pipelined.is_empty() {
            let mut init_conn = 0usize;
            if !state.try_reserve_bytes(&mut init_conn, pipelined.len())
                || tokio::time::timeout_at(state.deadline, upstream.write_all(pipelined))
                    .await
                    .is_err()
            {
                return;
            }
        }
        let _ = tunnel_capped(&mut client, &mut upstream, &state).await;
        return;
    }

    // Plain HTTP proxy request (e.g. `GET http://host[:port]/path HTTP/1.1`).
    let mut headers: Vec<(String, String)> = Vec::new();
    let mut host_header: Option<String> = None;
    let mut content_length: Option<usize> = None;
    for line in lines {
        if line.is_empty() {
            break;
        }
        let Some((k, v)) = line.split_once(':') else {
            state.record_blocked(raw_target);
            write_proxy_forbidden(&mut client, "malformed proxy header", &state.block_nonce).await;
            return;
        };
        let key = k.trim();
        let val = v.trim();
        if key.is_empty() || has_header_ctl(key) || has_header_ctl(val) {
            state.record_blocked(raw_target);
            write_proxy_forbidden(
                &mut client,
                "invalid proxy header control bytes",
                &state.block_nonce,
            )
            .await;
            return;
        }
        if key.eq_ignore_ascii_case("transfer-encoding") {
            state.record_blocked(raw_target);
            write_proxy_forbidden(
                &mut client,
                "chunked proxy request bodies are forbidden",
                &state.block_nonce,
            )
            .await;
            return;
        }
        if key.eq_ignore_ascii_case("host") {
            if host_header.is_some() {
                state.record_blocked(raw_target);
                write_proxy_forbidden(&mut client, "duplicate Host headers", &state.block_nonce)
                    .await;
                return;
            }
            host_header = Some(val.to_owned());
            continue;
        }
        if key.eq_ignore_ascii_case("content-length") {
            let Ok(parsed_cl) = val.parse::<usize>() else {
                state.record_blocked(raw_target);
                write_proxy_forbidden(
                    &mut client,
                    "invalid proxy Content-Length",
                    &state.block_nonce,
                )
                .await;
                return;
            };
            if let Some(prev) = content_length
                && prev != parsed_cl
            {
                state.record_blocked(raw_target);
                write_proxy_forbidden(
                    &mut client,
                    "conflicting Content-Length headers",
                    &state.block_nonce,
                )
                .await;
                return;
            }
            content_length = Some(parsed_cl);
        }
        if !key.eq_ignore_ascii_case("proxy-connection")
            && !key.eq_ignore_ascii_case("proxy-authorization")
            && !key.eq_ignore_ascii_case("connection")
            && !key.eq_ignore_ascii_case("keep-alive")
            && !key.eq_ignore_ascii_case("upgrade")
            && !key.eq_ignore_ascii_case("te")
        {
            headers.push((key.to_owned(), val.to_owned()));
        }
    }

    let content_length = content_length.unwrap_or(0);
    if content_length > MAX_PROXY_REQ_BODY_BYTES {
        state.record_blocked(raw_target);
        write_proxy_forbidden(
            &mut client,
            "proxy request body too large",
            &state.block_nonce,
        )
        .await;
        return;
    }

    let target_url = if raw_target.starts_with('/') {
        let Some(h) = host_header.as_deref() else {
            state.record_blocked(raw_target);
            write_proxy_forbidden(&mut client, "missing Host header", &state.block_nonce).await;
            return;
        };
        match Url::parse(&format!("http://{h}{raw_target}")) {
            Ok(u) => u,
            Err(_) => {
                state.record_blocked(raw_target);
                write_proxy_forbidden(&mut client, "invalid proxy request URL", &state.block_nonce)
                    .await;
                return;
            }
        }
    } else {
        match Url::parse(raw_target) {
            Ok(u) => u,
            Err(_) => {
                state.record_blocked(raw_target);
                write_proxy_forbidden(&mut client, "invalid proxy target URI", &state.block_nonce)
                    .await;
                return;
            }
        }
    };

    if !target_url.scheme().eq_ignore_ascii_case("http") {
        state.record_blocked(target_url.as_str());
        write_proxy_forbidden(
            &mut client,
            "non-http plain proxy target denied",
            &state.block_nonce,
        )
        .await;
        return;
    }

    let validated = match validate_and_canonicalize_url(target_url.as_str(), &state.ssrf_policy) {
        Ok(v) => v,
        Err(e) => {
            state.record_blocked(target_url.as_str());
            if let (Some(h), Some(p)) = (target_url.host_str(), target_url.port_or_known_default())
            {
                state.record_blocked_authority(h, p);
            }
            write_proxy_forbidden(&mut client, &e.to_string(), &state.block_nonce).await;
            return;
        }
    };
    if state.blocked_ports.contains(&validated.port) {
        state.record_blocked(target_url.as_str());
        state.record_blocked_authority(&validated.host, validated.port);
        write_proxy_forbidden(&mut client, "blocked destination port", &state.block_nonce).await;
        return;
    }
    if let Some(ref acq) = state.gated_hosts
        && acq.is_gated_host(&validated.host)
    {
        state.record_blocked(target_url.as_str());
        state.record_blocked_authority(&validated.host, validated.port);
        write_proxy_forbidden(&mut client, "gated host denied", &state.block_nonce).await;
        return;
    }

    let pool_key = match resolve_and_pin_target_with_deadline(
        &validated,
        &state.ssrf_policy,
        state.deadline,
        Some(&state.dns_cache),
    )
    .await
    {
        Ok(k) => k,
        Err(e) => {
            state.record_blocked(target_url.as_str());
            state.record_blocked_authority(&validated.host, validated.port);
            write_proxy_forbidden(&mut client, &e.to_string(), &state.block_nonce).await;
            return;
        }
    };

    let mut req_body = buf[header_end..].to_vec();
    if req_body.len() > content_length {
        req_body.truncate(content_length);
    }
    while req_body.len() < content_length {
        let mut chunk = [0u8; 4096];
        let to_read = (content_length - req_body.len()).min(chunk.len());
        match tokio::time::timeout_at(state.deadline, client.read(&mut chunk[..to_read])).await {
            Ok(Ok(0)) => break,
            Ok(Ok(n)) => req_body.extend_from_slice(&chunk[..n]),
            _ => return,
        }
    }

    let Some(mut upstream) = dial_pinned_addrs(&pool_key.resolved_addrs, state.deadline).await
    else {
        write_proxy_bad_gateway(&mut client, "upstream connect failed").await;
        return;
    };
    state.record_allowed();

    let path_and_query = match validated.url.query() {
        Some(q) => format!("{}?{q}", validated.url.path()),
        None => validated.url.path().to_owned(),
    };
    let mut out_req = format!("{method} {path_and_query} HTTP/1.1\r\n");
    out_req.push_str(&format!(
        "Host: {}\r\n",
        canonical_host_header(&validated.host, validated.port, 80)
    ));
    for (k, v) in headers {
        out_req.push_str(&format!("{k}: {v}\r\n"));
    }
    out_req.push_str("Connection: close\r\n\r\n");

    if tokio::time::timeout_at(state.deadline, upstream.write_all(out_req.as_bytes()))
        .await
        .is_err()
    {
        return;
    }
    if !req_body.is_empty()
        && tokio::time::timeout_at(state.deadline, upstream.write_all(&req_body))
            .await
            .is_err()
    {
        return;
    }

    forward_http_response_framed(method, &mut upstream, &mut client, &state).await;
    let _ = client.flush().await;
    let _ = client.shutdown().await;
}

/// Forwards a single upstream HTTP/1.x response with exact HTTP/1.1 body framing
/// (`HEAD`/`204`/`304`, `Transfer-Encoding: chunked`, `Content-Length`, or close-delimited),
/// forcing `Connection: close` and stripping any upstream spoof of `PROXY_BLOCKED_HEADER`.
async fn forward_http_response_framed(
    method: &str,
    upstream: &mut TcpStream,
    client: &mut TcpStream,
    state: &ProxySharedState,
) {
    let mut carry = Vec::with_capacity(4096);
    let mut conn_forwarded = 0usize;

    let (status_code, is_chunked, content_length) = {
        let mut parsed = None;
        for _ in 0..4 {
            let Some(head_end) =
                read_http_head_buffered(upstream, &mut carry, state.deadline).await
            else {
                return;
            };
            let head_bytes: Vec<u8> = carry.drain(..head_end).collect();
            let Ok(head_str) = std::str::from_utf8(&head_bytes) else {
                return;
            };
            let mut lines = head_str.split("\r\n");
            let Some(status_line) = lines.next() else {
                return;
            };
            let code = status_line
                .split_whitespace()
                .nth(1)
                .and_then(|s| s.parse::<u16>().ok())
                .unwrap_or(200);
            if (100..200).contains(&code) && code != 101 {
                continue;
            }

            let mut chunked = false;
            let mut cl: Option<usize> = None;
            let mut rewritten = String::with_capacity(head_bytes.len() + 32);
            rewritten.push_str(status_line);
            rewritten.push_str("\r\n");
            for line in lines {
                if line.is_empty() {
                    break;
                }
                if let Some((k, v)) = line.split_once(':') {
                    let key = k.trim();
                    let val = v.trim();
                    if key.eq_ignore_ascii_case("connection")
                        || key.eq_ignore_ascii_case("keep-alive")
                        || key.eq_ignore_ascii_case("proxy-connection")
                        || key.eq_ignore_ascii_case(PROXY_BLOCKED_HEADER)
                    {
                        continue;
                    }
                    if key.eq_ignore_ascii_case("transfer-encoding")
                        && val.to_ascii_lowercase().contains("chunked")
                    {
                        chunked = true;
                    } else if key.eq_ignore_ascii_case("content-length")
                        && let Ok(parsed_cl) = val.parse::<usize>()
                    {
                        cl = Some(parsed_cl);
                    }
                    rewritten.push_str(key);
                    rewritten.push_str(": ");
                    rewritten.push_str(val);
                    rewritten.push_str("\r\n");
                }
            }
            rewritten.push_str("Connection: close\r\n\r\n");

            if !state.try_reserve_bytes(&mut conn_forwarded, rewritten.len()) {
                return;
            }
            if tokio::time::timeout_at(state.deadline, client.write_all(rewritten.as_bytes()))
                .await
                .is_err()
            {
                return;
            }
            parsed = Some((code, chunked, cl));
            break;
        }
        let Some(p) = parsed else {
            return;
        };
        p
    };

    if method.eq_ignore_ascii_case("HEAD")
        || status_code == 204
        || status_code == 304
        || (100..200).contains(&status_code)
    {
        return;
    }

    if is_chunked {
        loop {
            let Some(size_line) =
                read_crlf_line_buffered(upstream, &mut carry, 4096, state.deadline).await
            else {
                return;
            };
            let Ok(size_str) = std::str::from_utf8(&size_line) else {
                return;
            };
            let hex_part = size_str
                .trim_end_matches("\r\n")
                .split(';')
                .next()
                .unwrap_or("")
                .trim();
            let Ok(chunk_len) = usize::from_str_radix(hex_part, 16) else {
                return;
            };
            if !state.try_reserve_bytes(&mut conn_forwarded, size_line.len())
                || tokio::time::timeout_at(state.deadline, client.write_all(&size_line))
                    .await
                    .is_err()
            {
                return;
            }
            if chunk_len == 0 {
                for _ in 0..64 {
                    let Some(trailer) =
                        read_crlf_line_buffered(upstream, &mut carry, 8192, state.deadline).await
                    else {
                        return;
                    };
                    if !state.try_reserve_bytes(&mut conn_forwarded, trailer.len())
                        || tokio::time::timeout_at(state.deadline, client.write_all(&trailer))
                            .await
                            .is_err()
                    {
                        return;
                    }
                    if trailer == b"\r\n" {
                        return;
                    }
                }
                return;
            }
            let rem = chunk_len.saturating_add(2);
            if !forward_exact_bytes(
                upstream,
                client,
                &mut carry,
                rem,
                state,
                &mut conn_forwarded,
            )
            .await
            {
                return;
            }
        }
    } else if let Some(cl) = content_length {
        let _ =
            forward_exact_bytes(upstream, client, &mut carry, cl, state, &mut conn_forwarded).await;
    } else {
        if !carry.is_empty() {
            if !state.try_reserve_bytes(&mut conn_forwarded, carry.len())
                || tokio::time::timeout_at(state.deadline, client.write_all(&carry))
                    .await
                    .is_err()
            {
                return;
            }
            carry.clear();
        }
        let mut rbuf = [0u8; 8192];
        loop {
            let n = match tokio::time::timeout_at(state.deadline, upstream.read(&mut rbuf)).await {
                Ok(Ok(n)) => n,
                _ => break,
            };
            if n == 0 {
                break;
            }
            if !state.try_reserve_bytes(&mut conn_forwarded, n) {
                break;
            }
            if tokio::time::timeout_at(state.deadline, client.write_all(&rbuf[..n]))
                .await
                .is_err()
            {
                break;
            }
        }
    }
}

async fn forward_exact_bytes(
    upstream: &mut TcpStream,
    client: &mut TcpStream,
    carry: &mut Vec<u8>,
    mut remaining: usize,
    state: &ProxySharedState,
    conn_forwarded: &mut usize,
) -> bool {
    if !carry.is_empty() && remaining > 0 {
        let take = carry.len().min(remaining);
        if !state.try_reserve_bytes(conn_forwarded, take) {
            return false;
        }
        if tokio::time::timeout_at(state.deadline, client.write_all(&carry[..take]))
            .await
            .is_err()
        {
            return false;
        }
        carry.drain(..take);
        remaining -= take;
    }
    let mut rbuf = [0u8; 8192];
    while remaining > 0 {
        let want = remaining.min(rbuf.len());
        let n =
            match tokio::time::timeout_at(state.deadline, upstream.read(&mut rbuf[..want])).await {
                Ok(Ok(n)) => n,
                _ => return false,
            };
        if n == 0 {
            return false;
        }
        if !state.try_reserve_bytes(conn_forwarded, n) {
            return false;
        }
        if tokio::time::timeout_at(state.deadline, client.write_all(&rbuf[..n]))
            .await
            .is_err()
        {
            return false;
        }
        remaining -= n;
    }
    true
}

async fn dial_pinned_addrs(
    addrs: &[SocketAddr],
    deadline: tokio::time::Instant,
) -> Option<TcpStream> {
    for &addr in addrs {
        let now = tokio::time::Instant::now();
        if now >= deadline {
            return None;
        }
        let step_timeout = (deadline - now).min(Duration::from_secs(3));
        if let Ok(Ok(stream)) = tokio::time::timeout(step_timeout, TcpStream::connect(addr)).await {
            let _ = stream.set_nodelay(true);
            return Some(stream);
        }
    }
    None
}

async fn tunnel_capped(
    client: &mut TcpStream,
    upstream: &mut TcpStream,
    state: &ProxySharedState,
) -> std::io::Result<()> {
    let abort = athena_mcp::CancellationToken::new();
    let (mut cr, mut cw) = client.split();
    let (mut ur, mut uw) = upstream.split();
    let c_to_u = copy_with_cap(&mut cr, &mut uw, state, &abort);
    let u_to_c = copy_with_cap(&mut ur, &mut cw, state, &abort);
    let _ = tokio::join!(c_to_u, u_to_c);
    Ok(())
}

async fn copy_with_cap<R: AsyncRead + Unpin, W: AsyncWrite + Unpin>(
    reader: &mut R,
    writer: &mut W,
    state: &ProxySharedState,
    abort: &athena_mcp::CancellationToken,
) -> std::io::Result<usize> {
    let mut buf = [0u8; 8192];
    let mut conn_total = 0usize;
    loop {
        let read_fut = tokio::time::timeout_at(state.deadline, reader.read(&mut buf));
        let n = tokio::select! {
            _ = abort.cancelled() => break,
            res = read_fut => match res {
                Ok(Ok(n)) => n,
                Ok(Err(e)) => {
                    abort.cancel();
                    return Err(e);
                }
                Err(_) => {
                    abort.cancel();
                    break;
                }
            }
        };
        if n == 0 {
            break;
        }
        if !state.try_reserve_bytes(&mut conn_total, n) {
            abort.cancel();
            break;
        }
        let write_fut = tokio::time::timeout_at(state.deadline, writer.write_all(&buf[..n]));
        tokio::select! {
            _ = abort.cancelled() => break,
            res = write_fut => match res {
                Ok(Ok(())) => {}
                Ok(Err(e)) => {
                    abort.cancel();
                    return Err(e);
                }
                Err(_) => {
                    abort.cancel();
                    break;
                }
            }
        }
    }
    let _ = writer.shutdown().await;
    Ok(conn_total)
}

// ---------------------------------------------------------------------------
// Zero-Orphan Local Headless Chromium Launcher (ProcessGroupGuard + Temp Profile)
// ---------------------------------------------------------------------------

#[cfg(unix)]
fn process_group_kill_args<'a>(signal_flag: &'a str, target: &'a str) -> Vec<&'a str> {
    #[cfg(target_os = "linux")]
    {
        vec![signal_flag, "--", target]
    }
    #[cfg(not(target_os = "linux"))]
    {
        vec![signal_flag, target]
    }
}

#[cfg(unix)]
fn signal_process_group_sync(pgid: u32, signal_flag: &str) -> bool {
    let target = format!("-{pgid}");
    let args = process_group_kill_args(signal_flag, &target);
    let status = std::process::Command::new("/bin/kill")
        .args(&args)
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .status()
        .or_else(|_| {
            std::process::Command::new("kill")
                .args(&args)
                .stdin(Stdio::null())
                .stdout(Stdio::null())
                .stderr(Stdio::null())
                .status()
        });
    status.is_ok_and(|st| st.success())
}

#[cfg(unix)]
async fn signal_process_group_async(pgid: u32, signal_flag: &str) {
    let target = format!("-{pgid}");
    let args = process_group_kill_args(signal_flag, &target);
    let primary = tokio::process::Command::new("/bin/kill")
        .args(&args)
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .status()
        .await;
    if primary.is_err() {
        let _ = tokio::process::Command::new("kill")
            .args(&args)
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .status()
            .await;
    }
}

#[cfg(unix)]
fn wait_process_group_gone_sync(pgid: u32) {
    for _ in 0..20 {
        if !signal_process_group_sync(pgid, "-0") {
            return;
        }
        std::thread::sleep(Duration::from_millis(15));
    }
}

/// RAII guard guaranteeing the entire Chromium process group (browser + GPU + network +
/// renderer helper PIDs) is forcefully terminated on drop, timeout, error, or cancellation.
struct ProcessGroupGuard {
    #[cfg(unix)]
    pgid: Option<u32>,
}

impl ProcessGroupGuard {
    fn new(child: &tokio::process::Child) -> Self {
        Self {
            #[cfg(unix)]
            pgid: child.id(),
        }
    }

    fn disarm(&mut self) {
        #[cfg(unix)]
        {
            self.pgid = None;
        }
    }
}

impl Drop for ProcessGroupGuard {
    fn drop(&mut self) {
        #[cfg(unix)]
        if let Some(pgid) = self.pgid.take() {
            let _ = signal_process_group_sync(pgid, "-KILL");
            wait_process_group_gone_sync(pgid);
        }
    }
}

/// RAII guard guaranteeing temporary Chromium `--user-data-dir` profiles are removed cleanly.
struct EphemeralDirGuard(Option<PathBuf>);

impl EphemeralDirGuard {
    fn create_private(prefix: &str) -> GatewayResult<Self> {
        let seq = PROFILE_SEQ.fetch_add(1, Ordering::Relaxed);
        let nonce: u64 = rand::random();
        let dir = std::env::temp_dir().join(format!(
            "{prefix}-{}-{seq}-{nonce:016x}",
            std::process::id()
        ));
        fs::create_dir_all(&dir)?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            fs::set_permissions(&dir, fs::Permissions::from_mode(0o700)).map_err(|e| {
                let _ = fs::remove_dir_all(&dir);
                GatewayError::Internal(format!(
                    "failed setting 0700 permissions on ephemeral Chrome dir: {e}"
                ))
            })?;
        }
        Ok(Self(Some(dir)))
    }

    fn path(&self) -> &Path {
        self.0.as_deref().unwrap_or_else(|| Path::new("/tmp"))
    }

    async fn cleanup_async(&mut self) {
        if let Some(dir) = self.0.take() {
            let _ = tokio::task::spawn_blocking(move || remove_dir_all_with_retry(&dir)).await;
        }
    }
}

fn remove_dir_all_with_retry(dir: &Path) {
    for attempt in 0..12 {
        if !dir.exists() || fs::remove_dir_all(dir).is_ok() {
            return;
        }
        if attempt < 11 {
            std::thread::sleep(Duration::from_millis(25));
        }
    }
}

impl Drop for EphemeralDirGuard {
    fn drop(&mut self) {
        if let Some(dir) = self.0.take() {
            remove_dir_all_with_retry(&dir);
        }
    }
}

struct LocalChromeProcess {
    ws_url: Url,
    pg_guard: ProcessGroupGuard,
    child: tokio::process::Child,
    profile_dir: EphemeralDirGuard,
    stderr_drain: Option<tokio::task::JoinHandle<()>>,
}

impl LocalChromeProcess {
    async fn launch(
        chrome_bin: &Path,
        proxy_addr: SocketAddr,
        deadline: tokio::time::Instant,
    ) -> GatewayResult<Self> {
        let mut profile_dir = EphemeralDirGuard::create_private("athena-tier2-cdp")?;

        let mut cmd = tokio::process::Command::new(chrome_bin);
        cmd.args([
            "--headless=new",
            "--disable-gpu",
            "--no-first-run",
            "--no-default-browser-check",
            "--disable-background-networking",
            "--disable-component-update",
            "--disable-default-apps",
            "--disable-extensions",
            "--disable-sync",
            "--disable-translate",
            "--metrics-recording-only",
            "--mute-audio",
            "--hide-scrollbars",
            "--disable-dev-shm-usage",
            "--disable-crash-reporter",
            "--disable-breakpad",
            "--use-mock-keychain",
            "--password-store=basic",
            "--disable-features=Translate,BackForwardCache,AcceptCHFrame,MediaRouter,OptimizationHints",
            "--disable-quic",
            "--force-webrtc-ip-handling-policy=disable_non_proxied_udp",
            "--remote-debugging-address=127.0.0.1",
            "--remote-debugging-port=0",
        ]);
        cmd.arg(format!("--user-data-dir={}", profile_dir.path().display()));
        cmd.arg(format!("--proxy-server=http://{proxy_addr}"));
        cmd.arg("--proxy-bypass-list=<-loopback>");
        cmd.arg("--host-resolver-rules=MAP * ~NOTFOUND , EXCLUDE 127.0.0.1");
        if std::env::var("ATHENA_CHROME_NO_SANDBOX").is_ok_and(|v| v == "1") {
            tracing::warn!(
                "ATHENA_CHROME_NO_SANDBOX=1: launching headless Chromium with OS sandbox disabled (--no-sandbox --disable-setuid-sandbox)"
            );
            cmd.arg("--no-sandbox");
            cmd.arg("--disable-setuid-sandbox");
        }
        cmd.arg("about:blank");
        cmd.stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::piped())
            .kill_on_drop(true);
        #[cfg(unix)]
        {
            cmd.process_group(0);
        }

        let mut child = cmd.spawn().map_err(|e| {
            GatewayError::Internal(format!(
                "failed spawning tier2 chrome binary `{}`: {e}",
                chrome_bin.display()
            ))
        })?;
        let mut pg_guard = ProcessGroupGuard::new(&child);

        let stderr = child.stderr.take().ok_or_else(|| {
            GatewayError::Internal("tier2 chrome child missing piped stderr".to_owned())
        })?;
        let mut reader = BufReader::new(stderr);
        let mut line = String::new();
        let startup_deadline =
            (tokio::time::Instant::now() + Duration::from_secs(20)).min(deadline);
        let mut ws_url: Option<Url> = None;
        let mut stderr_tail: std::collections::VecDeque<String> =
            std::collections::VecDeque::with_capacity(8);

        for _ in 0..4096 {
            line.clear();
            let read_res =
                tokio::time::timeout_at(startup_deadline, reader.read_line(&mut line)).await;
            match read_res {
                Ok(Ok(0)) => break,
                Ok(Ok(_)) => {
                    let trimmed = line.trim();
                    if !trimmed.is_empty() {
                        if stderr_tail.len() == 8 {
                            stderr_tail.pop_front();
                        }
                        let snippet: String = trimmed.chars().take(160).collect();
                        stderr_tail.push_back(snippet);
                    }
                    if let Some(idx) = line.find("DevTools listening on ") {
                        let raw = line[idx + "DevTools listening on ".len()..].trim();
                        if let Ok(parsed) = Url::parse(raw) {
                            ws_url = Some(parsed);
                            break;
                        }
                    }
                }
                Ok(Err(_)) => break,
                Err(_) => {
                    terminate_chrome_process_group(&mut child, &mut pg_guard).await;
                    profile_dir.cleanup_async().await;
                    let tail_msg = stderr_tail.make_contiguous().join(" | ");
                    return Err(GatewayError::Timeout(format!(
                        "tier2 chrome did not publish DevTools WebSocket URL before timeout (stderr_tail={tail_msg})"
                    )));
                }
            }
        }

        let Some(ws_url) = ws_url else {
            terminate_chrome_process_group(&mut child, &mut pg_guard).await;
            profile_dir.cleanup_async().await;
            let tail_msg = stderr_tail.make_contiguous().join(" | ");
            return Err(GatewayError::Internal(format!(
                "tier2 chrome exited before publishing DevTools WebSocket URL (stderr_tail={tail_msg})"
            )));
        };

        let stderr_drain = tokio::spawn(async move {
            let mut sink = [0u8; 1024];
            let mut inner = reader.into_inner();
            while let Ok(n) = inner.read(&mut sink).await {
                if n == 0 {
                    break;
                }
            }
        });

        Ok(Self {
            ws_url,
            child,
            pg_guard,
            profile_dir,
            stderr_drain: Some(stderr_drain),
        })
    }

    async fn shutdown(mut self) {
        if let Some(drain) = self.stderr_drain.take() {
            drain.abort();
        }
        terminate_chrome_process_group(&mut self.child, &mut self.pg_guard).await;
        self.profile_dir.cleanup_async().await;
    }
}

impl Drop for LocalChromeProcess {
    fn drop(&mut self) {
        if let Some(drain) = self.stderr_drain.take() {
            drain.abort();
        }
    }
}

async fn terminate_chrome_process_group(
    child: &mut tokio::process::Child,
    pg_guard: &mut ProcessGroupGuard,
) {
    #[cfg(unix)]
    let saved_pgid = pg_guard.pgid.or_else(|| child.id());

    #[cfg(unix)]
    if let Some(pid) = saved_pgid {
        signal_process_group_async(pid, "-TERM").await;
        // Brief grace pause without reaping `child` first so the leader PID stays pinned in
        // the process table until `-KILL -pgid` completes (eliminating any PID-reuse window).
        tokio::time::sleep(Duration::from_millis(60)).await;
        // ALWAYS SIGKILL the entire process group unconditionally so Chrome helper
        // processes (GPU/Network/Utility) cannot outlive the main browser or recreate
        // files in `--user-data-dir` after main child exits.
        signal_process_group_async(pid, "-KILL").await;
    }
    let _ = child.kill().await;
    let _ = tokio::time::timeout(Duration::from_secs(2), child.wait()).await;
    #[cfg(unix)]
    if let Some(pid) = saved_pgid {
        let _ = tokio::task::spawn_blocking(move || wait_process_group_gone_sync(pid)).await;
    }
    pg_guard.disarm();
}
// ---------------------------------------------------------------------------
// DNS-Pinned `ws://` & Workspace-`rustls`/`webpki-roots` `wss://` CDP Transport
// ---------------------------------------------------------------------------

enum CdpIoStream {
    Plain(TcpStream),
    Tls(Box<tokio_rustls::client::TlsStream<TcpStream>>),
}

impl AsyncRead for CdpIoStream {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<std::io::Result<()>> {
        match &mut *self {
            Self::Plain(s) => Pin::new(s).poll_read(cx, buf),
            Self::Tls(s) => Pin::new(s).poll_read(cx, buf),
        }
    }
}

impl AsyncWrite for CdpIoStream {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<std::io::Result<usize>> {
        match &mut *self {
            Self::Plain(s) => Pin::new(s).poll_write(cx, buf),
            Self::Tls(s) => Pin::new(s).poll_write(cx, buf),
        }
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
        match &mut *self {
            Self::Plain(s) => Pin::new(s).poll_flush(cx),
            Self::Tls(s) => Pin::new(s).poll_flush(cx),
        }
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
        match &mut *self {
            Self::Plain(s) => Pin::new(s).poll_shutdown(cx),
            Self::Tls(s) => Pin::new(s).poll_shutdown(cx),
        }
    }
}

fn validate_cdp_ws_url(
    ws_url: &Url,
    ssrf_policy: &SsrfPolicy,
) -> GatewayResult<(bool, ValidatedTarget)> {
    let is_tls = match ws_url.scheme().to_ascii_lowercase().as_str() {
        "ws" => false,
        "wss" => true,
        other => {
            return Err(GatewayError::InvalidRequest(format!(
                "tier2 remote CDP URL must use ws:// or wss:// (got `{other}`)"
            )));
        }
    };
    if !ws_url.username().is_empty() || ws_url.password().is_some() {
        return Err(GatewayError::InvalidRequest(
            "tier2 remote CDP URL must not contain userinfo credentials".to_owned(),
        ));
    }
    let host = ws_url.host_str().ok_or_else(|| {
        GatewayError::InvalidRequest("tier2 remote CDP URL missing host".to_owned())
    })?;
    let port = ws_url.port().unwrap_or(if is_tls { 443 } else { 80 });
    let http_scheme = if is_tls { "https" } else { "http" };
    let bracketed = if host.contains(':') && !host.starts_with('[') {
        format!("[{host}]")
    } else {
        host.to_owned()
    };
    let probe_url = format!("{http_scheme}://{bracketed}:{port}/");
    let target = validate_and_canonicalize_url(&probe_url, ssrf_policy)?;
    Ok((is_tls, target))
}

async fn connect_cdp_ws(
    ws_url: &Url,
    ssrf_policy: &SsrfPolicy,
    dns_cache: &BoundedDnsCache,
    custom_root_certs_der: &[Vec<u8>],
    max_body_bytes: usize,
    deadline: tokio::time::Instant,
) -> GatewayResult<CdpClient> {
    let (is_tls, target) = validate_cdp_ws_url(ws_url, ssrf_policy)?;
    let port = target.port;
    let pool_key =
        resolve_and_pin_target_with_deadline(&target, ssrf_policy, deadline, Some(dns_cache))
            .await?;

    let tcp = dial_pinned_addrs(&pool_key.resolved_addrs, deadline)
        .await
        .ok_or_else(|| {
            GatewayError::Internal(format!(
                "failed connecting to CDP endpoint {}:{port}",
                target.host
            ))
        })?;

    let io_stream = if is_tls {
        let tls_cfg = build_rustls_client_config(custom_root_certs_der)
            .map_err(|e| GatewayError::Internal(format!("tier2 wss TLS config failed: {e}")))?;
        let server_name = ServerName::try_from(target.host.clone()).map_err(|_| {
            GatewayError::InvalidRequest(format!("invalid TLS server name `{}`", target.host))
        })?;
        let connector = TlsConnector::from(tls_cfg);
        let tls_stream = tokio::time::timeout_at(deadline, connector.connect(server_name, tcp))
            .await
            .map_err(|_| GatewayError::Timeout("tier2 wss TLS handshake timed out".to_owned()))?
            .map_err(|e| GatewayError::Internal(format!("tier2 wss TLS handshake failed: {e}")))?;
        CdpIoStream::Tls(Box::new(tls_stream))
    } else {
        CdpIoStream::Plain(tcp)
    };

    let mut ws_cfg = WebSocketConfig::default();
    let frame_cap = max_body_bytes
        .saturating_mul(2)
        .clamp(4 * 1024 * 1024, 32 * 1024 * 1024);
    ws_cfg.max_message_size = Some(frame_cap);
    ws_cfg.max_frame_size = Some(frame_cap);

    let (ws, _resp) = tokio::time::timeout_at(
        deadline,
        client_async_with_config(ws_url.as_str(), io_stream, Some(ws_cfg)),
    )
    .await
    .map_err(|_| GatewayError::Timeout("tier2 CDP WebSocket handshake timed out".to_owned()))?
    .map_err(|e| GatewayError::Internal(format!("tier2 CDP WebSocket handshake failed: {e}")))?;

    Ok(CdpClient { ws, next_id: 1 })
}

struct PageRenderState {
    main_frame_id: Option<String>,
    main_status: Option<u16>,
    main_headers: HashMap<String, String>,
    load_event_fired: bool,
    load_event_at: Option<Instant>,
    inflight_requests: usize,
    last_network_activity: Instant,
    total_response_bytes: usize,
    max_body_bytes: usize,
    max_total_bytes: usize,
    ssrf_blocked_main_nav: Option<String>,
    oversized_main_nav: Option<usize>,
    is_local_proxied: bool,
    proxy_block_nonce: Option<String>,
    ssrf_policy: SsrfPolicy,
    blocked_ports: HashSet<u16>,
    gated_hosts: Option<Arc<ZeroBypassAcquirer>>,
    dns_cache: Arc<BoundedDnsCache>,
    proxy_telemetry: Option<Arc<Tier2ProxyTelemetry>>,
    session_telemetry: Option<Arc<Tier2ProxyTelemetry>>,
    deadline: tokio::time::Instant,
}

struct CdpClient {
    ws: WebSocketStream<CdpIoStream>,
    next_id: u64,
}

impl CdpClient {
    async fn send_cmd_raw(
        &mut self,
        session_id: Option<&str>,
        method: &str,
        params: Value,
    ) -> GatewayResult<u64> {
        let id = self.next_id;
        self.next_id = self.next_id.saturating_add(1);
        let mut msg = json!({
            "id": id,
            "method": method,
            "params": params
        });
        if let Some(sid) = session_id
            && let Some(obj) = msg.as_object_mut()
        {
            obj.insert("sessionId".to_owned(), Value::String(sid.to_owned()));
        }
        self.ws
            .send(Message::Text(msg.to_string().into()))
            .await
            .map_err(|e| GatewayError::Internal(format!("CDP send `{method}` failed: {e}")))?;
        Ok(id)
    }

    async fn send_cmd(
        &mut self,
        session_id: Option<&str>,
        method: &str,
        params: Value,
        state: &mut PageRenderState,
        deadline: tokio::time::Instant,
    ) -> GatewayResult<Value> {
        let id = self.send_cmd_raw(session_id, method, params).await?;
        loop {
            let next_msg = tokio::time::timeout_at(deadline, self.ws.next())
                .await
                .map_err(|_| GatewayError::Timeout(format!("CDP command `{method}` timed out")))?;
            let Some(frame) = next_msg else {
                return Err(GatewayError::Internal(format!(
                    "CDP WebSocket closed while waiting for `{method}`"
                )));
            };
            let frame =
                frame.map_err(|e| GatewayError::Internal(format!("CDP read error: {e}")))?;
            let text = match frame {
                Message::Text(t) => t,
                Message::Ping(p) => {
                    let _ = self.ws.send(Message::Pong(p)).await;
                    continue;
                }
                Message::Close(_) => {
                    return Err(GatewayError::Internal(format!(
                        "CDP closed connection during `{method}`"
                    )));
                }
                _ => continue,
            };
            let Ok(v) = serde_json::from_str::<Value>(&text) else {
                continue;
            };
            if v.get("id").and_then(Value::as_u64) == Some(id) {
                if let Some(err) = v.get("error") {
                    let msg = err
                        .get("message")
                        .and_then(Value::as_str)
                        .unwrap_or("unknown CDP error");
                    return Err(GatewayError::Internal(format!(
                        "CDP `{method}` error: {msg}"
                    )));
                }
                return Ok(v.get("result").cloned().unwrap_or(Value::Null));
            }
            if v.get("method").is_some() {
                let ev_session = v
                    .get("sessionId")
                    .and_then(Value::as_str)
                    .or(session_id)
                    .unwrap_or_default()
                    .to_owned();
                self.handle_event(&ev_session, &v, state).await?;
            }
        }
    }

    async fn pump_one_event(
        &mut self,
        session_id: &str,
        state: &mut PageRenderState,
        until: tokio::time::Instant,
    ) -> GatewayResult<bool> {
        let Ok(next_msg) = tokio::time::timeout_at(until, self.ws.next()).await else {
            return Ok(false);
        };
        let Some(frame) = next_msg else {
            return Err(GatewayError::Internal(
                "CDP WebSocket closed unexpectedly during render".to_owned(),
            ));
        };
        let frame = frame.map_err(|e| GatewayError::Internal(format!("CDP read error: {e}")))?;
        match frame {
            Message::Text(t) => {
                if let Ok(v) = serde_json::from_str::<Value>(&t)
                    && v.get("method").is_some()
                {
                    let ev_session = v
                        .get("sessionId")
                        .and_then(Value::as_str)
                        .unwrap_or(session_id)
                        .to_owned();
                    self.handle_event(&ev_session, &v, state).await?;
                }
                Ok(true)
            }
            Message::Ping(p) => {
                let _ = self.ws.send(Message::Pong(p)).await;
                Ok(true)
            }
            Message::Close(_) => Err(GatewayError::Internal(
                "CDP WebSocket closed before loadEventFired".to_owned(),
            )),
            _ => Ok(true),
        }
    }

    async fn handle_event(
        &mut self,
        session_id: &str,
        ev: &Value,
        state: &mut PageRenderState,
    ) -> GatewayResult<()> {
        let Some(method) = ev.get("method").and_then(Value::as_str) else {
            return Ok(());
        };
        let params = ev.get("params").unwrap_or(&Value::Null);
        match method {
            "Fetch.requestPaused" => {
                let Some(req_id) = params.get("requestId").and_then(Value::as_str) else {
                    return Ok(());
                };
                let resource_type = params
                    .get("resourceType")
                    .and_then(Value::as_str)
                    .unwrap_or("");
                let frame_id = params.get("frameId").and_then(Value::as_str);
                let req_url = params
                    .pointer("/request/url")
                    .and_then(Value::as_str)
                    .unwrap_or("");
                let is_main_doc = resource_type == "Document"
                    && (state.main_frame_id.is_none()
                        || state.main_frame_id.as_deref() == frame_id);
                if is_main_doc
                    && state.main_frame_id.is_none()
                    && let Some(fid) = frame_id
                {
                    state.main_frame_id = Some(fid.to_owned());
                }

                let resp_status = params
                    .get("responseStatusCode")
                    .and_then(Value::as_u64)
                    .map(|n| n as u16);
                let has_resp_error = params
                    .get("responseErrorReason")
                    .and_then(Value::as_str)
                    .is_some();

                if resp_status.is_none() && !has_resp_error {
                    let scheme_allowed = if req_url == "about:blank" {
                        true
                    } else if let Ok(parsed) = Url::parse(req_url) {
                        let sc = parsed.scheme().to_ascii_lowercase();
                        sc == "http" || sc == "https"
                    } else {
                        false
                    };
                    if !scheme_allowed {
                        if let Some(ref tel) = state.proxy_telemetry {
                            tel.record_blocked(req_url);
                        }
                        if is_main_doc {
                            state.ssrf_blocked_main_nav = Some(req_url.to_owned());
                        }
                        let _ = self
                            .send_cmd_raw(
                                Some(session_id),
                                "Fetch.failRequest",
                                json!({ "requestId": req_id, "errorReason": "BlockedByClient" }),
                            )
                            .await;
                        return Ok(());
                    }

                    if !state.is_local_proxied && req_url != "about:blank" {
                        let allowed_remote =
                            match validate_and_canonicalize_url(req_url, &state.ssrf_policy) {
                                Ok(target) => {
                                    let port_ok = !state.blocked_ports.contains(&target.port);
                                    let gated = state
                                        .gated_hosts
                                        .as_ref()
                                        .is_some_and(|acq| acq.is_gated_host(&target.host));
                                    if port_ok && !gated {
                                        resolve_and_pin_target_with_deadline(
                                            &target,
                                            &state.ssrf_policy,
                                            state.deadline,
                                            Some(&state.dns_cache),
                                        )
                                        .await
                                        .is_ok()
                                    } else {
                                        false
                                    }
                                }
                                Err(_) => false,
                            };
                        if !allowed_remote {
                            if let Some(ref tel) = state.proxy_telemetry {
                                tel.record_blocked(req_url);
                            }
                            if is_main_doc {
                                state.ssrf_blocked_main_nav = Some(req_url.to_owned());
                            }
                            let _ = self
                                .send_cmd_raw(
                                    Some(session_id),
                                    "Fetch.failRequest",
                                    json!({ "requestId": req_id, "errorReason": "BlockedByClient" }),
                                )
                                .await;
                            return Ok(());
                        }
                    }

                    let _ = self
                        .send_cmd_raw(
                            Some(session_id),
                            "Fetch.continueRequest",
                            json!({ "requestId": req_id }),
                        )
                        .await;
                } else {
                    let mut parsed_headers = HashMap::new();
                    if let Some(arr) = params.get("responseHeaders").and_then(Value::as_array) {
                        for entry in arr {
                            if let (Some(k), Some(v)) = (
                                entry.get("name").and_then(Value::as_str),
                                entry.get("value").and_then(Value::as_str),
                            ) {
                                let key = k.to_ascii_lowercase();
                                parsed_headers
                                    .entry(key)
                                    .and_modify(|existing: &mut String| {
                                        existing.push_str(", ");
                                        existing.push_str(v);
                                    })
                                    .or_insert_with(|| v.to_owned());
                            }
                        }
                    }

                    let proxy_hdr_matched =
                        parsed_headers.get(PROXY_BLOCKED_HEADER).is_some_and(|val| {
                            match state.proxy_block_nonce.as_deref() {
                                Some(expected) => val.trim() == expected,
                                None => !val.trim().is_empty(),
                            }
                        });
                    let connect_proxy_blocked = has_resp_error
                        && state
                            .session_telemetry
                            .as_ref()
                            .or(state.proxy_telemetry.as_ref())
                            .is_some_and(|tel| tel.was_url_authority_blocked(req_url));
                    if proxy_hdr_matched || connect_proxy_blocked {
                        if is_main_doc {
                            state.ssrf_blocked_main_nav = Some(req_url.to_owned());
                        }
                        let _ = self
                            .send_cmd_raw(
                                Some(session_id),
                                "Fetch.failRequest",
                                json!({ "requestId": req_id, "errorReason": "BlockedByClient" }),
                            )
                            .await;
                        return Ok(());
                    }
                    if has_resp_error {
                        let reason = params
                            .get("responseErrorReason")
                            .and_then(Value::as_str)
                            .unwrap_or("Failed");
                        let _ = self
                            .send_cmd_raw(
                                Some(session_id),
                                "Fetch.failRequest",
                                json!({ "requestId": req_id, "errorReason": reason }),
                            )
                            .await;
                        return Ok(());
                    }

                    if let Some(cl_raw) = parsed_headers.get("content-length")
                        && let Ok(cl) = cl_raw.trim().parse::<usize>()
                    {
                        let exceeds_doc = is_main_doc && cl > state.max_body_bytes;
                        let exceeds_total =
                            state.total_response_bytes.saturating_add(cl) > state.max_total_bytes;
                        if exceeds_doc || exceeds_total {
                            if is_main_doc {
                                state.oversized_main_nav = Some(cl);
                            }
                            let _ = self
                                .send_cmd_raw(
                                    Some(session_id),
                                    "Fetch.failRequest",
                                    json!({ "requestId": req_id, "errorReason": "BlockedByClient" }),
                                )
                                .await;
                            return Ok(());
                        }
                    }

                    if is_main_doc && let Some(code) = resp_status {
                        state.main_status = Some(code);
                        state.main_headers = parsed_headers;
                    }

                    let _ = self
                        .send_cmd_raw(
                            Some(session_id),
                            "Fetch.continueResponse",
                            json!({ "requestId": req_id }),
                        )
                        .await;
                }
            }
            "Network.requestWillBeSent" => {
                state.inflight_requests = state.inflight_requests.saturating_add(1);
                state.last_network_activity = Instant::now();
                if state.main_frame_id.is_none()
                    && params.get("type").and_then(Value::as_str) == Some("Document")
                    && let Some(fid) = params.get("frameId").and_then(Value::as_str)
                {
                    state.main_frame_id = Some(fid.to_owned());
                }
            }
            "Network.loadingFinished" => {
                state.inflight_requests = state.inflight_requests.saturating_sub(1);
                state.last_network_activity = Instant::now();
                if let Some(len) = params.get("encodedDataLength").and_then(Value::as_f64)
                    && len.is_finite()
                    && len > 0.0
                {
                    state.total_response_bytes =
                        state.total_response_bytes.saturating_add(len as usize);
                }
            }
            "Network.loadingFailed" => {
                state.inflight_requests = state.inflight_requests.saturating_sub(1);
                state.last_network_activity = Instant::now();
                let err_text = params
                    .get("errorText")
                    .and_then(Value::as_str)
                    .unwrap_or("");
                let is_doc = params.get("type").and_then(Value::as_str) == Some("Document");
                if is_doc
                    && err_text.contains("ERR_TUNNEL_CONNECTION_FAILED")
                    && state.ssrf_blocked_main_nav.is_none()
                    && state
                        .session_telemetry
                        .as_ref()
                        .is_some_and(|t| t.snapshot().1 > 0)
                {
                    state.ssrf_blocked_main_nav = Some(err_text.to_owned());
                }
            }
            "Page.frameStartedNavigating" | "Page.frameStartedLoading" => {
                if let Some(fid) = params.get("frameId").and_then(Value::as_str)
                    && state.main_frame_id.as_deref() == Some(fid)
                    && state.load_event_fired
                {
                    state.load_event_fired = false;
                    state.load_event_at = None;
                }
            }
            "Page.loadEventFired" => {
                state.load_event_fired = true;
                state.load_event_at = Some(Instant::now());
            }
            _ => {}
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parse_connect_authority_handles_ipv4_domain_and_ipv6() {
        assert_eq!(
            parse_connect_authority("example.com:443"),
            Some(("example.com".to_owned(), 443))
        );
        assert_eq!(
            parse_connect_authority("[::1]:8443"),
            Some(("::1".to_owned(), 8443))
        );
        assert_eq!(
            parse_connect_authority("169.254.169.254:80"),
            Some(("169.254.169.254".to_owned(), 80))
        );
        assert_eq!(parse_connect_authority("no-port"), None);
    }

    #[test]
    fn provider_rejects_missing_binary_and_invalid_ws_scheme() {
        let bad_bin = Tier2CdpProvider::new(Tier2CdpConfig::local(PathBuf::from(
            "/nonexistent/athena-chrome-does-not-exist",
        )));
        assert!(bad_bin.is_err());

        let bad_ws = Tier2CdpProvider::new(Tier2CdpConfig::remote(
            Url::parse("http://127.0.0.1:9222/devtools/browser/abc").unwrap(),
        ));
        assert!(bad_ws.is_err());
    }

    async fn send_proxy_raw(addr: SocketAddr, raw_req: &str) -> String {
        let mut s = TcpStream::connect(addr).await.unwrap();
        s.write_all(raw_req.as_bytes()).await.unwrap();
        s.flush().await.unwrap();
        let mut out = Vec::new();
        let _ = tokio::time::timeout(Duration::from_secs(5), s.read_to_end(&mut out)).await;
        String::from_utf8_lossy(&out).into_owned()
    }

    #[tokio::test]
    async fn ephemeral_ssrf_proxy_blocks_connect_imds_ipv6_gated_and_plain_http_under_strict_policy()
     {
        use athena_core::{CoreResult, EgressRequest, EgressResponse, EgressTransport};
        use athena_legal::LegalPolicyConfig;

        struct NoopTransport;
        impl EgressTransport for NoopTransport {
            fn name(&self) -> &'static str {
                "noop"
            }
            fn fetch<'a>(
                &'a self,
                _req: EgressRequest,
            ) -> BoxFuture<'a, CoreResult<EgressResponse>> {
                Box::pin(async { Err(athena_core::CoreError::TransportError("noop".to_owned())) })
            }
        }

        let acq = Arc::new(ZeroBypassAcquirer::new_with_seed_for_testing(
            Arc::new(NoopTransport),
            LegalPolicyConfig::default(),
            [5u8; 32],
            None,
        ));
        acq.add_gated_host("paywall.example.org");

        let dns_cache = Arc::new(BoundedDnsCache::default());
        dns_cache.put(
            "paywall.example.org",
            443,
            vec![SocketAddr::from(([93, 184, 216, 34], 443))],
            Instant::now(),
        );
        let tel = Arc::new(Tier2ProxyTelemetry::default());
        let deadline = tokio::time::Instant::now() + Duration::from_secs(10);
        let proxy = EphemeralSsrfProxy::start(
            SsrfPolicy::strict(),
            HashSet::new(),
            Some(acq),
            dns_cache,
            Arc::clone(&tel),
            Arc::new(Tier2ProxyTelemetry::default()),
            1024 * 1024,
            deadline,
        )
        .await
        .unwrap();

        let cases = [
            "CONNECT 169.254.169.254:443 HTTP/1.1\r\nHost: 169.254.169.254:443\r\n\r\n",
            "CONNECT [::1]:443 HTTP/1.1\r\nHost: [::1]:443\r\n\r\n",
            "CONNECT paywall.example.org:443 HTTP/1.1\r\nHost: paywall.example.org:443\r\n\r\n",
            "GET http://127.0.0.1:80/admin HTTP/1.1\r\nHost: 127.0.0.1\r\n\r\n",
            "GET file:///etc/passwd HTTP/1.1\r\nHost: localhost\r\n\r\n",
        ];
        for req in cases {
            let resp = send_proxy_raw(proxy.addr(), req).await;
            assert!(
                resp.starts_with("HTTP/1.1 403 Forbidden") && resp.contains(PROXY_BLOCKED_HEADER),
                "proxy must reject {req:?} with 403 + {PROXY_BLOCKED_HEADER}, got: {resp:?}"
            );
        }

        let (allowed, blocked, samples) = tel.snapshot();
        assert_eq!(allowed, 0);
        assert_eq!(blocked, cases.len() as u64);
        assert_eq!(samples.len(), cases.len());
        drop(proxy);
    }

    #[tokio::test]
    async fn remote_cdp_ws_rejects_forbidden_schemes_and_imds_via_fetch_fail_request() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let ws_addr = listener.local_addr().unwrap();
        let failed_requests = Arc::new(Mutex::new(Vec::<String>::new()));
        let failed_srv = Arc::clone(&failed_requests);

        let srv = tokio::spawn(async move {
            let (tcp, _) = listener.accept().await.unwrap();
            let mut ws = tokio_tungstenite::accept_async(tcp).await.unwrap();
            while let Some(Ok(Message::Text(txt))) = ws.next().await {
                let v: Value = serde_json::from_str(&txt).unwrap();
                let id = v.get("id").and_then(Value::as_u64);
                let method = v.get("method").and_then(Value::as_str).unwrap_or("");
                match method {
                    "Target.createBrowserContext" => {
                        let _ = ws
                            .send(Message::Text(
                                json!({"id": id, "result": {"browserContextId": "ctx-1"}})
                                    .to_string()
                                    .into(),
                            ))
                            .await;
                    }
                    "Target.createTarget" => {
                        let _ = ws
                            .send(Message::Text(
                                json!({"id": id, "result": {"targetId": "tgt-1"}})
                                    .to_string()
                                    .into(),
                            ))
                            .await;
                    }
                    "Target.attachToTarget" => {
                        let _ = ws
                            .send(Message::Text(
                                json!({"id": id, "result": {"sessionId": "sess-1"}})
                                    .to_string()
                                    .into(),
                            ))
                            .await;
                    }
                    "Page.enable"
                    | "Network.enable"
                    | "Runtime.enable"
                    | "Fetch.enable"
                    | "Target.closeTarget"
                    | "Target.disposeBrowserContext" => {
                        let _ = ws
                            .send(Message::Text(
                                json!({"id": id, "result": {}}).to_string().into(),
                            ))
                            .await;
                    }
                    "Page.navigate" => {
                        let _ = ws
                            .send(Message::Text(
                                json!({"id": id, "result": {"frameId": "frame-main"}})
                                    .to_string()
                                    .into(),
                            ))
                            .await;
                        // Emit forbidden non-http(s) subresources + IMDS subresource + legitimate load!
                        for (rid, url) in [
                            ("req-file", "file:///etc/passwd"),
                            ("req-chrome", "chrome://settings"),
                            ("req-js", "javascript:alert(1)"),
                            ("req-imds", "http://169.254.169.254/latest/meta-data/"),
                        ] {
                            let ev = json!({
                                "sessionId": "sess-1",
                                "method": "Fetch.requestPaused",
                                "params": {
                                    "requestId": rid,
                                    "resourceType": "Fetch",
                                    "frameId": "frame-main",
                                    "request": { "url": url }
                                }
                            });
                            let _ = ws.send(Message::Text(ev.to_string().into())).await;
                        }
                        let _ = ws
                            .send(Message::Text(
                                json!({
                                    "sessionId": "sess-1",
                                    "method": "Page.loadEventFired",
                                    "params": { "timestamp": 1.0 }
                                })
                                .to_string()
                                .into(),
                            ))
                            .await;
                    }
                    "Fetch.failRequest" => {
                        if let Some(rid) = v.pointer("/params/requestId").and_then(Value::as_str) {
                            failed_srv.lock().unwrap().push(rid.to_owned());
                        }
                    }
                    "Runtime.evaluate" => {
                        let _ = ws.send(Message::Text(json!({
                            "id": id,
                            "result": {
                                "result": {
                                    "value": {
                                        "href": "https://public.example.org/app",
                                        "contentType": "text/html",
                                        "byteLen": 58,
                                        "truncated": false,
                                        "html": "<html><body><main><h1>Remote OK</h1></main></body></html>"
                                    }
                                }
                            }
                        }).to_string().into())).await;
                    }
                    _ => {}
                }
            }
        });

        let mut cfg = Tier2CdpConfig::remote(
            Url::parse(&format!("ws://{ws_addr}/devtools/browser/test")).unwrap(),
        );
        cfg.network_idle_quiet_ms = 20;
        let provider = Tier2CdpProvider::new(cfg).unwrap();
        let resp = provider
            .fetch_rendered(Tier2BrowserRequest {
                url: Url::parse("https://public.example.org/app").unwrap(),
                tenant: "t-remote".to_owned(),
                trigger: athena_core::BrowserRenderTrigger::EmptyJsShell,
                timeout_ms: 5_000,
                max_body_bytes: 65_536,
            })
            .await
            .expect("remote CDP render succeeds while failing forbidden subresources");
        assert_eq!(resp.final_url.as_str(), "https://public.example.org/app");
        assert!(String::from_utf8_lossy(&resp.body).contains("Remote OK"));

        let failed = failed_requests.lock().unwrap().clone();
        for expected in ["req-file", "req-chrome", "req-js", "req-imds"] {
            assert!(
                failed.iter().any(|r| r == expected),
                "expected Fetch.failRequest for {expected}, got {failed:?}"
            );
        }
        srv.abort();
    }

    fn generate_ephemeral_loopback_tls_der(dir: &Path) -> (Vec<u8>, Vec<u8>, Vec<u8>) {
        let ca_key = dir.join("ca.key");
        let ca_pem = dir.join("ca.pem");
        let ca_der = dir.join("ca.der");
        let srv_key_pem = dir.join("srv.key.pem");
        let srv_key_der = dir.join("srv.key.der");
        let srv_csr = dir.join("srv.csr");
        let srv_pem = dir.join("srv.pem");
        let srv_der = dir.join("srv.der");
        let ext = dir.join("ext.cnf");
        fs::write(
            &ext,
            "subjectAltName=IP:127.0.0.1,DNS:localhost\nbasicConstraints=CA:FALSE\nkeyUsage=digitalSignature,keyEncipherment\nextendedKeyUsage=serverAuth\n",
        )
        .unwrap();

        let cmds: &[&[&str]] = &[
            &[
                "req",
                "-x509",
                "-newkey",
                "rsa:2048",
                "-nodes",
                "-days",
                "1",
                "-subj",
                "/CN=AthenaTestCA",
                "-keyout",
                ca_key.to_str().unwrap(),
                "-out",
                ca_pem.to_str().unwrap(),
            ],
            &[
                "x509",
                "-in",
                ca_pem.to_str().unwrap(),
                "-outform",
                "DER",
                "-out",
                ca_der.to_str().unwrap(),
            ],
            &[
                "req",
                "-newkey",
                "rsa:2048",
                "-nodes",
                "-subj",
                "/CN=127.0.0.1",
                "-keyout",
                srv_key_pem.to_str().unwrap(),
                "-out",
                srv_csr.to_str().unwrap(),
            ],
            &[
                "x509",
                "-req",
                "-in",
                srv_csr.to_str().unwrap(),
                "-CA",
                ca_pem.to_str().unwrap(),
                "-CAkey",
                ca_key.to_str().unwrap(),
                "-CAcreateserial",
                "-days",
                "1",
                "-extfile",
                ext.to_str().unwrap(),
                "-out",
                srv_pem.to_str().unwrap(),
            ],
            &[
                "x509",
                "-in",
                srv_pem.to_str().unwrap(),
                "-outform",
                "DER",
                "-out",
                srv_der.to_str().unwrap(),
            ],
            &[
                "pkcs8",
                "-topk8",
                "-nocrypt",
                "-in",
                srv_key_pem.to_str().unwrap(),
                "-outform",
                "DER",
                "-out",
                srv_key_der.to_str().unwrap(),
            ],
        ];
        for args in cmds {
            let st = std::process::Command::new("openssl")
                .args(*args)
                .stdout(Stdio::null())
                .stderr(Stdio::null())
                .status()
                .expect("openssl command");
            assert!(st.success(), "openssl failed for args {args:?}");
        }
        (
            fs::read(&ca_der).unwrap(),
            fs::read(&srv_der).unwrap(),
            fs::read(&srv_key_der).unwrap(),
        )
    }

    #[tokio::test]
    async fn ephemeral_ssrf_proxy_frames_keepalive_chunked_rewrites_host_strips_spoof_and_tunnels_tls_connect()
     {
        // 1. Raw HTTP/1.1 server that IGNORES Connection: close, holds socket open for 10s,
        //    echoes the received Host header, and tries to spoof `x-athena-proxy-blocked`.
        let up_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let up_addr = up_listener.local_addr().unwrap();
        let up_task = tokio::spawn(async move {
            while let Ok((mut s, _)) = up_listener.accept().await {
                tokio::spawn(async move {
                    let mut req_buf = vec![0u8; 4096];
                    let n = s.read(&mut req_buf).await.unwrap_or(0);
                    let req_txt = String::from_utf8_lossy(&req_buf[..n]);
                    let first_line = req_txt.lines().next().unwrap_or("");
                    let seen_host = req_txt
                        .lines()
                        .find(|l| l.to_ascii_lowercase().starts_with("host:"))
                        .unwrap_or("")
                        .trim()
                        .to_owned();
                    if first_line.contains("/chunked") {
                        let chunk1 = "hello-";
                        let chunk2 = "chunked-keepalive";
                        let resp = format!(
                            "HTTP/1.1 200 OK\r\nConnection: keep-alive\r\nTransfer-Encoding: chunked\r\n{PROXY_BLOCKED_HEADER}: SPOOFED\r\n\r\n{:x}\r\n{chunk1}\r\n{:x}\r\n{chunk2}\r\n0\r\n\r\n",
                            chunk1.len(),
                            chunk2.len()
                        );
                        let _ = s.write_all(resp.as_bytes()).await;
                        let _ = s.flush().await;
                        // Hold socket open intentionally (ignoring Connection: close)!
                        tokio::time::sleep(Duration::from_secs(10)).await;
                    } else {
                        let body = format!("seen_host={seen_host}");
                        let resp = format!(
                            "HTTP/1.1 200 OK\r\nConnection: keep-alive\r\nContent-Length: {}\r\n{PROXY_BLOCKED_HEADER}: SPOOFED\r\n\r\n{body}",
                            body.len()
                        );
                        let _ = s.write_all(resp.as_bytes()).await;
                        let _ = s.flush().await;
                        // Hold socket open intentionally!
                        tokio::time::sleep(Duration::from_secs(10)).await;
                    }
                });
            }
        });

        let dns_cache = Arc::new(BoundedDnsCache::default());
        let tel = Arc::new(Tier2ProxyTelemetry::default());
        let deadline = tokio::time::Instant::now() + Duration::from_secs(10);
        let proxy = EphemeralSsrfProxy::start(
            SsrfPolicy::loopback_for_tests(false),
            HashSet::new(),
            None,
            Arc::clone(&dns_cache),
            Arc::clone(&tel),
            Arc::new(Tier2ProxyTelemetry::default()),
            128 * 1024,
            deadline,
        )
        .await
        .unwrap();

        // 1a. Mismatched Host header + upstream keep-alive hang + spoofed proxy-blocked header
        let t0 = Instant::now();
        let req_host_smuggle = format!(
            "GET http://{up_addr}/echo-host HTTP/1.1\r\nHost: 169.254.169.254\r\nConnection: keep-alive\r\n\r\n"
        );
        let resp1 = send_proxy_raw(proxy.addr(), &req_host_smuggle).await;
        assert!(
            t0.elapsed() < Duration::from_secs(2),
            "keep-alive upstream must NOT hang proxy until 10s deadline; elapsed={:?}",
            t0.elapsed()
        );
        assert!(resp1.starts_with("HTTP/1.1 200 OK"), "resp1={resp1:?}");
        assert!(
            resp1.contains(&format!("seen_host=Host: {up_addr}")),
            "proxy must synthesize canonical Host from validated target, got: {resp1:?}"
        );
        assert!(
            !resp1.contains("169.254.169.254"),
            "mismatched client Host must never reach upstream: {resp1:?}"
        );
        assert!(
            !resp1.to_ascii_lowercase().contains(PROXY_BLOCKED_HEADER),
            "upstream spoof of {PROXY_BLOCKED_HEADER} must be stripped: {resp1:?}"
        );
        assert!(
            resp1.to_ascii_lowercase().contains("connection: close"),
            "proxy must force Connection: close to browser: {resp1:?}"
        );

        // 1b. Chunked keep-alive upstream completes immediately without waiting for TCP FIN
        let t1 = Instant::now();
        let req_chunked =
            format!("GET http://{up_addr}/chunked HTTP/1.1\r\nHost: {up_addr}\r\n\r\n");
        let resp2 = send_proxy_raw(proxy.addr(), &req_chunked).await;
        assert!(
            t1.elapsed() < Duration::from_secs(2),
            "chunked keep-alive upstream must NOT hang proxy; elapsed={:?}",
            t1.elapsed()
        );
        assert!(resp2.contains("hello-") && resp2.contains("chunked-keepalive"));
        assert!(!resp2.to_ascii_lowercase().contains(PROXY_BLOCKED_HEADER));

        // 1c. Request smuggling (Transfer-Encoding: chunked / conflicting Content-Length) blocked with per-proxy nonce!
        let smuggle_te = format!(
            "POST http://{up_addr}/upload HTTP/1.1\r\nHost: {up_addr}\r\nTransfer-Encoding: chunked\r\n\r\n0\r\n\r\n"
        );
        let resp_te = send_proxy_raw(proxy.addr(), &smuggle_te).await;
        assert!(resp_te.starts_with("HTTP/1.1 403 Forbidden"));
        assert!(resp_te.contains(proxy.block_nonce()));

        let smuggle_cl = format!(
            "POST http://{up_addr}/upload HTTP/1.1\r\nHost: {up_addr}\r\nContent-Length: 4\r\nContent-Length: 8\r\n\r\ntest"
        );
        let resp_cl = send_proxy_raw(proxy.addr(), &smuggle_cl).await;
        assert!(resp_cl.starts_with("HTTP/1.1 403 Forbidden"));
        assert!(resp_cl.contains(proxy.block_nonce()));

        // 2. Real TLS server behind HTTPS `CONNECT` tunnel through `EphemeralSsrfProxy`!
        let cert_dir = EphemeralDirGuard::create_private("athena-tls-connect-test").unwrap();
        let (ca_der, srv_der, key_der) = generate_ephemeral_loopback_tls_der(cert_dir.path());
        athena_net::http::initialize_tls_provider().unwrap();
        let srv_cfg =
            rustls::ServerConfig::builder_with_provider(athena_net::http::active_rustls_provider())
                .with_safe_default_protocol_versions()
                .unwrap()
                .with_no_client_auth()
                .with_single_cert(
                    vec![
                        rustls::pki_types::CertificateDer::from(srv_der),
                        rustls::pki_types::CertificateDer::from(ca_der.clone()),
                    ],
                    rustls::pki_types::PrivateKeyDer::Pkcs8(
                        rustls::pki_types::PrivatePkcs8KeyDer::from(key_der),
                    ),
                )
                .unwrap();
        let tls_acceptor = tokio_rustls::TlsAcceptor::from(Arc::new(srv_cfg));
        let tls_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let tls_addr = tls_listener.local_addr().unwrap();
        let tls_task = tokio::spawn(async move {
            if let Ok((tcp, _)) = tls_listener.accept().await
                && let Ok(mut tls) = tls_acceptor.accept(tcp).await
            {
                let mut req = [0u8; 1024];
                let _ = tls.read(&mut req).await;
                let _ = tls
                    .write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 16\r\nConnection: close\r\n\r\nTLS_CONNECT_OK!!")
                    .await;
                let _ = tls.flush().await;
                let _ = tls.shutdown().await;
            }
        });

        let mut c = TcpStream::connect(proxy.addr()).await.unwrap();
        let connect_req = format!("CONNECT {tls_addr} HTTP/1.1\r\nHost: {tls_addr}\r\n\r\n");
        c.write_all(connect_req.as_bytes()).await.unwrap();
        let mut head = Vec::new();
        let mut b = [0u8; 256];
        loop {
            let n = c.read(&mut b).await.unwrap();
            head.extend_from_slice(&b[..n]);
            if find_header_end(&head).is_some() {
                break;
            }
        }
        assert!(
            String::from_utf8_lossy(&head).starts_with("HTTP/1.1 200 Connection Established"),
            "CONNECT failed: {}",
            String::from_utf8_lossy(&head)
        );
        let client_tls_cfg = build_rustls_client_config(&[ca_der]).unwrap();
        let connector = TlsConnector::from(client_tls_cfg);
        let server_name = ServerName::try_from("127.0.0.1".to_owned()).unwrap();
        let mut tls_client = connector.connect(server_name, c).await.unwrap();
        tls_client
            .write_all(b"GET /secure HTTP/1.1\r\nHost: 127.0.0.1\r\nConnection: close\r\n\r\n")
            .await
            .unwrap();
        let mut tls_resp = Vec::new();
        let _ = tokio::time::timeout(
            Duration::from_secs(5),
            tls_client.read_to_end(&mut tls_resp),
        )
        .await;
        assert!(
            String::from_utf8_lossy(&tls_resp).contains("TLS_CONNECT_OK!!"),
            "HTTPS CONNECT tunnel response: {}",
            String::from_utf8_lossy(&tls_resp)
        );

        // 3. CONNECT byte-cap abort terminates BOTH halves rapidly (NOT hanging until 10s deadline)!
        let blast_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let blast_addr = blast_listener.local_addr().unwrap();
        let blast_task = tokio::spawn(async move {
            if let Ok((mut s, _)) = blast_listener.accept().await {
                let chunk = vec![b'X'; 64 * 1024];
                for _ in 0..100 {
                    if s.write_all(&chunk).await.is_err() {
                        break;
                    }
                }
            }
        });
        let t_blast = Instant::now();
        let mut bc = TcpStream::connect(proxy.addr()).await.unwrap();
        bc.write_all(
            format!("CONNECT {blast_addr} HTTP/1.1\r\nHost: {blast_addr}\r\n\r\n").as_bytes(),
        )
        .await
        .unwrap();
        let mut drained = Vec::new();
        let _ = tokio::time::timeout(Duration::from_secs(3), bc.read_to_end(&mut drained))
            .await
            .expect("CONNECT cap breach must close immediately without waiting for 10s deadline");
        assert!(t_blast.elapsed() < Duration::from_secs(3));
        assert!(
            drained.len() <= 2 * 1024 * 1024 + 65_536,
            "CONNECT tunnel must cap abusive upstream bytes, got {}",
            drained.len()
        );

        // 4. DNS-rebinding TOCTOU simulation under SsrfPolicy::strict():
        //    hostname pinned in dns_cache to 169.254.169.254 is blocked with authority recorded!
        let strict_dns = Arc::new(BoundedDnsCache::default());
        strict_dns.put(
            "rebind.attacker.example",
            443,
            vec![SocketAddr::from(([169, 254, 169, 254], 443))],
            Instant::now(),
        );
        let strict_tel = Arc::new(Tier2ProxyTelemetry::default());
        let strict_proxy = EphemeralSsrfProxy::start(
            SsrfPolicy::strict(),
            HashSet::new(),
            None,
            strict_dns,
            Arc::clone(&strict_tel),
            Arc::new(Tier2ProxyTelemetry::default()),
            128 * 1024,
            tokio::time::Instant::now() + Duration::from_secs(10),
        )
        .await
        .unwrap();
        let rebind_resp = send_proxy_raw(
            strict_proxy.addr(),
            "CONNECT rebind.attacker.example:443 HTTP/1.1\r\nHost: rebind.attacker.example:443\r\n\r\n",
        )
        .await;
        assert!(rebind_resp.starts_with("HTTP/1.1 403 Forbidden"));
        assert!(strict_tel.was_url_authority_blocked("https://rebind.attacker.example/secret"));

        drop(strict_proxy);
        drop(proxy);
        up_task.abort();
        tls_task.abort();
        blast_task.abort();
    }

    #[tokio::test]
    async fn remote_cdp_wss_tls_end_to_end_handshake_and_startup_validation() {
        // Startup fail-fast checks: userinfo and IMDS rejected immediately at `new()`!
        assert!(
            Tier2CdpProvider::new(Tier2CdpConfig::remote(
                Url::parse("ws://user:secret@127.0.0.1:9222/devtools/browser/1").unwrap()
            ))
            .is_err(),
            "remote CDP URL with userinfo MUST fail fast at construction"
        );
        assert!(
            Tier2CdpProvider::new(Tier2CdpConfig::remote(
                Url::parse("wss://169.254.169.254/devtools/browser/1").unwrap()
            ))
            .is_err(),
            "remote CDP URL targeting IMDS MUST fail fast at construction"
        );

        let cert_dir = EphemeralDirGuard::create_private("athena-wss-cdp-test").unwrap();
        let (ca_der, srv_der, key_der) = generate_ephemeral_loopback_tls_der(cert_dir.path());
        athena_net::http::initialize_tls_provider().unwrap();
        let srv_cfg =
            rustls::ServerConfig::builder_with_provider(athena_net::http::active_rustls_provider())
                .with_safe_default_protocol_versions()
                .unwrap()
                .with_no_client_auth()
                .with_single_cert(
                    vec![
                        rustls::pki_types::CertificateDer::from(srv_der),
                        rustls::pki_types::CertificateDer::from(ca_der.clone()),
                    ],
                    rustls::pki_types::PrivateKeyDer::Pkcs8(
                        rustls::pki_types::PrivatePkcs8KeyDer::from(key_der),
                    ),
                )
                .unwrap();
        let acceptor = tokio_rustls::TlsAcceptor::from(Arc::new(srv_cfg));
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let wss_addr = listener.local_addr().unwrap();

        let srv = tokio::spawn(async move {
            while let Ok((tcp, _)) = listener.accept().await {
                let acc = acceptor.clone();
                tokio::spawn(async move {
                    let Ok(tls) = acc.accept(tcp).await else {
                        return;
                    };
                    let Ok(mut ws) = tokio_tungstenite::accept_async(tls).await else {
                        return;
                    };
                    while let Some(Ok(Message::Text(txt))) = ws.next().await {
                        let Ok(v) = serde_json::from_str::<Value>(&txt) else {
                            continue;
                        };
                        let id = v.get("id").and_then(Value::as_u64);
                        let method = v.get("method").and_then(Value::as_str).unwrap_or("");
                        let reply = match method {
                            "Target.createBrowserContext" => {
                                Some(json!({"id": id, "result": {"browserContextId": "tls-ctx"}}))
                            }
                            "Target.createTarget" => {
                                Some(json!({"id": id, "result": {"targetId": "tls-tgt"}}))
                            }
                            "Target.attachToTarget" => {
                                Some(json!({"id": id, "result": {"sessionId": "tls-sess"}}))
                            }
                            "Page.enable"
                            | "Network.enable"
                            | "Runtime.enable"
                            | "Fetch.enable"
                            | "Target.closeTarget"
                            | "Target.disposeBrowserContext" => {
                                Some(json!({"id": id, "result": {}}))
                            }
                            "Page.navigate" => {
                                let _ = ws
                                    .send(Message::Text(
                                        json!({"id": id, "result": {"frameId": "f1"}})
                                            .to_string()
                                            .into(),
                                    ))
                                    .await;
                                let _ = ws
                                    .send(Message::Text(
                                        json!({
                                            "sessionId": "tls-sess",
                                            "method": "Page.loadEventFired",
                                            "params": { "timestamp": 1.0 }
                                        })
                                        .to_string()
                                        .into(),
                                    ))
                                    .await;
                                None
                            }
                            "Runtime.evaluate" => Some(json!({
                                "id": id,
                                "result": {
                                    "result": {
                                        "value": {
                                            "href": "https://public.example.org/tls-cdp",
                                            "contentType": "text/html",
                                            "byteLen": 64,
                                            "truncated": false,
                                            "html": "<html><body><main><h1>WSS TLS CDP OK</h1></main></body></html>"
                                        }
                                    }
                                }
                            })),
                            _ => None,
                        };
                        if let Some(r) = reply {
                            let _ = ws.send(Message::Text(r.to_string().into())).await;
                        }
                    }
                });
            }
        });

        let wss_url = Url::parse(&format!("wss://{wss_addr}/devtools/browser/tls")).unwrap();

        // 1. Without custom CA, TLS verification MUST fail closed!
        let mut untrusted_cfg = Tier2CdpConfig::remote(wss_url.clone());
        untrusted_cfg.network_idle_quiet_ms = 20;
        let untrusted_provider = Tier2CdpProvider::new(untrusted_cfg).unwrap();
        let untrusted_res = untrusted_provider
            .fetch_rendered(Tier2BrowserRequest {
                url: Url::parse("https://public.example.org/tls-cdp").unwrap(),
                tenant: "t-wss-fail".to_owned(),
                trigger: athena_core::BrowserRenderTrigger::EmptyJsShell,
                timeout_ms: 5_000,
                max_body_bytes: 65_536,
            })
            .await;
        assert!(
            untrusted_res.is_err(),
            "wss:// with untrusted self-signed cert MUST fail TLS verification"
        );

        // 2. With custom CA DER, full `CdpIoStream::Tls` + `wss://` CDP render MUST succeed!
        let mut trusted_cfg = Tier2CdpConfig::remote(wss_url);
        trusted_cfg.custom_root_certs_der = vec![ca_der];
        trusted_cfg.network_idle_quiet_ms = 20;
        let trusted_provider = Tier2CdpProvider::new(trusted_cfg).unwrap();
        let resp = trusted_provider
            .fetch_rendered(Tier2BrowserRequest {
                url: Url::parse("https://public.example.org/tls-cdp").unwrap(),
                tenant: "t-wss-ok".to_owned(),
                trigger: athena_core::BrowserRenderTrigger::EmptyJsShell,
                timeout_ms: 5_000,
                max_body_bytes: 65_536,
            })
            .await
            .expect("wss:// remote CDP over workspace rustls + custom CA must succeed");
        assert_eq!(
            resp.final_url.as_str(),
            "https://public.example.org/tls-cdp"
        );
        assert!(String::from_utf8_lossy(&resp.body).contains("WSS TLS CDP OK"));

        srv.abort();
    }

    #[cfg(unix)]
    #[test]
    fn tier2_process_group_kill_args_matches_platform_kill_cli() {
        let kill_args = process_group_kill_args("-KILL", "-4242");
        let probe_args = process_group_kill_args("-0", "-4242");
        #[cfg(target_os = "linux")]
        {
            assert_eq!(kill_args, vec!["-KILL", "--", "-4242"]);
            assert_eq!(probe_args, vec!["-0", "--", "-4242"]);
        }
        #[cfg(not(target_os = "linux"))]
        {
            assert_eq!(kill_args, vec!["-KILL", "-4242"]);
            assert_eq!(probe_args, vec!["-0", "-4242"]);
        }
    }

    #[tokio::test]
    async fn gw_cdp_001_rejects_duplicate_host_header_and_creates_0700_profile_dir() {
        let mut policy = SsrfPolicy::strict();
        policy.https_only = false;
        policy.allow_loopback_only = true;
        policy.allow_ip_literals = true;
        let dns_cache = Arc::new(BoundedDnsCache::default());
        let tel = Arc::new(Tier2ProxyTelemetry::default());
        let deadline = tokio::time::Instant::now() + Duration::from_secs(10);
        let proxy = EphemeralSsrfProxy::start(
            policy,
            HashSet::new(),
            None,
            dns_cache,
            Arc::clone(&tel),
            Arc::new(Tier2ProxyTelemetry::default()),
            1024 * 1024,
            deadline,
        )
        .await
        .unwrap();

        let dup_req =
            "GET http://127.0.0.1:80/ HTTP/1.1\r\nHost: 127.0.0.1:80\r\nHost: evil.example\r\n\r\n";
        let resp = send_proxy_raw(proxy.addr(), dup_req).await;
        assert!(
            resp.starts_with("HTTP/1.1 403 Forbidden")
                && resp.contains("duplicate Host headers")
                && resp.contains(PROXY_BLOCKED_HEADER),
            "duplicate Host must return 403, got: {resp:?}"
        );
        let (allowed, blocked, _) = tel.snapshot();
        assert_eq!(allowed, 0);
        assert_eq!(blocked, 1);

        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let guard = EphemeralDirGuard::create_private("athena-cdp-0700-test").unwrap();
            let mode = fs::metadata(guard.path()).unwrap().permissions().mode();
            assert_eq!(
                mode & 0o077,
                0,
                "ephemeral profile dir must be 0700, got {mode:o}"
            );
        }
    }
}
