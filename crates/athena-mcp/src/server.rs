//! Hardened `axum` Streamable HTTP (`2026-07-28`) JSON-RPC MCP server enforcing
//! `F-MCP-01`, `F-MCP-02`, `F-MCP-03`, `F-SERVICE-01`, `< 1 ms` cancellation propagation,
//! and Suite C8 50 ms poison-pill watchdog isolation.

use crate::auth::{
    AuthConfig, AuthenticatedTenant, current_unix_secs, enforce_transport_tenant,
    verify_transport_credentials,
};
use crate::cache::ResponseCache;
use crate::cancel::CancellationToken;
use crate::error::{McpError, McpResult};
use crate::host_policy::HostAllowlistPolicy;
use crate::timeout_listener::{BoundedTimeoutListener, TimeoutPolicy};
use crate::watchdog::{
    DEFAULT_WATCHDOG_BUDGET_MS, PoisonPillWatchdog, WatchdogLane, WatchdogOutcome,
};
use crate::{McpServerConfig, default_tool_descriptors};
use athena_core::{BoxFuture, CoreResult, ParseBudget};
use athena_legal::{AcquisitionStatus, FetchOptions, Purpose, RightsState, ZeroBypassAcquirer};
use axum::body::{Body, to_bytes};
use axum::extract::{Extension, Request, State};
use axum::http::{HeaderMap, HeaderValue, StatusCode};
use axum::middleware::{self, Next};
use axum::response::{IntoResponse, Response};
use axum::routing::{get, post};
use axum::{Json, Router};
use serde_json::{Value, json};
use std::collections::HashMap;
use std::net::SocketAddr;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;
use tokio::net::TcpListener;
use tokio::sync::{Semaphore, oneshot};

/// Canonical Streamable HTTP MCP protocol version (`2026-07-28`).
pub const MCP_PROTOCOL_VERSION: &str = "2026-07-28";

/// Structured result produced by a tool execution inside [`McpToolExecutor`].
#[derive(Debug, Clone)]
pub struct ToolExecutionOutput {
    /// Upstream/logical HTTP status code (`2xx` ONLY is eligible for [`ResponseCache`]).
    pub status_code: u16,
    /// Structured JSON-RPC `result` object (when `is_error == false`) or error payload.
    pub payload: Value,
    /// Optional cache key scoped inside the caller's authenticated tenant partition.
    pub cache_key: Option<String>,
}

/// Pluggable async tool executor allowing Stage-2 unified wiring of `athena-core`/`athena-rank`/`athena-legal`.
pub trait McpToolExecutor: Send + Sync {
    fn execute<'a>(
        &'a self,
        tool_name: &'a str,
        arguments: &'a Value,
        tenant: &'a AuthenticatedTenant,
        cancel: CancellationToken,
    ) -> BoxFuture<'a, CoreResult<ToolExecutionOutput>>;
}

/// Default built-in MCP tool executor supporting `athena_extract`, optional `athena_fetch`
/// backed by [`ZeroBypassAcquirer`], and opt-in test fixtures (`allow_test_fixtures`).
pub struct DefaultMcpToolExecutor {
    acquirer: Option<Arc<ZeroBypassAcquirer>>,
    budget: ParseBudget,
    allow_test_fixtures: bool,
}

impl DefaultMcpToolExecutor {
    #[must_use]
    pub fn new(
        acquirer: Option<Arc<ZeroBypassAcquirer>>,
        budget: ParseBudget,
        allow_test_fixtures: bool,
    ) -> Self {
        Self {
            acquirer,
            budget,
            allow_test_fixtures,
        }
    }
}

impl McpToolExecutor for DefaultMcpToolExecutor {
    fn execute<'a>(
        &'a self,
        tool_name: &'a str,
        arguments: &'a Value,
        tenant: &'a AuthenticatedTenant,
        cancel: CancellationToken,
    ) -> BoxFuture<'a, CoreResult<ToolExecutionOutput>> {
        Box::pin(async move {
            match tool_name {
                "athena_extract" => {
                    let html = arguments
                        .get("html")
                        .and_then(Value::as_str)
                        .unwrap_or_default();
                    let base_url = arguments
                        .get("base_url")
                        .and_then(Value::as_str)
                        .unwrap_or("https://example.invalid/");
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
                    let extracted = extract_text_cooperative(html, &cancel).await;
                    if cancel.is_cancelled() {
                        return Err(athena_core::CoreError::PolicyDenied(
                            "REQUEST_CANCELLED".to_owned(),
                        ));
                    }
                    let key = format!(
                        "extract:{}:{}",
                        base_url,
                        athena_legal::crypto::blake3_hex(html.as_bytes())
                    );
                    Ok(ToolExecutionOutput {
                        status_code: 200,
                        payload: json!({
                            "content": [{ "type": "text", "text": extracted }],
                            "isError": false,
                            "meta": {
                                "tenant": tenant.as_str(),
                                "base_url": base_url,
                                "raw_bytes": html.len()
                            }
                        }),
                        cache_key: Some(key),
                    })
                }
                "athena_fetch" => {
                    let url = arguments
                        .get("url")
                        .and_then(Value::as_str)
                        .unwrap_or_default();
                    let Some(acq) = &self.acquirer else {
                        return Ok(ToolExecutionOutput {
                            status_code: 503,
                            payload: json!({
                                "content": [{ "type": "text", "text": "EGRESS_ACQUIRER_NOT_CONFIGURED" }],
                                "isError": true
                            }),
                            cache_key: None,
                        });
                    };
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
                    let res = acq.fetch(url, opts).await;
                    let is_ok = matches!(
                        res.status,
                        AcquisitionStatus::Ok | AcquisitionStatus::Revalidated304
                    ) && res.rights_state != RightsState::R0DeniedOrProhibited;
                    let text = if is_ok {
                        String::from_utf8_lossy(&res.body).into_owned()
                    } else {
                        String::new()
                    };
                    let status_code = if is_ok {
                        200
                    } else if res.http_status >= 400 {
                        res.http_status
                    } else {
                        403
                    };
                    let cacheable = is_ok
                        && !bypass_or_revalidate
                        && res.cost_micro_usd == 0
                        && !res
                            .headers
                            .keys()
                            .any(|k| k.eq_ignore_ascii_case("set-cookie"))
                        && !res.headers.iter().any(|(k, cc)| {
                            k.eq_ignore_ascii_case("cache-control") && {
                                let low = cc.to_ascii_lowercase();
                                low.contains("private") || low.contains("no-store")
                            }
                        });
                    Ok(ToolExecutionOutput {
                        status_code,
                        payload: json!({
                            "content": [{ "type": "text", "text": text }],
                            "isError": !is_ok,
                            "meta": {
                                "status": res.status,
                                "http_status": res.http_status,
                                "rights_state": res.rights_state,
                                "cost_micro_usd": res.cost_micro_usd
                            }
                        }),
                        cache_key: if cacheable {
                            Some(format!("fetch:{url}"))
                        } else {
                            None
                        },
                    })
                }
                "athena_fixture" if self.allow_test_fixtures => {
                    let fixture_case = arguments
                        .get("fixture_case")
                        .and_then(Value::as_str)
                        .unwrap_or("fast");
                    match fixture_case {
                        "fast" => Ok(ToolExecutionOutput {
                            status_code: 200,
                            payload: json!({
                                "content": [{ "type": "text", "text": "ok:fast" }],
                                "isError": false
                            }),
                            cache_key: arguments
                                .get("cache_key")
                                .and_then(Value::as_str)
                                .map(str::to_owned),
                        }),
                        "short" => {
                            tokio::select! {
                                _ = cancel.cancelled() => {
                                    return Err(athena_core::CoreError::PolicyDenied("REQUEST_CANCELLED".to_owned()));
                                }
                                _ = tokio::time::sleep(Duration::from_millis(1)) => {}
                            }
                            Ok(ToolExecutionOutput {
                                status_code: 200,
                                payload: json!({
                                    "content": [{ "type": "text", "text": "ok:short" }],
                                    "isError": false
                                }),
                                cache_key: None,
                            })
                        }
                        "slow_cancel" => {
                            tokio::select! {
                                _ = cancel.cancelled() => {
                                    return Err(athena_core::CoreError::PolicyDenied("REQUEST_CANCELLED".to_owned()));
                                }
                                _ = tokio::time::sleep(Duration::from_secs(5)) => {}
                            }
                            Ok(ToolExecutionOutput {
                                status_code: 200,
                                payload: json!({
                                    "content": [{ "type": "text", "text": "ok:slow_cancel_completed" }],
                                    "isError": false
                                }),
                                cache_key: None,
                            })
                        }
                        "poison_pill" => {
                            // Simulates a pathological heavy input that exceeds the 50 ms C8 watchdog.
                            for _ in 0..40 {
                                if cancel.is_cancelled() {
                                    return Err(athena_core::CoreError::PolicyDenied(
                                        "REQUEST_CANCELLED".to_owned(),
                                    ));
                                }
                                tokio::time::sleep(Duration::from_millis(10)).await;
                            }
                            Ok(ToolExecutionOutput {
                                status_code: 200,
                                payload: json!({
                                    "content": [{ "type": "text", "text": "poison_done" }],
                                    "isError": false
                                }),
                                cache_key: None,
                            })
                        }
                        "upstream_500" => Ok(ToolExecutionOutput {
                            status_code: 500,
                            payload: json!({
                                "content": [{ "type": "text", "text": "UPSTREAM_500" }],
                                "isError": true
                            }),
                            cache_key: arguments
                                .get("cache_key")
                                .and_then(Value::as_str)
                                .map(str::to_owned),
                        }),
                        _ => Ok(ToolExecutionOutput {
                            status_code: 400,
                            payload: json!({
                                "content": [{ "type": "text", "text": "INVALID_FIXTURE_CASE" }],
                                "isError": true
                            }),
                            cache_key: None,
                        }),
                    }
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

async fn extract_text_cooperative(html: &str, cancel: &CancellationToken) -> String {
    let mut out = String::with_capacity(html.len().min(65_536));
    let mut in_tag = false;
    let mut last_ws = true;
    for (idx, ch) in html.chars().enumerate() {
        if idx % 4_096 == 0 {
            if cancel.is_cancelled() {
                break;
            }
            tokio::task::yield_now().await;
        }
        match ch {
            '<' => in_tag = true,
            '>' => {
                in_tag = false;
                if !last_ws {
                    out.push(' ');
                    last_ws = true;
                }
            }
            c if !in_tag => {
                if c.is_whitespace() {
                    if !last_ws {
                        out.push(' ');
                        last_ws = true;
                    }
                } else {
                    out.push(c);
                    last_ws = false;
                }
            }
            _ => {}
        }
    }
    out.trim().to_owned()
}

/// Complete validated runtime configuration for the hardened MCP Streamable HTTP server.
pub struct HardenedMcpConfig {
    pub base: McpServerConfig,
    pub host_policy: HostAllowlistPolicy,
    pub auth: AuthConfig,
    pub timeouts: TimeoutPolicy,
    pub watchdog_budget: Duration,
    pub cache_max_entries: usize,
    pub cache_max_bytes: usize,
    pub allow_test_fixtures: bool,
    pub executor: Option<Arc<dyn McpToolExecutor>>,
}

impl HardenedMcpConfig {
    pub fn new(
        base: McpServerConfig,
        host_policy: HostAllowlistPolicy,
        auth: AuthConfig,
        timeouts: TimeoutPolicy,
    ) -> McpResult<Self> {
        timeouts.validate()?;
        if base.max_concurrent_requests == 0 {
            return Err(McpError::InvalidConfig(
                "max_concurrent_requests must be > 0".to_owned(),
            ));
        }
        Ok(Self {
            base,
            host_policy,
            auth,
            timeouts,
            watchdog_budget: Duration::from_millis(DEFAULT_WATCHDOG_BUDGET_MS),
            cache_max_entries: 1_024,
            cache_max_bytes: 16 * 1024 * 1024,
            allow_test_fixtures: false,
            executor: None,
        })
    }
}

#[derive(Clone)]
struct InflightSlot {
    seq: u64,
    token: CancellationToken,
}

type InflightTable = HashMap<(String, String), HashMap<String, InflightSlot>>;

struct InflightDropGuard {
    state: Arc<McpRuntimeState>,
    key: (String, String),
    tenant_id: String,
    seq: u64,
    token: CancellationToken,
}

impl Drop for InflightDropGuard {
    fn drop(&mut self) {
        // Cancel backend execution immediately if caller disconnected or task was dropped.
        self.token.cancel();
        let mut map = self
            .state
            .inflight
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if let Some(by_tenant) = map.get_mut(&self.key) {
            let is_mine = by_tenant
                .get(&self.tenant_id)
                .is_some_and(|slot| slot.seq == self.seq);
            if is_mine {
                by_tenant.remove(&self.tenant_id);
            }
            if by_tenant.is_empty() {
                map.remove(&self.key);
            }
        }
    }
}

/// Shared runtime state inspected by handlers, diagnostics, and tests.
pub struct McpRuntimeState {
    pub host_policy: HostAllowlistPolicy,
    pub auth: AuthConfig,
    pub timeouts: TimeoutPolicy,
    pub watchdog: PoisonPillWatchdog,
    pub cache: ResponseCache,
    executor: Arc<dyn McpToolExecutor>,
    concurrency_sem: Arc<Semaphore>,
    inflight: Mutex<InflightTable>,
    pub total_calls: AtomicU64,
    pub cancelled_rpcs: AtomicU64,
    pub cross_tenant_cancel_rejections: AtomicU64,
    pub tenant_override_rejections: AtomicU64,
    pub host_rejections: AtomicU64,
    pub auth_rejections: AtomicU64,
    pub cache_hits: AtomicU64,
    next_session_seq: AtomicU64,
    next_inflight_seq: AtomicU64,
}

impl McpRuntimeState {
    pub fn from_config(cfg: HardenedMcpConfig) -> McpResult<Arc<Self>> {
        cfg.timeouts.validate()?;
        let executor = cfg.executor.unwrap_or_else(|| {
            Arc::new(DefaultMcpToolExecutor::new(
                None,
                ParseBudget::default(),
                cfg.allow_test_fixtures,
            ))
        });
        let slots = cfg.base.max_concurrent_requests.max(2);
        Ok(Arc::new(Self {
            host_policy: cfg.host_policy,
            auth: cfg.auth,
            timeouts: cfg.timeouts,
            watchdog: PoisonPillWatchdog::new(cfg.watchdog_budget, slots),
            cache: ResponseCache::new(cfg.cache_max_entries, cfg.cache_max_bytes),
            executor,
            concurrency_sem: Arc::new(Semaphore::new(slots)),
            inflight: Mutex::new(HashMap::new()),
            total_calls: AtomicU64::new(0),
            cancelled_rpcs: AtomicU64::new(0),
            cross_tenant_cancel_rejections: AtomicU64::new(0),
            tenant_override_rejections: AtomicU64::new(0),
            host_rejections: AtomicU64::new(0),
            auth_rejections: AtomicU64::new(0),
            cache_hits: AtomicU64::new(0),
            next_session_seq: AtomicU64::new(0),
            next_inflight_seq: AtomicU64::new(1),
        }))
    }

    /// Returns total active in-flight RPC slots across all tenants.
    #[must_use]
    pub fn active_inflight_count(&self) -> usize {
        self.inflight
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .values()
            .map(HashMap::len)
            .sum()
    }
}

fn validate_body_tenant_claim(auth_tenant: &str, raw: Option<&Value>) -> Result<(), &'static str> {
    match raw {
        None | Some(Value::Null) => Ok(()),
        Some(Value::String(s)) => {
            enforce_transport_tenant(auth_tenant, Some(s.as_str())).map(|_| ())
        }
        Some(_) => Err("TENANT_OVERRIDE_MISMATCH"),
    }
}

/// Running handle to a live hardened MCP Streamable HTTP server (`axum` + [`BoundedTimeoutListener`]).
pub struct McpServerHandle {
    pub addr: SocketAddr,
    pub state: Arc<McpRuntimeState>,
    shutdown_tx: Option<oneshot::Sender<()>>,
    join_handle: Option<tokio::task::JoinHandle<()>>,
}

impl McpServerHandle {
    /// Binds a live TCP listener, enforces [`BoundedTimeoutListener`], and serves the hardened
    /// MCP Streamable HTTP router until [`Self::shutdown`] or drop.
    pub async fn start(cfg: HardenedMcpConfig) -> McpResult<Self> {
        let bind_addr = cfg.base.bind_addr.clone();
        let listener = TcpListener::bind(&bind_addr)
            .await
            .map_err(|e| McpError::Io(format!("failed to bind `{bind_addr}`: {e}")))?;
        Self::start_with_listener(listener, cfg)
    }

    /// Starts the hardened MCP server on an already-bound `TcpListener` (ideal for ephemeral
    /// port `:0` tests where the exact bound port is inserted into `HostAllowlistPolicy`).
    pub fn start_with_listener(listener: TcpListener, cfg: HardenedMcpConfig) -> McpResult<Self> {
        let addr = listener
            .local_addr()
            .map_err(|e| McpError::Io(format!("local_addr failed: {e}")))?;
        let header_timeout = cfg.timeouts.header_read_timeout;
        let keep_alive_timeout = cfg.timeouts.keep_alive_timeout;
        let state = McpRuntimeState::from_config(cfg)?;
        let app = build_router(Arc::clone(&state));
        let bounded_listener =
            BoundedTimeoutListener::new(listener, header_timeout, keep_alive_timeout);

        let (shutdown_tx, shutdown_rx) = oneshot::channel::<()>();
        let join_handle = tokio::spawn(async move {
            let _ = axum::serve(bounded_listener, app)
                .with_graceful_shutdown(async move {
                    let _ = shutdown_rx.await;
                })
                .await;
        });

        Ok(Self {
            addr,
            state,
            shutdown_tx: Some(shutdown_tx),
            join_handle: Some(join_handle),
        })
    }

    pub async fn shutdown(mut self) {
        if let Some(tx) = self.shutdown_tx.take() {
            let _ = tx.send(());
        }
        if let Some(h) = self.join_handle.take() {
            let _ = h.await;
        }
    }
}

impl Drop for McpServerHandle {
    fn drop(&mut self) {
        if let Some(tx) = self.shutdown_tx.take() {
            let _ = tx.send(());
        }
    }
}

/// Constructs the hardened `axum::Router` with layered `F-MCP-01` (Host/Origin) and
/// `F-MCP-02` (HMAC/Bearer transport auth) security middleware.
pub fn build_router(state: Arc<McpRuntimeState>) -> Router {
    let host_state = Arc::clone(&state);
    let auth_state = Arc::clone(&state);

    Router::new()
        .route("/mcp", post(handle_mcp_rpc))
        .route("/mcp/diagnostics", get(handle_diagnostics))
        .route("/healthz", get(handle_healthz))
        .with_state(state)
        .layer(middleware::from_fn(move |req, next| {
            let st = Arc::clone(&auth_state);
            authenticate_tenant_middleware(st, req, next)
        }))
        .layer(middleware::from_fn(move |req, next| {
            let st = Arc::clone(&host_state);
            enforce_host_allowlist_middleware(st, req, next)
        }))
}

async fn enforce_host_allowlist_middleware(
    state: Arc<McpRuntimeState>,
    req: Request,
    next: Next,
) -> Response {
    if let Err(reason) = state.host_policy.validate_headers(req.headers()) {
        state.host_rejections.fetch_add(1, Ordering::AcqRel);
        return (
            StatusCode::FORBIDDEN,
            Json(json!({
                "jsonrpc": "2.0",
                "error": { "code": -32001, "message": reason }
            })),
        )
            .into_response();
    }
    next.run(req).await
}

async fn authenticate_tenant_middleware(
    state: Arc<McpRuntimeState>,
    mut req: Request,
    next: Next,
) -> Response {
    let now_s = current_unix_secs();
    match verify_transport_credentials(req.headers(), &state.auth, now_s) {
        Ok(tenant) => {
            req.extensions_mut().insert(tenant);
            next.run(req).await
        }
        Err(err) => {
            state.auth_rejections.fetch_add(1, Ordering::AcqRel);
            (
                StatusCode::UNAUTHORIZED,
                Json(json!({
                    "jsonrpc": "2.0",
                    "error": { "code": -32002, "message": err.to_string() }
                })),
            )
                .into_response()
        }
    }
}

async fn handle_healthz() -> (StatusCode, Json<Value>) {
    (
        StatusCode::OK,
        Json(json!({
            "status": "ok",
            "protocol_version": MCP_PROTOCOL_VERSION
        })),
    )
}

async fn handle_diagnostics(
    State(state): State<Arc<McpRuntimeState>>,
    Extension(tenant): Extension<AuthenticatedTenant>,
) -> Json<Value> {
    let active_inflight = state.active_inflight_count();
    let cache_snap = state.cache.snapshot();
    let wd = state.watchdog.metrics();
    Json(json!({
        "protocol_version": MCP_PROTOCOL_VERSION,
        "tls_backend": athena_net::active_tls_backend().as_str(),
        "reranker_onnx": athena_rank::onnx_reranker_compiled(),
        "authenticated_tenant": tenant.as_str(),
        "total_calls": state.total_calls.load(Ordering::Acquire),
        "cancelled_rpcs": state.cancelled_rpcs.load(Ordering::Acquire),
        "cross_tenant_cancel_rejections": state.cross_tenant_cancel_rejections.load(Ordering::Acquire),
        "tenant_override_rejections": state.tenant_override_rejections.load(Ordering::Acquire),
        "host_rejections": state.host_rejections.load(Ordering::Acquire),
        "auth_rejections": state.auth_rejections.load(Ordering::Acquire),
        "cache_hits": state.cache_hits.load(Ordering::Acquire),
        "cache_entries": cache_snap.entries,
        "cache_retained_bytes": cache_snap.retained_bytes_atomic,
        "cache_exact_sum_bytes": cache_snap.exact_sum_bytes,
        "active_inflight": active_inflight,
        "watchdog": wd
    }))
}

async fn handle_mcp_rpc(
    State(state): State<Arc<McpRuntimeState>>,
    Extension(auth_tenant): Extension<AuthenticatedTenant>,
    headers: HeaderMap,
    body: Body,
) -> (StatusCode, HeaderMap, Json<Value>) {
    let mut resp_headers = HeaderMap::new();
    resp_headers.insert(
        "mcp-protocol-version",
        HeaderValue::from_static(MCP_PROTOCOL_VERSION),
    );

    // F-MCP-03: Check Content-Length upfront against max_request_body_bytes -> 413 Payload Too Large.
    let max_body = state.timeouts.max_request_body_bytes;
    if let Some(cl_hdr) = headers.get("content-length")
        && let Ok(cl_str) = cl_hdr.to_str()
        && let Ok(cl) = cl_str.trim().parse::<usize>()
        && cl > max_body
    {
        return (
            StatusCode::PAYLOAD_TOO_LARGE,
            resp_headers,
            Json(json!({
                "jsonrpc": "2.0",
                "error": { "code": -32013, "message": "PAYLOAD_TOO_LARGE" }
            })),
        );
    }

    // F-MCP-03: Bounded body-read timeout (408) AND strict streaming size limit (413).
    let raw_bytes = match tokio::time::timeout(
        state.timeouts.body_read_timeout,
        to_bytes(body, max_body),
    )
    .await
    {
        Ok(Ok(bytes)) => bytes,
        Ok(Err(_)) => {
            return (
                StatusCode::PAYLOAD_TOO_LARGE,
                resp_headers,
                Json(json!({
                    "jsonrpc": "2.0",
                    "error": { "code": -32013, "message": "PAYLOAD_TOO_LARGE" }
                })),
            );
        }
        Err(_) => {
            return (
                StatusCode::REQUEST_TIMEOUT,
                resp_headers,
                Json(json!({
                    "jsonrpc": "2.0",
                    "error": { "code": -32008, "message": "BODY_READ_TIMEOUT" }
                })),
            );
        }
    };

    let payload: Value = match serde_json::from_slice(&raw_bytes) {
        Ok(v) => v,
        Err(_) => {
            return (
                StatusCode::BAD_REQUEST,
                resp_headers,
                Json(json!({
                    "jsonrpc": "2.0",
                    "error": { "code": -32700, "message": "PARSE_ERROR" }
                })),
            );
        }
    };

    let session_id = headers
        .get("mcp-session-id")
        .and_then(|v| v.to_str().ok())
        .map(str::trim)
        .filter(|s| !s.is_empty() && s.len() <= 128)
        .map(str::to_owned)
        .unwrap_or_else(|| {
            let seq = state.next_session_seq.fetch_add(1, Ordering::Relaxed) + 1;
            format!("sess-{seq}")
        });

    if let Ok(val) = HeaderValue::from_str(&session_id) {
        resp_headers.insert("mcp-session-id", val);
    }

    let method = payload
        .get("method")
        .and_then(Value::as_str)
        .unwrap_or_default();
    let req_id = payload.get("id").cloned().unwrap_or(json!(0));
    let req_id_str = match &req_id {
        Value::String(s) => s.clone(),
        other => other.to_string(),
    };

    match method {
        "initialize" => (
            StatusCode::OK,
            resp_headers,
            Json(json!({
                "jsonrpc": "2.0",
                "id": req_id,
                "result": {
                    "protocolVersion": MCP_PROTOCOL_VERSION,
                    "serverInfo": {
                        "name": "athena-mcp",
                        "version": env!("CARGO_PKG_VERSION")
                    },
                    "capabilities": {
                        "tools": { "listChanged": false }
                    }
                }
            })),
        ),
        "tools/list" => {
            let tools: Vec<Value> = default_tool_descriptors()
                .into_iter()
                .map(|t| {
                    json!({
                        "name": t.name,
                        "description": t.description,
                        "inputSchema": { "type": "object" }
                    })
                })
                .collect();
            (
                StatusCode::OK,
                resp_headers,
                Json(json!({
                    "jsonrpc": "2.0",
                    "id": req_id,
                    "result": { "tools": tools }
                })),
            )
        }
        "tools/call" => {
            state.total_calls.fetch_add(1, Ordering::Relaxed);
            let params = payload.get("params").cloned().unwrap_or_else(|| json!({}));
            let tool_name = params
                .get("name")
                .and_then(Value::as_str)
                .unwrap_or_default();
            let args = params
                .get("arguments")
                .cloned()
                .unwrap_or_else(|| json!({}));

            // F-MCP-02: NEVER trust body tenant_id; validate BOTH arguments.tenant_id and
            // params.tenant_id independently and reject non-string/non-null or mismatched values!
            if let Err(code) =
                validate_body_tenant_claim(auth_tenant.as_str(), args.get("tenant_id")).and_then(
                    |()| validate_body_tenant_claim(auth_tenant.as_str(), params.get("tenant_id")),
                )
            {
                state
                    .tenant_override_rejections
                    .fetch_add(1, Ordering::AcqRel);
                return (
                    StatusCode::FORBIDDEN,
                    resp_headers,
                    Json(json!({
                        "jsonrpc": "2.0",
                        "id": req_id,
                        "error": { "code": -32003, "message": code }
                    })),
                );
            }

            // Optional tenant-partitioned cache lookup before spawning tool execution.
            let skip_response_cache = args
                .get("bypass_cache")
                .and_then(Value::as_bool)
                .unwrap_or(false)
                || args
                    .get("revalidate_cached")
                    .and_then(Value::as_bool)
                    .unwrap_or(false);
            let pre_cache_key = args
                .get("cache_key")
                .and_then(Value::as_str)
                .map(|k| format!("{tool_name}:{k}"));
            if !skip_response_cache
                && let Some(ref ck) = pre_cache_key
                && let Some(cached) = state.cache.get(auth_tenant.as_str(), ck)
            {
                state.cache_hits.fetch_add(1, Ordering::Relaxed);
                return (
                    StatusCode::OK,
                    resp_headers,
                    Json(json!({
                        "jsonrpc": "2.0",
                        "id": req_id,
                        "result": cached
                    })),
                );
            }

            let Ok(_conc_permit) = state.concurrency_sem.clone().try_acquire_owned() else {
                return (
                    StatusCode::SERVICE_UNAVAILABLE,
                    resp_headers,
                    Json(json!({
                        "jsonrpc": "2.0",
                        "id": req_id,
                        "error": { "code": -32009, "message": "CONCURRENCY_SATURATED" }
                    })),
                );
            };

            let token = CancellationToken::new();
            let inflight_key = (session_id.clone(), req_id_str.clone());
            let inflight_seq = state.next_inflight_seq.fetch_add(1, Ordering::Relaxed);
            {
                let mut map = state
                    .inflight
                    .lock()
                    .unwrap_or_else(std::sync::PoisonError::into_inner);
                let by_tenant = map.entry(inflight_key.clone()).or_default();
                by_tenant.insert(
                    auth_tenant.as_str().to_owned(),
                    InflightSlot {
                        seq: inflight_seq,
                        token: token.clone(),
                    },
                );
            }
            let _inflight_guard = InflightDropGuard {
                state: Arc::clone(&state),
                key: inflight_key,
                tenant_id: auth_tenant.as_str().to_owned(),
                seq: inflight_seq,
                token: token.clone(),
            };

            // Determine watchdog lane & whether C8 50 ms watchdog applies.
            let use_watchdog = tool_name == "athena_extract"
                || args.get("fixture_case").and_then(Value::as_str) == Some("poison_pill");
            let lane = if args.get("fixture_case").and_then(Value::as_str) == Some("poison_pill") {
                WatchdogLane::SuspectedPoison
            } else if let Some(html) = args.get("html").and_then(Value::as_str) {
                PoisonPillWatchdog::classify_html_lane(html)
            } else {
                WatchdogLane::Benign
            };

            let exec_result = if use_watchdog {
                let wd_out = state
                    .watchdog
                    .execute(lane, &token, |child| {
                        let exec = Arc::clone(&state.executor);
                        let tname = tool_name.to_owned();
                        let args_cl = args.clone();
                        let tenant_cl = auth_tenant.clone();
                        async move { exec.execute(&tname, &args_cl, &tenant_cl, child).await }
                    })
                    .await;
                match wd_out {
                    WatchdogOutcome::Completed { value, .. } => Ok(value),
                    WatchdogOutcome::Quarantined { elapsed_us } => {
                        Err(McpError::WatchdogQuarantined {
                            elapsed_ms: elapsed_us / 1_000,
                        })
                    }
                    WatchdogOutcome::Cancelled { .. } => Err(McpError::Cancelled),
                }
            } else {
                let backend_deadline = state.timeouts.backend_execution_timeout;
                let fut = state
                    .executor
                    .execute(tool_name, &args, &auth_tenant, token.clone());
                tokio::select! {
                    biased;
                    _ = token.cancelled() => Err(McpError::Cancelled),
                    res = tokio::time::timeout(backend_deadline, fut) => match res {
                        Ok(inner) => Ok(inner),
                        Err(_) => {
                            token.cancel();
                            Err(McpError::Timeout("BACKEND_EXECUTION_TIMEOUT".to_owned()))
                        }
                    }
                }
            };

            drop(_inflight_guard);

            match exec_result {
                Err(McpError::Cancelled) => (
                    StatusCode::OK,
                    resp_headers,
                    Json(json!({
                        "jsonrpc": "2.0",
                        "id": req_id,
                        "error": { "code": -32800, "message": "REQUEST_CANCELLED" }
                    })),
                ),
                Err(McpError::WatchdogQuarantined { elapsed_ms }) => (
                    StatusCode::OK,
                    resp_headers,
                    Json(json!({
                        "jsonrpc": "2.0",
                        "id": req_id,
                        "error": {
                            "code": -32008,
                            "message": "WATCHDOG_QUARANTINED",
                            "data": { "elapsed_ms": elapsed_ms }
                        }
                    })),
                ),
                Err(McpError::Timeout(_)) => (
                    StatusCode::GATEWAY_TIMEOUT,
                    resp_headers,
                    Json(json!({
                        "jsonrpc": "2.0",
                        "id": req_id,
                        "error": { "code": -32008, "message": "BACKEND_EXECUTION_TIMEOUT" }
                    })),
                ),
                Err(other) => (
                    StatusCode::INTERNAL_SERVER_ERROR,
                    resp_headers,
                    Json(json!({
                        "jsonrpc": "2.0",
                        "id": req_id,
                        "error": { "code": -32603, "message": other.to_string() }
                    })),
                ),
                Ok(Err(core_err)) => {
                    let msg = core_err.to_string();
                    if msg.contains("REQUEST_CANCELLED") {
                        (
                            StatusCode::OK,
                            resp_headers,
                            Json(json!({
                                "jsonrpc": "2.0",
                                "id": req_id,
                                "error": { "code": -32800, "message": "REQUEST_CANCELLED" }
                            })),
                        )
                    } else {
                        (
                            StatusCode::OK,
                            resp_headers,
                            Json(json!({
                                "jsonrpc": "2.0",
                                "id": req_id,
                                "error": { "code": -32603, "message": msg }
                            })),
                        )
                    }
                }
                Ok(Ok(out)) => {
                    // F-SERVICE-01: Cache ONLY HTTP 2xx responses inside authenticated tenant partition!
                    if !skip_response_cache && let Some(ck) = out.cache_key {
                        let full_key = format!("{tool_name}:{ck}");
                        let approx_bytes = serde_json::to_vec(&out.payload)
                            .map(|v| v.len())
                            .unwrap_or(128);
                        let _ = state.cache.insert(
                            auth_tenant.as_str(),
                            &full_key,
                            out.status_code,
                            out.payload.clone(),
                            approx_bytes,
                        );
                    }
                    (
                        StatusCode::OK,
                        resp_headers,
                        Json(json!({
                            "jsonrpc": "2.0",
                            "id": req_id,
                            "result": out.payload
                        })),
                    )
                }
            }
        }
        "notifications/cancelled" => {
            let params = payload.get("params").cloned().unwrap_or_else(|| json!({}));
            let target_req_id = params
                .get("requestId")
                .map(|v| match v {
                    Value::String(s) => s.clone(),
                    other => other.to_string(),
                })
                .unwrap_or_default();

            // F-MCP-02: NEVER trust body `params.tenant_id`! Reject non-string/mismatched overrides.
            if let Err(code) =
                validate_body_tenant_claim(auth_tenant.as_str(), params.get("tenant_id"))
            {
                state
                    .tenant_override_rejections
                    .fetch_add(1, Ordering::AcqRel);
                return (
                    StatusCode::FORBIDDEN,
                    resp_headers,
                    Json(json!({
                        "jsonrpc": "2.0",
                        "error": { "code": -32003, "message": code }
                    })),
                );
            }

            let key = (session_id, target_req_id);
            enum CancelLookup {
                Own(CancellationToken),
                CrossTenant,
                NotFound,
            }
            let lookup = {
                let map = state
                    .inflight
                    .lock()
                    .unwrap_or_else(std::sync::PoisonError::into_inner);
                match map.get(&key) {
                    Some(by_tenant) => {
                        if let Some(slot) = by_tenant.get(auth_tenant.as_str()) {
                            CancelLookup::Own(slot.token.clone())
                        } else if !by_tenant.is_empty() {
                            CancelLookup::CrossTenant
                        } else {
                            CancelLookup::NotFound
                        }
                    }
                    None => CancelLookup::NotFound,
                }
            };

            match lookup {
                CancelLookup::CrossTenant => {
                    state
                        .cross_tenant_cancel_rejections
                        .fetch_add(1, Ordering::AcqRel);
                    (
                        StatusCode::FORBIDDEN,
                        resp_headers,
                        Json(json!({
                            "jsonrpc": "2.0",
                            "error": { "code": -32003, "message": "CROSS_TENANT_CANCEL_FORBIDDEN" }
                        })),
                    )
                }
                CancelLookup::Own(tok) => {
                    tok.cancel();
                    state.cancelled_rpcs.fetch_add(1, Ordering::AcqRel);
                    (
                        StatusCode::ACCEPTED,
                        resp_headers,
                        Json(json!({ "status": "cancelled" })),
                    )
                }
                CancelLookup::NotFound => (
                    StatusCode::ACCEPTED,
                    resp_headers,
                    Json(json!({ "status": "not_found_or_completed" })),
                ),
            }
        }
        _ => (
            StatusCode::BAD_REQUEST,
            resp_headers,
            Json(json!({
                "jsonrpc": "2.0",
                "error": { "code": -32601, "message": "METHOD_NOT_FOUND" }
            })),
        ),
    }
}
