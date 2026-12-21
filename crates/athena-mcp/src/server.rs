//! Hardened `axum` Streamable HTTP MCP server supporting dual-version negotiation:
//! - `2026-07-28` (default stateless core): `_meta["io.modelcontextprotocol/protocolVersion"]`,
//!   `server/discover`, `Mcp-Method` HTTP routing header, deterministic `tools/list(cursor)`
//!   with `ttlMs` and `cacheScope`, full `inputSchema`.
//! - `2025-11-25` (compat fallback): stateful `initialize`, `notifications/initialized`, `ping`,
//!   `Mcp-Session-Id` backed by bounded LRU+TTL session map (`ATH-12`) with 128-bit CSPRNG IDs.
//!
//! Enforces `F-MCP-01`/`ATH-27`, `F-MCP-02`/`ATH-11`/`ATH-21`, `F-MCP-03`/`ATH-06`,
//! `F-SERVICE-01`/`ATH-03`, `ATH-22`/`ATH-10`, `ATH-15`, and `Suite C8`/`ATH-09`.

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
use athena_core::{
    BoxFuture, CoreError, CoreResult, DEFAULT_MAX_AAE_BYTES, ParseBudget, ProjectedDocument,
    ProjectionOptions, decode_html_whatwg, project_bytes, project_html,
    render_projected_markdown_with_limit,
};
use athena_legal::crypto::hex_encode;
use athena_legal::{
    AcquisitionStatus, FetchOptions, Purpose, RightsState, ZeroBypassAcquirer, parse_base_url,
};
use axum::body::{Body, to_bytes};
use axum::extract::{Extension, Request, State};
use axum::http::{HeaderMap, HeaderValue, StatusCode};
use axum::middleware::{self, Next};
use axum::response::{IntoResponse, Response};
use axum::routing::{get, post};
use axum::{Json, Router};
use rand::RngCore;
use serde_json::{Value, json};
use std::collections::{BTreeMap, HashMap, VecDeque};
use std::net::SocketAddr;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, SystemTime, UNIX_EPOCH};
use tokio::net::TcpListener;
use tokio::sync::{Semaphore, oneshot};

/// Canonical Streamable HTTP MCP protocol version (`2026-07-28`, default stateless core).
pub const MCP_PROTOCOL_VERSION: &str = "2026-07-28";
/// Supported compatibility fallback MCP protocol version (`2025-11-25`, stateful sessions).
pub const MCP_PROTOCOL_VERSION_COMPAT: &str = "2025-11-25";
/// Default deterministic `tools/list` cache TTL (`300_000 ms` = 5 minutes).
pub const DEFAULT_TOOLS_LIST_TTL_MS: u64 = 300_000;
/// Default bounded raw HTML byte cap when explicit opt-in privilege is enabled (`ATH-22`).
pub const DEFAULT_MAX_RAW_HTML_BYTES: usize = 256 * 1024;
/// Default maximum sanitized output payload size (`1 MiB`, `ATH-10`).
pub const DEFAULT_MAX_OUTPUT_BYTES: usize = DEFAULT_MAX_AAE_BYTES;
/// Default session TTL for `2025-11-25` stateful sessions (`30 minutes`, `ATH-12`).
pub const DEFAULT_SESSION_TTL_SECS: u64 = 1800;
/// Default maximum bounded sessions in the LRU+TTL store (`ATH-12`).
pub const DEFAULT_MAX_SESSIONS: usize = 4096;
/// Default maximum bounded blocking HTML extraction tasks (`ATH-10`).
const DEFAULT_MAX_BLOCKING_EXTRACTS: usize = 16;

const META_PROTOCOL_KEY: &str = "io.modelcontextprotocol/protocolVersion";

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum ProtocolVersion {
    V2026_07_28,
    V2025_11_25,
}

impl ProtocolVersion {
    const fn as_str(self) -> &'static str {
        match self {
            Self::V2026_07_28 => MCP_PROTOCOL_VERSION,
            Self::V2025_11_25 => MCP_PROTOCOL_VERSION_COMPAT,
        }
    }

    fn parse(raw: &str) -> Option<Self> {
        match raw.trim() {
            MCP_PROTOCOL_VERSION => Some(Self::V2026_07_28),
            MCP_PROTOCOL_VERSION_COMPAT => Some(Self::V2025_11_25),
            _ => None,
        }
    }
}

/// Generates a 128-bit CSPRNG session identifier encoded as 32 lowercase hex chars (`ATH-21`).
#[must_use]
fn generate_csprng_session_id() -> String {
    let mut bytes = [0u8; 16];
    rand::rng().fill_bytes(&mut bytes);
    hex_encode(&bytes)
}

#[derive(Debug, Clone)]
struct SessionEntry {
    tenant_id: String,
    protocol_version: ProtocolVersion,
    initialized: bool,
    expires_at_ms: u64,
    last_tick: u64,
}

#[derive(Debug)]
struct SessionStoreInner {
    tick: u64,
    sessions: HashMap<String, SessionEntry>,
    lru: VecDeque<(String, u64)>,
}

/// Bounded LRU + TTL session table for `2025-11-25` stateful compatibility mode (`ATH-12`).
#[derive(Debug)]
pub struct SessionStore {
    max_sessions: usize,
    ttl_ms: u64,
    inner: Mutex<SessionStoreInner>,
}

impl SessionStore {
    #[must_use]
    pub fn new(max_sessions: usize, ttl: Duration) -> Self {
        Self {
            max_sessions: max_sessions.max(1),
            ttl_ms: u64::try_from(ttl.as_millis()).unwrap_or(u64::MAX).max(1),
            inner: Mutex::new(SessionStoreInner {
                tick: 0,
                sessions: HashMap::new(),
                lru: VecDeque::new(),
            }),
        }
    }

    /// Creates a new CSPRNG 128-bit session bound strictly to `tenant_id`.
    #[must_use]
    fn create(&self, tenant_id: &str, protocol_version: ProtocolVersion) -> String {
        let now = now_unix_ms();
        let mut guard = self
            .inner
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        evict_expired_sessions(&mut guard, now);
        while guard.sessions.len() >= self.max_sessions {
            let Some((old_sid, old_tick)) = guard.lru.pop_front() else {
                break;
            };
            if guard
                .sessions
                .get(&old_sid)
                .is_some_and(|e| e.last_tick == old_tick)
            {
                guard.sessions.remove(&old_sid);
            }
        }
        let sid = generate_csprng_session_id();
        guard.tick = guard.tick.wrapping_add(1);
        let tick = guard.tick;
        guard.sessions.insert(
            sid.clone(),
            SessionEntry {
                tenant_id: tenant_id.to_owned(),
                protocol_version,
                initialized: false,
                expires_at_ms: now.saturating_add(self.ttl_ms),
                last_tick: tick,
            },
        );
        guard.lru.push_back((sid.clone(), tick));
        compact_session_lru_if_needed(&mut guard, self.max_sessions);
        sid
    }

    /// Validates session existence, TTL, and tenant ownership; refreshes TTL & LRU tick.
    fn validate_and_touch(
        &self,
        session_id: &str,
        tenant_id: &str,
        mark_initialized: bool,
    ) -> Option<ProtocolVersion> {
        let now = now_unix_ms();
        let mut guard = self
            .inner
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        guard.tick = guard.tick.wrapping_add(1);
        let tick = guard.tick;
        let expired = guard
            .sessions
            .get(session_id)
            .is_some_and(|e| now >= e.expires_at_ms);
        if expired {
            guard.sessions.remove(session_id);
            return None;
        }
        let proto = {
            let entry = guard.sessions.get_mut(session_id)?;
            if entry.tenant_id != tenant_id {
                return None;
            }
            if mark_initialized {
                entry.initialized = true;
            }
            entry.expires_at_ms = now.saturating_add(self.ttl_ms);
            entry.last_tick = tick;
            entry.protocol_version
        };
        guard.lru.push_back((session_id.to_owned(), tick));
        compact_session_lru_if_needed(&mut guard, self.max_sessions);
        Some(proto)
    }

    fn remove_session(&self, session_id: &str, tenant_id: &str) -> bool {
        let mut guard = self
            .inner
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let owned = guard
            .sessions
            .get(session_id)
            .is_some_and(|e| e.tenant_id == tenant_id);
        if owned {
            guard.sessions.remove(session_id);
            guard.lru.retain(|(id, _)| id != session_id);
            true
        } else {
            false
        }
    }

    fn revoke_tenant(&self, tenant_id: &str) -> usize {
        let mut guard = self
            .inner
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let before = guard.sessions.len();
        guard.sessions.retain(|_, e| e.tenant_id != tenant_id);
        let removed = before.saturating_sub(guard.sessions.len());
        if removed > 0 {
            let inner = &mut *guard;
            let sessions = &inner.sessions;
            inner.lru.retain(|(id, _)| sessions.contains_key(id));
        }
        removed
    }
}

fn compact_session_lru_if_needed(inner: &mut SessionStoreInner, max_sessions: usize) {
    if inner.lru.len() > max_sessions.saturating_mul(4) {
        let sessions = &inner.sessions;
        inner
            .lru
            .retain(|(id, t)| sessions.get(id).is_some_and(|e| e.last_tick == *t));
    }
}

fn evict_expired_sessions(inner: &mut SessionStoreInner, now_ms: u64) {
    inner
        .sessions
        .retain(|_, entry| now_ms < entry.expires_at_ms);
}

/// Renders a [`ProjectedDocument`] into compact Token-Oriented Object Notation (TOON) (`ATH-22`).
pub fn render_projected_toon(
    projected: &ProjectedDocument,
    url: &str,
    max_bytes: usize,
) -> CoreResult<String> {
    let mut out = String::new();
    out.push_str("url: ");
    out.push_str(url);
    out.push('\n');
    if let Some(ref title) = projected.title {
        let trimmed = title.trim();
        if !trimmed.is_empty() {
            out.push_str("title: ");
            out.push_str(&sanitize_toon_line(trimmed));
            out.push('\n');
        }
    }
    out.push_str(&format!(
        "chunks[{}]{{role,text}}:\n",
        projected.chunks.len()
    ));
    for chunk in &projected.chunks {
        let text = sanitize_toon_line(chunk.text.trim());
        if text.is_empty() {
            continue;
        }
        let line = format!("  {:?},{text}\n", chunk.role);
        if out.len().saturating_add(line.len()) > max_bytes {
            return Err(CoreError::BudgetExceeded {
                resource: "output_bytes",
                limit: max_bytes,
                observed: out.len().saturating_add(line.len()),
            });
        }
        out.push_str(&line);
    }
    if !projected.tables.is_empty() {
        let header = format!("tables[{}]:\n", projected.tables.len());
        if out.len().saturating_add(header.len()) <= max_bytes {
            out.push_str(&header);
            for t in &projected.tables {
                let row_summary = t
                    .cells
                    .iter()
                    .take(16)
                    .map(|c| sanitize_toon_line(&c.text))
                    .collect::<Vec<_>>()
                    .join(" | ");
                let line = format!("  {row_summary}\n");
                if out.len().saturating_add(line.len()) > max_bytes {
                    break;
                }
                out.push_str(&line);
            }
        }
    }
    Ok(out.trim_end().to_owned())
}

fn sanitize_toon_line(raw: &str) -> String {
    raw.chars()
        .map(|c| match c {
            '\n' | '\r' | '\t' => ' ',
            c if c.is_control() => ' ',
            c => c,
        })
        .collect::<String>()
        .split_whitespace()
        .collect::<Vec<_>>()
        .join(" ")
}

/// Structured result produced by a tool execution inside [`McpToolExecutor`].
#[derive(Debug, Clone)]
pub struct ToolExecutionOutput {
    /// Upstream/logical HTTP status code (`2xx` ONLY is eligible for [`ResponseCache`]).
    pub status_code: u16,
    /// Structured JSON-RPC `result` object (when `is_error == false`) or error payload.
    pub payload: Value,
    /// Optional cacheability signal/key scoped inside the caller's authenticated tenant partition.
    /// `None` vetoes insertion into [`ResponseCache`] (e.g. `R0`, paid 402, `Set-Cookie`, `no-store`).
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

/// Default built-in MCP tool executor supporting `athena_extract` (offloaded onto bounded
/// `spawn_blocking` pool with strict input/output caps, `ATH-10`), `athena_fetch` (defaulting to
/// sanitized Markdown/TOON with gated raw HTML behind explicit opt-in privilege + cap, `ATH-22`),
/// and opt-in test fixtures (`allow_test_fixtures`).
pub struct DefaultMcpToolExecutor {
    acquirer: Option<Arc<ZeroBypassAcquirer>>,
    budget: ParseBudget,
    allow_test_fixtures: bool,
    allow_raw_html: bool,
    max_raw_html_bytes: usize,
    max_output_bytes: usize,
    blocking_sem: Arc<Semaphore>,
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
            allow_raw_html: false,
            max_raw_html_bytes: DEFAULT_MAX_RAW_HTML_BYTES,
            max_output_bytes: DEFAULT_MAX_OUTPUT_BYTES,
            blocking_sem: Arc::new(Semaphore::new(DEFAULT_MAX_BLOCKING_EXTRACTS)),
        }
    }

    #[must_use]
    pub fn with_raw_html_privilege(
        mut self,
        allow_raw_html: bool,
        max_raw_html_bytes: usize,
    ) -> Self {
        self.allow_raw_html = allow_raw_html;
        self.max_raw_html_bytes = max_raw_html_bytes.max(1);
        self
    }

    #[must_use]
    pub fn with_max_output_bytes(mut self, max_output_bytes: usize) -> Self {
        self.max_output_bytes = max_output_bytes.max(1);
        self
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
                        .unwrap_or_default()
                        .to_owned();
                    let base_url = arguments
                        .get("base_url")
                        .and_then(Value::as_str)
                        .unwrap_or("https://example.invalid/")
                        .to_owned();
                    let format = arguments
                        .get("format")
                        .and_then(Value::as_str)
                        .unwrap_or("markdown")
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

                    let permit = tokio::select! {
                        biased;
                        _ = cancel.cancelled() => {
                            return Err(CoreError::PolicyDenied("REQUEST_CANCELLED".to_owned()));
                        }
                        res = Arc::clone(&self.blocking_sem).acquire_owned() => {
                            res.map_err(|_| CoreError::Internal("blocking pool closed".to_owned()))?
                        }
                    };

                    let budget = self.budget;
                    let max_output = self.max_output_bytes;
                    let html_len = html.len();
                    let html_hash = athena_legal::crypto::blake3_hex(html.as_bytes());
                    let base_url_clone = base_url.clone();
                    let rendered_res = tokio::task::spawn_blocking(move || {
                        let _permit = permit;
                        let parsed_url = parse_base_url(&base_url_clone)
                            .map_err(|e| CoreError::InvalidUrl(e.to_string()))?;
                        let opts = ProjectionOptions {
                            budget,
                            max_output_bytes: max_output,
                            ..ProjectionOptions::default()
                        };
                        let projected = project_html(&html, &parsed_url, &opts)?;
                        render_format_with_cap(&projected, parsed_url.as_str(), &format, max_output)
                    })
                    .await
                    .map_err(|e| {
                        CoreError::Internal(format!("extract blocking join error: {e}"))
                    })?;

                    if cancel.is_cancelled() {
                        return Err(CoreError::PolicyDenied("REQUEST_CANCELLED".to_owned()));
                    }
                    let extracted = match rendered_res {
                        Ok(text) => text,
                        Err(CoreError::BudgetExceeded { .. }) => {
                            return Ok(ToolExecutionOutput {
                                status_code: 413,
                                payload: json!({
                                    "content": [{ "type": "text", "text": "OUTPUT_BUDGET_EXCEEDED" }],
                                    "isError": true
                                }),
                                cache_key: None,
                            });
                        }
                        Err(e) => return Err(e),
                    };

                    let key = format!("extract:{base_url}:{html_hash}");
                    Ok(ToolExecutionOutput {
                        status_code: 200,
                        payload: json!({
                            "content": [{ "type": "text", "text": extracted }],
                            "isError": false,
                            "meta": {
                                "tenant": tenant.as_str(),
                                "base_url": base_url,
                                "raw_bytes": html_len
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
                    if !is_ok {
                        let status_code = if res.http_status >= 400 {
                            res.http_status
                        } else {
                            403
                        };
                        return Ok(ToolExecutionOutput {
                            status_code,
                            payload: json!({
                                "content": [{ "type": "text", "text": "" }],
                                "isError": true,
                                "meta": {
                                    "status": res.status,
                                    "http_status": res.http_status,
                                    "rights_state": res.rights_state,
                                    "cost_micro_usd": res.cost_micro_usd
                                }
                            }),
                            cache_key: None,
                        });
                    }

                    let format = arguments
                        .get("format")
                        .and_then(Value::as_str)
                        .unwrap_or("markdown")
                        .to_owned();
                    let text = if raw_html_requested {
                        if res.body.len() > self.max_raw_html_bytes {
                            return Ok(ToolExecutionOutput {
                                status_code: 413,
                                payload: json!({
                                    "content": [{ "type": "text", "text": "RAW_HTML_BUDGET_EXCEEDED" }],
                                    "isError": true
                                }),
                                cache_key: None,
                            });
                        }
                        let ct = res.content_type.clone();
                        let body = res.body.clone();
                        let max_raw = self.max_raw_html_bytes;
                        let decoded = tokio::task::spawn_blocking(move || {
                            decode_html_whatwg(&body, Some(ct.as_str()), None).text
                        })
                        .await
                        .map_err(|e| CoreError::Internal(format!("decode join error: {e}")))?;
                        if decoded.len() > max_raw {
                            return Ok(ToolExecutionOutput {
                                status_code: 413,
                                payload: json!({
                                    "content": [{ "type": "text", "text": "RAW_HTML_BUDGET_EXCEEDED" }],
                                    "isError": true
                                }),
                                cache_key: None,
                            });
                        }
                        decoded
                    } else if res
                        .content_type
                        .to_ascii_lowercase()
                        .starts_with("text/plain")
                    {
                        let ct = res.content_type.clone();
                        let body = res.body.clone();
                        let max_out = self.max_output_bytes;
                        let decoded = tokio::task::spawn_blocking(move || {
                            decode_html_whatwg(&body, Some(ct.as_str()), None).text
                        })
                        .await
                        .map_err(|e| CoreError::Internal(format!("decode join error: {e}")))?;
                        if decoded.len() > max_out {
                            return Ok(ToolExecutionOutput {
                                status_code: 413,
                                payload: json!({
                                    "content": [{ "type": "text", "text": "OUTPUT_BUDGET_EXCEEDED" }],
                                    "isError": true
                                }),
                                cache_key: None,
                            });
                        }
                        decoded
                    } else {
                        if res.body.len() > self.budget.max_html_bytes {
                            return Ok(ToolExecutionOutput {
                                status_code: 413,
                                payload: json!({
                                    "content": [{ "type": "text", "text": "HTML_BUDGET_EXCEEDED" }],
                                    "isError": true
                                }),
                                cache_key: None,
                            });
                        }
                        let permit = tokio::select! {
                            biased;
                            _ = cancel.cancelled() => {
                                return Err(CoreError::PolicyDenied("REQUEST_CANCELLED".to_owned()));
                            }
                            r = Arc::clone(&self.blocking_sem).acquire_owned() => {
                                r.map_err(|_| CoreError::Internal("blocking pool closed".to_owned()))?
                            }
                        };
                        let budget = self.budget;
                        let max_out = self.max_output_bytes;
                        let body = res.body.clone();
                        let ct = res.content_type.clone();
                        let final_url_owned = res.final_url.as_str().to_owned();
                        let fmt_owned = format.clone();
                        let projected_res = tokio::task::spawn_blocking(move || {
                            let _permit = permit;
                            let parsed_url = parse_base_url(&final_url_owned)
                                .map_err(|e| CoreError::InvalidUrl(e.to_string()))?;
                            let opts = ProjectionOptions {
                                budget,
                                max_output_bytes: max_out,
                                ..ProjectionOptions::default()
                            };
                            let projected =
                                project_bytes(&body, Some(ct.as_str()), None, &parsed_url, &opts)?;
                            render_format_with_cap(
                                &projected,
                                parsed_url.as_str(),
                                &fmt_owned,
                                max_out,
                            )
                        })
                        .await
                        .map_err(|e| {
                            CoreError::Internal(format!("fetch projection join error: {e}"))
                        })?;
                        match projected_res {
                            Ok(s) => s,
                            Err(CoreError::BudgetExceeded { .. }) => {
                                return Ok(ToolExecutionOutput {
                                    status_code: 413,
                                    payload: json!({
                                        "content": [{ "type": "text", "text": "OUTPUT_BUDGET_EXCEEDED" }],
                                        "isError": true
                                    }),
                                    cache_key: None,
                                });
                            }
                            Err(e) => return Err(e),
                        }
                    };

                    let cacheable = !raw_html_requested
                        && !bypass_or_revalidate
                        && res.cost_micro_usd == 0
                        && !res.headers.iter().any(|(k, v)| {
                            let kl = k.to_ascii_lowercase();
                            matches!(
                                kl.as_str(),
                                "set-cookie" | "www-authenticate" | "x-rsl-receipt"
                            ) || (kl == "vary" && v.split(',').any(|p| p.trim() == "*"))
                                || (kl == "expires" && {
                                    let vt = v.trim();
                                    // Fail closed on Expires: 0, negative numbers, or unparseable/non-GMT values.
                                    vt.is_empty()
                                        || vt.parse::<i64>().is_ok_and(|n| n <= 0)
                                        || (!vt.ends_with("GMT") && vt.parse::<i64>().is_err())
                                })
                                || (kl == "cache-control" && {
                                    v.split(',').any(|raw| {
                                        let dir = raw.trim().to_ascii_lowercase();
                                        let name = dir
                                            .split_once('=')
                                            .map_or(dir.as_str(), |(k, _)| k.trim());
                                        matches!(
                                            name,
                                            "private" | "no-store" | "no-cache" | "must-revalidate"
                                        ) || (name == "max-age"
                                            && dir.split_once('=').is_some_and(|(_, val)| {
                                                val.trim().trim_matches('"').parse::<u64>().ok()
                                                    == Some(0)
                                            }))
                                    })
                                })
                        });
                    Ok(ToolExecutionOutput {
                        status_code: 200,
                        payload: json!({
                            "content": [{ "type": "text", "text": text }],
                            "isError": false,
                            "meta": {
                                "status": res.status,
                                "http_status": res.http_status,
                                "final_url": res.final_url.as_str(),
                                "rights_state": res.rights_state,
                                "cost_micro_usd": res.cost_micro_usd
                            }
                        }),
                        cache_key: if cacheable {
                            Some(format!("fetch:{url}:{format}"))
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
                            cache_key: Some(
                                arguments
                                    .get("cache_key")
                                    .and_then(Value::as_str)
                                    .unwrap_or("fixture:fast")
                                    .to_owned(),
                            ),
                        }),
                        "short" => {
                            tokio::select! {
                                _ = cancel.cancelled() => {
                                    return Err(CoreError::PolicyDenied("REQUEST_CANCELLED".to_owned()));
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
                                    return Err(CoreError::PolicyDenied("REQUEST_CANCELLED".to_owned()));
                                }
                                _ = tokio::time::sleep(Duration::from_secs(5)) => {}
                            }
                            Ok(ToolExecutionOutput {
                                status_code: 200,
                                payload: json!({
                                    "content": [{ "type": "text", "text": "slow_done" }],
                                    "isError": false
                                }),
                                cache_key: None,
                            })
                        }
                        "poison_pill" => {
                            for _ in 0..40 {
                                if cancel.is_cancelled() {
                                    return Err(CoreError::PolicyDenied(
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
                            cache_key: None,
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

fn render_format_with_cap(
    projected: &ProjectedDocument,
    url: &str,
    format: &str,
    max_output_bytes: usize,
) -> CoreResult<String> {
    let rendered = match format {
        "toon" => render_projected_toon(projected, url, max_output_bytes)?,
        _ => {
            let body_md = render_projected_markdown_with_limit(projected, max_output_bytes)?;
            if let Some(ref title) = projected.title
                && !title.trim().is_empty()
                && !body_md.starts_with(&format!("# {}", title.trim()))
            {
                if body_md.is_empty() {
                    format!("# {}", title.trim())
                } else {
                    format!("# {}\n\n{body_md}", title.trim())
                }
            } else {
                body_md
            }
        }
    };
    if rendered.len() > max_output_bytes {
        return Err(CoreError::BudgetExceeded {
            resource: "output_bytes",
            limit: max_output_bytes,
            observed: rendered.len(),
        });
    }
    Ok(rendered)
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
    pub max_sessions: usize,
    pub session_ttl: Duration,
    pub max_connections: Option<usize>,
    pub allow_test_fixtures: bool,
    pub allow_raw_html: bool,
    pub max_raw_html_bytes: usize,
    pub max_output_bytes: usize,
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
            max_sessions: DEFAULT_MAX_SESSIONS,
            session_ttl: Duration::from_secs(DEFAULT_SESSION_TTL_SECS),
            max_connections: None,
            allow_test_fixtures: false,
            allow_raw_html: false,
            max_raw_html_bytes: DEFAULT_MAX_RAW_HTML_BYTES,
            max_output_bytes: DEFAULT_MAX_OUTPUT_BYTES,
            executor: None,
        })
    }
}

#[derive(Clone)]
struct InflightSlot {
    seq: u64,
    token: CancellationToken,
}

/// Keyed strictly by `(tenant_id, req_id_str)` (`ATH-21`), preventing any cross-tenant collision
/// or cross-tenant cancel oracle.
type InflightTable = HashMap<(String, String), InflightSlot>;

/// Shared runtime state inspected by handlers, diagnostics, `/healthz`, and tests.
pub struct McpRuntimeState {
    pub host_policy: HostAllowlistPolicy,
    pub auth: AuthConfig,
    pub timeouts: TimeoutPolicy,
    pub watchdog: PoisonPillWatchdog,
    pub cache: ResponseCache,
    pub sessions: SessionStore,
    executor: Arc<dyn McpToolExecutor>,
    concurrency_sem: Arc<Semaphore>,
    conn_sem: Mutex<Option<(Arc<Semaphore>, usize)>>,
    inflight: Mutex<InflightTable>,
    draining: AtomicBool,
    pub total_calls: AtomicU64,
    pub cancelled_rpcs: AtomicU64,
    pub cross_tenant_cancel_rejections: AtomicU64,
    pub tenant_override_rejections: AtomicU64,
    pub host_rejections: AtomicU64,
    pub auth_rejections: AtomicU64,
    pub cache_hits: AtomicU64,
    next_inflight_seq: AtomicU64,
}

impl McpRuntimeState {
    pub fn from_config(cfg: HardenedMcpConfig) -> McpResult<Arc<Self>> {
        cfg.timeouts.validate()?;
        if let Some(tok) = cfg.auth.static_bearer_token()
            && (tok.trim().len() < crate::auth::MIN_AUTH_SECRET_BYTES
                || tok.trim() != tok
                || tok.bytes().any(|b| b.is_ascii_control()))
        {
            return Err(McpError::InvalidConfig(format!(
                "static bearer token must be at least {} bytes",
                crate::auth::MIN_AUTH_SECRET_BYTES
            )));
        }
        let executor = cfg.executor.unwrap_or_else(|| {
            Arc::new(
                DefaultMcpToolExecutor::new(None, ParseBudget::default(), cfg.allow_test_fixtures)
                    .with_raw_html_privilege(cfg.allow_raw_html, cfg.max_raw_html_bytes)
                    .with_max_output_bytes(cfg.max_output_bytes),
            )
        });
        let slots = cfg.base.max_concurrent_requests.max(2);
        let max_conns = cfg
            .max_connections
            .unwrap_or(cfg.base.max_concurrent_requests)
            .max(1);
        Ok(Arc::new(Self {
            host_policy: cfg.host_policy,
            auth: cfg.auth,
            timeouts: cfg.timeouts,
            watchdog: PoisonPillWatchdog::new(cfg.watchdog_budget, slots),
            cache: ResponseCache::new(cfg.cache_max_entries, cfg.cache_max_bytes),
            sessions: SessionStore::new(cfg.max_sessions, cfg.session_ttl),
            executor,
            concurrency_sem: Arc::new(Semaphore::new(slots)),
            conn_sem: Mutex::new(Some((Arc::new(Semaphore::new(max_conns)), max_conns))),
            inflight: Mutex::new(HashMap::new()),
            draining: AtomicBool::new(false),
            total_calls: AtomicU64::new(0),
            cancelled_rpcs: AtomicU64::new(0),
            cross_tenant_cancel_rejections: AtomicU64::new(0),
            tenant_override_rejections: AtomicU64::new(0),
            host_rejections: AtomicU64::new(0),
            auth_rejections: AtomicU64::new(0),
            cache_hits: AtomicU64::new(0),
            next_inflight_seq: AtomicU64::new(1),
        }))
    }

    fn bind_listener_semaphore(&self, sem: Arc<Semaphore>, max_connections: usize) {
        let mut guard = self
            .conn_sem
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        *guard = Some((sem, max_connections));
    }

    /// Marks the server as draining for SIGTERM graceful drain (`ATH-09`); `/healthz` returns `503`.
    pub fn begin_drain(&self) {
        self.draining.store(true, Ordering::Release);
    }

    #[must_use]
    pub fn is_draining(&self) -> bool {
        self.draining.load(Ordering::Acquire)
    }

    /// Returns total active TCP connections tracked by the global connection semaphore (`ATH-06`).
    #[must_use]
    pub fn active_connections(&self) -> usize {
        let guard = self
            .conn_sem
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        match guard.as_ref() {
            Some((sem, max)) => max.saturating_sub(sem.available_permits()),
            None => 0,
        }
    }

    /// Returns configured global max TCP connections (`ATH-06`).
    #[must_use]
    pub fn max_connections(&self) -> usize {
        let guard = self
            .conn_sem
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        guard.as_ref().map_or(0, |(_, max)| *max)
    }

    /// Returns total active in-flight RPC slots across all tenants.
    #[must_use]
    pub fn active_inflight_count(&self) -> usize {
        self.inflight
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .len()
    }
}

/// Derives canonical `(tool_name, blake3(canonical_args))` response cache key (`ATH-03`).
/// Strips transient request-control fields (`bypass_cache`, `revalidate_cached`, `tenant_id`)
/// and serializes object keys in deterministic sorted order so equivalent requests hit cache.
#[must_use]
pub fn canonical_tool_cache_key(tool_name: &str, args: &Value) -> String {
    let mut normalized = args.clone();
    if let Some(obj) = normalized.as_object_mut() {
        obj.remove("bypass_cache");
        obj.remove("revalidate_cached");
        obj.remove("tenant_id");
    }
    let mut buf = Vec::with_capacity(256);
    write_canonical_json(&normalized, &mut buf);
    let digest = blake3::hash(&buf);
    format!("{tool_name}:{}", digest.to_hex())
}

fn write_canonical_json(value: &Value, out: &mut Vec<u8>) {
    match value {
        Value::Object(map) => {
            let sorted: BTreeMap<&str, &Value> = map.iter().map(|(k, v)| (k.as_str(), v)).collect();
            out.push(b'{');
            for (idx, (k, v)) in sorted.iter().enumerate() {
                if idx > 0 {
                    out.push(b',');
                }
                if let Ok(key_bytes) = serde_json::to_vec(k) {
                    out.extend_from_slice(&key_bytes);
                }
                out.push(b':');
                write_canonical_json(v, out);
            }
            out.push(b'}');
        }
        Value::Array(arr) => {
            out.push(b'[');
            for (idx, item) in arr.iter().enumerate() {
                if idx > 0 {
                    out.push(b',');
                }
                write_canonical_json(item, out);
            }
            out.push(b']');
        }
        scalar => {
            if let Ok(bytes) = serde_json::to_vec(scalar) {
                out.extend_from_slice(&bytes);
            }
        }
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
    heartbeat_handle: Option<tokio::task::JoinHandle<()>>,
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
        let max_connections = cfg
            .max_connections
            .unwrap_or(cfg.base.max_concurrent_requests)
            .max(1);
        let state = McpRuntimeState::from_config(cfg)?;
        let app = build_router(Arc::clone(&state));
        let bounded_listener = BoundedTimeoutListener::with_max_connections(
            listener,
            header_timeout,
            keep_alive_timeout,
            max_connections,
        );
        state.bind_listener_semaphore(bounded_listener.semaphore(), max_connections);

        let state_hb = Arc::clone(&state);
        let heartbeat_handle = tokio::spawn(async move {
            let mut interval = tokio::time::interval(Duration::from_millis(250));
            loop {
                interval.tick().await;
                if state_hb.is_draining() {
                    break;
                }
                state_hb.watchdog.record_heartbeat();
            }
        });

        let (shutdown_tx, shutdown_rx) = oneshot::channel::<()>();
        let state_srv = Arc::clone(&state);
        let join_handle = tokio::spawn(async move {
            let _ = axum::serve(bounded_listener, app)
                .with_graceful_shutdown(async move {
                    let _ = shutdown_rx.await;
                    state_srv.begin_drain();
                })
                .await;
        });

        Ok(Self {
            addr,
            state,
            shutdown_tx: Some(shutdown_tx),
            join_handle: Some(join_handle),
            heartbeat_handle: Some(heartbeat_handle),
        })
    }

    pub async fn shutdown(mut self) {
        self.state.begin_drain();
        if let Some(hb) = self.heartbeat_handle.take() {
            hb.abort();
        }
        if let Some(tx) = self.shutdown_tx.take() {
            let _ = tx.send(());
        }
        if let Some(h) = self.join_handle.take() {
            let _ = tokio::time::timeout(Duration::from_secs(5), h).await;
        }
    }
}

impl Drop for McpServerHandle {
    fn drop(&mut self) {
        self.state.begin_drain();
        if let Some(hb) = self.heartbeat_handle.take() {
            hb.abort();
        }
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
        .route("/mcp", post(handle_mcp_rpc).delete(handle_mcp_delete))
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
    if let Err(reason) = state
        .host_policy
        .validate_request_host_origin(req.headers(), req.uri().authority().map(|a| a.as_str()))
    {
        state.host_rejections.fetch_add(1, Ordering::AcqRel);
        return (
            StatusCode::FORBIDDEN,
            Json(json!({
                "jsonrpc": "2.0",
                "id": Value::Null,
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
                    "id": Value::Null,
                    "error": { "code": -32002, "message": err.to_string() }
                })),
            )
                .into_response()
        }
    }
}

async fn handle_mcp_delete(
    State(state): State<Arc<McpRuntimeState>>,
    axum::Extension(tenant): axum::Extension<AuthenticatedTenant>,
    headers: axum::http::HeaderMap,
) -> (StatusCode, Json<Value>) {
    if let Some(sid) = headers
        .get("mcp-session-id")
        .and_then(|v| v.to_str().ok())
        .map(str::trim)
        .filter(|s| !s.is_empty())
    {
        let removed = state.sessions.remove_session(sid, tenant.as_str());
        return (
            StatusCode::OK,
            Json(json!({
                "revoked": false,
                "terminated": removed,
                "session_id": sid,
                "sessions_removed": usize::from(removed),
                "cache_entries_removed": 0
            })),
        );
    }
    state
        .auth
        .revoke_tenant(tenant.as_str(), crate::auth::current_unix_secs());
    let sessions_removed = state.sessions.revoke_tenant(tenant.as_str());
    let cache_removed = state.cache.invalidate_tenant(tenant.as_str());
    (
        StatusCode::OK,
        Json(json!({
            "revoked": true,
            "tenant_revoked": true,
            "sessions_removed": sessions_removed,
            "cache_entries_removed": cache_removed
        })),
    )
}

async fn handle_healthz(State(state): State<Arc<McpRuntimeState>>) -> (StatusCode, Json<Value>) {
    let draining = state.is_draining();
    let pool = state.watchdog.pool_status();
    let status = if draining {
        StatusCode::SERVICE_UNAVAILABLE
    } else {
        StatusCode::OK
    };
    (
        status,
        Json(json!({
            "status": if draining { "draining" } else { "ok" },
            "draining": draining,
            "protocol_version": MCP_PROTOCOL_VERSION,
            "supported_protocol_versions": [MCP_PROTOCOL_VERSION, MCP_PROTOCOL_VERSION_COMPAT],
            "worker_pool": pool,
            "active_inflight": state.active_inflight_count(),
            "active_connections": state.active_connections(),
            "max_connections": state.max_connections()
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
    let pool = state.watchdog.pool_status();
    Json(json!({
        "protocol_version": MCP_PROTOCOL_VERSION,
        "supported_protocol_versions": [MCP_PROTOCOL_VERSION, MCP_PROTOCOL_VERSION_COMPAT],
        "tls_backend": athena_net::active_tls_backend().as_str(),
        "reranker_onnx": athena_rank::onnx_reranker_compiled(),
        "authenticated_tenant": tenant.as_str(),
        "draining": state.is_draining(),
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
        "active_connections": state.active_connections(),
        "max_connections": state.max_connections(),
        "worker_pool": pool,
        "watchdog": wd
    }))
}

fn rpc_error(
    status: StatusCode,
    headers: HeaderMap,
    id: Value,
    code: i64,
    message: impl Into<String>,
    data: Option<Value>,
) -> (StatusCode, HeaderMap, Json<Value>) {
    let mut err_obj = json!({
        "code": code,
        "message": message.into()
    });
    if let Some(d) = data
        && let Some(m) = err_obj.as_object_mut()
    {
        m.insert("data".to_owned(), d);
    }
    (
        status,
        headers,
        Json(json!({
            "jsonrpc": "2.0",
            "id": id,
            "error": err_obj
        })),
    )
}

fn negotiate_protocol_version(
    headers: &HeaderMap,
    payload: &Value,
    method: &str,
) -> Result<ProtocolVersion, &'static str> {
    let hdr_ver = match headers.get("mcp-protocol-version") {
        Some(v) => {
            let s = v.to_str().map_err(|_| "INVALID_PROTOCOL_VERSION")?;
            Some(ProtocolVersion::parse(s).ok_or("UNSUPPORTED_PROTOCOL_VERSION")?)
        }
        None => None,
    };

    let meta_ver_raw = payload
        .get("_meta")
        .and_then(|m| m.get(META_PROTOCOL_KEY))
        .and_then(Value::as_str)
        .or_else(|| {
            payload
                .get("params")
                .and_then(|p| p.get("_meta"))
                .and_then(|m| m.get(META_PROTOCOL_KEY))
                .and_then(Value::as_str)
        });
    let meta_ver = match meta_ver_raw {
        Some(s) => Some(ProtocolVersion::parse(s).ok_or("UNSUPPORTED_PROTOCOL_VERSION")?),
        None => None,
    };

    let init_ver = if method == "initialize" {
        match payload
            .get("params")
            .and_then(|p| p.get("protocolVersion"))
            .and_then(Value::as_str)
        {
            Some(s) => Some(ProtocolVersion::parse(s).ok_or("UNSUPPORTED_PROTOCOL_VERSION")?),
            None => None,
        }
    } else {
        None
    };

    if let (Some(h), Some(m)) = (hdr_ver, meta_ver)
        && h != m
    {
        return Err("PROTOCOL_VERSION_MISMATCH");
    }
    if let (Some(h), Some(i)) = (hdr_ver, init_ver)
        && h != i
    {
        return Err("PROTOCOL_VERSION_MISMATCH");
    }

    Ok(hdr_ver
        .or(meta_ver)
        .or(init_ver)
        .unwrap_or(ProtocolVersion::V2026_07_28))
}

fn is_valid_request_id(id: Option<&Value>) -> Option<(Value, String)> {
    match id {
        Some(Value::String(s)) if !s.is_empty() => Some((Value::String(s.clone()), s.clone())),
        Some(Value::Number(n)) => Some((Value::Number(n.clone()), n.to_string())),
        _ => None,
    }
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

    let max_body = state.timeouts.max_request_body_bytes;
    if let Some(cl_hdr) = headers.get("content-length")
        && let Ok(cl_str) = cl_hdr.to_str()
        && let Ok(cl) = cl_str.trim().parse::<usize>()
        && cl > max_body
    {
        return rpc_error(
            StatusCode::PAYLOAD_TOO_LARGE,
            resp_headers,
            Value::Null,
            -32013,
            "PAYLOAD_TOO_LARGE",
            None,
        );
    }

    let raw_bytes = match tokio::time::timeout(
        state.timeouts.body_read_timeout,
        to_bytes(body, max_body),
    )
    .await
    {
        Ok(Ok(bytes)) => bytes,
        Ok(Err(_)) => {
            return rpc_error(
                StatusCode::PAYLOAD_TOO_LARGE,
                resp_headers,
                Value::Null,
                -32013,
                "PAYLOAD_TOO_LARGE",
                None,
            );
        }
        Err(_) => {
            return rpc_error(
                StatusCode::REQUEST_TIMEOUT,
                resp_headers,
                Value::Null,
                -32008,
                "BODY_READ_TIMEOUT",
                None,
            );
        }
    };

    let payload: Value = match serde_json::from_slice(&raw_bytes) {
        Ok(v) => v,
        Err(_) => {
            return rpc_error(
                StatusCode::BAD_REQUEST,
                resp_headers,
                Value::Null,
                -32700,
                "PARSE_ERROR",
                None,
            );
        }
    };

    let req_id = payload.get("id").cloned().unwrap_or(Value::Null);

    let hdr_method = match headers.get("mcp-method") {
        Some(v) => match v.to_str().map(str::trim) {
            Ok(s) if !s.is_empty() => Some(s.to_owned()),
            _ => {
                return rpc_error(
                    StatusCode::BAD_REQUEST,
                    resp_headers,
                    req_id,
                    -32600,
                    "INVALID_MCP_METHOD_HEADER",
                    None,
                );
            }
        },
        None => None,
    };
    let body_method = payload.get("method").and_then(Value::as_str);
    let method_owned = match (body_method, hdr_method) {
        (Some(bm), Some(hm)) if bm != hm => {
            return rpc_error(
                StatusCode::BAD_REQUEST,
                resp_headers,
                req_id,
                -32600,
                "MCP_METHOD_HEADER_MISMATCH",
                None,
            );
        }
        (Some(bm), _) => bm.to_owned(),
        (None, Some(hm)) => hm,
        (None, None) => String::new(),
    };
    let method = method_owned.as_str();

    let protocol_version = match negotiate_protocol_version(&headers, &payload, method) {
        Ok(v) => v,
        Err(msg) => {
            return rpc_error(
                StatusCode::BAD_REQUEST,
                resp_headers,
                req_id,
                -32600,
                msg,
                None,
            );
        }
    };
    resp_headers.insert(
        "mcp-protocol-version",
        HeaderValue::from_static(protocol_version.as_str()),
    );

    let incoming_session_id = match headers.get("mcp-session-id") {
        Some(v) => match v.to_str().map(str::trim) {
            Ok(s) if !s.is_empty() && s.len() <= 128 => Some(s.to_owned()),
            _ => {
                return rpc_error(
                    StatusCode::BAD_REQUEST,
                    resp_headers,
                    req_id,
                    -32600,
                    "INVALID_SESSION_ID",
                    None,
                );
            }
        },
        None => None,
    };

    if protocol_version == ProtocolVersion::V2025_11_25
        && !matches!(method, "initialize" | "server/discover")
    {
        let Some(ref sid) = incoming_session_id else {
            return rpc_error(
                StatusCode::BAD_REQUEST,
                resp_headers,
                req_id,
                -32600,
                "MISSING_SESSION_ID",
                None,
            );
        };
        if state
            .sessions
            .validate_and_touch(
                sid,
                auth_tenant.as_str(),
                method == "notifications/initialized",
            )
            .is_none()
        {
            return rpc_error(
                StatusCode::NOT_FOUND,
                resp_headers,
                req_id,
                -32004,
                "SESSION_NOT_FOUND",
                None,
            );
        }
        if let Ok(val) = HeaderValue::from_str(sid) {
            resp_headers.insert("mcp-session-id", val);
        }
    }

    match method {
        "server/discover" => {
            let mut result = json!({
                "protocolVersion": protocol_version.as_str(),
                "stateless": protocol_version == ProtocolVersion::V2026_07_28,
                "supportedProtocolVersions": [MCP_PROTOCOL_VERSION, MCP_PROTOCOL_VERSION_COMPAT],
                "serverInfo": {
                    "name": "athena-mcp",
                    "version": env!("CARGO_PKG_VERSION")
                },
                "capabilities": {
                    "tools": { "listChanged": false }
                }
            });
            if protocol_version == ProtocolVersion::V2026_07_28
                && let Some(obj) = result.as_object_mut()
            {
                obj.insert(
                    "_meta".to_owned(),
                    json!({ META_PROTOCOL_KEY: MCP_PROTOCOL_VERSION }),
                );
            }
            (
                StatusCode::OK,
                resp_headers,
                Json(json!({
                    "jsonrpc": "2.0",
                    "id": req_id,
                    "result": result
                })),
            )
        }
        "initialize" => {
            let Some((valid_id, _)) = is_valid_request_id(payload.get("id")) else {
                return rpc_error(
                    StatusCode::BAD_REQUEST,
                    resp_headers,
                    Value::Null,
                    -32600,
                    "MISSING_REQUEST_ID",
                    None,
                );
            };
            let sid = state
                .sessions
                .create(auth_tenant.as_str(), protocol_version);
            if let Ok(val) = HeaderValue::from_str(&sid) {
                resp_headers.insert("mcp-session-id", val);
            }
            let mut result = json!({
                "protocolVersion": protocol_version.as_str(),
                "serverInfo": {
                    "name": "athena-mcp",
                    "version": env!("CARGO_PKG_VERSION")
                },
                "capabilities": {
                    "tools": { "listChanged": false }
                }
            });
            if protocol_version == ProtocolVersion::V2026_07_28
                && let Some(obj) = result.as_object_mut()
            {
                obj.insert(
                    "_meta".to_owned(),
                    json!({ META_PROTOCOL_KEY: MCP_PROTOCOL_VERSION }),
                );
            }
            (
                StatusCode::OK,
                resp_headers,
                Json(json!({
                    "jsonrpc": "2.0",
                    "id": valid_id,
                    "result": result
                })),
            )
        }
        "notifications/initialized" => {
            if protocol_version == ProtocolVersion::V2025_11_25 && incoming_session_id.is_none() {
                return rpc_error(
                    StatusCode::BAD_REQUEST,
                    resp_headers,
                    req_id,
                    -32600,
                    "MISSING_SESSION_ID",
                    None,
                );
            }
            (
                StatusCode::ACCEPTED,
                resp_headers,
                Json(json!({ "status": "accepted" })),
            )
        }
        "ping" => {
            let Some((valid_id, _)) = is_valid_request_id(payload.get("id")) else {
                return rpc_error(
                    StatusCode::BAD_REQUEST,
                    resp_headers,
                    Value::Null,
                    -32600,
                    "MISSING_REQUEST_ID",
                    None,
                );
            };
            (
                StatusCode::OK,
                resp_headers,
                Json(json!({
                    "jsonrpc": "2.0",
                    "id": valid_id,
                    "result": {}
                })),
            )
        }
        "tools/list" => {
            let params = payload.get("params");
            if let Some(p) = params {
                let Some(obj) = p.as_object() else {
                    return rpc_error(
                        StatusCode::BAD_REQUEST,
                        resp_headers,
                        req_id,
                        -32602,
                        "INVALID_PARAMS",
                        None,
                    );
                };
                for k in obj.keys() {
                    if k != "cursor" {
                        return rpc_error(
                            StatusCode::BAD_REQUEST,
                            resp_headers,
                            req_id,
                            -32602,
                            "UNSUPPORTED_TOOLS_LIST_PARAM",
                            None,
                        );
                    }
                }
            }
            let offset = match params.and_then(|p| p.get("cursor")) {
                None | Some(Value::Null) => 0usize,
                Some(Value::String(c)) => match c.parse::<usize>() {
                    Ok(n) => n,
                    Err(_) => {
                        return rpc_error(
                            StatusCode::BAD_REQUEST,
                            resp_headers,
                            req_id,
                            -32602,
                            "INVALID_CURSOR",
                            None,
                        );
                    }
                },
                Some(_) => {
                    return rpc_error(
                        StatusCode::BAD_REQUEST,
                        resp_headers,
                        req_id,
                        -32602,
                        "INVALID_CURSOR",
                        None,
                    );
                }
            };
            let descriptors = default_tool_descriptors();
            if offset > descriptors.len() {
                return rpc_error(
                    StatusCode::BAD_REQUEST,
                    resp_headers,
                    req_id,
                    -32602,
                    "CURSOR_OUT_OF_RANGE",
                    None,
                );
            }
            let tools: Vec<Value> = descriptors[offset..]
                .iter()
                .map(|t| {
                    json!({
                        "name": t.name,
                        "description": t.description,
                        "inputSchema": t.input_schema()
                    })
                })
                .collect();
            let mut result = json!({
                "tools": tools,
                "ttlMs": DEFAULT_TOOLS_LIST_TTL_MS,
                "cacheScope": "server"
            });
            if protocol_version == ProtocolVersion::V2026_07_28
                && let Some(obj) = result.as_object_mut()
            {
                obj.insert(
                    "_meta".to_owned(),
                    json!({ META_PROTOCOL_KEY: MCP_PROTOCOL_VERSION }),
                );
            }
            (
                StatusCode::OK,
                resp_headers,
                Json(json!({
                    "jsonrpc": "2.0",
                    "id": req_id,
                    "result": result
                })),
            )
        }
        "tools/call" => {
            let Some((valid_id, req_id_str)) = is_valid_request_id(payload.get("id")) else {
                return rpc_error(
                    StatusCode::BAD_REQUEST,
                    resp_headers,
                    Value::Null,
                    -32600,
                    "MISSING_REQUEST_ID",
                    None,
                );
            };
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

            if let Err(code) =
                validate_body_tenant_claim(auth_tenant.as_str(), args.get("tenant_id")).and_then(
                    |()| validate_body_tenant_claim(auth_tenant.as_str(), params.get("tenant_id")),
                )
            {
                state
                    .tenant_override_rejections
                    .fetch_add(1, Ordering::AcqRel);
                return rpc_error(
                    StatusCode::FORBIDDEN,
                    resp_headers,
                    valid_id,
                    -32003,
                    code,
                    None,
                );
            }

            let skip_response_cache = args
                .get("bypass_cache")
                .and_then(Value::as_bool)
                .unwrap_or(false)
                || args
                    .get("revalidate_cached")
                    .and_then(Value::as_bool)
                    .unwrap_or(false);
            let canonical_key = canonical_tool_cache_key(tool_name, &args);
            if !skip_response_cache
                && let Some(cached) = state.cache.get(auth_tenant.as_str(), &canonical_key)
            {
                state.cache_hits.fetch_add(1, Ordering::Relaxed);
                return (
                    StatusCode::OK,
                    resp_headers,
                    Json(json!({
                        "jsonrpc": "2.0",
                        "id": valid_id,
                        "result": cached
                    })),
                );
            }

            let Ok(_conc_permit) = state.concurrency_sem.clone().try_acquire_owned() else {
                return rpc_error(
                    StatusCode::SERVICE_UNAVAILABLE,
                    resp_headers,
                    valid_id,
                    -32009,
                    "CONCURRENCY_SATURATED",
                    None,
                );
            };

            let token = CancellationToken::new();
            let inflight_key = (auth_tenant.as_str().to_owned(), req_id_str);
            let inflight_seq = state.next_inflight_seq.fetch_add(1, Ordering::Relaxed);
            {
                let mut map = state
                    .inflight
                    .lock()
                    .unwrap_or_else(std::sync::PoisonError::into_inner);
                map.insert(
                    inflight_key.clone(),
                    InflightSlot {
                        seq: inflight_seq,
                        token: token.clone(),
                    },
                );
            }
            let inflight_guard = core::mem::DropGuard::new(
                (
                    Arc::clone(&state),
                    inflight_key,
                    inflight_seq,
                    token.clone(),
                ),
                |(st, key, seq, tok)| {
                    tok.cancel();
                    let mut map = st
                        .inflight
                        .lock()
                        .unwrap_or_else(std::sync::PoisonError::into_inner);
                    if let Some(slot) = map.get(&key)
                        && slot.seq == seq
                    {
                        map.remove(&key);
                    }
                },
            );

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

            drop(inflight_guard);

            match exec_result {
                Err(McpError::Cancelled) => rpc_error(
                    StatusCode::OK,
                    resp_headers,
                    valid_id,
                    -32800,
                    "REQUEST_CANCELLED",
                    None,
                ),
                Err(McpError::WatchdogQuarantined { elapsed_ms }) => rpc_error(
                    StatusCode::OK,
                    resp_headers,
                    valid_id,
                    -32008,
                    "WATCHDOG_QUARANTINED",
                    Some(json!({ "elapsed_ms": elapsed_ms })),
                ),
                Err(McpError::Timeout(_)) => rpc_error(
                    StatusCode::GATEWAY_TIMEOUT,
                    resp_headers,
                    valid_id,
                    -32008,
                    "BACKEND_EXECUTION_TIMEOUT",
                    None,
                ),
                Err(other) => rpc_error(
                    StatusCode::INTERNAL_SERVER_ERROR,
                    resp_headers,
                    valid_id,
                    -32603,
                    other.to_string(),
                    None,
                ),
                Ok(Err(core_err)) => {
                    let msg = core_err.to_string();
                    if msg.contains("REQUEST_CANCELLED") {
                        rpc_error(
                            StatusCode::OK,
                            resp_headers,
                            valid_id,
                            -32800,
                            "REQUEST_CANCELLED",
                            None,
                        )
                    } else {
                        rpc_error(StatusCode::OK, resp_headers, valid_id, -32603, msg, None)
                    }
                }
                Ok(Ok(out)) => {
                    if !skip_response_cache && out.cache_key.is_some() {
                        let approx_bytes = serde_json::to_vec(&out.payload)
                            .map(|v| v.len())
                            .unwrap_or(128);
                        let _ = state.cache.insert(
                            auth_tenant.as_str(),
                            &canonical_key,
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
                            "id": valid_id,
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

            if let Err(code) =
                validate_body_tenant_claim(auth_tenant.as_str(), params.get("tenant_id"))
            {
                state
                    .tenant_override_rejections
                    .fetch_add(1, Ordering::AcqRel);
                return rpc_error(
                    StatusCode::FORBIDDEN,
                    resp_headers,
                    req_id,
                    -32003,
                    code,
                    None,
                );
            }

            if !target_req_id.is_empty() {
                let key = (auth_tenant.as_str().to_owned(), target_req_id);
                let tok = {
                    let map = state
                        .inflight
                        .lock()
                        .unwrap_or_else(std::sync::PoisonError::into_inner);
                    map.get(&key).map(|slot| slot.token.clone())
                };
                if let Some(t) = tok {
                    t.cancel();
                    state.cancelled_rpcs.fetch_add(1, Ordering::AcqRel);
                }
            }

            (
                StatusCode::ACCEPTED,
                resp_headers,
                Json(json!({ "status": "accepted" })),
            )
        }
        _ => rpc_error(
            StatusCode::BAD_REQUEST,
            resp_headers,
            req_id,
            -32601,
            "METHOD_NOT_FOUND",
            None,
        ),
    }
}

fn now_unix_ms() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_millis() as u64
}
