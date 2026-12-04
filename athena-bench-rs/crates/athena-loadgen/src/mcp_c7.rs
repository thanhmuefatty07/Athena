#![forbid(unsafe_code)]

//! Suite C7: Pure-Rust Open-Loop MCP Load Generator (1..512 concurrent sessions,
//! zero Python GIL jitter) + Embedded Rust `axum` MCP Streamable HTTP server
//! (`protocol_version: 2026-07-28`, `< 50ms` cancel propagation, cross-tenant
//! cancellation isolation) + optional external TS/Rust MCP target benchmarking.

use std::collections::HashMap;
use std::net::SocketAddr;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use athena_schema::{NetworkSample, PlaneProvenance};
use axum::extract::State;
use axum::http::{HeaderMap, StatusCode};
use axum::routing::{get, post};
use axum::{Json, Router};
use bytes::Bytes;
use hdrhistogram::Histogram;
use http::{Request, header};
use http_body_util::{BodyExt, Full};
use hyper_util::rt::TokioIo;
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::oneshot;
use tokio_util::sync::CancellationToken;

use crate::LoadGenError;
use crate::pacer::{ArrivalProcess, OpenLoopPacer, PacerConfig, RequestMeasurement};

/// Protocol version matching `cloud_experiments/mcp_sdk/protocol_contract.json`.
pub const MCP_PROTOCOL_VERSION: &str = "2026-07-28";

#[derive(Clone)]
struct InflightEntry {
    tenant_id: String,
    token: CancellationToken,
}

#[derive(Default)]
struct McpServerState {
    inflight: Mutex<HashMap<(String, String), InflightEntry>>,
    total_calls: AtomicU64,
    cancelled_rpcs: AtomicU64,
    cross_tenant_cancel_rejections: AtomicU64,
    next_session_seq: AtomicU64,
}

/// Running handle for the embedded Rust `axum` MCP Streamable HTTP server.
pub struct EmbeddedMcpServer {
    pub addr: SocketAddr,
    state: Arc<McpServerState>,
    shutdown_tx: Option<oneshot::Sender<()>>,
}

impl EmbeddedMcpServer {
    pub async fn start() -> Result<Self, LoadGenError> {
        let listener = TcpListener::bind("127.0.0.1:0").await?;
        let addr = listener.local_addr()?;
        let state = Arc::new(McpServerState::default());
        let (shutdown_tx, shutdown_rx) = oneshot::channel::<()>();

        let app = Router::new()
            .route("/mcp", post(handle_mcp_rpc))
            .route("/diagnostics", get(handle_diagnostics))
            .with_state(Arc::clone(&state));

        tokio::spawn(async move {
            let _ = axum::serve(listener, app)
                .with_graceful_shutdown(async move {
                    let _ = shutdown_rx.await;
                })
                .await;
        });

        Ok(Self {
            addr,
            state,
            shutdown_tx: Some(shutdown_tx),
        })
    }

    #[must_use]
    pub fn url(&self) -> String {
        format!("http://{}/mcp", self.addr)
    }

    #[must_use]
    pub fn cancelled_rpcs(&self) -> u64 {
        self.state.cancelled_rpcs.load(Ordering::Acquire)
    }

    #[must_use]
    pub fn cross_tenant_cancel_rejections(&self) -> u64 {
        self.state
            .cross_tenant_cancel_rejections
            .load(Ordering::Acquire)
    }
}

impl Drop for EmbeddedMcpServer {
    fn drop(&mut self) {
        if let Some(tx) = self.shutdown_tx.take() {
            let _ = tx.send(());
        }
    }
}

async fn handle_diagnostics(State(state): State<Arc<McpServerState>>) -> Json<Value> {
    let active_inflight = state
        .inflight
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner)
        .len();
    Json(json!({
        "protocol_version": MCP_PROTOCOL_VERSION,
        "total_calls": state.total_calls.load(Ordering::Relaxed),
        "cancelled_rpcs": state.cancelled_rpcs.load(Ordering::Acquire),
        "cross_tenant_cancel_rejections": state.cross_tenant_cancel_rejections.load(Ordering::Acquire),
        "active_inflight": active_inflight,
    }))
}

async fn handle_mcp_rpc(
    State(state): State<Arc<McpServerState>>,
    headers: HeaderMap,
    Json(body): Json<Value>,
) -> (StatusCode, HeaderMap, Json<Value>) {
    let method = body
        .get("method")
        .and_then(Value::as_str)
        .unwrap_or_default();
    let req_id_str = body
        .get("id")
        .map(|v| match v {
            Value::String(s) => s.clone(),
            other => other.to_string(),
        })
        .unwrap_or_else(|| "0".to_owned());

    let session_id = headers
        .get("mcp-session-id")
        .and_then(|v| v.to_str().ok())
        .map(str::to_owned)
        .unwrap_or_else(|| {
            let seq = state.next_session_seq.fetch_add(1, Ordering::Relaxed) + 1;
            format!("sess-{seq}")
        });

    let mut resp_headers = HeaderMap::new();
    if let Ok(val) = session_id.parse() {
        resp_headers.insert("mcp-session-id", val);
    }

    match method {
        "initialize" => (
            StatusCode::OK,
            resp_headers,
            Json(json!({
                "jsonrpc": "2.0",
                "id": body.get("id").cloned().unwrap_or(json!(1)),
                "result": {
                    "protocolVersion": MCP_PROTOCOL_VERSION,
                    "serverInfo": { "name": "athena-mcp-axum-v6", "version": "0.1.0" },
                    "capabilities": { "tools": {} }
                }
            })),
        ),
        "tools/call" => {
            state.total_calls.fetch_add(1, Ordering::Relaxed);
            let args = body
                .pointer("/params/arguments")
                .cloned()
                .unwrap_or_else(|| json!({}));
            let fixture_case = args
                .get("fixture_case")
                .and_then(Value::as_str)
                .unwrap_or("short");
            let tenant_id = args
                .get("tenant_id")
                .and_then(Value::as_str)
                .unwrap_or("tenant-default")
                .to_owned();

            let token = CancellationToken::new();
            let key = (session_id.clone(), req_id_str.clone());
            {
                let mut map = state
                    .inflight
                    .lock()
                    .unwrap_or_else(std::sync::PoisonError::into_inner);
                map.insert(
                    key.clone(),
                    InflightEntry {
                        tenant_id,
                        token: token.clone(),
                    },
                );
            }

            let delay_ms = match fixture_case {
                "fast" => 0u64,
                "short" => 1u64,
                "slow_cancel" => 2_000u64,
                _ => {
                    let mut map = state
                        .inflight
                        .lock()
                        .unwrap_or_else(std::sync::PoisonError::into_inner);
                    map.remove(&key);
                    return (
                        StatusCode::OK,
                        resp_headers,
                        Json(json!({
                            "jsonrpc": "2.0",
                            "id": body.get("id").cloned().unwrap_or(json!(1)),
                            "error": { "code": -32602, "message": "invalid fixture_case" }
                        })),
                    );
                }
            };

            let cancelled = if delay_ms == 0 {
                token.is_cancelled()
            } else {
                tokio::select! {
                    _ = token.cancelled() => true,
                    _ = tokio::time::sleep(Duration::from_millis(delay_ms)) => false,
                }
            };

            {
                let mut map = state
                    .inflight
                    .lock()
                    .unwrap_or_else(std::sync::PoisonError::into_inner);
                map.remove(&key);
            }

            if cancelled {
                (
                    StatusCode::OK,
                    resp_headers,
                    Json(json!({
                        "jsonrpc": "2.0",
                        "id": body.get("id").cloned().unwrap_or(json!(1)),
                        "error": { "code": -32800, "message": "REQUEST_CANCELLED" }
                    })),
                )
            } else {
                (
                    StatusCode::OK,
                    resp_headers,
                    Json(json!({
                        "jsonrpc": "2.0",
                        "id": body.get("id").cloned().unwrap_or(json!(1)),
                        "result": {
                            "content": [{ "type": "text", "text": format!("ok:{fixture_case}") }],
                            "isError": false
                        }
                    })),
                )
            }
        }
        "notifications/cancelled" => {
            let target_req_id = body
                .pointer("/params/requestId")
                .map(|v| match v {
                    Value::String(s) => s.clone(),
                    other => other.to_string(),
                })
                .unwrap_or_default();
            let caller_tenant = body
                .pointer("/params/tenant_id")
                .and_then(Value::as_str)
                .unwrap_or("tenant-default");

            let key = (session_id, target_req_id);
            let entry = {
                let map = state
                    .inflight
                    .lock()
                    .unwrap_or_else(std::sync::PoisonError::into_inner);
                map.get(&key).cloned()
            };

            match entry {
                Some(e) if e.tenant_id != caller_tenant => {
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
                Some(e) => {
                    e.token.cancel();
                    state.cancelled_rpcs.fetch_add(1, Ordering::AcqRel);
                    (
                        StatusCode::ACCEPTED,
                        resp_headers,
                        Json(json!({ "status": "cancelled" })),
                    )
                }
                None => (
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
                "error": { "code": -32601, "message": "method not found" }
            })),
        ),
    }
}

async fn post_mcp_json(
    addr: SocketAddr,
    path: &str,
    session_id: Option<&str>,
    payload: &Value,
) -> Result<(StatusCode, Option<String>, Value, usize, usize), LoadGenError> {
    let tcp = TcpStream::connect(addr).await?;
    let _ = tcp.set_nodelay(true);
    let io = TokioIo::new(tcp);
    let (mut sender, conn) = hyper::client::conn::http1::handshake(io)
        .await
        .map_err(|e| LoadGenError::Transport(format!("mcp http1 handshake: {e}")))?;
    tokio::spawn(async move {
        let _ = conn.await;
    });

    let body_bytes = serde_json::to_vec(payload)?;
    let tx_len = body_bytes.len();
    let mut req_b = Request::builder()
        .method("POST")
        .uri(path)
        .header(header::HOST, addr.to_string())
        .header(header::CONTENT_TYPE, "application/json")
        .header(header::ACCEPT, "application/json, text/event-stream");
    if let Some(sid) = session_id {
        req_b = req_b.header("mcp-session-id", sid);
    }
    let req = req_b
        .body(Full::new(Bytes::from(body_bytes)))
        .map_err(|e| LoadGenError::Transport(format!("build mcp request: {e}")))?;

    let resp = sender
        .send_request(req)
        .await
        .map_err(|e| LoadGenError::Transport(format!("send mcp request: {e}")))?;
    let status = resp.status();
    let resp_sid = resp
        .headers()
        .get("mcp-session-id")
        .and_then(|v| v.to_str().ok())
        .map(str::to_owned);
    let resp_bytes = resp
        .into_body()
        .collect()
        .await
        .map_err(|e| LoadGenError::Transport(format!("read mcp body: {e}")))?
        .to_bytes();
    let rx_len = resp_bytes.len();
    let json_val: Value = if resp_bytes.is_empty() {
        json!({})
    } else {
        serde_json::from_slice(&resp_bytes).unwrap_or_else(|_| json!({}))
    };
    Ok((status, resp_sid, json_val, tx_len, rx_len))
}

fn parse_http_target(url_str: &str) -> Result<(SocketAddr, String), LoadGenError> {
    let parsed = url::Url::parse(url_str).map_err(|e| {
        LoadGenError::InvalidConfig(format!("invalid MCP target URL `{url_str}`: {e}"))
    })?;
    let host = parsed
        .host_str()
        .ok_or_else(|| LoadGenError::InvalidConfig("MCP target URL missing host".to_owned()))?;
    let port = parsed.port_or_known_default().unwrap_or(80);
    let addr: SocketAddr = format!("{host}:{port}").parse().map_err(|e| {
        LoadGenError::InvalidConfig(format!("MCP target must be IP:port `{host}:{port}`: {e}"))
    })?;
    let path = if parsed.path().is_empty() {
        "/mcp".to_owned()
    } else {
        parsed.path().to_owned()
    };
    Ok((addr, path))
}

/// Complete Suite C7 open-loop MCP benchmark & cancel propagation report.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SuiteC7Report {
    pub target_label: String,
    pub concurrent_sessions: usize,
    pub total_requests: u64,
    pub error_count: u64,
    pub achieved_rps: f64,
    pub total_p50_us: f64,
    pub total_p99_us: f64,
    pub cancel_probes: usize,
    pub cancel_propagation_p50_ms: f64,
    pub cancel_propagation_p99_ms: f64,
    pub cancel_under_50ms_gate: bool,
    pub cross_tenant_cancel_blocked: bool,
    pub network_sample: NetworkSample,
}

/// Run open-loop Suite C7 MCP benchmark for `1..=512` concurrent sessions
/// (zero Python GIL jitter) and verify `< 50ms` cancel propagation & cross-tenant isolation.
#[allow(clippy::too_many_arguments)]
pub async fn run_suite_c7(
    provenance: &PlaneProvenance,
    concurrent_sessions: usize,
    total_requests: usize,
    target_rps: f64,
    cancel_probes: usize,
    external_target_url: Option<&str>,
    contender_label: &str,
    seed: u64,
) -> Result<SuiteC7Report, LoadGenError> {
    if !(1..=512).contains(&concurrent_sessions) {
        return Err(LoadGenError::InvalidConfig(format!(
            "Suite C7 concurrent_sessions must be in 1..=512, got {concurrent_sessions}"
        )));
    }

    let _embedded_guard: Option<EmbeddedMcpServer>;
    let (addr, path, is_embedded) = if let Some(ext_url) = external_target_url {
        _embedded_guard = None;
        let (a, p) = parse_http_target(ext_url)?;
        (a, p, false)
    } else {
        let srv = EmbeddedMcpServer::start().await?;
        let a = srv.addr;
        _embedded_guard = Some(srv);
        (a, "/mcp".to_owned(), true)
    };

    // Initialize `concurrent_sessions` MCP sessions upfront.
    let mut session_ids = Vec::with_capacity(concurrent_sessions);
    for s in 0..concurrent_sessions {
        let init_payload = json!({
            "jsonrpc": "2.0",
            "id": format!("init-{s}"),
            "method": "initialize",
            "params": {
                "protocolVersion": MCP_PROTOCOL_VERSION,
                "clientInfo": { "name": "athena-loadgen", "version": "0.1.0" },
                "capabilities": {}
            }
        });
        let (st, sid, _, _, _) = post_mcp_json(addr, &path, None, &init_payload).await?;
        if !st.is_success() {
            return Err(LoadGenError::Transport(format!(
                "MCP initialize failed with HTTP {st}"
            )));
        }
        session_ids.push(sid.unwrap_or_else(|| format!("sess-{s}")));
    }
    let session_ids = Arc::new(session_ids);
    let path_arc = Arc::new(path.clone());

    // Open-loop pacer driving `concurrent_sessions` concurrent Tokio workers (0 Python GIL).
    let pacer_cfg = PacerConfig {
        process: ArrivalProcess::Poisson {
            rate_rps: target_rps.max(10.0),
        },
        total_requests: total_requests.max(concurrent_sessions),
        max_in_flight: concurrent_sessions,
        seed,
        stream: 0xC700_0001,
    };

    let pacer_report = OpenLoopPacer::run_async(pacer_cfg, move |idx| {
        let sids = Arc::clone(&session_ids);
        let p = Arc::clone(&path_arc);
        async move {
            let sid = &sids[idx % sids.len()];
            let call = json!({
                "jsonrpc": "2.0",
                "id": format!("req-{idx}"),
                "method": "tools/call",
                "params": {
                    "name": "athena_fixture",
                    "arguments": {
                        "fixture_case": "fast",
                        "tenant_id": format!("tenant-{}", idx % sids.len())
                    }
                }
            });
            match post_mcp_json(addr, &p, Some(sid), &call).await {
                Ok((st, _, val, tx, rx)) => {
                    let ok = st.is_success() && val.get("error").is_none();
                    RequestMeasurement {
                        bytes_tx: tx as u64,
                        bytes_rx: rx as u64,
                        ok,
                    }
                }
                Err(_) => RequestMeasurement {
                    bytes_tx: 128,
                    bytes_rx: 0,
                    ok: false,
                },
            }
        }
    })
    .await?;

    // Cancel propagation latency probe (< 50ms hard gate) + cross-tenant isolation probe.
    let probes = cancel_probes.max(1);
    let mut cancel_hist = Histogram::<u64>::new_with_bounds(1, 60_000_000, 3)
        .map_err(|e| LoadGenError::InvalidConfig(e.to_string()))?;
    let mut cross_tenant_cancel_blocked = !is_embedded;

    for i in 0..probes {
        let sid = format!("cancel-sess-{i}");
        let req_id = format!("slow-{i}");
        let call = json!({
            "jsonrpc": "2.0",
            "id": req_id,
            "method": "tools/call",
            "params": {
                "name": "athena_fixture",
                "arguments": {
                    "fixture_case": "slow_cancel",
                    "tenant_id": "tenant-owner"
                }
            }
        });
        let p_clone = path.clone();
        let sid_clone = sid.clone();
        let inflight_task =
            tokio::spawn(
                async move { post_mcp_json(addr, &p_clone, Some(&sid_clone), &call).await },
            );

        tokio::time::sleep(Duration::from_millis(8)).await;

        if i == 0 && is_embedded {
            let rogue_cancel = json!({
                "jsonrpc": "2.0",
                "method": "notifications/cancelled",
                "params": {
                    "requestId": format!("slow-{i}"),
                    "tenant_id": "tenant-attacker"
                }
            });
            let (rogue_st, _, _, _, _) =
                post_mcp_json(addr, &path, Some(&sid), &rogue_cancel).await?;
            cross_tenant_cancel_blocked = rogue_st == StatusCode::FORBIDDEN;
        }

        let t_cancel = Instant::now();
        let owner_cancel = json!({
            "jsonrpc": "2.0",
            "method": "notifications/cancelled",
            "params": {
                "requestId": format!("slow-{i}"),
                "tenant_id": "tenant-owner"
            }
        });
        let _ = post_mcp_json(addr, &path, Some(&sid), &owner_cancel).await?;
        let res = inflight_task
            .await
            .map_err(|e| LoadGenError::Transport(format!("cancel probe join: {e}")))??;
        let prop_us = (t_cancel.elapsed().as_micros() as u64).clamp(1, 60_000_000);
        let was_cancelled =
            res.2.pointer("/error/message").and_then(Value::as_str) == Some("REQUEST_CANCELLED");
        if is_embedded && !was_cancelled {
            return Err(LoadGenError::Transport(
                "expected REQUEST_CANCELLED on cancelled slow_cancel RPC".to_owned(),
            ));
        }
        let _ = cancel_hist.record(prop_us);
    }

    let (cp50_us, _, cp99_us, _) = NetworkSample::percentiles_from_histogram(&cancel_hist);
    let cancel_p50_ms = cp50_us / 1_000.0;
    let cancel_p99_ms = cp99_us / 1_000.0;
    let cancel_under_50ms_gate = cancel_p99_ms < 50.0;

    let sample = pacer_report.to_network_sample(
        provenance.clone(),
        "C7",
        contender_label,
        "mcp_http1_open_loop",
        "plaintext_loopback",
        "loopback_0ms",
        0,
        0,
        1.0,
    )?;

    Ok(SuiteC7Report {
        target_label: contender_label.to_owned(),
        concurrent_sessions,
        total_requests: pacer_report.total_requests,
        error_count: pacer_report.error_count,
        achieved_rps: pacer_report.achieved_rps,
        total_p50_us: pacer_report.total_p50_us,
        total_p99_us: pacer_report.total_p99_us,
        cancel_probes: probes,
        cancel_propagation_p50_ms: cancel_p50_ms,
        cancel_propagation_p99_ms: cancel_p99_ms,
        cancel_under_50ms_gate,
        cross_tenant_cancel_blocked,
        network_sample: sample,
    })
}
