#![forbid(unsafe_code)]

use std::{
    borrow::Cow,
    env,
    error::Error,
    path::PathBuf,
    process::Stdio,
    sync::{
        Arc, OnceLock,
        atomic::{AtomicU64, AtomicUsize, Ordering},
    },
    time::Duration,
};

use axum::{
    Router,
    body::{Body, to_bytes},
    extract::Request,
    http::{HeaderValue, StatusCode, header::AUTHORIZATION},
    middleware::{self, Next},
    response::{IntoResponse, Response},
};
use rmcp::{
    ErrorData as McpError, RoleServer, ServerHandler, ServiceExt,
    handler::server::wrapper::Parameters,
    model::{
        CallToolResult, ContentBlock, Implementation, ProgressNotificationParam, ProtocolVersion,
        ServerCapabilities, ServerConfig,
    },
    schemars,
    service::RequestContext,
    tool, tool_handler, tool_router,
    transport::{
        stdio,
        streamable_http_server::{
            StreamableHttpServerConfig, StreamableHttpService, session::local::LocalSessionManager,
        },
    },
};
use serde::Deserialize;
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    process::Command,
};

const DEFAULT_MAX_INFLIGHT_PROBES: usize = 2;
const DEFAULT_MAX_ALLOWED_INFLIGHT_PROBES: usize = 8;
const HARD_MAX_ALLOWED_INFLIGHT_PROBES: usize = 512;
const HTTP_HEADER_READ_TIMEOUT_MS: u64 = 1_200;
const MIN_HEADER_READ_TIMEOUT_MS: u64 = 100;
const MAX_HEADER_READ_TIMEOUT_MS: u64 = 300_000;
const BACKEND_IO_TIMEOUT_MS: u64 = 1_500;

fn parse_header_read_timeout_ms(raw: Option<&str>) -> Duration {
    let ms = raw
        .and_then(|s| s.trim().parse::<u64>().ok())
        .unwrap_or(HTTP_HEADER_READ_TIMEOUT_MS)
        .clamp(MIN_HEADER_READ_TIMEOUT_MS, MAX_HEADER_READ_TIMEOUT_MS);
    Duration::from_millis(ms)
}

fn resolve_header_read_timeout() -> Duration {
    parse_header_read_timeout_ms(env::var("ATHENA_MCP_HEADER_TIMEOUT_MS").ok().as_deref())
}

fn max_allowed_inflight_probes() -> usize {
    env::var("ATHENA_MCP_MAX_INFLIGHT")
        .ok()
        .and_then(|raw| raw.parse::<usize>().ok())
        .unwrap_or(DEFAULT_MAX_ALLOWED_INFLIGHT_PROBES)
        .clamp(1, HARD_MAX_ALLOWED_INFLIGHT_PROBES)
}

struct InflightLimiter {
    active: AtomicUsize,
    max_inflight: usize,
}

struct ProbePermit {
    limiter: Arc<InflightLimiter>,
}

impl InflightLimiter {
    fn new(max_inflight: usize) -> Self {
        Self {
            active: AtomicUsize::new(0),
            max_inflight,
        }
    }

    fn try_acquire(self: &Arc<Self>) -> Option<ProbePermit> {
        self.active
            .try_update(Ordering::AcqRel, Ordering::Acquire, |current| {
                (current < self.max_inflight).then_some(current + 1)
            })
            .ok()
            .map(|_| ProbePermit {
                limiter: Arc::clone(self),
            })
    }
}

impl Drop for ProbePermit {
    fn drop(&mut self) {
        self.limiter.active.fetch_sub(1, Ordering::AcqRel);
    }
}

fn parse_max_inflight_probes() -> Result<usize, Box<dyn Error>> {
    match env::var("ATHENA_MCP_MAX_INFLIGHT") {
        Ok(raw) => parse_max_inflight_value(&raw, max_allowed_inflight_probes()),
        Err(env::VarError::NotPresent) => Ok(DEFAULT_MAX_INFLIGHT_PROBES),
        Err(_) => Err("invalid ATHENA_MCP_MAX_INFLIGHT".into()),
    }
}

fn parse_max_inflight_value(raw: &str, max_allowed: usize) -> Result<usize, Box<dyn Error>> {
    let parsed = raw
        .parse::<usize>()
        .map_err(|_| "invalid ATHENA_MCP_MAX_INFLIGHT")?;
    let bounded = max_allowed.clamp(1, HARD_MAX_ALLOWED_INFLIGHT_PROBES);
    if !(1..=bounded).contains(&parsed) {
        return Err(format!("ATHENA_MCP_MAX_INFLIGHT out of range 1..={bounded}").into());
    }
    Ok(parsed)
}

#[derive(Clone)]
struct FixtureServer {
    limiter: Arc<InflightLimiter>,
}

#[derive(Debug, Deserialize, schemars::JsonSchema)]
#[serde(rename_all = "lowercase")]
enum FixtureCase {
    Long,
    Short,
}

#[derive(Debug, Deserialize, schemars::JsonSchema)]
struct FixtureArgs {
    fixture_case: FixtureCase,
}

#[derive(Debug, Deserialize, schemars::JsonSchema)]
#[serde(deny_unknown_fields)]
struct TaskArgs {
    task_id: String,
    source_id: String,
    revision: String,
}

#[derive(Debug, Deserialize, schemars::JsonSchema)]
#[serde(deny_unknown_fields)]
struct ExpandArgs {
    task_id: String,
    source_id: String,
    revision: String,
    handle: String,
}

#[derive(Debug, Deserialize, schemars::JsonSchema)]
#[serde(deny_unknown_fields)]
struct SearchArgs {
    task_id: String,
    query: String,
}

#[tool_router]
impl FixtureServer {
    fn new(limiter: Arc<InflightLimiter>) -> Self {
        Self { limiter }
    }

    #[tool(
        description = "Run a bounded synthetic document through Athena's Rust core and return AAE output."
    )]
    async fn athena_fixture(
        &self,
        Parameters(args): Parameters<FixtureArgs>,
        context: RequestContext<RoleServer>,
    ) -> Result<CallToolResult, McpError> {
        let Some(permit) = self.limiter.try_acquire() else {
            return Ok(CallToolResult::error(vec![ContentBlock::text(
                "CORE_PROBE_ADMISSION_SATURATED".to_string(),
            )]));
        };
        let fixture_case = match args.fixture_case {
            FixtureCase::Long => "long",
            FixtureCase::Short => "short",
        };
        let result = async {
            notify_core_started(&context).await?;
            run_core_probe(fixture_case, &context, permit).await
        }
        .await;
        Ok(match result {
            Ok(payload) => CallToolResult::success(vec![ContentBlock::text(payload)]),
            Err(error) => {
                CallToolResult::error(vec![ContentBlock::text(error.message.to_string())])
            }
        })
    }

    #[tool(
        description = "Search frozen research task candidates through Athena's Rust core with supervisor-bound tenant, task and query checks. No live network access."
    )]
    async fn athena_search_task(
        &self,
        Parameters(args): Parameters<SearchArgs>,
        context: RequestContext<RoleServer>,
    ) -> Result<CallToolResult, McpError> {
        let Some(permit) = self.limiter.try_acquire() else {
            return Ok(CallToolResult::error(vec![ContentBlock::text(
                "CORE_PROBE_ADMISSION_SATURATED".to_string(),
            )]));
        };
        let result = async {
            let tenant = env::var("ATHENA_L03_TENANT")
                .ok()
                .filter(|value| !value.is_empty())
                .ok_or_else(|| McpError::internal_error("SCOPED_TASK_CONTEXT_MISSING", None))?;
            let bound_task = env::var("ATHENA_L03_BOUND_TASK")
                .ok()
                .filter(|value| !value.is_empty())
                .ok_or_else(|| McpError::internal_error("SCOPED_TASK_CONTEXT_MISSING", None))?;
            notify_core_started(&context).await?;
            let input = serde_json::to_vec(&serde_json::json!({
                "schema":"athena-task-search/1", "principal_tenant":tenant,
                "bound_task_id":bound_task, "task_id":args.task_id,
                "query":args.query
            }))
            .map_err(|_| McpError::internal_error("SCOPED_TASK_REQUEST_INVALID", None))?;
            let payload = run_core_probe_input("task-search", input, &context, permit).await?;
            if serde_json::from_str::<serde_json::Value>(&payload)
                .is_ok_and(|value| value["schema"] == "athena-task-denial/1")
            {
                return Err(McpError::internal_error("SCOPED_TASK_DENIED", None));
            }
            Ok(payload)
        }
        .await;
        Ok(match result {
            Ok(payload) => CallToolResult::success(vec![ContentBlock::text(payload)]),
            Err(error) => {
                CallToolResult::error(vec![ContentBlock::text(error.message.to_string())])
            }
        })
    }

    #[tool(
        description = "Extract a frozen research task document with supervisor-bound tenant, task and revision checks. No live network access."
    )]
    async fn athena_extract_document(
        &self,
        Parameters(args): Parameters<TaskArgs>,
        context: RequestContext<RoleServer>,
    ) -> Result<CallToolResult, McpError> {
        let Some(permit) = self.limiter.try_acquire() else {
            return Ok(CallToolResult::error(vec![ContentBlock::text(
                "CORE_PROBE_ADMISSION_SATURATED".to_string(),
            )]));
        };
        let result = async {
            let tenant = env::var("ATHENA_L03_TENANT")
                .ok()
                .filter(|value| !value.is_empty())
                .ok_or_else(|| McpError::internal_error("SCOPED_TASK_CONTEXT_MISSING", None))?;
            let bound_task = env::var("ATHENA_L03_BOUND_TASK")
                .ok()
                .filter(|value| !value.is_empty())
                .ok_or_else(|| McpError::internal_error("SCOPED_TASK_CONTEXT_MISSING", None))?;
            notify_core_started(&context).await?;
            let input = serde_json::to_vec(&serde_json::json!({
                "schema":"athena-task-extract/1", "principal_tenant":tenant,
                "bound_task_id":bound_task, "task_id":args.task_id,
                "source_id":args.source_id, "expected_revision":args.revision
            }))
            .map_err(|_| McpError::internal_error("SCOPED_TASK_REQUEST_INVALID", None))?;
            let payload = run_core_probe_input("task-export", input, &context, permit).await?;
            if serde_json::from_str::<serde_json::Value>(&payload)
                .is_ok_and(|value| value["schema"] == "athena-task-denial/1")
            {
                return Err(McpError::internal_error("SCOPED_TASK_DENIED", None));
            }
            Ok(payload)
        }
        .await;
        Ok(match result {
            Ok(payload) => CallToolResult::success(vec![ContentBlock::text(payload)]),
            Err(error) => {
                CallToolResult::error(vec![ContentBlock::text(error.message.to_string())])
            }
        })
    }

    #[tool(
        description = "Expand a compact evidence handle through Athena's Rust core with supervisor-bound tenant, task, revision and handle checks."
    )]
    async fn athena_expand_handle(
        &self,
        Parameters(args): Parameters<ExpandArgs>,
        context: RequestContext<RoleServer>,
    ) -> Result<CallToolResult, McpError> {
        let Some(permit) = self.limiter.try_acquire() else {
            return Ok(CallToolResult::error(vec![ContentBlock::text(
                "CORE_PROBE_ADMISSION_SATURATED".to_string(),
            )]));
        };
        let result = async {
            let tenant = env::var("ATHENA_L03_TENANT")
                .ok()
                .filter(|value| !value.is_empty())
                .ok_or_else(|| McpError::internal_error("SCOPED_TASK_CONTEXT_MISSING", None))?;
            let bound_task = env::var("ATHENA_L03_BOUND_TASK")
                .ok()
                .filter(|value| !value.is_empty())
                .ok_or_else(|| McpError::internal_error("SCOPED_TASK_CONTEXT_MISSING", None))?;
            notify_core_started(&context).await?;
            let input = serde_json::to_vec(&serde_json::json!({
                "schema":"athena-task-expand/1", "principal_tenant":tenant,
                "bound_task_id":bound_task, "task_id":args.task_id,
                "source_id":args.source_id, "expected_revision":args.revision,
                "handle":args.handle
            }))
            .map_err(|_| McpError::internal_error("SCOPED_TASK_REQUEST_INVALID", None))?;
            let payload = run_core_probe_input("task-expand", input, &context, permit).await?;
            if serde_json::from_str::<serde_json::Value>(&payload)
                .is_ok_and(|value| value["schema"] == "athena-task-denial/1")
            {
                return Err(McpError::internal_error("SCOPED_TASK_DENIED", None));
            }
            Ok(payload)
        }
        .await;
        Ok(match result {
            Ok(payload) => CallToolResult::success(vec![ContentBlock::text(payload)]),
            Err(error) => {
                CallToolResult::error(vec![ContentBlock::text(error.message.to_string())])
            }
        })
    }
}

#[tool_handler]
impl ServerHandler for FixtureServer {
    fn get_info(&self) -> ServerConfig {
        ServerConfig::new(ServerCapabilities::builder().enable_tools().build())
            .with_server_info(Implementation::new("athena-mcp-fixture", "0.1.0"))
            .with_protocol_version(ProtocolVersion::V_2026_07_28)
    }

    fn supported_protocol_versions(&self) -> Cow<'static, [ProtocolVersion]> {
        Cow::Borrowed(&[ProtocolVersion::V_2026_07_28])
    }
}

fn core_fixture_input(fixture_case: &str) -> Result<Vec<u8>, McpError> {
    static FIXTURES: OnceLock<Option<serde_json::Value>> = OnceLock::new();
    let fixtures = FIXTURES
        .get_or_init(|| serde_json::from_str(include_str!("../../core_fixtures.json")).ok())
        .as_ref()
        .ok_or_else(|| McpError::internal_error("pinned core fixtures must be valid JSON", None))?;
    let input = fixtures
        .get(fixture_case)
        .and_then(|fixture| fixture.get("input"))
        .ok_or_else(|| McpError::invalid_params("unknown fixture case", None))?;
    serde_json::to_vec(input)
        .map_err(|_| McpError::internal_error("core fixture serialization failed", None))
}

async fn notify_core_started(context: &RequestContext<RoleServer>) -> Result<(), McpError> {
    if let Some(progress_token) = context.meta.get_progress_token() {
        context
            .peer
            .notify_progress(
                ProgressNotificationParam::new(progress_token, 0.0)
                    .with_message("Core operation started"),
            )
            .await
            .map_err(|_| McpError::internal_error("MCP_PROGRESS_SEND_FAILED", None))?;
    }
    Ok(())
}

async fn run_core_probe(
    fixture_case: &str,
    context: &RequestContext<RoleServer>,
    permit: ProbePermit,
) -> Result<String, McpError> {
    run_core_probe_input("export", core_fixture_input(fixture_case)?, context, permit).await
}

async fn run_core_probe_input(
    stage: &'static str,
    input: Vec<u8>,
    context: &RequestContext<RoleServer>,
    _permit: ProbePermit,
) -> Result<String, McpError> {
    const MAX_INPUT_BYTES: usize = 131_072;
    const MAX_OUTPUT_BYTES: usize = 131_072;
    let executable = env::var_os("ATHENA_CORE_PROBE_BIN")
        .map(PathBuf::from)
        .filter(|path| path.is_file())
        .ok_or_else(|| McpError::internal_error("core probe executable is unavailable", None))?;
    if input.len() > MAX_INPUT_BYTES {
        return Err(McpError::internal_error(
            "core fixture exceeds input limit",
            None,
        ));
    }
    let mut command = Command::new(executable);
    command
        .args([stage, "-", "0"])
        .env_clear()
        .env("RUST_LOG", "off")
        .kill_on_drop(true)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::null());
    for key in [
        "PATH",
        "SystemRoot",
        "WINDIR",
        "TEMP",
        "TMP",
        "LANG",
        "LC_ALL",
    ] {
        if let Some(value) = env::var_os(key) {
            command.env(key, value);
        }
    }
    let mut child = command
        .spawn()
        .map_err(|_| McpError::internal_error("core probe could not start", None))?;
    let result = tokio::select! {
        result = tokio::time::timeout(Duration::from_secs(5), async {
            let mut stdin = child
                .stdin
                .take()
                .ok_or_else(|| McpError::internal_error("CORE_PROBE_INPUT_FAILED", None))?;
            let mut stdout = child
                .stdout
                .take()
                .ok_or_else(|| McpError::internal_error("CORE_PROBE_OUTPUT_FAILED", None))?;
            let ((), output) = tokio::try_join!(
                async move {
                    stdin
                        .write_all(&input)
                        .await
                        .map_err(|_| McpError::internal_error("CORE_PROBE_INPUT_FAILED", None))?;
                    drop(stdin);
                    Ok::<(), McpError>(())
                },
                async move {
                    let mut output = Vec::new();
                    let mut chunk = [0_u8; 8192];
                    loop {
                        let remaining = (MAX_OUTPUT_BYTES - output.len() + 1).min(chunk.len());
                        let count = stdout
                            .read(&mut chunk[..remaining])
                            .await
                            .map_err(|_| McpError::internal_error("CORE_PROBE_OUTPUT_FAILED", None))?;
                        if count == 0 {
                            break;
                        }
                        if count > MAX_OUTPUT_BYTES - output.len() {
                            return Err(McpError::internal_error(
                                "CORE_PROBE_OUTPUT_TOO_LARGE",
                                None,
                            ));
                        }
                        output.extend_from_slice(&chunk[..count]);
                    }
                    Ok::<Vec<u8>, McpError>(output)
                }
            )?;
            let status = child
                .wait()
                .await
                .map_err(|_| McpError::internal_error("CORE_PROBE_FAILED", None))?;
            if !status.success() {
                return Err(McpError::internal_error("CORE_PROBE_FAILED", None));
            }
            Ok(output)
        }) => result.unwrap_or_else(|_| Err(McpError::internal_error("CORE_PROBE_TIMEOUT", None))),
        _ = context.ct.cancelled() => Err(McpError::internal_error("CORE_PROBE_CANCELLED", None)),
    };
    if result.is_err() {
        if child
            .try_wait()
            .map_err(|_| McpError::internal_error("CORE_PROBE_CLEANUP_FAILED", None))?
            .is_none()
        {
            let _ = child.kill().await;
        }
        child
            .wait()
            .await
            .map_err(|_| McpError::internal_error("CORE_PROBE_CLEANUP_FAILED", None))?;
    }
    let text = String::from_utf8(result?)
        .map_err(|_| McpError::internal_error("CORE_PROBE_OUTPUT_INVALID_UTF8", None))?;
    if !text.ends_with('\n') {
        return Err(McpError::internal_error("CORE_PROBE_OUTPUT_INVALID", None));
    }
    Ok(text)
}

async fn authorize(request: Request<Body>, next: Next) -> Response {
    let expected = match env::var("ATHENA_L03_AUTH_TOKEN") {
        Ok(value) if !value.is_empty() => format!("Bearer {value}"),
        _ => return StatusCode::SERVICE_UNAVAILABLE.into_response(),
    };
    let supplied = request
        .headers()
        .get(AUTHORIZATION)
        .and_then(|value| value.to_str().ok())
        .unwrap_or("");
    if !constant_time_eq(supplied.as_bytes(), expected.as_bytes()) {
        return StatusCode::UNAUTHORIZED.into_response();
    }
    next.run(request).await
}

async fn require_modern_protocol(request: Request<Body>, next: Next) -> Response {
    let request_version = request
        .headers()
        .get("mcp-protocol-version")
        .and_then(|value| value.to_str().ok());
    if request_version == Some("2026-07-28") {
        return next.run(request).await;
    }

    let requested_version = request_version.map(str::to_owned);
    let (_, body) = request.into_parts();
    let body = match to_bytes(body, 65_536).await {
        Ok(body) => body,
        Err(_) => return StatusCode::PAYLOAD_TOO_LARGE.into_response(),
    };
    let request_id = serde_json::from_slice::<serde_json::Value>(&body)
        .ok()
        .and_then(|value| value.get("id").cloned())
        .unwrap_or(serde_json::Value::Null);
    let body = serde_json::to_vec(&serde_json::json!({
        "jsonrpc": "2.0",
        "id": request_id,
        "error": {
            "code": -32022,
            "message": "Unsupported protocol version",
            "data": {
                "requested": requested_version,
                "supported": ["2026-07-28"]
            }
        }
    }))
    .unwrap_or_else(|_| {
        br#"{"jsonrpc":"2.0","id":null,"error":{"code":-32603,"message":"Internal error"}}"#
            .to_vec()
    });
    let mut response = StatusCode::BAD_REQUEST.into_response();
    response
        .headers_mut()
        .insert("content-type", HeaderValue::from_static("application/json"));
    *response.body_mut() = Body::from(body);
    response
}

fn sha256_digest(data: &[u8]) -> [u8; 32] {
    const K: [u32; 64] = [
        0x428a2f98, 0x71374491, 0xb5c0fbcf, 0xe9b5dba5, 0x3956c25b, 0x59f111f1, 0x923f82a4,
        0xab1c5ed5, 0xd807aa98, 0x12835b01, 0x243185be, 0x550c7dc3, 0x72be5d74, 0x80deb1fe,
        0x9bdc06a7, 0xc19bf174, 0xe49b69c1, 0xefbe4786, 0x0fc19dc6, 0x240ca1cc, 0x2de92c6f,
        0x4a7484aa, 0x5cb0a9dc, 0x76f988da, 0x983e5152, 0xa831c66d, 0xb00327c8, 0xbf597fc7,
        0xc6e00bf3, 0xd5a79147, 0x06ca6351, 0x14292967, 0x27b70a85, 0x2e1b2138, 0x4d2c6dfc,
        0x53380d13, 0x650a7354, 0x766a0abb, 0x81c2c92e, 0x92722c85, 0xa2bfe8a1, 0xa81a664b,
        0xc24b8b70, 0xc76c51a3, 0xd192e819, 0xd6990624, 0xf40e3585, 0x106aa070, 0x19a4c116,
        0x1e376c08, 0x2748774c, 0x34b0bcb5, 0x391c0cb3, 0x4ed8aa4a, 0x5b9cca4f, 0x682e6ff3,
        0x748f82ee, 0x78a5636f, 0x84c87814, 0x8cc70208, 0x90befffa, 0xa4506ceb, 0xbef9a3f7,
        0xc67178f2,
    ];
    let mut state: [u32; 8] = [
        0x6a09e667, 0xbb67ae85, 0x3c6ef372, 0xa54ff53a, 0x510e527f, 0x9b05688c, 0x1f83d9ab,
        0x5be0cd19,
    ];
    let bit_len = (data.len() as u64).wrapping_mul(8);
    let mut padded = Vec::with_capacity((data.len() + 9).div_ceil(64) * 64);
    padded.extend_from_slice(data);
    padded.push(0x80);
    while (padded.len() + 8) % 64 != 0 {
        padded.push(0);
    }
    padded.extend_from_slice(&bit_len.to_be_bytes());
    for block in padded.as_chunks::<64>().0 {
        let mut w = [0_u32; 64];
        for (idx, word) in block.as_chunks::<4>().0.iter().enumerate() {
            w[idx] = u32::from_be_bytes(*word);
        }
        for i in 16..64 {
            let s0 = w[i - 15].rotate_right(7) ^ w[i - 15].rotate_right(18) ^ (w[i - 15] >> 3);
            let s1 = w[i - 2].rotate_right(17) ^ w[i - 2].rotate_right(19) ^ (w[i - 2] >> 10);
            w[i] = w[i - 16]
                .wrapping_add(s0)
                .wrapping_add(w[i - 7])
                .wrapping_add(s1);
        }
        let [mut a, mut b, mut c, mut d, mut e, mut f, mut g, mut h] = state;
        for i in 0..64 {
            let s1 = e.rotate_right(6) ^ e.rotate_right(11) ^ e.rotate_right(25);
            let ch = (e & f) ^ ((!e) & g);
            let temp1 = h
                .wrapping_add(s1)
                .wrapping_add(ch)
                .wrapping_add(K[i])
                .wrapping_add(w[i]);
            let s0 = a.rotate_right(2) ^ a.rotate_right(13) ^ a.rotate_right(22);
            let maj = (a & b) ^ (a & c) ^ (b & c);
            let temp2 = s0.wrapping_add(maj);
            h = g;
            g = f;
            f = e;
            e = d.wrapping_add(temp1);
            d = c;
            c = b;
            b = a;
            a = temp1.wrapping_add(temp2);
        }
        for (slot, addend) in state.iter_mut().zip([a, b, c, d, e, f, g, h]) {
            *slot = slot.wrapping_add(addend);
        }
    }
    let mut out = [0_u8; 32];
    for (dst, word) in out.as_chunks_mut::<4>().0.iter_mut().zip(state) {
        *dst = word.to_be_bytes();
    }
    out
}

fn constant_time_eq(left: &[u8], right: &[u8]) -> bool {
    let left_digest = sha256_digest(left);
    let right_digest = sha256_digest(right);
    left_digest
        .iter()
        .zip(right_digest.iter())
        .fold(0_u8, |difference, (a, b)| difference | (a ^ b))
        == 0
}

#[derive(Clone, Debug, PartialEq, Eq, Hash)]
struct CanonicalOrigin {
    scheme: String,
    host: String,
    port: u16,
}

impl CanonicalOrigin {
    fn parse(raw: &str) -> Option<Self> {
        if raw.is_empty()
            || raw.eq_ignore_ascii_case("null")
            || raw
                .bytes()
                .any(|b| b.is_ascii_whitespace() || b.is_ascii_control())
        {
            return None;
        }
        let (scheme_raw, authority) = raw.split_once("://")?;
        let scheme = scheme_raw.to_ascii_lowercase();
        let default_port = match scheme.as_str() {
            "http" => 80_u16,
            "https" => 443_u16,
            _ => return None,
        };
        if authority.is_empty()
            || authority
                .bytes()
                .any(|b| matches!(b, b'/' | b'?' | b'#' | b'@' | b'\\'))
        {
            return None;
        }
        let (host, port) = if let Some(rest) = authority.strip_prefix('[') {
            let close_idx = rest.find(']')?;
            let ipv6_str = &rest[..close_idx];
            if ipv6_str.is_empty() {
                return None;
            }
            let ipv6: std::net::Ipv6Addr = ipv6_str.parse().ok()?;
            let after = &rest[close_idx + 1..];
            let port = if after.is_empty() {
                default_port
            } else {
                parse_strict_port(after.strip_prefix(':')?)?
            };
            (format!("[{ipv6}]"), port)
        } else {
            let (host_part, port) = match authority.rsplit_once(':') {
                Some((h, port_str)) => (h, parse_strict_port(port_str)?),
                None => (authority, default_port),
            };
            if host_part.is_empty()
                || host_part.contains(':')
                || !host_part
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'.' | b'_'))
            {
                return None;
            }
            let normalized_host = match host_part.parse::<std::net::Ipv4Addr>() {
                Ok(ipv4) => ipv4.to_string(),
                Err(_) => host_part.to_ascii_lowercase(),
            };
            (normalized_host, port)
        };
        Some(Self { scheme, host, port })
    }

    fn to_rmcp_origin(&self) -> String {
        format!("{}://{}:{}", self.scheme, self.host, self.port)
    }

    fn host_port(&self) -> String {
        format!("{}:{}", self.host, self.port)
    }

    fn is_default_scheme_port(&self) -> bool {
        (self.scheme == "http" && self.port == 80) || (self.scheme == "https" && self.port == 443)
    }
}

fn parse_strict_port(port_str: &str) -> Option<u16> {
    if port_str.is_empty() || !port_str.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    let port: u16 = port_str.parse().ok()?;
    (port > 0).then_some(port)
}

struct CanonicalAuthority {
    host: String,
    port: Option<u16>,
}

impl CanonicalAuthority {
    fn formatted(&self) -> String {
        match self.port {
            Some(p) => format!("{}:{p}", self.host),
            None => self.host.clone(),
        }
    }
}

fn canonicalize_authority_host(raw_authority: &str) -> Option<CanonicalAuthority> {
    if raw_authority.is_empty()
        || raw_authority.bytes().any(|b| {
            b.is_ascii_whitespace()
                || b.is_ascii_control()
                || matches!(b, b'/' | b'?' | b'#' | b'@' | b'\\')
        })
    {
        return None;
    }
    if let Some(rest) = raw_authority.strip_prefix('[') {
        let close_idx = rest.find(']')?;
        let ipv6_str = &rest[..close_idx];
        if ipv6_str.is_empty() {
            return None;
        }
        let ipv6: std::net::Ipv6Addr = ipv6_str.parse().ok()?;
        let after = &rest[close_idx + 1..];
        let port = if after.is_empty() {
            None
        } else {
            Some(parse_strict_port(after.strip_prefix(':')?)?)
        };
        Some(CanonicalAuthority {
            host: format!("[{ipv6}]"),
            port,
        })
    } else {
        let (host_part, port) = match raw_authority.rsplit_once(':') {
            Some((h, port_str)) => (h, Some(parse_strict_port(port_str)?)),
            None => (raw_authority, None),
        };
        if host_part.is_empty()
            || host_part.contains(':')
            || !host_part
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'.' | b'_'))
        {
            return None;
        }
        let host = match host_part.parse::<std::net::Ipv4Addr>() {
            Ok(ipv4) => ipv4.to_string(),
            Err(_) => host_part.to_ascii_lowercase(),
        };
        Some(CanonicalAuthority { host, port })
    }
}

#[derive(Clone, Debug)]
struct OriginPolicy {
    allowed: std::collections::HashSet<CanonicalOrigin>,
    allowed_hosts: std::collections::BTreeSet<String>,
    default_port_bare_hosts: std::collections::BTreeSet<String>,
    allow_missing_origin: bool,
}

impl OriginPolicy {
    fn for_bind_and_config(
        bind_ip: std::net::IpAddr,
        port: u16,
        configured_csv: Option<&str>,
        require_origin: bool,
    ) -> Result<Self, String> {
        let mut allowed = std::collections::HashSet::new();
        let mut default_port_bare_hosts = std::collections::BTreeSet::new();
        if let Some(csv) = configured_csv.map(str::trim).filter(|s| !s.is_empty()) {
            for item in csv.split(',') {
                let trimmed = item.trim();
                if trimmed.is_empty() {
                    continue;
                }
                let parsed = CanonicalOrigin::parse(trimmed)
                    .ok_or_else(|| format!("invalid configured origin: {trimmed}"))?;
                if parsed.is_default_scheme_port() {
                    default_port_bare_hosts.insert(parsed.host.clone());
                }
                allowed.insert(parsed);
            }
            if allowed.is_empty() {
                return Err("ATHENA_MCP_ALLOWED_ORIGINS produced an empty allowlist".into());
            }
        } else {
            if bind_ip.is_unspecified() {
                return Err(
                    "unspecified bind address requires explicit ATHENA_MCP_ALLOWED_ORIGINS".into(),
                );
            }
            if port == 0 {
                return Err("resolved listener port must be non-zero".into());
            }
            let bound_raw = match bind_ip {
                std::net::IpAddr::V4(v4) => format!("http://{v4}:{port}"),
                std::net::IpAddr::V6(v6) => format!("http://[{v6}]:{port}"),
            };
            allowed.insert(
                CanonicalOrigin::parse(&bound_raw)
                    .ok_or_else(|| format!("invalid bound origin {bound_raw}"))?,
            );
            if bind_ip.is_loopback() {
                for host in ["127.0.0.1", "localhost", "[::1]"] {
                    let raw = format!("http://{host}:{port}");
                    allowed.insert(
                        CanonicalOrigin::parse(&raw)
                            .ok_or_else(|| format!("invalid loopback origin {raw}"))?,
                    );
                }
            }
        }
        let mut allowed_hosts = std::collections::BTreeSet::new();
        for orig in &allowed {
            allowed_hosts.insert(orig.host_port());
        }
        Ok(Self {
            allowed,
            allowed_hosts,
            default_port_bare_hosts,
            allow_missing_origin: !require_origin,
        })
    }

    fn from_env(bind_ip: std::net::IpAddr, port: u16) -> Result<Self, String> {
        let configured = env::var("ATHENA_MCP_ALLOWED_ORIGINS").ok();
        let require_origin = env::var("ATHENA_MCP_REQUIRE_ORIGIN").ok().is_some_and(|v| {
            matches!(v.trim().to_ascii_lowercase().as_str(), "1" | "true" | "yes")
        });
        Self::for_bind_and_config(bind_ip, port, configured.as_deref(), require_origin)
    }

    fn verify_host_header(&self, request: &mut Request<Body>) -> Result<(), StatusCode> {
        let (has_host_header, canonical_host) = {
            let headers = request.headers();
            let mut host_iter = headers.get_all(axum::http::header::HOST).iter();
            let authority = if let Some(first_host) = host_iter.next() {
                if host_iter.next().is_some() {
                    return Err(StatusCode::FORBIDDEN);
                }
                let raw_host = first_host.to_str().map_err(|_| StatusCode::BAD_REQUEST)?;
                canonicalize_authority_host(raw_host).ok_or(StatusCode::BAD_REQUEST)?
            } else if let Some(auth) = request.uri().authority() {
                canonicalize_authority_host(auth.as_str()).ok_or(StatusCode::BAD_REQUEST)?
            } else {
                return Err(StatusCode::BAD_REQUEST);
            };
            let host_allowed = match authority.port {
                Some(_) => self.allowed_hosts.contains(&authority.formatted()),
                None => self.default_port_bare_hosts.contains(&authority.host),
            };
            if !host_allowed {
                return Err(StatusCode::FORBIDDEN);
            }
            (
                headers.contains_key(axum::http::header::HOST),
                authority.formatted(),
            )
        };
        if has_host_header && let Ok(hv) = HeaderValue::from_str(&canonical_host) {
            request.headers_mut().insert(axum::http::header::HOST, hv);
        }
        Ok(())
    }

    fn verify_and_normalize_request(&self, request: &mut Request<Body>) -> Result<(), StatusCode> {
        self.verify_host_header(request)?;
        let headers = request.headers();
        let mut iter = headers.get_all(axum::http::header::ORIGIN).iter();
        let Some(first) = iter.next() else {
            return if self.allow_missing_origin {
                Ok(())
            } else {
                Err(StatusCode::FORBIDDEN)
            };
        };
        if iter.next().is_some() {
            return Err(StatusCode::FORBIDDEN);
        }
        let Ok(raw) = first.to_str() else {
            return Err(StatusCode::FORBIDDEN);
        };
        let Some(candidate) = CanonicalOrigin::parse(raw) else {
            return Err(StatusCode::FORBIDDEN);
        };
        if !self.allowed.contains(&candidate) {
            return Err(StatusCode::FORBIDDEN);
        }
        let canonical_hv = HeaderValue::from_str(&candidate.to_rmcp_origin())
            .map_err(|_| StatusCode::FORBIDDEN)?;
        request
            .headers_mut()
            .insert(axum::http::header::ORIGIN, canonical_hv);
        Ok(())
    }

    fn rmcp_allowed_origins(&self) -> Vec<String> {
        let mut out: Vec<String> = self
            .allowed
            .iter()
            .map(CanonicalOrigin::to_rmcp_origin)
            .collect();
        out.sort();
        out
    }

    fn rmcp_allowed_hosts(&self, _bind_ip: std::net::IpAddr) -> Vec<String> {
        let mut out: std::collections::BTreeSet<String> = self.allowed_hosts.clone();
        for bare in &self.default_port_bare_hosts {
            out.insert(bare.clone());
        }
        out.into_iter().collect()
    }
}

fn resolve_bind_ip_from_env() -> Result<std::net::IpAddr, String> {
    match env::var("ATHENA_MCP_BIND_HOST") {
        Ok(raw) if !raw.trim().is_empty() => raw
            .trim()
            .parse::<std::net::IpAddr>()
            .map_err(|e| format!("invalid ATHENA_MCP_BIND_HOST '{raw}': {e}")),
        _ => Ok(std::net::IpAddr::V4(std::net::Ipv4Addr::LOCALHOST)),
    }
}

struct HeaderTimeoutStream {
    inner: tokio::net::TcpStream,
    header_timeout: Duration,
    header_deadline: Option<std::pin::Pin<Box<tokio::time::Sleep>>>,
    crlf_state: u8,
    response_written: bool,
}

impl HeaderTimeoutStream {
    fn new(inner: tokio::net::TcpStream, header_timeout: Duration) -> Self {
        let _ = inner.set_nodelay(true);
        Self {
            inner,
            header_timeout,
            header_deadline: Some(Box::pin(tokio::time::sleep(header_timeout))),
            crlf_state: 0,
            response_written: false,
        }
    }
}

impl tokio::io::AsyncRead for HeaderTimeoutStream {
    fn poll_read(
        mut self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
        buf: &mut tokio::io::ReadBuf<'_>,
    ) -> std::task::Poll<std::io::Result<()>> {
        let prev_len = buf.filled().len();
        match std::pin::Pin::new(&mut self.inner).poll_read(cx, buf) {
            std::task::Poll::Ready(Ok(())) => {
                let newly_read_len = buf.filled().len().saturating_sub(prev_len);
                if newly_read_len > 0 {
                    if self.response_written && self.crlf_state == 4 {
                        self.response_written = false;
                        self.crlf_state = 0;
                        self.header_deadline =
                            Some(Box::pin(tokio::time::sleep(self.header_timeout)));
                    }
                    let mut st = self.crlf_state;
                    if st < 4 {
                        for &b in &buf.filled()[prev_len..] {
                            st = match (st, b) {
                                (0, b'\r') => 1,
                                (1, b'\r') => 1,
                                (1, b'\n') => 2,
                                (2, b'\r') => 3,
                                (3, b'\r') => 1,
                                (3, b'\n') => 4,
                                _ => 0,
                            };
                            if st == 4 {
                                break;
                            }
                        }
                        self.crlf_state = st;
                        if st == 4 {
                            self.header_deadline = None;
                        }
                    }
                }
                std::task::Poll::Ready(Ok(()))
            }
            std::task::Poll::Ready(Err(err)) => std::task::Poll::Ready(Err(err)),
            std::task::Poll::Pending => {
                if let Some(deadline) = self.header_deadline.as_mut()
                    && deadline.as_mut().poll(cx).is_ready()
                {
                    return std::task::Poll::Ready(Err(std::io::Error::new(
                        std::io::ErrorKind::TimedOut,
                        "http header read timeout",
                    )));
                }
                std::task::Poll::Pending
            }
        }
    }
}

impl tokio::io::AsyncWrite for HeaderTimeoutStream {
    fn poll_write(
        mut self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
        buf: &[u8],
    ) -> std::task::Poll<std::io::Result<usize>> {
        let res = std::pin::Pin::new(&mut self.inner).poll_write(cx, buf);
        if matches!(res, std::task::Poll::Ready(Ok(n)) if n > 0) {
            self.response_written = true;
        }
        res
    }

    fn poll_flush(
        mut self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
    ) -> std::task::Poll<std::io::Result<()>> {
        std::pin::Pin::new(&mut self.inner).poll_flush(cx)
    }

    fn poll_shutdown(
        mut self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
    ) -> std::task::Poll<std::io::Result<()>> {
        std::pin::Pin::new(&mut self.inner).poll_shutdown(cx)
    }

    fn is_write_vectored(&self) -> bool {
        self.inner.is_write_vectored()
    }

    fn poll_write_vectored(
        mut self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
        bufs: &[std::io::IoSlice<'_>],
    ) -> std::task::Poll<std::io::Result<usize>> {
        let res = std::pin::Pin::new(&mut self.inner).poll_write_vectored(cx, bufs);
        if matches!(res, std::task::Poll::Ready(Ok(n)) if n > 0) {
            self.response_written = true;
        }
        res
    }
}

struct HeaderTimeoutListener {
    inner: tokio::net::TcpListener,
    header_timeout: Duration,
}

impl HeaderTimeoutListener {
    fn new(inner: tokio::net::TcpListener, header_timeout: Duration) -> Self {
        Self {
            inner,
            header_timeout,
        }
    }
}

impl axum::serve::Listener for HeaderTimeoutListener {
    type Io = HeaderTimeoutStream;
    type Addr = std::net::SocketAddr;

    async fn accept(&mut self) -> (Self::Io, Self::Addr) {
        loop {
            match self.inner.accept().await {
                Ok((stream, addr)) => {
                    return (HeaderTimeoutStream::new(stream, self.header_timeout), addr);
                }
                Err(_) => {
                    tokio::time::sleep(Duration::from_millis(20)).await;
                }
            }
        }
    }

    fn local_addr(&self) -> std::io::Result<Self::Addr> {
        self.inner.local_addr()
    }
}

async fn enforce_origin_policy(
    policy: Arc<OriginPolicy>,
    mut request: Request<Body>,
    next: Next,
) -> Response {
    if let Err(code) = policy.verify_and_normalize_request(&mut request) {
        return code.into_response();
    }
    next.run(request).await
}

async fn run_http(port: u16, limiter: Arc<InflightLimiter>) -> Result<(), Box<dyn Error>> {
    let bind_ip = resolve_bind_ip_from_env()?;
    let listener = tokio::net::TcpListener::bind((bind_ip, port)).await?;
    let bound_port = listener.local_addr()?.port();
    let policy = Arc::new(OriginPolicy::from_env(bind_ip, bound_port)?);
    let config = StreamableHttpServerConfig::default()
        .with_legacy_session_mode(false)
        .with_stateless_protocol_metadata_required(true)
        .with_json_response(true)
        .with_sse_keep_alive(None)
        .with_max_request_body_bytes(65_536)
        .with_allowed_hosts(policy.rmcp_allowed_hosts(bind_ip))
        .with_allowed_origins(policy.rmcp_allowed_origins())
        .enforce_origin_validation();
    let service = StreamableHttpService::new(
        move || Ok(FixtureServer::new(Arc::clone(&limiter))),
        LocalSessionManager::default().into(),
        config,
    );
    let mw_policy = Arc::clone(&policy);
    let app = Router::new()
        .nest_service("/mcp", service)
        .layer(middleware::from_fn(require_modern_protocol))
        .layer(middleware::from_fn(move |req, next| {
            let pol = Arc::clone(&mw_policy);
            enforce_origin_policy(pol, req, next)
        }))
        .layer(middleware::from_fn(authorize));
    let bounded_listener = HeaderTimeoutListener::new(listener, resolve_header_read_timeout());
    eprintln!("MCP_READY {bound_port}");
    axum::serve(bounded_listener, app).await?;
    Ok(())
}

#[derive(Clone)]
struct InflightCallEntry {
    call_seq: u64,
    ct: tokio_util::sync::CancellationToken,
    daemon_req_id: String,
}

struct PersistentGatewayState {
    limiter: Arc<InflightLimiter>,
    origin_policy: OriginPolicy,
    engine_addr: Option<std::net::SocketAddr>,
    engine_auth_token: Option<String>,
    conn_pool: std::sync::Mutex<Vec<tokio::net::TcpStream>>,
    warm_short: String,
    warm_long: String,
    inflight_cancellations:
        std::sync::Mutex<std::collections::HashMap<(String, String), InflightCallEntry>>,
    next_call_seq: AtomicU64,
    distinct_tenants: std::sync::Mutex<std::collections::HashSet<String>>,
    active_handlers: AtomicUsize,
    peak_active_handlers: AtomicUsize,
    total_admitted_rpcs: AtomicUsize,
    cancelled_rpcs: AtomicUsize,
    cancelled_notifications_received: AtomicUsize,
    cross_tenant_cancel_rejections: AtomicUsize,
}

struct ActiveCallGuard {
    state: Arc<PersistentGatewayState>,
    tenant: String,
    req_id: String,
    daemon_req_id: String,
    call_seq: u64,
    completed: bool,
}

impl ActiveCallGuard {
    fn register(
        state: &Arc<PersistentGatewayState>,
        tenant: String,
        req_id: String,
        ct: tokio_util::sync::CancellationToken,
    ) -> Self {
        let cur = state.active_handlers.fetch_add(1, Ordering::AcqRel) + 1;
        state.peak_active_handlers.fetch_max(cur, Ordering::AcqRel);
        let call_seq = state.next_call_seq.fetch_add(1, Ordering::Relaxed) + 1;
        let daemon_req_id = format!("{tenant}:{call_seq}:{req_id}");
        if let Ok(mut map) = state.inflight_cancellations.lock() {
            map.insert(
                (tenant.clone(), req_id.clone()),
                InflightCallEntry {
                    call_seq,
                    ct,
                    daemon_req_id: daemon_req_id.clone(),
                },
            );
        }
        Self {
            state: Arc::clone(state),
            tenant,
            req_id,
            daemon_req_id,
            call_seq,
            completed: false,
        }
    }

    fn daemon_request_id(&self) -> &str {
        &self.daemon_req_id
    }

    fn mark_completed(&mut self) {
        self.completed = true;
    }
}

impl Drop for ActiveCallGuard {
    fn drop(&mut self) {
        if let Ok(mut map) = self.state.inflight_cancellations.lock() {
            let key = (self.tenant.clone(), self.req_id.clone());
            if map.get(&key).is_some_and(|e| e.call_seq == self.call_seq) {
                map.remove(&key);
            }
        }
        if !self.completed {
            self.state.cancelled_rpcs.fetch_add(1, Ordering::AcqRel);
            if let Some(addr) = self.state.engine_addr
                && let Ok(handle) = tokio::runtime::Handle::try_current()
            {
                let daemon_req_id = self.daemon_req_id.clone();
                let tenant = self.tenant.clone();
                let auth_token = self.state.engine_auth_token.clone();
                handle.spawn(async move {
                    send_engine_cancel(addr, &daemon_req_id, &tenant, auth_token.as_deref()).await;
                });
            }
        }
        self.state.active_handlers.fetch_sub(1, Ordering::AcqRel);
    }
}

#[derive(Debug, Deserialize, schemars::JsonSchema)]
struct PersistentFixtureArgs {
    fixture_case: FixtureCase,
    #[serde(default)]
    tenant_id: Option<String>,
    #[serde(default)]
    query: Option<String>,
    #[serde(default)]
    hold_ms: Option<u64>,
    #[serde(default)]
    slow_origin_ms: Option<u64>,
}

#[derive(Clone)]
struct PersistentGatewayServer {
    state: Arc<PersistentGatewayState>,
}

async fn send_engine_cancel(
    addr: std::net::SocketAddr,
    req_id: &str,
    tenant_id: &str,
    auth_token: Option<&str>,
) {
    if let Ok(Ok(mut stream)) = tokio::time::timeout(
        Duration::from_millis(100),
        tokio::net::TcpStream::connect(addr),
    )
    .await
    {
        let _ = stream.set_nodelay(true);
        let mut msg = serde_json::json!({
            "op": "cancel",
            "request_id": req_id,
            "tenant_id": tenant_id,
        });
        if let Some(token) = auth_token.filter(|t| !t.is_empty()) {
            msg["auth_token"] = serde_json::Value::String(token.to_owned());
        }
        if let Ok(mut line) = serde_json::to_vec(&msg) {
            line.push(b'\n');
            let _ = tokio::time::timeout(Duration::from_millis(100), stream.write_all(&line)).await;
        }
    }
}

async fn query_persistent_backend(
    state: &PersistentGatewayState,
    req_id: &str,
    tenant: &str,
    fixture_case: &str,
    query: Option<&str>,
    hold_ms: u64,
    slow_origin_ms: u64,
) -> Result<String, McpError> {
    let Some(addr) = state.engine_addr else {
        let wait_ms = hold_ms.saturating_add(slow_origin_ms).min(10_000);
        if wait_ms > 0 {
            tokio::time::sleep(Duration::from_millis(wait_ms)).await;
        }
        return match fixture_case {
            "short" => Ok(state.warm_short.clone()),
            "long" => Ok(state.warm_long.clone()),
            _ => Err(McpError::invalid_params("unknown fixture case", None)),
        };
    };

    let mut req_json = serde_json::json!({
        "op": "retrieve",
        "request_id": req_id,
        "tenant_id": tenant,
        "fixture_case": fixture_case,
        "query": query.unwrap_or("empirical retention ranking"),
        "hold_ms": hold_ms,
        "slow_origin_ms": slow_origin_ms,
    });
    if let Some(token) = state.engine_auth_token.as_deref().filter(|t| !t.is_empty()) {
        req_json["auth_token"] = serde_json::Value::String(token.to_owned());
    }
    let mut req_bytes = serde_json::to_vec(&req_json)
        .map_err(|_| McpError::internal_error("PERSISTENT_ENGINE_ENCODE_FAILED", None))?;
    req_bytes.push(b'\n');

    let io_timeout = Duration::from_millis(BACKEND_IO_TIMEOUT_MS);
    let read_budget_ms = hold_ms
        .saturating_add(slow_origin_ms)
        .saturating_add(2_000)
        .clamp(BACKEND_IO_TIMEOUT_MS, 15_000);
    let read_timeout = Duration::from_millis(read_budget_ms);

    let pooled = state.conn_pool.lock().ok().and_then(|mut pool| pool.pop());
    let mut from_pool = pooled.is_some();
    let mut stream = match pooled {
        Some(s) => s,
        None => {
            let s = tokio::time::timeout(io_timeout, tokio::net::TcpStream::connect(addr))
                .await
                .map_err(|_| McpError::internal_error("PERSISTENT_ENGINE_TIMEOUT", None))?
                .map_err(|_| McpError::internal_error("PERSISTENT_ENGINE_CONNECT_FAILED", None))?;
            let _ = s.set_nodelay(true);
            s
        }
    };

    let mut resp_buf = Vec::with_capacity(4096);
    let mut chunk = [0_u8; 4096];
    loop {
        match tokio::time::timeout(io_timeout, stream.write_all(&req_bytes)).await {
            Err(_) => {
                return Err(McpError::internal_error("PERSISTENT_ENGINE_TIMEOUT", None));
            }
            Ok(Err(_)) => {
                if !from_pool {
                    return Err(McpError::internal_error(
                        "PERSISTENT_ENGINE_WRITE_FAILED",
                        None,
                    ));
                }
                from_pool = false;
                stream = tokio::time::timeout(io_timeout, tokio::net::TcpStream::connect(addr))
                    .await
                    .map_err(|_| McpError::internal_error("PERSISTENT_ENGINE_TIMEOUT", None))?
                    .map_err(|_| {
                        McpError::internal_error("PERSISTENT_ENGINE_RECONNECT_FAILED", None)
                    })?;
                let _ = stream.set_nodelay(true);
                continue;
            }
            Ok(Ok(())) => {}
        }
        resp_buf.clear();
        let read_deadline = tokio::time::Instant::now() + read_timeout;
        let mut first_read = true;
        let mut need_reconnect = false;
        loop {
            let read_res =
                match tokio::time::timeout_at(read_deadline, stream.read(&mut chunk)).await {
                    Ok(res) => res,
                    Err(_) => {
                        return Err(McpError::internal_error("PERSISTENT_ENGINE_TIMEOUT", None));
                    }
                };
            match read_res {
                Ok(0) if first_read && from_pool => {
                    need_reconnect = true;
                    break;
                }
                Err(_) if first_read && from_pool => {
                    need_reconnect = true;
                    break;
                }
                Ok(0) => {
                    return Err(McpError::internal_error("PERSISTENT_ENGINE_EOF", None));
                }
                Err(_) => {
                    return Err(McpError::internal_error(
                        "PERSISTENT_ENGINE_READ_FAILED",
                        None,
                    ));
                }
                Ok(n) => {
                    first_read = false;
                    if resp_buf.len() + n > 262_144 {
                        return Err(McpError::internal_error(
                            "PERSISTENT_ENGINE_TOO_LARGE",
                            None,
                        ));
                    }
                    if let Some(nl_pos) = chunk[..n].iter().position(|&b| b == b'\n') {
                        resp_buf.extend_from_slice(&chunk[..nl_pos]);
                        break;
                    }
                    resp_buf.extend_from_slice(&chunk[..n]);
                }
            }
        }
        if need_reconnect {
            from_pool = false;
            stream = tokio::time::timeout(io_timeout, tokio::net::TcpStream::connect(addr))
                .await
                .map_err(|_| McpError::internal_error("PERSISTENT_ENGINE_TIMEOUT", None))?
                .map_err(|_| {
                    McpError::internal_error("PERSISTENT_ENGINE_RECONNECT_FAILED", None)
                })?;
            let _ = stream.set_nodelay(true);
            continue;
        }
        break;
    }

    if let Ok(mut pool) = state.conn_pool.lock()
        && pool.len() < 256
    {
        pool.push(stream);
    }

    let parsed: serde_json::Value = serde_json::from_slice(&resp_buf)
        .map_err(|_| McpError::internal_error("PERSISTENT_ENGINE_BAD_JSON", None))?;
    if parsed.get("ok").and_then(serde_json::Value::as_bool) != Some(true) {
        let err_msg = parsed
            .get("error")
            .and_then(serde_json::Value::as_str)
            .unwrap_or("PERSISTENT_ENGINE_ERROR");
        return Err(McpError::internal_error(err_msg.to_string(), None));
    }
    let aae = parsed
        .get("aae_jsonl")
        .and_then(serde_json::Value::as_str)
        .ok_or_else(|| McpError::internal_error("PERSISTENT_ENGINE_MISSING_AAE", None))?;
    Ok(aae.to_string())
}

#[tool_router]
impl PersistentGatewayServer {
    fn new(state: Arc<PersistentGatewayState>) -> Self {
        Self { state }
    }

    #[tool(
        description = "Run multi-tenant persistent retrieval through Athena's in-memory core without per-RPC subprocess spawning."
    )]
    async fn athena_fixture(
        &self,
        Parameters(args): Parameters<PersistentFixtureArgs>,
        context: RequestContext<RoleServer>,
    ) -> Result<CallToolResult, McpError> {
        let Some(_permit) = self.state.limiter.try_acquire() else {
            return Ok(CallToolResult::error(vec![ContentBlock::text(
                "CORE_PROBE_ADMISSION_SATURATED".to_string(),
            )]));
        };
        self.state
            .total_admitted_rpcs
            .fetch_add(1, Ordering::Relaxed);
        let header_tenant =
            if let Some(parts) = context.extensions.get::<axum::http::request::Parts>() {
                let mut iter = parts.headers.get_all("x-athena-tenant").iter();
                if let Some(first) = iter.next() {
                    if iter.next().is_some() {
                        return Err(McpError::invalid_params("TENANT_MISMATCH", None));
                    }
                    let raw = first
                        .to_str()
                        .map_err(|_| McpError::invalid_params("TENANT_MISMATCH", None))?
                        .trim();
                    if raw.is_empty() {
                        return Err(McpError::invalid_params("TENANT_MISMATCH", None));
                    }
                    Some(raw.to_owned())
                } else {
                    None
                }
            } else {
                None
            };
        let args_tenant = args
            .tenant_id
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(str::to_owned);
        let tenant = match (header_tenant, args_tenant) {
            (Some(ht), Some(at)) if ht != at => {
                return Err(McpError::invalid_params("TENANT_MISMATCH", None));
            }
            (Some(ht), _) => ht,
            (None, Some(at)) => at,
            (None, None) => "tenant-default".to_string(),
        };
        if let Ok(mut set) = self.state.distinct_tenants.lock() {
            set.insert(tenant.clone());
        }
        let req_id = match &context.id {
            rmcp::model::NumberOrString::Number(n) => n.to_string(),
            rmcp::model::NumberOrString::String(s) => s.to_string(),
        };
        let hold_ms = args.hold_ms.unwrap_or(0);
        let slow_origin_ms = args.slow_origin_ms.unwrap_or(0);
        let mut guard =
            ActiveCallGuard::register(&self.state, tenant.clone(), req_id, context.ct.clone());
        let daemon_req_id = guard.daemon_request_id().to_owned();
        let fixture_case = match args.fixture_case {
            FixtureCase::Long => "long",
            FixtureCase::Short => "short",
        };
        let result = async {
            notify_core_started(&context).await?;
            tokio::select! {
                res = query_persistent_backend(
                    &self.state,
                    &daemon_req_id,
                    &tenant,
                    fixture_case,
                    args.query.as_deref(),
                    hold_ms,
                    slow_origin_ms,
                ) => {
                    guard.mark_completed();
                    res
                }
                _ = context.ct.cancelled() => {
                    guard.mark_completed();
                    self.state.cancelled_rpcs.fetch_add(1, Ordering::AcqRel);
                    if let Some(addr) = self.state.engine_addr {
                        send_engine_cancel(addr, &daemon_req_id, &tenant, self.state.engine_auth_token.as_deref()).await;
                    }
                    Err(McpError::internal_error("CORE_PROBE_CANCELLED", None))
                }
            }
        }
        .await;
        Ok(match result {
            Ok(payload) => CallToolResult::success(vec![ContentBlock::text(payload)]),
            Err(error) => {
                CallToolResult::error(vec![ContentBlock::text(error.message.to_string())])
            }
        })
    }
}

#[tool_handler]
impl ServerHandler for PersistentGatewayServer {
    fn get_info(&self) -> ServerConfig {
        ServerConfig::new(ServerCapabilities::builder().enable_tools().build())
            .with_server_info(Implementation::new(
                "athena-mcp-persistent-gateway",
                "0.1.0",
            ))
            .with_protocol_version(ProtocolVersion::V_2026_07_28)
    }

    fn supported_protocol_versions(&self) -> Cow<'static, [ProtocolVersion]> {
        Cow::Borrowed(&[ProtocolVersion::V_2026_07_28])
    }
}

async fn fetch_engine_stats(
    addr: std::net::SocketAddr,
    tenant_id: &str,
    auth_token: Option<&str>,
) -> Option<serde_json::Value> {
    let mut stream = tokio::time::timeout(
        Duration::from_millis(250),
        tokio::net::TcpStream::connect(addr),
    )
    .await
    .ok()?
    .ok()?;
    let _ = stream.set_nodelay(true);
    let mut stats_req = serde_json::json!({
        "op": "stats",
        "tenant_id": tenant_id,
    });
    if let Some(token) = auth_token.filter(|t| !t.is_empty()) {
        stats_req["auth_token"] = serde_json::Value::String(token.to_owned());
    }
    let mut line = serde_json::to_vec(&stats_req).ok()?;
    line.push(b'\n');
    tokio::time::timeout(Duration::from_millis(250), stream.write_all(&line))
        .await
        .ok()?
        .ok()?;
    let mut resp_buf = Vec::with_capacity(512);
    let mut chunk = [0_u8; 512];
    loop {
        let n = tokio::time::timeout(Duration::from_millis(250), stream.read(&mut chunk))
            .await
            .ok()?
            .ok()?;
        if n == 0 || resp_buf.len() + n > 16_384 {
            return None;
        }
        if let Some(pos) = chunk[..n].iter().position(|&b| b == b'\n') {
            resp_buf.extend_from_slice(&chunk[..pos]);
            break;
        }
        resp_buf.extend_from_slice(&chunk[..n]);
    }
    serde_json::from_slice(&resp_buf).ok()
}

async fn persistent_gateway_middleware(
    state: Arc<PersistentGatewayState>,
    mut request: Request<Body>,
    next: Next,
) -> Response {
    if let Err(code) = state
        .origin_policy
        .verify_and_normalize_request(&mut request)
    {
        return code.into_response();
    }

    let req_path = request.uri().path();
    if req_path != "/mcp" && req_path != "/mcp/diagnostics" {
        return StatusCode::NOT_FOUND.into_response();
    }

    if request.method() == axum::http::Method::GET && request.uri().path() == "/mcp/diagnostics" {
        let tenants = state.distinct_tenants.lock().map(|s| s.len()).unwrap_or(0);
        let diag_tenant = request
            .headers()
            .get("x-athena-tenant")
            .and_then(|v| v.to_str().ok())
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .unwrap_or("tenant-default")
            .to_owned();
        let engine_stats = match state.engine_addr {
            Some(addr) => {
                fetch_engine_stats(addr, &diag_tenant, state.engine_auth_token.as_deref()).await
            }
            None => None,
        };
        let body = serde_json::to_vec(&serde_json::json!({
            "mode": "persistent_multitenant_streamable_http",
            "active_handlers": state.active_handlers.load(Ordering::Acquire),
            "peak_active_handlers": state.peak_active_handlers.load(Ordering::Acquire),
            "total_admitted_rpcs": state.total_admitted_rpcs.load(Ordering::Relaxed),
            "distinct_tenants": tenants,
            "cancelled_rpcs": state.cancelled_rpcs.load(Ordering::Acquire),
            "cancelled_notifications_received": state.cancelled_notifications_received.load(Ordering::Acquire),
            "cross_tenant_cancel_rejections": state.cross_tenant_cancel_rejections.load(Ordering::Acquire),
            "subprocess_spawns": 0,
            "engine_cache_stats": engine_stats,
        }))
        .unwrap_or_default();
        let mut resp = StatusCode::OK.into_response();
        resp.headers_mut()
            .insert("content-type", HeaderValue::from_static("application/json"));
        *resp.body_mut() = Body::from(body);
        return resp;
    }

    let is_cancel_method = request.method() == axum::http::Method::POST
        && request.uri().path() == "/mcp"
        && request
            .headers()
            .get("mcp-method")
            .and_then(|v| v.to_str().ok())
            == Some("notifications/cancelled")
        && request
            .headers()
            .get("mcp-protocol-version")
            .and_then(|v| v.to_str().ok())
            == Some("2026-07-28");
    if is_cancel_method {
        let cancel_tenant = request
            .headers()
            .get("x-athena-tenant")
            .and_then(|v| v.to_str().ok())
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .unwrap_or("tenant-default")
            .to_owned();
        let (_, body) = request.into_parts();
        let Ok(bytes) = to_bytes(body, 65_536).await else {
            return StatusCode::PAYLOAD_TOO_LARGE.into_response();
        };
        if let Ok(val) = serde_json::from_slice::<serde_json::Value>(&bytes)
            && val.get("method").and_then(serde_json::Value::as_str)
                == Some("notifications/cancelled")
        {
            state
                .cancelled_notifications_received
                .fetch_add(1, Ordering::AcqRel);
            let target_id = val
                .get("params")
                .and_then(|p| p.get("requestId"))
                .and_then(|id| match id {
                    serde_json::Value::String(s) => Some(s.clone()),
                    serde_json::Value::Number(n) => Some(n.to_string()),
                    _ => None,
                });
            if let Some(req_id) = target_id {
                let mut matched_entry: Option<InflightCallEntry> = None;
                let mut cross_tenant_hit = false;
                if let Ok(map) = state.inflight_cancellations.lock() {
                    if let Some(entry) = map.get(&(cancel_tenant.clone(), req_id.clone())) {
                        matched_entry = Some(entry.clone());
                    } else if map.keys().any(|(_, id)| id == &req_id) {
                        cross_tenant_hit = true;
                    }
                }
                if cross_tenant_hit {
                    state
                        .cross_tenant_cancel_rejections
                        .fetch_add(1, Ordering::AcqRel);
                }
                if let Some(entry) = matched_entry {
                    entry.ct.cancel();
                    if let Some(addr) = state.engine_addr {
                        send_engine_cancel(
                            addr,
                            &entry.daemon_req_id,
                            &cancel_tenant,
                            state.engine_auth_token.as_deref(),
                        )
                        .await;
                    }
                }
            }
            return StatusCode::ACCEPTED.into_response();
        }
        return StatusCode::BAD_REQUEST.into_response();
    }

    next.run(request).await
}

async fn warm_fallback_payload(case_name: &str) -> String {
    let Ok(executable) = env::var("ATHENA_CORE_PROBE_BIN") else {
        return String::new();
    };
    let Ok(input) = core_fixture_input(case_name) else {
        return String::new();
    };
    let Ok(mut child) = Command::new(executable)
        .args(["export", "-", "0"])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .spawn()
    else {
        return String::new();
    };
    if let Some(mut stdin) = child.stdin.take() {
        let _ = stdin.write_all(&input).await;
    }
    let Ok(out) = child.wait_with_output().await else {
        return String::new();
    };
    String::from_utf8(out.stdout).unwrap_or_default()
}

fn build_persistent_gateway_router(
    state: Arc<PersistentGatewayState>,
    bind_ip: std::net::IpAddr,
) -> Router {
    let config = StreamableHttpServerConfig::default()
        .with_legacy_session_mode(false)
        .with_stateless_protocol_metadata_required(true)
        .with_json_response(true)
        .with_sse_keep_alive(None)
        .with_max_request_body_bytes(65_536)
        .with_allowed_hosts(state.origin_policy.rmcp_allowed_hosts(bind_ip))
        .with_allowed_origins(state.origin_policy.rmcp_allowed_origins())
        .enforce_origin_validation();
    let svc_state = Arc::clone(&state);
    let service = StreamableHttpService::new(
        move || Ok(PersistentGatewayServer::new(Arc::clone(&svc_state))),
        LocalSessionManager::default().into(),
        config,
    );
    let mw_state = Arc::clone(&state);
    Router::new()
        .nest_service("/mcp", service)
        .layer(middleware::from_fn(require_modern_protocol))
        .layer(middleware::from_fn(move |req, next| {
            let st = Arc::clone(&mw_state);
            persistent_gateway_middleware(st, req, next)
        }))
}

async fn run_http_persistent(port: u16) -> Result<(), Box<dyn Error>> {
    let max_conc = env::var("ATHENA_MCP_PERSISTENT_MAX_CONCURRENCY")
        .ok()
        .and_then(|v| v.parse::<usize>().ok())
        .unwrap_or(512)
        .clamp(1, 4096);
    let engine_addr = env::var("ATHENA_PERSISTENT_ENGINE_ADDR")
        .ok()
        .filter(|s| !s.is_empty())
        .map(|s| s.parse::<std::net::SocketAddr>())
        .transpose()?;
    let (warm_short, warm_long) = if engine_addr.is_none() {
        (
            warm_fallback_payload("short").await,
            warm_fallback_payload("long").await,
        )
    } else {
        (String::new(), String::new())
    };
    let bind_ip = resolve_bind_ip_from_env()?;
    let listener = tokio::net::TcpListener::bind((bind_ip, port)).await?;
    let bound_port = listener.local_addr()?.port();
    let origin_policy = OriginPolicy::from_env(bind_ip, bound_port)?;
    let state = Arc::new(PersistentGatewayState {
        limiter: Arc::new(InflightLimiter::new(max_conc)),
        origin_policy,
        engine_addr,
        engine_auth_token: env::var("ATHENA_L03_AUTH_TOKEN")
            .ok()
            .filter(|s| !s.is_empty()),
        conn_pool: std::sync::Mutex::new(Vec::with_capacity(64)),
        warm_short,
        warm_long,
        inflight_cancellations: std::sync::Mutex::new(std::collections::HashMap::new()),
        next_call_seq: AtomicU64::new(0),
        distinct_tenants: std::sync::Mutex::new(std::collections::HashSet::new()),
        active_handlers: AtomicUsize::new(0),
        peak_active_handlers: AtomicUsize::new(0),
        total_admitted_rpcs: AtomicUsize::new(0),
        cancelled_rpcs: AtomicUsize::new(0),
        cancelled_notifications_received: AtomicUsize::new(0),
        cross_tenant_cancel_rejections: AtomicUsize::new(0),
    });
    let app = build_persistent_gateway_router(state, bind_ip).layer(middleware::from_fn(authorize));
    let bounded_listener = HeaderTimeoutListener::new(listener, resolve_header_read_timeout());
    eprintln!("MCP_READY {bound_port}");
    axum::serve(bounded_listener, app).await?;
    Ok(())
}

#[tokio::main]
async fn main() -> Result<(), Box<dyn Error>> {
    let limiter = Arc::new(InflightLimiter::new(parse_max_inflight_probes()?));
    let mut args = env::args().skip(1);
    match args.next().as_deref() {
        Some("stdio") => {
            if env::var("ATHENA_L03_AUTH_TOKEN").is_err() {
                return Err(
                    "stdio fixture requires supervisor-scoped ATHENA_L03_AUTH_TOKEN".into(),
                );
            }
            let service = FixtureServer::new(limiter).serve(stdio()).await?;
            service.waiting().await?;
            Ok(())
        }
        Some("http") => {
            let port = args.next().ok_or("http requires a port")?.parse::<u16>()?;
            if args.next().is_some() {
                return Err("unexpected argument".into());
            }
            run_http(port, limiter).await
        }
        Some("http-persistent") => {
            let port = args
                .next()
                .ok_or("http-persistent requires a port")?
                .parse::<u16>()?;
            if args.next().is_some() {
                return Err("unexpected argument".into());
            }
            run_http_persistent(port).await
        }
        _ => Err(
            "usage: athena-mcp-rust-fixture stdio | http <port> | http-persistent <port>".into(),
        ),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn test_state(policy: OriginPolicy) -> Arc<PersistentGatewayState> {
        Arc::new(PersistentGatewayState {
            limiter: Arc::new(InflightLimiter::new(8)),
            origin_policy: policy,
            engine_addr: None,
            engine_auth_token: Some("test-engine-token".to_string()),
            conn_pool: std::sync::Mutex::new(Vec::new()),
            warm_short: "{\"type\":\"meta\",\"url\":\"https://origin.athena.test/short\"}\n"
                .to_string(),
            warm_long: String::new(),
            inflight_cancellations: std::sync::Mutex::new(std::collections::HashMap::new()),
            next_call_seq: AtomicU64::new(0),
            distinct_tenants: std::sync::Mutex::new(std::collections::HashSet::new()),
            active_handlers: AtomicUsize::new(0),
            peak_active_handlers: AtomicUsize::new(0),
            total_admitted_rpcs: AtomicUsize::new(0),
            cancelled_rpcs: AtomicUsize::new(0),
            cancelled_notifications_received: AtomicUsize::new(0),
            cross_tenant_cancel_rejections: AtomicUsize::new(0),
        })
    }

    #[test]
    fn inflight_limiter_and_active_guard_drop_accounting() {
        let limiter = Arc::new(InflightLimiter::new(2));
        let p1 = limiter.try_acquire().expect("permit 1");
        let p2 = limiter.try_acquire().expect("permit 2");
        assert!(limiter.try_acquire().is_none());
        drop(p1);
        assert!(limiter.try_acquire().is_some());
        drop(p2);

        let policy = OriginPolicy::for_bind_and_config(
            std::net::IpAddr::V4(std::net::Ipv4Addr::LOCALHOST),
            8080,
            None,
            false,
        )
        .expect("loopback policy");
        let state = test_state(policy);
        {
            let _dropped = ActiveCallGuard::register(
                &state,
                "tenant-a".to_string(),
                "r-drop".to_string(),
                tokio_util::sync::CancellationToken::new(),
            );
            assert_eq!(state.active_handlers.load(Ordering::Acquire), 1);
            assert_eq!(state.peak_active_handlers.load(Ordering::Acquire), 1);
        }
        assert_eq!(state.active_handlers.load(Ordering::Acquire), 0);
        assert_eq!(state.cancelled_rpcs.load(Ordering::Acquire), 1);

        {
            let ct_slow = tokio_util::sync::CancellationToken::new();
            let mut slow_guard = ActiveCallGuard::register(
                &state,
                "tenant-00".to_string(),
                "shared-1".to_string(),
                ct_slow.clone(),
            );
            {
                let mut fast_other_tenant = ActiveCallGuard::register(
                    &state,
                    "tenant-01".to_string(),
                    "shared-1".to_string(),
                    tokio_util::sync::CancellationToken::new(),
                );
                assert_eq!(state.peak_active_handlers.load(Ordering::Acquire), 2);
                fast_other_tenant.mark_completed();
            }
            let still_registered = state
                .inflight_cancellations
                .lock()
                .expect("lock")
                .contains_key(&("tenant-00".to_string(), "shared-1".to_string()));
            assert!(still_registered);
            slow_guard.mark_completed();
        }
        assert_eq!(state.cancelled_rpcs.load(Ordering::Acquire), 1);
        assert!(constant_time_eq(b"Bearer tok1", b"Bearer tok1"));
        assert!(!constant_time_eq(b"Bearer tok1", b"Bearer tok2"));
    }

    async fn raw_http_status(addr: std::net::SocketAddr, raw_req: &str) -> u16 {
        let mut stream = tokio::net::TcpStream::connect(addr).await.expect("connect");
        stream.write_all(raw_req.as_bytes()).await.expect("write");
        let mut buf = Vec::with_capacity(1024);
        let mut chunk = [0_u8; 512];
        loop {
            let n = stream.read(&mut chunk).await.expect("read");
            if n == 0 {
                break;
            }
            buf.extend_from_slice(&chunk[..n]);
            if buf.windows(4).any(|w| w == b"\r\n\r\n") {
                break;
            }
        }
        let head = String::from_utf8_lossy(&buf);
        head.lines()
            .next()
            .and_then(|line| line.split_whitespace().nth(1))
            .and_then(|s| s.parse::<u16>().ok())
            .expect("http status code")
    }

    #[tokio::test]
    async fn origin_policy_enforces_missing_non_browser_vs_forged_and_non_127_origins() {
        let v6_loopback = std::net::IpAddr::V6(std::net::Ipv6Addr::LOCALHOST);
        let listener = tokio::net::TcpListener::bind(("127.0.0.1", 0))
            .await
            .expect("bind ephemeral");
        let addr = listener.local_addr().expect("addr");
        let port = addr.port();
        let policy = OriginPolicy::for_bind_and_config(v6_loopback, port, None, false)
            .expect("loopback policy");
        let app = build_persistent_gateway_router(test_state(policy), v6_loopback);
        let srv = tokio::spawn(async move {
            let _ = axum::serve(listener, app).await;
        });

        let discover_body = r#"{"jsonrpc":"2.0","id":"o-1","method":"server/discover","params":{"_meta":{"io.modelcontextprotocol/protocolVersion":"2026-07-28","io.modelcontextprotocol/clientInfo":{"name":"origin-test","version":"1.0.0"},"io.modelcontextprotocol/clientCapabilities":{}}}}"#;
        let mcp_no_origin = format!(
            "POST /mcp HTTP/1.1\r\nHost: localhost:{port}\r\nAccept: application/json, text/event-stream\r\nContent-Type: application/json\r\nMcp-Method: server/discover\r\nMCP-Protocol-Version: 2026-07-28\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{discover_body}",
            discover_body.len()
        );
        assert_eq!(raw_http_status(addr, &mcp_no_origin).await, 200);

        let diag_no_origin = format!(
            "GET /mcp/diagnostics HTTP/1.1\r\nHost: localhost:{port}\r\nConnection: close\r\n\r\n"
        );
        assert_eq!(raw_http_status(addr, &diag_no_origin).await, 200);

        let diag_rebind_host = format!(
            "GET /mcp/diagnostics HTTP/1.1\r\nHost: evil-rebind.attacker.invalid:{port}\r\nConnection: close\r\n\r\n"
        );
        assert_eq!(raw_http_status(addr, &diag_rebind_host).await, 403);

        let diag_dup_host = format!(
            "GET /mcp/diagnostics HTTP/1.1\r\nHost: localhost:{port}\r\nHost: attacker.invalid:{port}\r\nConnection: close\r\n\r\n"
        );
        assert_eq!(raw_http_status(addr, &diag_dup_host).await, 403);

        for allowed_origin in [
            format!("http://localhost:{port}"),
            format!("HTTP://LOCALHOST:{port}"),
            format!("http://[::1]:{port}"),
            format!("http://[0:0:0:0:0:0:0:1]:{port}"),
            format!("http://127.0.0.1:{port}"),
        ] {
            let req = format!(
                "POST /mcp HTTP/1.1\r\nHost: localhost:{port}\r\nOrigin: {allowed_origin}\r\nAccept: application/json, text/event-stream\r\nContent-Type: application/json\r\nMcp-Method: server/discover\r\nMCP-Protocol-Version: 2026-07-28\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{discover_body}",
                discover_body.len()
            );
            assert_eq!(
                raw_http_status(addr, &req).await,
                200,
                "expected allowed origin {allowed_origin} to pass"
            );
        }

        for forged_origin in [
            "https://attacker.invalid".to_string(),
            "null".to_string(),
            String::new(),
            format!("https://localhost:{port}"),
            format!("http://localhost:{}", port.wrapping_add(1).max(1)),
            format!("http://localhost.attacker.invalid:{port}"),
            format!("http://localhost:{port}/mcp"),
            format!("http://user@localhost:{port}"),
        ] {
            let req = format!(
                "POST /mcp HTTP/1.1\r\nHost: localhost:{port}\r\nOrigin: {forged_origin}\r\nAccept: application/json, text/event-stream\r\nContent-Type: application/json\r\nMcp-Method: server/discover\r\nMCP-Protocol-Version: 2026-07-28\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{discover_body}",
                discover_body.len()
            );
            assert_eq!(
                raw_http_status(addr, &req).await,
                403,
                "expected forged origin '{forged_origin}' to be rejected with 403"
            );
        }

        let dup_origin_req = format!(
            "POST /mcp HTTP/1.1\r\nHost: localhost:{port}\r\nOrigin: http://localhost:{port}\r\nOrigin: https://attacker.invalid\r\nAccept: application/json, text/event-stream\r\nContent-Type: application/json\r\nMcp-Method: server/discover\r\nMCP-Protocol-Version: 2026-07-28\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{discover_body}",
            discover_body.len()
        );
        assert_eq!(raw_http_status(addr, &dup_origin_req).await, 403);
        srv.abort();

        let listener_custom = tokio::net::TcpListener::bind(("127.0.0.1", 0))
            .await
            .expect("bind custom");
        let custom_addr = listener_custom.local_addr().expect("custom addr");
        let custom_port = custom_addr.port();
        let custom_ip: std::net::IpAddr = "10.24.0.8".parse().expect("private bind ip");
        let custom_policy = OriginPolicy::for_bind_and_config(
            custom_ip,
            custom_port,
            Some("https://console.athena.example, http://10.24.0.8:9443"),
            true,
        )
        .expect("explicit custom policy");
        let custom_app = build_persistent_gateway_router(test_state(custom_policy), custom_ip);
        let srv_custom = tokio::spawn(async move {
            let _ = axum::serve(listener_custom, custom_app).await;
        });

        let custom_missing =
            "GET /mcp/diagnostics HTTP/1.1\r\nHost: console.athena.example\r\nConnection: close\r\n\r\n"
                .to_string();
        assert_eq!(raw_http_status(custom_addr, &custom_missing).await, 403);

        let custom_127_rejected = format!(
            "GET /mcp/diagnostics HTTP/1.1\r\nHost: console.athena.example\r\nOrigin: http://127.0.0.1:{custom_port}\r\nConnection: close\r\n\r\n"
        );
        assert_eq!(
            raw_http_status(custom_addr, &custom_127_rejected).await,
            403
        );

        let custom_allowed = format!(
            "POST /mcp HTTP/1.1\r\nHost: console.athena.example\r\nOrigin: https://console.athena.example:443\r\nAccept: application/json, text/event-stream\r\nContent-Type: application/json\r\nMcp-Method: server/discover\r\nMCP-Protocol-Version: 2026-07-28\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{discover_body}",
            discover_body.len()
        );
        assert_eq!(raw_http_status(custom_addr, &custom_allowed).await, 200);

        let custom_default_port_origin = format!(
            "POST /mcp HTTP/1.1\r\nHost: console.athena.example\r\nOrigin: https://console.athena.example\r\nAccept: application/json, text/event-stream\r\nContent-Type: application/json\r\nMcp-Method: server/discover\r\nMCP-Protocol-Version: 2026-07-28\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{discover_body}",
            discover_body.len()
        );
        assert_eq!(
            raw_http_status(custom_addr, &custom_default_port_origin).await,
            200
        );

        let custom_rebind_diag = "GET /mcp/diagnostics HTTP/1.1\r\nHost: evil-rebind.attacker.invalid\r\nOrigin: https://console.athena.example\r\nConnection: close\r\n\r\n".to_string();
        assert_eq!(raw_http_status(custom_addr, &custom_rebind_diag).await, 403);
        srv_custom.abort();

        let alt_loopback: std::net::IpAddr = "127.0.0.2".parse().expect("127.0.0.2");
        let alt_policy = OriginPolicy::for_bind_and_config(alt_loopback, 19080, None, false)
            .expect("127.0.0.2 loopback policy");
        assert!(
            alt_policy
                .allowed
                .contains(&CanonicalOrigin::parse("http://127.0.0.2:19080").unwrap())
        );
        assert!(alt_policy.allowed_hosts.contains("127.0.0.2:19080"));
        assert!(!alt_policy.allowed_hosts.contains("127.0.0.2"));
        assert!(!alt_policy.allowed_hosts.contains("127.0.0.1"));

        assert!(
            OriginPolicy::for_bind_and_config(
                std::net::IpAddr::V4(std::net::Ipv4Addr::UNSPECIFIED),
                8080,
                None,
                false
            )
            .is_err()
        );
    }

    #[tokio::test]
    async fn host_port_and_explicit_origin_isolation_enforced() {
        let loopback = std::net::IpAddr::V4(std::net::Ipv4Addr::LOCALHOST);
        let listener_v6 = tokio::net::TcpListener::bind(("127.0.0.1", 0))
            .await
            .expect("bind");
        let addr_v6 = listener_v6.local_addr().expect("addr");
        let port = addr_v6.port();
        let v6_policy = OriginPolicy::for_bind_and_config(
            std::net::IpAddr::V6(std::net::Ipv6Addr::LOCALHOST),
            port,
            None,
            false,
        )
        .expect("v6 policy");
        assert!(v6_policy.allowed_hosts.contains(&format!("[::1]:{port}")));
        assert!(!v6_policy.allowed_hosts.contains("::1"));
        let app = build_persistent_gateway_router(test_state(v6_policy), loopback);
        let srv = tokio::spawn(async move {
            let _ = axum::serve(
                HeaderTimeoutListener::new(listener_v6, Duration::from_millis(400)),
                app,
            )
            .await;
        });

        let discover_body = r#"{"jsonrpc":"2.0","id":"h-1","method":"server/discover","params":{"_meta":{"io.modelcontextprotocol/protocolVersion":"2026-07-28","io.modelcontextprotocol/clientInfo":{"name":"origin-test","version":"1.0.0"},"io.modelcontextprotocol/clientCapabilities":{}}}}"#;
        let v6_ok = format!(
            "POST /mcp HTTP/1.1\r\nHost: [0:0:0:0:0:0:0:1]:{port}\r\nOrigin: http://[::1]:{port}\r\nAccept: application/json, text/event-stream\r\nContent-Type: application/json\r\nMcp-Method: server/discover\r\nMCP-Protocol-Version: 2026-07-28\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{discover_body}",
            discover_body.len()
        );
        assert_eq!(raw_http_status(addr_v6, &v6_ok).await, 200);
        let wrong_port = port.wrapping_add(1).max(1025);
        assert_eq!(
            raw_http_status(addr_v6, &format!("GET /mcp/diagnostics HTTP/1.1\r\nHost: [::1]:{wrong_port}\r\nConnection: close\r\n\r\n")).await,
            403
        );
        assert_eq!(
            raw_http_status(
                addr_v6,
                "GET /mcp/diagnostics HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n"
            )
            .await,
            403
        );
        srv.abort();

        let explicit =
            OriginPolicy::for_bind_and_config(loopback, port, Some("http://10.24.0.8:9443"), true)
                .expect("explicit");
        assert!(explicit.allowed_hosts.contains("10.24.0.8:9443"));
        assert!(
            !explicit
                .allowed_hosts
                .contains(&format!("127.0.0.1:{port}"))
        );
        assert!(
            !explicit
                .allowed_hosts
                .contains(&format!("localhost:{port}"))
        );
        assert!(!explicit.allowed_hosts.contains(&format!("[::1]:{port}")));
    }

    #[tokio::test]
    async fn header_timeout_closes_slowloris_and_backend_timeouts_fail_fast() {
        let tcp_listener = tokio::net::TcpListener::bind(("127.0.0.1", 0))
            .await
            .expect("bind");
        let addr = tcp_listener.local_addr().expect("addr");
        let loopback = std::net::IpAddr::V4(std::net::Ipv4Addr::LOCALHOST);
        let policy =
            OriginPolicy::for_bind_and_config(loopback, addr.port(), None, false).expect("policy");
        let app = build_persistent_gateway_router(test_state(policy), loopback);
        let srv = tokio::spawn(async move {
            let _ = axum::serve(
                HeaderTimeoutListener::new(tcp_listener, Duration::from_millis(200)),
                app,
            )
            .await;
        });

        let mut slow_client = tokio::net::TcpStream::connect(addr).await.expect("connect");
        slow_client
            .write_all(b"GET /mcp/diagnostics HTTP/1.1\r\nHost: 127.0.0.1\r\n")
            .await
            .expect("write");
        let mut sink = [0_u8; 64];
        let closed =
            tokio::time::timeout(Duration::from_millis(1_000), slow_client.read(&mut sink))
                .await
                .expect("slowloris close before 1s");
        assert!(matches!(closed, Ok(0) | Err(_)));
        srv.abort();

        let engine_listener = tokio::net::TcpListener::bind(("127.0.0.1", 0))
            .await
            .expect("bind");
        let engine_addr = engine_listener.local_addr().expect("addr");
        let hang_task = tokio::spawn(async move {
            if let Ok((sock, _)) = engine_listener.accept().await {
                tokio::time::sleep(Duration::from_secs(5)).await;
                drop(sock);
            }
        });
        let st = Arc::new(PersistentGatewayState {
            limiter: Arc::new(InflightLimiter::new(4)),
            origin_policy: OriginPolicy::for_bind_and_config(loopback, 18080, None, false)
                .expect("p"),
            engine_addr: Some(engine_addr),
            engine_auth_token: Some("tok-c7".to_string()),
            conn_pool: std::sync::Mutex::new(Vec::new()),
            warm_short: String::new(),
            warm_long: String::new(),
            inflight_cancellations: std::sync::Mutex::new(std::collections::HashMap::new()),
            next_call_seq: AtomicU64::new(0),
            distinct_tenants: std::sync::Mutex::new(std::collections::HashSet::new()),
            active_handlers: AtomicUsize::new(0),
            peak_active_handlers: AtomicUsize::new(0),
            total_admitted_rpcs: AtomicUsize::new(0),
            cancelled_rpcs: AtomicUsize::new(0),
            cancelled_notifications_received: AtomicUsize::new(0),
            cross_tenant_cancel_rejections: AtomicUsize::new(0),
        });
        let err = query_persistent_backend(&st, "r-1", "t-1", "short", None, 0, 0)
            .await
            .expect_err("timeout");
        assert_eq!(err.message.as_ref(), "PERSISTENT_ENGINE_TIMEOUT");
        hang_task.abort();
    }

    #[tokio::test]
    async fn c7_backend_frames_include_auth_and_tenant_and_reject_mismatch() {
        let engine_listener = tokio::net::TcpListener::bind(("127.0.0.1", 0))
            .await
            .expect("bind");
        let engine_addr = engine_listener.local_addr().expect("addr");
        let recorded = Arc::new(std::sync::Mutex::new(Vec::<serde_json::Value>::new()));
        let rec_clone = Arc::clone(&recorded);
        let server_task = tokio::spawn(async move {
            use tokio::io::AsyncBufReadExt;
            for _ in 0..3 {
                let (mut sock, _) = engine_listener.accept().await.expect("accept");
                let (r, mut w) = sock.split();
                let mut br = tokio::io::BufReader::new(r);
                let mut line = String::new();
                if br.read_line(&mut line).await.unwrap_or(0) > 0
                    && let Ok(val) = serde_json::from_str::<serde_json::Value>(&line)
                {
                    rec_clone.lock().expect("lock").push(val.clone());
                    match val.get("op").and_then(serde_json::Value::as_str) {
                        Some("retrieve") => {
                            let _ = w.write_all(b"{\"ok\":true,\"aae_jsonl\":\"{\\\"type\\\":\\\"meta\\\"}\\n\"}\n").await;
                        }
                        Some("stats") => {
                            let _ = w.write_all(b"{\"ok\":true,\"active_requests\":0}\n").await;
                        }
                        _ => {}
                    }
                }
            }
        });

        let loopback = std::net::IpAddr::V4(std::net::Ipv4Addr::LOCALHOST);
        let gw_state = Arc::new(PersistentGatewayState {
            limiter: Arc::new(InflightLimiter::new(4)),
            origin_policy: OriginPolicy::for_bind_and_config(loopback, 18081, None, false)
                .expect("p"),
            engine_addr: Some(engine_addr),
            engine_auth_token: Some("c7-secret-xyz".to_string()),
            conn_pool: std::sync::Mutex::new(Vec::new()),
            warm_short: String::new(),
            warm_long: String::new(),
            inflight_cancellations: std::sync::Mutex::new(std::collections::HashMap::new()),
            next_call_seq: AtomicU64::new(0),
            distinct_tenants: std::sync::Mutex::new(std::collections::HashSet::new()),
            active_handlers: AtomicUsize::new(0),
            peak_active_handlers: AtomicUsize::new(0),
            total_admitted_rpcs: AtomicUsize::new(0),
            cancelled_rpcs: AtomicUsize::new(0),
            cancelled_notifications_received: AtomicUsize::new(0),
            cross_tenant_cancel_rejections: AtomicUsize::new(0),
        });
        assert!(
            query_persistent_backend(&gw_state, "r-auth", "tenant-x", "short", None, 0, 0)
                .await
                .expect("retrieve")
                .contains("meta")
        );
        assert_eq!(
            fetch_engine_stats(engine_addr, "tenant-x", Some("c7-secret-xyz"))
                .await
                .expect("stats")
                .get("ok")
                .and_then(serde_json::Value::as_bool),
            Some(true)
        );
        send_engine_cancel(engine_addr, "r-auth", "tenant-x", Some("c7-secret-xyz")).await;
        server_task.await.expect("mock c7");
        for frame in recorded.lock().expect("lock").iter() {
            assert_eq!(
                frame.get("auth_token").and_then(serde_json::Value::as_str),
                Some("c7-secret-xyz")
            );
            assert_eq!(
                frame.get("tenant_id").and_then(serde_json::Value::as_str),
                Some("tenant-x")
            );
        }

        let gw_listener = tokio::net::TcpListener::bind(("127.0.0.1", 0))
            .await
            .expect("bind gw");
        let gw_addr = gw_listener.local_addr().expect("gw addr");
        let gw_port = gw_addr.port();
        let gw_policy =
            OriginPolicy::for_bind_and_config(loopback, gw_port, None, false).expect("gw policy");
        let gw_app = build_persistent_gateway_router(test_state(gw_policy), loopback);
        let gw_srv = tokio::spawn(async move {
            let _ = axum::serve(
                HeaderTimeoutListener::new(gw_listener, Duration::from_millis(1200)),
                gw_app,
            )
            .await;
        });

        let match_body = r#"{"jsonrpc":"2.0","id":"t-0","method":"tools/call","params":{"name":"athena_fixture","arguments":{"fixture_case":"short","tenant_id":"tenant-real"},"_meta":{"io.modelcontextprotocol/protocolVersion":"2026-07-28","io.modelcontextprotocol/clientInfo":{"name":"tenant-test","version":"1.0.0"},"io.modelcontextprotocol/clientCapabilities":{}}}}"#;
        let raw_match = format!(
            "POST /mcp HTTP/1.1\r\nHost: 127.0.0.1:{gw_port}\r\nOrigin: http://127.0.0.1:{gw_port}\r\nX-Athena-Tenant: tenant-real\r\nAccept: application/json, text/event-stream\r\nContent-Type: application/json\r\nMcp-Method: tools/call\r\nMcp-Name: athena_fixture\r\nMCP-Protocol-Version: 2026-07-28\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{match_body}",
            match_body.len()
        );
        let mut sm = tokio::net::TcpStream::connect(gw_addr)
            .await
            .expect("connect");
        sm.write_all(raw_match.as_bytes()).await.expect("write");
        let mut mresp = Vec::new();
        let _ = sm.read_to_end(&mut mresp).await;
        assert!(String::from_utf8_lossy(&mresp).contains("origin.athena.test/short"));

        let mismatch_body = r#"{"jsonrpc":"2.0","id":"t-1","method":"tools/call","params":{"name":"athena_fixture","arguments":{"fixture_case":"short","tenant_id":"tenant-spoofed"},"_meta":{"io.modelcontextprotocol/protocolVersion":"2026-07-28","io.modelcontextprotocol/clientInfo":{"name":"tenant-test","version":"1.0.0"},"io.modelcontextprotocol/clientCapabilities":{}}}}"#;
        let raw_mismatch = format!(
            "POST /mcp HTTP/1.1\r\nHost: 127.0.0.1:{gw_port}\r\nOrigin: http://127.0.0.1:{gw_port}\r\nX-Athena-Tenant: tenant-real\r\nAccept: application/json, text/event-stream\r\nContent-Type: application/json\r\nMcp-Method: tools/call\r\nMcp-Name: athena_fixture\r\nMCP-Protocol-Version: 2026-07-28\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{mismatch_body}",
            mismatch_body.len()
        );
        let mut s = tokio::net::TcpStream::connect(gw_addr)
            .await
            .expect("connect");
        s.write_all(raw_mismatch.as_bytes()).await.expect("write");
        let mut resp = Vec::new();
        let _ = s.read_to_end(&mut resp).await;
        let resp_str = String::from_utf8_lossy(&resp);
        assert!(resp_str.contains("TENANT_MISMATCH"), "got: {resp_str}");
        gw_srv.abort();
    }

    #[test]
    fn sha256_constant_time_and_inflight_range() {
        assert!(constant_time_eq(b"short", b"short"));
        assert!(!constant_time_eq(b"short", b"longer-secret"));
        assert!(!constant_time_eq(b"", b"non-empty"));
        assert_eq!(
            sha256_digest(b"abc"),
            [
                0xba, 0x78, 0x16, 0xbf, 0x8f, 0x01, 0xcf, 0xea, 0x41, 0x41, 0x40, 0xde, 0x5d, 0xae,
                0x22, 0x23, 0xb0, 0x03, 0x61, 0xa3, 0x96, 0x17, 0x7a, 0x9c, 0xb4, 0x10, 0xff, 0x61,
                0xf2, 0x00, 0x15, 0xad,
            ]
        );
        assert_eq!(parse_max_inflight_value("64", 64).expect("64"), 64);
        assert_eq!(parse_max_inflight_value("512", 512).expect("512"), 512);
        assert!(parse_max_inflight_value("0", 512).is_err());
        assert!(parse_max_inflight_value("513", 512).is_err());
        assert!(parse_max_inflight_value("abc", 8).is_err());
    }

    #[test]
    fn parse_header_read_timeout_ms_defaults_and_clamps() {
        assert_eq!(
            parse_header_read_timeout_ms(None),
            Duration::from_millis(1_200)
        );
        assert_eq!(
            parse_header_read_timeout_ms(Some("15000")),
            Duration::from_millis(15_000)
        );
        assert_eq!(
            parse_header_read_timeout_ms(Some("10")),
            Duration::from_millis(100)
        );
        assert_eq!(
            parse_header_read_timeout_ms(Some("999999")),
            Duration::from_millis(300_000)
        );
        assert_eq!(
            parse_header_read_timeout_ms(Some("bad")),
            Duration::from_millis(1_200)
        );
    }
}
