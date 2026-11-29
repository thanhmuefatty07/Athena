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
const MAX_ALLOWED_INFLIGHT_PROBES: usize = 8;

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
        Ok(raw) => {
            let parsed = raw
                .parse::<usize>()
                .map_err(|_| "invalid ATHENA_MCP_MAX_INFLIGHT")?;
            if !(1..=MAX_ALLOWED_INFLIGHT_PROBES).contains(&parsed) {
                return Err("ATHENA_MCP_MAX_INFLIGHT out of range 1..=8".into());
            }
            Ok(parsed)
        }
        Err(env::VarError::NotPresent) => Ok(DEFAULT_MAX_INFLIGHT_PROBES),
        Err(_) => Err("invalid ATHENA_MCP_MAX_INFLIGHT".into()),
    }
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

fn constant_time_eq(left: &[u8], right: &[u8]) -> bool {
    if left.len() != right.len() {
        return false;
    }
    left.iter()
        .zip(right)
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

    fn bare_host(&self) -> String {
        self.host
            .trim_start_matches('[')
            .trim_end_matches(']')
            .to_owned()
    }
}

fn parse_strict_port(port_str: &str) -> Option<u16> {
    if port_str.is_empty() || !port_str.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    let port: u16 = port_str.parse().ok()?;
    (port > 0).then_some(port)
}

fn canonicalize_authority_host(raw_authority: &str) -> Option<String> {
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
        if !after.is_empty() {
            parse_strict_port(after.strip_prefix(':')?)?;
        }
        Some(ipv6.to_string())
    } else {
        let host_part = match raw_authority.rsplit_once(':') {
            Some((h, port_str)) => {
                parse_strict_port(port_str)?;
                h
            }
            None => raw_authority,
        };
        if host_part.is_empty()
            || host_part.contains(':')
            || !host_part
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'.' | b'_'))
        {
            return None;
        }
        match host_part.parse::<std::net::Ipv4Addr>() {
            Ok(ipv4) => Some(ipv4.to_string()),
            Err(_) => Some(host_part.to_ascii_lowercase()),
        }
    }
}

#[derive(Clone, Debug)]
struct OriginPolicy {
    allowed: std::collections::HashSet<CanonicalOrigin>,
    allowed_hosts: std::collections::BTreeSet<String>,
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
        if let Some(csv) = configured_csv.map(str::trim).filter(|s| !s.is_empty()) {
            for item in csv.split(',') {
                let trimmed = item.trim();
                if trimmed.is_empty() {
                    continue;
                }
                let parsed = CanonicalOrigin::parse(trimmed)
                    .ok_or_else(|| format!("invalid configured origin: {trimmed}"))?;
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
        if bind_ip.is_loopback() {
            allowed_hosts.insert("127.0.0.1".to_owned());
            allowed_hosts.insert("localhost".to_owned());
            allowed_hosts.insert("::1".to_owned());
            allowed_hosts.insert(bind_ip.to_string());
        } else if !bind_ip.is_unspecified() {
            allowed_hosts.insert(bind_ip.to_string());
        }
        for orig in &allowed {
            allowed_hosts.insert(orig.bare_host());
        }
        Ok(Self {
            allowed,
            allowed_hosts,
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

    fn verify_host_header(&self, request: &Request<Body>) -> Result<(), StatusCode> {
        let headers = request.headers();
        let mut host_iter = headers.get_all(axum::http::header::HOST).iter();
        let norm_host = if let Some(first_host) = host_iter.next() {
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
        if !self.allowed_hosts.contains(&norm_host) {
            return Err(StatusCode::FORBIDDEN);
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
        self.allowed_hosts.iter().cloned().collect()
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
    eprintln!("MCP_READY {bound_port}");
    axum::serve(listener, app).await?;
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
                handle.spawn(async move {
                    send_engine_cancel(addr, &daemon_req_id).await;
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

async fn send_engine_cancel(addr: std::net::SocketAddr, req_id: &str) {
    if let Ok(Ok(mut stream)) = tokio::time::timeout(
        Duration::from_millis(50),
        tokio::net::TcpStream::connect(addr),
    )
    .await
    {
        let _ = stream.set_nodelay(true);
        let msg = serde_json::json!({
            "op": "cancel",
            "request_id": req_id,
        });
        if let Ok(mut line) = serde_json::to_vec(&msg) {
            line.push(b'\n');
            let _ = stream.write_all(&line).await;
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

    let req_json = serde_json::json!({
        "op": "retrieve",
        "request_id": req_id,
        "tenant_id": tenant,
        "fixture_case": fixture_case,
        "query": query.unwrap_or("empirical retention ranking"),
        "hold_ms": hold_ms,
        "slow_origin_ms": slow_origin_ms,
    });
    let mut req_bytes = serde_json::to_vec(&req_json)
        .map_err(|_| McpError::internal_error("PERSISTENT_ENGINE_ENCODE_FAILED", None))?;
    req_bytes.push(b'\n');

    let pooled = state.conn_pool.lock().ok().and_then(|mut pool| pool.pop());
    let mut from_pool = pooled.is_some();
    let mut stream = match pooled {
        Some(s) => s,
        None => {
            let s = tokio::net::TcpStream::connect(addr)
                .await
                .map_err(|_| McpError::internal_error("PERSISTENT_ENGINE_CONNECT_FAILED", None))?;
            let _ = s.set_nodelay(true);
            s
        }
    };

    let mut resp_buf = Vec::with_capacity(4096);
    let mut chunk = [0_u8; 4096];
    loop {
        if stream.write_all(&req_bytes).await.is_err() {
            if !from_pool {
                return Err(McpError::internal_error(
                    "PERSISTENT_ENGINE_WRITE_FAILED",
                    None,
                ));
            }
            from_pool = false;
            stream = tokio::net::TcpStream::connect(addr).await.map_err(|_| {
                McpError::internal_error("PERSISTENT_ENGINE_RECONNECT_FAILED", None)
            })?;
            let _ = stream.set_nodelay(true);
            continue;
        }
        resp_buf.clear();
        let mut first_read = true;
        let mut need_reconnect = false;
        loop {
            match stream.read(&mut chunk).await {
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
            stream = tokio::net::TcpStream::connect(addr).await.map_err(|_| {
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
        let header_tenant = context
            .extensions
            .get::<axum::http::request::Parts>()
            .and_then(|parts| parts.headers.get("x-athena-tenant"))
            .and_then(|v| v.to_str().ok())
            .map(str::to_owned);
        let tenant = args
            .tenant_id
            .or(header_tenant)
            .unwrap_or_else(|| "tenant-default".to_string());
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
                        send_engine_cancel(addr, &daemon_req_id).await;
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

async fn fetch_engine_stats(addr: std::net::SocketAddr) -> Option<serde_json::Value> {
    let mut stream = tokio::time::timeout(
        Duration::from_millis(250),
        tokio::net::TcpStream::connect(addr),
    )
    .await
    .ok()?
    .ok()?;
    let _ = stream.set_nodelay(true);
    stream.write_all(b"{\"op\":\"stats\"}\n").await.ok()?;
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
        let engine_stats = match state.engine_addr {
            Some(addr) => fetch_engine_stats(addr).await,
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
                        send_engine_cancel(addr, &entry.daemon_req_id).await;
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
    eprintln!("MCP_READY {bound_port}");
    axum::serve(listener, app).await?;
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
        assert!(alt_policy.allowed_hosts.contains("127.0.0.2"));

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
}
