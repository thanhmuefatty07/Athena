#![forbid(unsafe_code)]

use crate::design::{DesignDiffRequest, run_design_audit_sync, run_design_diff_sync};
use crate::error::{GatewayError, GatewayResult};
use crate::http::GatewayHttpState;
use athena_design_audit::{
    AuditSummary, AxeImpact, AxeViolation, CaptureTheme, CriticBoundingBox, CriticDiagnostic,
    CriticInput, CriticThresholds, CriticVerdict, DesignAuditSummaryInput, DesignScorecard,
    Diagnostic, RuleCategory, Severity, VerdictStatus, ViewportCapture, VisualDiffMetrics,
    evaluate_critic_with_thresholds,
};
use athena_legal::crypto::base64_encode_std;
use athena_mcp::AuthenticatedTenant;
use athena_visual_diff::DiffBoundingBox;
use axum::Json;
use axum::extract::{Extension, State};
use serde::{Deserialize, Serialize};
use serde_json::Value;
use std::fs;
use std::path::{Path, PathBuf};
use std::process::Stdio;
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{Duration, SystemTime, UNIX_EPOCH};
use tokio::io::AsyncReadExt;

pub const MAX_QA_ITERATIONS: u8 = 3;
pub const DEFAULT_QA_CLS_TARGET: f64 = 0.05;
pub const MIN_UID_REDUCTION_PCT: f64 = 18.0;
pub const MAX_LEDGER_ENTRIES: usize = 1000;
const BROWSER_DRIVER_TIMEOUT: Duration = Duration::from_secs(120);
const MAX_DRIVER_OUTPUT_BYTES: u64 = 16 * 1024 * 1024;
static QA_TEMP_DIR_SEQ: AtomicU64 = AtomicU64::new(1);

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, Default)]
#[serde(rename_all = "lowercase")]
pub enum QaRunMode {
    #[default]
    Static,
    Browser,
}

fn default_archetype_id() -> String {
    "default".to_owned()
}

const fn default_visual_threshold() -> f64 {
    0.1
}

const fn default_max_mismatch_percent() -> f64 {
    1.0
}

const fn default_min_ssim() -> f64 {
    0.95
}

const fn default_true() -> bool {
    true
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct QaRunRequest {
    #[serde(default = "default_archetype_id", alias = "archetype_id")]
    pub archetype_id: String,
    #[serde(default)]
    pub url: Option<String>,
    #[serde(default)]
    pub html: Option<String>,
    #[serde(default)]
    pub mode: QaRunMode,
    #[serde(default, alias = "max_iterations")]
    pub max_iterations: Option<u8>,
    #[serde(default, alias = "expected_png_base64")]
    pub expected_png_base64: Option<String>,
    #[serde(default, alias = "actual_png_base64")]
    pub actual_png_base64: Option<String>,
    #[serde(default = "default_visual_threshold", alias = "visual_threshold")]
    pub visual_threshold: f64,
    #[serde(
        default = "default_max_mismatch_percent",
        alias = "max_mismatch_percent"
    )]
    pub max_mismatch_percent: f64,
    #[serde(default = "default_min_ssim", alias = "min_ssim")]
    pub min_ssim: f64,
    #[serde(default = "default_true", alias = "include_sarif")]
    pub include_sarif: bool,
    #[serde(default, alias = "milestone_lighthouse")]
    pub milestone_lighthouse: bool,
    #[serde(default, alias = "out_dir")]
    pub out_dir: Option<String>,
    #[serde(default, alias = "driver_script")]
    pub driver_script: Option<String>,
    #[serde(default, alias = "ledger_path")]
    pub ledger_path: Option<String>,
    #[serde(default, alias = "auto_remediate_static")]
    pub auto_remediate_static: bool,
    #[serde(default, alias = "design_md")]
    pub design_md: Option<String>,
}

impl Default for QaRunRequest {
    fn default() -> Self {
        Self {
            archetype_id: default_archetype_id(),
            url: None,
            html: None,
            mode: QaRunMode::Static,
            max_iterations: None,
            expected_png_base64: None,
            actual_png_base64: None,
            visual_threshold: default_visual_threshold(),
            max_mismatch_percent: default_max_mismatch_percent(),
            min_ssim: default_min_ssim(),
            include_sarif: true,
            milestone_lighthouse: false,
            out_dir: None,
            driver_script: None,
            ledger_path: None,
            auto_remediate_static: false,
            design_md: None,
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct QaVisualDiffSummary {
    pub width: u32,
    pub height: u32,
    pub diff_pixels: u64,
    pub mismatch_percent: f64,
    pub ssim: f64,
    pub bounding_boxes: Vec<DiffBoundingBox>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub diff_png_base64: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct QaIterationReport {
    pub iteration: u8,
    pub passed: bool,
    pub blocking_reasons: Vec<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub audit_summary: Option<AuditSummary>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub scorecard: Option<DesignScorecard>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub sarif: Option<Value>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub visual_diff: Option<QaVisualDiffSummary>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub browser_capture: Option<Value>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub critic_verdict: Option<CriticVerdict>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct QaLedgerEntry {
    pub run_id: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub tenant_id: Option<String>,
    pub timestamp_unix_s: u64,
    pub archetype_id: String,
    pub artifact_uri: String,
    pub mode: QaRunMode,
    pub max_iterations: u8,
    pub iterations_run: u8,
    pub passed: bool,
    pub audit_errors: usize,
    pub audit_warnings: usize,
    pub axe_critical_serious: usize,
    pub cls: f64,
    pub overflow_px: u64,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub mismatch_percent: Option<f64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub ssim: Option<f64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub uid_reduction_pct: Option<f64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub screenshot_count: Option<usize>,
    pub blocking_reasons: Vec<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct QaLedgerSummary {
    pub total_entries: usize,
    pub passed_count: usize,
    pub failed_count: usize,
    pub max_iterations_bound: u8,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct QaLedgerResponse {
    pub success: bool,
    pub phase: String,
    pub total_entries: usize,
    pub passed_count: usize,
    pub failed_count: usize,
    pub max_iterations_bound: u8,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub ledger_path: Option<String>,
    pub entries: Vec<QaLedgerEntry>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct QaRunResponse {
    pub success: bool,
    pub phase: String,
    pub mode: QaRunMode,
    pub archetype_id: String,
    pub artifact_uri: String,
    pub max_iterations: u8,
    pub iterations_run: u8,
    pub passed: bool,
    pub blocking_reasons: Vec<String>,
    pub iterations: Vec<QaIterationReport>,
    pub ledger_entry: QaLedgerEntry,
    pub ledger_summary: QaLedgerSummary,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct QaCoverageLedger {
    pub entries: Vec<QaLedgerEntry>,
    #[serde(skip)]
    pub file_path: Option<PathBuf>,
    #[serde(skip)]
    next_seq: u64,
}

impl QaCoverageLedger {
    #[must_use]
    pub fn new(file_path: Option<PathBuf>) -> Self {
        let mut ledger = Self {
            entries: Vec::new(),
            file_path: file_path.clone(),
            next_seq: 1,
        };
        if let Some(path) = file_path
            && let Ok(raw) = fs::read_to_string(&path)
        {
            if let Ok(resp) = serde_json::from_str::<QaLedgerResponse>(&raw) {
                ledger.entries = resp.entries;
            } else if let Ok(entries) = serde_json::from_str::<Vec<QaLedgerEntry>>(&raw) {
                ledger.entries = entries;
            }
            if ledger.entries.len() > MAX_LEDGER_ENTRIES {
                let excess = ledger.entries.len() - MAX_LEDGER_ENTRIES;
                ledger.entries.drain(0..excess);
            }
            ledger.next_seq = (ledger.entries.len() as u64).saturating_add(1);
        }
        ledger
    }

    pub fn next_run_id(&mut self) -> String {
        let seq = self.next_seq;
        self.next_seq = self.next_seq.saturating_add(1);
        let ts = current_unix_secs();
        format!("qa-{ts}-{seq}")
    }

    pub fn record(&mut self, entry: QaLedgerEntry) {
        if self.entries.len() >= MAX_LEDGER_ENTRIES {
            let excess = (self.entries.len() + 1) - MAX_LEDGER_ENTRIES;
            self.entries.drain(0..excess);
        }
        self.entries.push(entry);
    }

    #[must_use]
    pub fn summary(&self) -> QaLedgerSummary {
        let passed_count = self.entries.iter().filter(|e| e.passed).count();
        let total_entries = self.entries.len();
        QaLedgerSummary {
            total_entries,
            passed_count,
            failed_count: total_entries.saturating_sub(passed_count),
            max_iterations_bound: MAX_QA_ITERATIONS,
        }
    }

    #[must_use]
    pub fn to_response(&self) -> QaLedgerResponse {
        let summary = self.summary();
        QaLedgerResponse {
            success: true,
            phase: "phase3".to_owned(),
            total_entries: summary.total_entries,
            passed_count: summary.passed_count,
            failed_count: summary.failed_count,
            max_iterations_bound: MAX_QA_ITERATIONS,
            ledger_path: self
                .file_path
                .as_ref()
                .map(|p| p.to_string_lossy().into_owned()),
            entries: self.entries.clone(),
        }
    }

    #[must_use]
    pub fn summary_for_tenant(&self, tenant: &str) -> QaLedgerSummary {
        let mut total_entries = 0usize;
        let mut passed_count = 0usize;
        for entry in &self.entries {
            if entry.tenant_id.as_deref() == Some(tenant) {
                total_entries += 1;
                if entry.passed {
                    passed_count += 1;
                }
            }
        }
        QaLedgerSummary {
            total_entries,
            passed_count,
            failed_count: total_entries.saturating_sub(passed_count),
            max_iterations_bound: MAX_QA_ITERATIONS,
        }
    }

    #[must_use]
    pub fn to_response_for_tenant(&self, tenant: &str) -> QaLedgerResponse {
        let entries: Vec<QaLedgerEntry> = self
            .entries
            .iter()
            .filter(|e| e.tenant_id.as_deref() == Some(tenant))
            .cloned()
            .collect();
        let passed_count = entries.iter().filter(|e| e.passed).count();
        let total_entries = entries.len();
        QaLedgerResponse {
            success: true,
            phase: "phase3".to_owned(),
            total_entries,
            passed_count,
            failed_count: total_entries.saturating_sub(passed_count),
            max_iterations_bound: MAX_QA_ITERATIONS,
            ledger_path: None,
            entries,
        }
    }
}

fn current_unix_secs() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

fn persist_ledger_snapshot(path: &Path, resp: &QaLedgerResponse) -> GatewayResult<()> {
    if let Some(parent) = path.parent()
        && !parent.as_os_str().is_empty()
    {
        fs::create_dir_all(parent)?;
    }
    let serialized = serde_json::to_string_pretty(resp)
        .map_err(|e| GatewayError::Internal(format!("failed serializing QA ledger: {e}")))?;
    fs::write(path, serialized)?;
    Ok(())
}

fn resolve_driver_script(override_path: Option<&str>) -> GatewayResult<PathBuf> {
    if let Some(p) = override_path
        && !p.trim().is_empty()
    {
        let candidate = PathBuf::from(p.trim());
        if candidate.is_file() {
            return Ok(candidate);
        }
        return Err(GatewayError::InvalidRequest(format!(
            "qa driver script not found at `{}`",
            candidate.display()
        )));
    }
    if let Ok(env_path) = std::env::var("ATHENA_QA_DRIVER")
        && !env_path.trim().is_empty()
    {
        let candidate = PathBuf::from(env_path.trim());
        if candidate.is_file() {
            return Ok(candidate);
        }
    }
    for rel in [
        "qa-driver/capture.mjs",
        "../qa-driver/capture.mjs",
        "../../qa-driver/capture.mjs",
    ] {
        let candidate = PathBuf::from(rel);
        if candidate.is_file() {
            return Ok(candidate);
        }
    }
    Err(GatewayError::InvalidRequest(
        "qa-driver/capture.mjs not found; pass `driverScript` or set ATHENA_QA_DRIVER".to_owned(),
    ))
}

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
fn wait_process_group_gone_sync(pgid: u32) {
    for _ in 0..20 {
        if !signal_process_group_sync(pgid, "-0") {
            return;
        }
        std::thread::sleep(Duration::from_millis(15));
    }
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

/// RAII guard guaranteeing the entire Unix process group (`-pgid`) is killed even if the
/// owning async future is cancelled/dropped mid-flight (e.g., by HTTP `backend_execution_timeout`).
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

/// RAII guard guaranteeing ephemeral browser QA temp dirs are removed on success, error,
/// timeout, or future cancellation.
struct EphemeralDirGuard(Option<PathBuf>);

impl EphemeralDirGuard {
    fn new(path: Option<PathBuf>) -> Self {
        Self(path)
    }

    async fn cleanup_async(mut self) {
        if let Some(dir) = self.0.take() {
            let _ = tokio::task::spawn_blocking(move || remove_dir_all_with_retry(&dir)).await;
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

async fn terminate_process_group_and_child(
    child: &mut tokio::process::Child,
    pg_guard: &mut ProcessGroupGuard,
) {
    #[cfg(unix)]
    let saved_pgid = pg_guard.pgid.or_else(|| child.id());

    #[cfg(unix)]
    if let Some(pid) = saved_pgid {
        signal_process_group_async(pid, "-TERM").await;
        tokio::time::sleep(Duration::from_millis(50)).await;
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

async fn run_browser_driver_async(
    driver_script: &Path,
    url: &str,
    out_dir: &Path,
    milestone_lighthouse: bool,
    proxy_server: Option<std::net::SocketAddr>,
    timeout: Duration,
) -> GatewayResult<Value> {
    let out_owned = out_dir.to_path_buf();
    tokio::task::spawn_blocking(move || fs::create_dir_all(&out_owned))
        .await
        .map_err(|e| GatewayError::Internal(format!("qa out_dir join error: {e}")))??;

    let mut cmd = tokio::process::Command::new("node");
    cmd.arg(driver_script)
        .arg("--url")
        .arg(url)
        .arg("--out")
        .arg(out_dir)
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .kill_on_drop(true);
    if milestone_lighthouse {
        cmd.arg("--milestone-lighthouse");
    }
    if let Some(proxy_addr) = proxy_server {
        cmd.arg("--proxy-server").arg(proxy_addr.to_string());
    }
    #[cfg(unix)]
    {
        cmd.process_group(0);
    }

    let mut child = cmd
        .spawn()
        .map_err(|e| GatewayError::QaDriver(format!("failed launching node qa-driver: {e}")))?;
    let mut pg_guard = ProcessGroupGuard::new(&child);

    let mut stdout_pipe = child
        .stdout
        .take()
        .ok_or_else(|| GatewayError::QaDriver("qa-driver stdout pipe unavailable".to_owned()))?;
    let mut stderr_pipe = child
        .stderr
        .take()
        .ok_or_else(|| GatewayError::QaDriver("qa-driver stderr pipe unavailable".to_owned()))?;

    let mut stdout_task = tokio::spawn(async move {
        let mut buf = Vec::new();
        let _ = (&mut stdout_pipe)
            .take(MAX_DRIVER_OUTPUT_BYTES)
            .read_to_end(&mut buf)
            .await;
        buf
    });
    let mut stderr_task = tokio::spawn(async move {
        let mut buf = Vec::new();
        let _ = (&mut stderr_pipe)
            .take(MAX_DRIVER_OUTPUT_BYTES)
            .read_to_end(&mut buf)
            .await;
        buf
    });

    #[cfg(unix)]
    let saved_pgid = pg_guard.pgid.or_else(|| child.id());

    let status = match tokio::time::timeout(timeout, child.wait()).await {
        Ok(Ok(st)) => st,
        Ok(Err(e)) => {
            terminate_process_group_and_child(&mut child, &mut pg_guard).await;
            stdout_task.abort();
            stderr_task.abort();
            return Err(GatewayError::QaDriver(format!(
                "failed waiting on qa-driver: {e}"
            )));
        }
        Err(_) => {
            terminate_process_group_and_child(&mut child, &mut pg_guard).await;
            stdout_task.abort();
            stderr_task.abort();
            return Err(GatewayError::Timeout("qa-driver timed out".to_owned()));
        }
    };

    // Allow buffered stdout/stderr to finish draining after the leader exits, then
    // forcefully reap any surviving process-group grandchildren so inherited stdio
    // descriptors can never hang `read_to_end` or leak orphan subprocesses.
    let mut stdout_done: Option<Vec<u8>> = None;
    let mut stderr_done: Option<Vec<u8>> = None;
    let drain_deadline = tokio::time::Instant::now() + Duration::from_millis(250);
    if let Ok(res) = tokio::time::timeout_at(drain_deadline, &mut stdout_task).await {
        stdout_done = Some(res.unwrap_or_default());
    }
    if let Ok(res) = tokio::time::timeout_at(drain_deadline, &mut stderr_task).await {
        stderr_done = Some(res.unwrap_or_default());
    }
    #[cfg(unix)]
    if let Some(pgid) = saved_pgid {
        signal_process_group_async(pgid, "-KILL").await;
    }
    let final_deadline = tokio::time::Instant::now() + Duration::from_secs(2);
    let stdout_bytes = match stdout_done {
        Some(bytes) => bytes,
        None => match tokio::time::timeout_at(final_deadline, &mut stdout_task).await {
            Ok(res) => res.unwrap_or_default(),
            Err(_) => {
                stdout_task.abort();
                Vec::new()
            }
        },
    };
    let stderr_bytes = match stderr_done {
        Some(bytes) => bytes,
        None => match tokio::time::timeout_at(final_deadline, &mut stderr_task).await {
            Ok(res) => res.unwrap_or_default(),
            Err(_) => {
                stderr_task.abort();
                Vec::new()
            }
        },
    };
    pg_guard.disarm();

    if !status.success() {
        let stderr = String::from_utf8_lossy(&stderr_bytes);
        return Err(GatewayError::QaDriver(format!(
            "qa-driver exited with status {status}: {}",
            stderr.trim()
        )));
    }

    let stdout = String::from_utf8_lossy(&stdout_bytes);
    serde_json::from_str::<Value>(stdout.trim())
        .map_err(|e| GatewayError::QaDriver(format!("qa-driver emitted invalid JSON: {e}")))
}

fn apply_static_remediation(html: &str) -> String {
    let mut fixed = html.to_owned();
    if !fixed.contains("lang=") {
        if fixed.contains("<html>") {
            fixed = fixed.replacen("<html>", "<html lang=\"en\">", 1);
        } else if fixed.contains("<html ") {
            fixed = fixed.replacen("<html ", "<html lang=\"en\" ", 1);
        }
    }
    if !fixed.contains("name=\"viewport\"") && fixed.contains("</head>") {
        fixed = fixed.replacen(
            "</head>",
            "<meta name=\"viewport\" content=\"width=device-width,initial-scale=1\"></head>",
            1,
        );
    }
    fixed = fixed.replace("transition: all", "transition: opacity, transform");
    fixed = fixed.replace("transition:all", "transition:opacity,transform");
    fixed = fixed.replace("outline: none", "outline: 2px solid currentColor");
    fixed = fixed.replace("outline:none", "outline:2px solid currentColor");
    fixed = fixed.replace(
        "<button></button>",
        "<button aria-label=\"Action\">Action</button>",
    );
    fixed
}

fn parse_axe_impact(raw: Option<&str>) -> AxeImpact {
    match raw.unwrap_or("").trim().to_ascii_lowercase().as_str() {
        "critical" => AxeImpact::Critical,
        "serious" => AxeImpact::Serious,
        "moderate" => AxeImpact::Moderate,
        _ => AxeImpact::Minor,
    }
}

struct QaCriticSnapshot<'a> {
    artifact_uri: &'a str,
    scorecard: Option<&'a DesignScorecard>,
    summary: Option<&'a AuditSummary>,
    diagnostics: &'a [Diagnostic],
    browser_capture: Option<&'a Value>,
    visual_diff: Option<&'a QaVisualDiffSummary>,
    cls_score: f64,
    overflow_px: u64,
    design_md: Option<&'a str>,
}

fn build_isolated_critic_input(ctx: &QaCriticSnapshot<'_>) -> CriticInput {
    let artifact_uri = ctx.artifact_uri;
    let audit_scorecard = ctx.scorecard;
    let audit_summary = ctx.summary;
    let audit_diagnostics = ctx.diagnostics;
    let browser_capture = ctx.browser_capture;
    let visual_diff = ctx.visual_diff;
    let cls_score = ctx.cls_score;
    let overflow_px = ctx.overflow_px;
    let design_md = ctx.design_md;
    let mut anti_slop_errors = 0usize;
    let critic_diags: Vec<CriticDiagnostic> = audit_diagnostics
        .iter()
        .map(|d| {
            if d.category == RuleCategory::AiSlop && d.severity != Severity::Note {
                anti_slop_errors += 1;
            }
            CriticDiagnostic {
                rule_id: d.rule_id.clone(),
                slug: d.slug.clone(),
                category: d.category,
                severity: d.severity,
                message: d.message.clone(),
                help: d.help.clone(),
                tag: d.tag.clone(),
                snippet: d.snippet.clone(),
            }
        })
        .collect();

    let design_audit = DesignAuditSummaryInput {
        composite_score: audit_scorecard.map_or(100, |c| c.composite),
        error_count: audit_summary.map_or(0, |a| a.error_count),
        warning_count: audit_summary.map_or(0, |a| a.warning_count),
        note_count: audit_summary.map_or(0, |a| a.note_count),
        anti_slop_errors,
        diagnostics: critic_diags,
    };

    let diff_metrics = visual_diff.map(|vd| VisualDiffMetrics {
        ssim: vd.ssim,
        mismatch_ratio: vd.mismatch_percent / 100.0,
        mismatch_percent: vd.mismatch_percent,
        diff_pixels: vd.diff_pixels,
        total_pixels: u64::from(vd.width).saturating_mul(u64::from(vd.height)),
        bounding_boxes: vd
            .bounding_boxes
            .iter()
            .map(|b| CriticBoundingBox {
                x: b.x,
                y: b.y,
                width: b.width,
                height: b.height,
                changed_pixels: b.changed_pixels,
            })
            .collect(),
    });

    let mut viewport_captures = Vec::new();
    let mut diff_attached = false;
    if let Some(shots) = browser_capture
        .and_then(|v| v.get("screenshots"))
        .and_then(Value::as_array)
    {
        for shot in shots {
            let width = shot
                .get("css_width")
                .and_then(Value::as_u64)
                .unwrap_or(1440) as u32;
            let height = shot
                .get("css_height")
                .and_then(Value::as_u64)
                .unwrap_or(900) as u32;
            let theme = match shot.get("theme").and_then(Value::as_str) {
                Some("dark") => CaptureTheme::Dark,
                _ => CaptureTheme::Light,
            };
            let png_path = shot
                .get("path")
                .and_then(Value::as_str)
                .unwrap_or("")
                .to_owned();
            let sha256 = shot
                .get("sha256")
                .and_then(Value::as_str)
                .unwrap_or("")
                .to_owned();
            let attach_here = !diff_attached && width == 1440 && theme == CaptureTheme::Light;
            if attach_here {
                diff_attached = true;
            }
            viewport_captures.push(ViewportCapture {
                width,
                height,
                theme,
                png_path,
                sha256,
                visual_diff: if attach_here {
                    diff_metrics.clone()
                } else {
                    None
                },
            });
        }
    }
    if !diff_attached && let Some(metrics) = diff_metrics {
        let (w, h) = visual_diff.map_or((1440, 900), |vd| (vd.width, vd.height));
        viewport_captures.push(ViewportCapture {
            width: w,
            height: h,
            theme: CaptureTheme::Light,
            png_path: String::new(),
            sha256: String::new(),
            visual_diff: Some(metrics),
        });
    }

    let axe_violations: Vec<AxeViolation> = browser_capture
        .and_then(|v| v.pointer("/a11y/violations"))
        .and_then(Value::as_array)
        .map(|items| {
            items
                .iter()
                .map(|item| {
                    let targets = item
                        .get("nodes")
                        .and_then(Value::as_array)
                        .map(|nodes| {
                            nodes
                                .iter()
                                .filter_map(|n| n.get("target"))
                                .flat_map(|t| t.as_array().into_iter().flatten())
                                .filter_map(Value::as_str)
                                .map(str::to_owned)
                                .collect::<Vec<_>>()
                        })
                        .unwrap_or_default();
                    AxeViolation {
                        id: item
                            .get("id")
                            .and_then(Value::as_str)
                            .unwrap_or("axe-rule")
                            .to_owned(),
                        impact: parse_axe_impact(item.get("impact").and_then(Value::as_str)),
                        targets,
                    }
                })
                .collect()
        })
        .unwrap_or_default();

    CriticInput {
        artifact_uri: artifact_uri.to_owned(),
        viewport_captures,
        design_audit,
        axe_violations,
        cls_score,
        horizontal_overflow_px: u32::try_from(overflow_px).unwrap_or(u32::MAX),
        design_md: design_md.map(str::to_owned),
    }
}

fn validate_qa_request(req: &QaRunRequest) -> GatewayResult<()> {
    if !req.visual_threshold.is_finite() || !(0.0..=1.0).contains(&req.visual_threshold) {
        return Err(GatewayError::InvalidRequest(
            "`visualThreshold` must be finite in 0.0..=1.0".to_owned(),
        ));
    }
    if !req.max_mismatch_percent.is_finite() || !(0.0..=100.0).contains(&req.max_mismatch_percent) {
        return Err(GatewayError::InvalidRequest(
            "`maxMismatchPercent` must be finite in 0.0..=100.0".to_owned(),
        ));
    }
    if !req.min_ssim.is_finite() || !(0.0..=1.0).contains(&req.min_ssim) {
        return Err(GatewayError::InvalidRequest(
            "`minSsim` must be finite in 0.0..=1.0".to_owned(),
        ));
    }
    match req.mode {
        QaRunMode::Static => {
            let has_html = req.html.as_deref().is_some_and(|h| !h.trim().is_empty());
            let has_url = req.url.as_deref().is_some_and(|u| !u.trim().is_empty());
            let has_diff = req.expected_png_base64.is_some() && req.actual_png_base64.is_some();
            if !has_html && !has_url && !has_diff {
                return Err(GatewayError::InvalidRequest(
                    "static QA run requires `html`, `url`, or baseline/actual PNG pair".to_owned(),
                ));
            }
        }
        QaRunMode::Browser => {
            let url = req.url.as_deref().unwrap_or("").trim();
            if !(url.starts_with("http://") || url.starts_with("https://")) {
                return Err(GatewayError::InvalidRequest(
                    "browser QA run requires an `http://` or `https://` `url`".to_owned(),
                ));
            }
        }
    }
    Ok(())
}

fn select_browser_screenshot_base64(
    capture_val: &Value,
    allowed_dir: Option<&Path>,
) -> Option<String> {
    let shots = capture_val.get("screenshots")?.as_array()?;
    let target = shots
        .iter()
        .find(|s| {
            s.get("viewport").and_then(Value::as_str) == Some("1440x900")
                && s.get("theme").and_then(Value::as_str) == Some("light")
        })
        .or_else(|| shots.first())?;
    let path_str = target.get("path")?.as_str()?;
    let candidate = fs::canonicalize(path_str).ok()?;
    if let Some(base) = allowed_dir {
        let canonical_base = fs::canonicalize(base).ok()?;
        if !candidate.starts_with(&canonical_base) {
            return None;
        }
    }
    let bytes = fs::read(&candidate).ok()?;
    Some(base64_encode_std(&bytes))
}

pub async fn execute_qa_run_with_ledger(
    state: Option<&GatewayHttpState>,
    req: QaRunRequest,
) -> GatewayResult<QaRunResponse> {
    execute_qa_run_for_tenant(state, None, req).await
}

async fn execute_qa_run_for_tenant(
    state: Option<&GatewayHttpState>,
    authenticated_tenant: Option<&str>,
    req: QaRunRequest,
) -> GatewayResult<QaRunResponse> {
    validate_qa_request(&req)?;

    if let Some(gw_state) = state {
        let max_html_bytes = gw_state.engine.budget().max_html_bytes;
        if let Some(ref html) = req.html
            && html.len() > max_html_bytes
        {
            return Err(GatewayError::PayloadTooLarge(format!(
                "HTML input {} bytes exceeds {} byte budget",
                html.len(),
                max_html_bytes
            )));
        }
        if req.mode == QaRunMode::Browser {
            let raw_url = req.url.as_deref().unwrap_or("").trim();
            gw_state.engine.validate_url_ssrf(raw_url).await?;
        }
    }

    let effective_tenant = authenticated_tenant.unwrap_or("qa-loop");
    let max_iterations = req
        .max_iterations
        .unwrap_or(MAX_QA_ITERATIONS)
        .clamp(1, MAX_QA_ITERATIONS);
    let archetype_id = if req.archetype_id.trim().is_empty() {
        default_archetype_id()
    } else {
        req.archetype_id.trim().to_owned()
    };

    let (initial_html, artifact_uri) = if let Some(ref html) = req.html {
        let uri = req
            .url
            .clone()
            .filter(|u| !u.trim().is_empty())
            .unwrap_or_else(|| format!("inline://{archetype_id}.html"));
        (Some(html.clone()), uri)
    } else if req.mode == QaRunMode::Static
        && let Some(ref u) = req.url
        && let Some(gw_state) = state
    {
        let (page, _) = gw_state
            .engine
            .scrape_url(
                u,
                effective_tenant,
                &["markdown".to_owned()],
                None,
                false,
                false,
            )
            .await?;
        (
            Some(String::from_utf8_lossy(&page.body).into_owned()),
            page.final_url,
        )
    } else {
        let uri = req
            .url
            .clone()
            .filter(|u| !u.trim().is_empty())
            .unwrap_or_else(|| format!("inline://{archetype_id}.png"));
        (None, uri)
    };

    let driver_override = req.driver_script.as_deref().or_else(|| {
        state
            .and_then(|s| s.qa_driver_script.as_deref())
            .and_then(|p| p.to_str())
    });
    let resolved_driver = if req.mode == QaRunMode::Browser {
        Some(resolve_driver_script(driver_override)?)
    } else {
        None
    };

    let mut current_html = initial_html;
    let mut iterations = Vec::new();
    let mut final_audit_errors = 0usize;
    let mut final_audit_warnings = 0usize;
    let mut final_axe_cs = 0usize;
    let mut final_cls = 0.0f64;
    let mut final_overflow_px = 0u64;
    let mut final_mismatch_percent: Option<f64> = None;
    let mut final_ssim: Option<f64> = None;
    let mut final_uid_reduction_pct: Option<f64> = None;
    let mut final_screenshot_count: Option<usize> = None;
    let mut final_passed = false;
    let mut final_reasons = Vec::new();

    for iter_idx in 1..=max_iterations {
        let mut blocking_reasons = Vec::new();
        let mut iter_audit_summary: Option<AuditSummary> = None;
        let mut iter_scorecard: Option<DesignScorecard> = None;
        let mut iter_sarif: Option<Value> = None;
        let mut iter_visual_diff: Option<QaVisualDiffSummary> = None;
        let mut iter_browser_capture: Option<Value> = None;
        let mut iter_diagnostics: Vec<Diagnostic> = Vec::new();
        let mut iter_cls: f64 = 0.0;
        let mut iter_overflow_px: u64 = 0;

        if let Some(ref html_doc) = current_html {
            let html_owned = html_doc.clone();
            let uri_owned = artifact_uri.clone();
            let include_sarif = req.include_sarif;
            let audit = tokio::task::spawn_blocking(move || {
                run_design_audit_sync(&html_owned, &uri_owned, include_sarif, 512)
            })
            .await
            .map_err(|e| GatewayError::Internal(format!("qa audit join error: {e}")))??;

            final_audit_errors = audit.summary.error_count;
            final_audit_warnings = audit.summary.warning_count;
            if audit.summary.error_count > 0 {
                blocking_reasons.push(format!(
                    "design audit reported {} error(s)",
                    audit.summary.error_count
                ));
            }
            iter_audit_summary = Some(audit.summary);
            iter_scorecard = Some(audit.scorecard);
            iter_diagnostics = audit.diagnostics;
            iter_sarif = audit.sarif;
        }

        let mut iter_browser_out_dir: Option<PathBuf> = None;
        let mut iter_temp_dir_guard = EphemeralDirGuard::new(None);
        if req.mode == QaRunMode::Browser
            && let Some(ref driver_path) = resolved_driver
        {
            let target_url = req.url.clone().unwrap_or_default();
            let (base_out, is_ephemeral) = match req.out_dir.as_ref() {
                Some(dir) => (PathBuf::from(dir), false),
                None => {
                    let seq = QA_TEMP_DIR_SEQ.fetch_add(1, Ordering::Relaxed);
                    (
                        std::env::temp_dir().join(format!(
                            "athena-qa-run-{}-{}-{seq}",
                            std::process::id(),
                            current_unix_secs()
                        )),
                        true,
                    )
                }
            };
            let iter_out = base_out.join(format!("iter-{iter_idx}"));
            iter_browser_out_dir = Some(iter_out.clone());
            if is_ephemeral {
                iter_temp_dir_guard = EphemeralDirGuard::new(Some(base_out));
            }
            let lighthouse = req.milestone_lighthouse && iter_idx == max_iterations;
            if req.milestone_lighthouse && state.is_some() {
                return Err(GatewayError::InvalidRequest(
                    "milestoneLighthouse is unsupported on live gateway runs while SSRF proxy isolation is active"
                        .to_owned(),
                ));
            }

            let ssrf_proxy = if let Some(gw_state) = state {
                let proxy = crate::tier2_cdp::EphemeralSsrfProxy::start(
                    gw_state.engine.ssrf_policy().clone(),
                    std::collections::HashSet::new(),
                    gw_state.engine.acquirer(),
                    std::sync::Arc::new(athena_net::ip_policy::BoundedDnsCache::default()),
                    std::sync::Arc::new(crate::tier2_cdp::Tier2ProxyTelemetry::default()),
                    std::sync::Arc::new(crate::tier2_cdp::Tier2ProxyTelemetry::default()),
                    gw_state.engine.budget().max_html_bytes.max(64 * 1024),
                    tokio::time::Instant::now() + BROWSER_DRIVER_TIMEOUT + Duration::from_secs(5),
                )
                .await?;
                Some(proxy)
            } else {
                None
            };
            let proxy_addr = ssrf_proxy.as_ref().map(|p| p.addr());

            let capture_val = run_browser_driver_async(
                driver_path,
                &target_url,
                &iter_out,
                lighthouse,
                proxy_addr,
                BROWSER_DRIVER_TIMEOUT,
            )
            .await;
            drop(ssrf_proxy);
            let capture_val = capture_val?;

            let axe_cs = capture_val
                .pointer("/a11y/critical_serious_count")
                .and_then(Value::as_u64)
                .unwrap_or(0) as usize;
            let cls = capture_val
                .pointer("/shifts/cls")
                .and_then(Value::as_f64)
                .unwrap_or(0.0);
            let mut overflow_px = capture_val
                .pointer("/shifts/overflow_375px/overflowPx")
                .and_then(Value::as_u64)
                .unwrap_or(0);
            if let Some(matrix) = capture_val
                .pointer("/shifts/matrix")
                .and_then(Value::as_array)
            {
                for entry in matrix {
                    let px = entry.get("overflowPx").and_then(Value::as_u64).unwrap_or(0);
                    if px > overflow_px {
                        overflow_px = px;
                    }
                }
            }
            if let Some(shots) = capture_val.get("screenshots").and_then(Value::as_array) {
                let mut seen_pairs: u8 = 0;
                for shot in shots {
                    let vp = shot.get("viewport").and_then(Value::as_str).unwrap_or("");
                    let th = shot.get("theme").and_then(Value::as_str).unwrap_or("");
                    let dpr = shot.get("dpr").and_then(Value::as_f64).unwrap_or(0.0);
                    if dpr >= 2.0 {
                        let bit = match (vp, th) {
                            ("375x812", "light") => 1u8 << 0,
                            ("375x812", "dark") => 1u8 << 1,
                            ("768x1024", "light") => 1u8 << 2,
                            ("768x1024", "dark") => 1u8 << 3,
                            ("1280x800", "light") => 1u8 << 4,
                            ("1280x800", "dark") => 1u8 << 5,
                            ("1440x900", "light") => 1u8 << 6,
                            ("1440x900", "dark") => 1u8 << 7,
                            _ => 0,
                        };
                        seen_pairs |= bit;
                    }
                }
                if seen_pairs != 0xFF {
                    blocking_reasons.push(format!(
                        "viewport matrix incomplete or below 2x DPR (mask={seen_pairs:#04x}, expected=0xff)"
                    ));
                }
            } else {
                blocking_reasons.push(
                    "browser capture missing required screenshots array for 4x2@2x viewport matrix"
                        .to_owned(),
                );
            }
            let console_errs = capture_val
                .get("console_error_count")
                .and_then(Value::as_u64)
                .unwrap_or(0);
            let page_errs = capture_val
                .get("page_error_count")
                .and_then(Value::as_u64)
                .unwrap_or(0);
            let uid_red = capture_val
                .pointer("/uid_projection/reduction_pct")
                .and_then(Value::as_f64);
            let shot_count = capture_val
                .get("screenshot_count")
                .and_then(Value::as_u64)
                .map(|v| v as usize);
            let lingering = capture_val
                .pointer("/teardown/lingering_count")
                .and_then(Value::as_u64)
                .unwrap_or(0);

            final_axe_cs = axe_cs;
            final_cls = cls;
            final_overflow_px = overflow_px;
            iter_cls = cls;
            iter_overflow_px = overflow_px;
            final_uid_reduction_pct = uid_red;
            final_screenshot_count = shot_count;

            if axe_cs > 0 {
                blocking_reasons.push(format!(
                    "axe-core reported {axe_cs} critical/serious violation(s)"
                ));
            }
            if cls > DEFAULT_QA_CLS_TARGET {
                blocking_reasons.push(format!(
                    "CLS {cls:.4} exceeds target {DEFAULT_QA_CLS_TARGET:.2}"
                ));
            }
            if overflow_px > 0 {
                blocking_reasons.push(format!(
                    "375px horizontal overflow detected ({overflow_px}px)"
                ));
            }
            if console_errs > 0 || page_errs > 0 {
                blocking_reasons.push(format!(
                    "browser runtime errors detected (console={console_errs}, page={page_errs})"
                ));
            }
            if let Some(red) = uid_red
                && red < MIN_UID_REDUCTION_PCT
            {
                blocking_reasons.push(format!(
                    "compact uid projection reduction {red:.2}% below {MIN_UID_REDUCTION_PCT:.1}%"
                ));
            }
            if lingering > 0 {
                blocking_reasons.push(format!(
                    "browser teardown left {lingering} lingering spawned PID(s)"
                ));
            }

            iter_browser_capture = Some(capture_val);
        }

        let resolved_actual_b64 = req.actual_png_base64.clone().or_else(|| {
            iter_browser_capture.as_ref().and_then(|cap| {
                select_browser_screenshot_base64(cap, iter_browser_out_dir.as_deref())
            })
        });
        iter_temp_dir_guard.cleanup_async().await;

        if let (Some(exp), Some(act)) = (req.expected_png_base64.as_ref(), resolved_actual_b64) {
            let diff_req = DesignDiffRequest {
                expected_png_base64: Some(exp.clone()),
                actual_png_base64: Some(act),
                expected_rgba_base64: None,
                actual_rgba_base64: None,
                width: None,
                height: None,
                threshold: req.visual_threshold,
                include_aa: false,
                emit_diff_png: true,
            };
            let diff = tokio::task::spawn_blocking(move || run_design_diff_sync(&diff_req))
                .await
                .map_err(|e| GatewayError::Internal(format!("qa visual diff join error: {e}")))??;

            final_mismatch_percent = Some(diff.mismatch_percent);
            final_ssim = Some(diff.ssim);

            if diff.mismatch_percent > req.max_mismatch_percent {
                blocking_reasons.push(format!(
                    "visual mismatch {:.4}% exceeds threshold {:.4}%",
                    diff.mismatch_percent, req.max_mismatch_percent
                ));
            }
            if diff.ssim < req.min_ssim {
                blocking_reasons.push(format!(
                    "SSIM {:.4} below minimum {:.4}",
                    diff.ssim, req.min_ssim
                ));
            }

            iter_visual_diff = Some(QaVisualDiffSummary {
                width: diff.width,
                height: diff.height,
                diff_pixels: diff.diff_pixels,
                mismatch_percent: diff.mismatch_percent,
                ssim: diff.ssim,
                bounding_boxes: diff.bounding_boxes,
                diff_png_base64: diff.diff_png_base64,
            });
        }

        let critic_input = build_isolated_critic_input(&QaCriticSnapshot {
            artifact_uri: &artifact_uri,
            scorecard: iter_scorecard.as_ref(),
            summary: iter_audit_summary.as_ref(),
            diagnostics: &iter_diagnostics,
            browser_capture: iter_browser_capture.as_ref(),
            visual_diff: iter_visual_diff.as_ref(),
            cls_score: iter_cls,
            overflow_px: iter_overflow_px,
            design_md: req.design_md.as_deref(),
        });
        let critic_verdict = evaluate_critic_with_thresholds(
            &critic_input,
            &CriticThresholds {
                max_cls: DEFAULT_QA_CLS_TARGET,
                max_overflow_px: 0,
                min_ssim: req.min_ssim,
                max_mismatch_ratio: req.max_mismatch_percent / 100.0,
                max_iterations,
            },
        );
        if critic_verdict.status == VerdictStatus::Fail && blocking_reasons.is_empty() {
            for fix in &critic_verdict.fixes {
                if fix.severity == athena_design_audit::FixSeverity::Blocking {
                    blocking_reasons.push(format!("[critic:{}] {}", fix.id, fix.action));
                }
            }
        }

        let iter_passed =
            blocking_reasons.is_empty() && critic_verdict.status == VerdictStatus::Pass;
        final_passed = iter_passed;
        final_reasons = blocking_reasons.clone();

        iterations.push(QaIterationReport {
            iteration: iter_idx,
            passed: iter_passed,
            blocking_reasons,
            audit_summary: iter_audit_summary,
            scorecard: iter_scorecard,
            sarif: iter_sarif,
            visual_diff: iter_visual_diff,
            browser_capture: iter_browser_capture,
            critic_verdict: Some(critic_verdict),
        });

        if iter_passed {
            break;
        }
        if iter_idx < max_iterations {
            if req.mode == QaRunMode::Static && req.auto_remediate_static {
                if let Some(ref html_doc) = current_html {
                    let patched = apply_static_remediation(html_doc);
                    if &patched == html_doc {
                        break;
                    }
                    current_html = Some(patched);
                }
            } else if req.mode == QaRunMode::Static {
                break;
            }
        }
    }

    let iterations_run = u8::try_from(iterations.len()).unwrap_or(MAX_QA_ITERATIONS);
    let ts = current_unix_secs();

    let (entry, ledger_summary, persist_target) = if let Some(gw_state) = state {
        let mut ledger = gw_state
            .qa_ledger
            .write()
            .map_err(|_| GatewayError::Internal("qa ledger lock poisoned".to_owned()))?;
        let run_id = ledger.next_run_id();
        let entry = QaLedgerEntry {
            run_id,
            tenant_id: authenticated_tenant.map(str::to_owned),
            timestamp_unix_s: ts,
            archetype_id: archetype_id.clone(),
            artifact_uri: artifact_uri.clone(),
            mode: req.mode,
            max_iterations,
            iterations_run,
            passed: final_passed,
            audit_errors: final_audit_errors,
            audit_warnings: final_audit_warnings,
            axe_critical_serious: final_axe_cs,
            cls: final_cls,
            overflow_px: final_overflow_px,
            mismatch_percent: final_mismatch_percent,
            ssim: final_ssim,
            uid_reduction_pct: final_uid_reduction_pct,
            screenshot_count: final_screenshot_count,
            blocking_reasons: final_reasons.clone(),
        };
        ledger.record(entry.clone());
        let summary = match authenticated_tenant {
            Some(t) => ledger.summary_for_tenant(t),
            None => ledger.summary(),
        };
        let target_path = if authenticated_tenant.is_some() {
            ledger.file_path.clone()
        } else {
            req.ledger_path
                .as_ref()
                .map(PathBuf::from)
                .or_else(|| ledger.file_path.clone())
        };
        let snapshot_resp = target_path
            .as_ref()
            .map(|p| (p.clone(), ledger.to_response()));
        (entry, summary, snapshot_resp)
    } else {
        let mut ledger = QaCoverageLedger::new(req.ledger_path.as_ref().map(PathBuf::from));
        let run_id = ledger.next_run_id();
        let entry = QaLedgerEntry {
            run_id,
            tenant_id: authenticated_tenant.map(str::to_owned),
            timestamp_unix_s: ts,
            archetype_id: archetype_id.clone(),
            artifact_uri: artifact_uri.clone(),
            mode: req.mode,
            max_iterations,
            iterations_run,
            passed: final_passed,
            audit_errors: final_audit_errors,
            audit_warnings: final_audit_warnings,
            axe_critical_serious: final_axe_cs,
            cls: final_cls,
            overflow_px: final_overflow_px,
            mismatch_percent: final_mismatch_percent,
            ssim: final_ssim,
            uid_reduction_pct: final_uid_reduction_pct,
            screenshot_count: final_screenshot_count,
            blocking_reasons: final_reasons.clone(),
        };
        ledger.record(entry.clone());
        let summary = ledger.summary();
        let snapshot_resp = ledger
            .file_path
            .as_ref()
            .map(|p| (p.clone(), ledger.to_response()));
        (entry, summary, snapshot_resp)
    };

    if let Some((path, resp)) = persist_target {
        tokio::task::spawn_blocking(move || persist_ledger_snapshot(&path, &resp))
            .await
            .map_err(|e| GatewayError::Internal(format!("qa ledger write join error: {e}")))??;
    }

    Ok(QaRunResponse {
        success: true,
        phase: "phase3".to_owned(),
        mode: req.mode,
        archetype_id,
        artifact_uri,
        max_iterations,
        iterations_run,
        passed: final_passed,
        blocking_reasons: final_reasons,
        iterations,
        ledger_entry: entry,
        ledger_summary,
    })
}

pub async fn handle_qa_run(
    State(state): State<Arc<GatewayHttpState>>,
    Extension(tenant): Extension<AuthenticatedTenant>,
    Json(req): Json<QaRunRequest>,
) -> GatewayResult<Json<QaRunResponse>> {
    if req.driver_script.is_some() || req.out_dir.is_some() || req.ledger_path.is_some() {
        return Err(GatewayError::Forbidden(
            "QA_HTTP_PATH_OVERRIDE_FORBIDDEN: HTTP clients may not specify driverScript, outDir, or ledgerPath"
                .to_owned(),
        ));
    }
    let resp = execute_qa_run_for_tenant(Some(&state), Some(tenant.as_str()), req).await?;
    Ok(Json(resp))
}

pub async fn handle_qa_ledger(
    State(state): State<Arc<GatewayHttpState>>,
    Extension(tenant): Extension<AuthenticatedTenant>,
) -> GatewayResult<Json<QaLedgerResponse>> {
    let ledger = state
        .qa_ledger
        .read()
        .map_err(|_| GatewayError::Internal("qa ledger lock poisoned".to_owned()))?;
    Ok(Json(ledger.to_response_for_tenant(tenant.as_str())))
}

/// Reads a persisted `coverage-ledger.json` file or returns an empty ledger summary.
pub fn read_qa_ledger_file(path: Option<&Path>) -> GatewayResult<QaLedgerResponse> {
    let ledger = QaCoverageLedger::new(path.map(Path::to_path_buf));
    Ok(ledger.to_response())
}

#[cfg(all(test, unix))]
mod tests {
    use super::process_group_kill_args;

    #[test]
    fn process_group_kill_args_uses_end_of_options_marker_on_linux_only() {
        let args = process_group_kill_args("-KILL", "-12345");
        #[cfg(target_os = "linux")]
        assert_eq!(args, vec!["-KILL", "--", "-12345"]);
        #[cfg(not(target_os = "linux"))]
        assert_eq!(args, vec!["-KILL", "-12345"]);
    }
}
