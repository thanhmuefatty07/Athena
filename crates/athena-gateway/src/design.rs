#![forbid(unsafe_code)]

use crate::error::{GatewayError, GatewayResult};
use crate::http::GatewayHttpState;
use athena_design_audit::css::extract_design_tokens_from_html;
use athena_design_audit::{
    AuditOptions, AuditSummary, DesignScorecard, Diagnostic, audit_html_with_options,
};
use athena_design_kb::{DatasetCounts, DesignBundle, DesignKb, SearchHit};
use athena_legal::crypto::{base64_decode_std, base64_encode_std};
use athena_mcp::AuthenticatedTenant;
use athena_visual_diff::{
    DiffBoundingBox, VisualDiff, VisualDiffConfig, validate_image_dimensions,
};
use axum::Json;
use axum::extract::{Extension, State};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use std::sync::Arc;

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct DesignKbRequest {
    pub query: String,
    #[serde(default = "default_project_name")]
    pub project_name: String,
    #[serde(default = "default_top_k")]
    pub top_k: usize,
}

fn default_project_name() -> String {
    "Athena Studio".to_owned()
}

fn default_top_k() -> usize {
    5
}

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct DesignKbResponse {
    pub success: bool,
    pub phase: &'static str,
    pub query: String,
    pub counts: DatasetCounts,
    pub hits: Vec<SearchHit>,
    pub bundle: DesignBundle,
}

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
#[serde(rename_all = "camelCase")]
pub struct DesignTokensRequest {
    #[serde(default = "default_tokens_query")]
    pub query: String,
    #[serde(default = "default_project_name")]
    pub project_name: String,
}

fn default_tokens_query() -> String {
    "developer infrastructure blueprint dashboard".to_owned()
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct DesignAuditRequest {
    #[serde(default)]
    pub html: Option<String>,
    #[serde(default)]
    pub url: Option<String>,
    #[serde(default)]
    pub include_sarif: bool,
    #[serde(default = "default_max_depth")]
    pub max_depth: usize,
}

fn default_max_depth() -> usize {
    512
}

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct DesignAuditResponse {
    pub success: bool,
    pub phase: &'static str,
    pub artifact_uri: String,
    pub scorecard: DesignScorecard,
    pub summary: AuditSummary,
    pub diagnostics: Vec<Diagnostic>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub sarif: Option<Value>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct DesignDiffRequest {
    #[serde(default)]
    pub expected_png_base64: Option<String>,
    #[serde(default)]
    pub actual_png_base64: Option<String>,
    #[serde(default)]
    pub expected_rgba_base64: Option<String>,
    #[serde(default)]
    pub actual_rgba_base64: Option<String>,
    #[serde(default)]
    pub width: Option<u32>,
    #[serde(default)]
    pub height: Option<u32>,
    #[serde(default = "default_threshold")]
    pub threshold: f64,
    #[serde(default)]
    pub include_aa: bool,
    #[serde(default)]
    pub emit_diff_png: bool,
}

fn default_threshold() -> f64 {
    0.1
}

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct DesignDiffResponse {
    pub success: bool,
    pub phase: &'static str,
    pub width: u32,
    pub height: u32,
    pub total_pixels: u64,
    pub diff_pixels: u64,
    pub aa_pixels: u64,
    pub mismatch_ratio: f64,
    pub mismatch_percent: f64,
    pub ssim: f64,
    pub bounding_boxes: Vec<DiffBoundingBox>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub diff_png_base64: Option<String>,
}

/// Preserved typed request for `/v2/design/extract` (backward-compatible + inline HTML support).
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct DesignExtractRequest {
    #[serde(default)]
    pub url: String,
    #[serde(default)]
    pub html: Option<String>,
    #[serde(default)]
    pub query: Option<String>,
    #[serde(default)]
    pub viewport_width: Option<u32>,
    #[serde(default)]
    pub viewport_height: Option<u32>,
    #[serde(default)]
    pub include_computed_styles: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
pub struct DesignTokenBundle {
    pub colors: Vec<String>,
    pub font_families: Vec<String>,
    pub spacing_scale: Vec<String>,
    pub radii: Vec<String>,
}

#[derive(Debug, Clone, Serialize)]
pub struct DesignExtractResponse {
    pub success: bool,
    pub phase: &'static str,
    pub status: &'static str,
    pub tokens: DesignTokenBundle,
    pub bundle: DesignBundle,
    pub audit: DesignAuditResponse,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct DesignCompareRequest {
    #[serde(default)]
    pub baseline_url: String,
    #[serde(default)]
    pub candidate_url: String,
    #[serde(default)]
    pub expected_png_base64: Option<String>,
    #[serde(default)]
    pub actual_png_base64: Option<String>,
    #[serde(default = "default_threshold")]
    pub threshold: f64,
    #[serde(default)]
    pub emit_diff_png: bool,
}

#[derive(Debug, Clone, Serialize)]
pub struct DesignCompareResponse {
    pub success: bool,
    pub phase: &'static str,
    pub status: &'static str,
    pub diff_score: Option<f64>,
    pub ssim: Option<f64>,
    pub bounding_boxes: Vec<DiffBoundingBox>,
    pub notes: Vec<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub diff_png_base64: Option<String>,
}

pub fn run_design_kb_sync(req: &DesignKbRequest) -> GatewayResult<DesignKbResponse> {
    if req.query.trim().is_empty() {
        return Err(GatewayError::InvalidRequest(
            "`query` must be non-empty".to_owned(),
        ));
    }
    let kb = DesignKb::global();
    let hits = kb.search(&req.query, req.top_k.clamp(1, 50));
    let bundle = kb.generate_bundle(&req.query, &req.project_name)?;
    Ok(DesignKbResponse {
        success: true,
        phase: "phase2",
        query: req.query.clone(),
        counts: kb.counts(),
        hits,
        bundle,
    })
}

pub fn run_design_audit_sync(
    html: &str,
    artifact_uri: &str,
    include_sarif: bool,
    max_depth: usize,
) -> GatewayResult<DesignAuditResponse> {
    let opts = AuditOptions {
        artifact_uri: artifact_uri.to_owned(),
        max_depth: max_depth.clamp(1, 10_000),
        ..AuditOptions::default()
    };
    let report = audit_html_with_options(html, &opts)?;
    let sarif =
        if include_sarif {
            Some(serde_json::to_value(report.to_sarif()).map_err(|e| {
                GatewayError::Internal(format!("SARIF JSON conversion failed: {e}"))
            })?)
        } else {
            None
        };
    Ok(DesignAuditResponse {
        success: true,
        phase: "phase2",
        artifact_uri: report.artifact_uri,
        scorecard: report.scorecard,
        summary: report.summary,
        diagnostics: report.diagnostics,
        sarif,
    })
}

pub fn run_design_diff_sync(req: &DesignDiffRequest) -> GatewayResult<DesignDiffResponse> {
    let cfg = VisualDiffConfig {
        threshold: req.threshold,
        include_aa: req.include_aa,
        emit_diff_rgba: req.emit_diff_png,
        ..VisualDiffConfig::default()
    };
    let engine = VisualDiff::new(cfg);

    let report = if let (Some(exp_b64), Some(act_b64)) =
        (&req.expected_png_base64, &req.actual_png_base64)
    {
        let exp = base64_decode_std(exp_b64.trim()).ok_or_else(|| {
            GatewayError::InvalidRequest("invalid base64 in `expectedPngBase64`".to_owned())
        })?;
        let act = base64_decode_std(act_b64.trim()).ok_or_else(|| {
            GatewayError::InvalidRequest("invalid base64 in `actualPngBase64`".to_owned())
        })?;
        engine.compare_png(&exp, &act)?
    } else if let (Some(exp_b64), Some(act_b64), Some(w), Some(h)) = (
        &req.expected_rgba_base64,
        &req.actual_rgba_base64,
        req.width,
        req.height,
    ) {
        validate_image_dimensions(w, h)?;
        let exp = base64_decode_std(exp_b64.trim()).ok_or_else(|| {
            GatewayError::InvalidRequest("invalid base64 in `expectedRgbaBase64`".to_owned())
        })?;
        let act = base64_decode_std(act_b64.trim()).ok_or_else(|| {
            GatewayError::InvalidRequest("invalid base64 in `actualRgbaBase64`".to_owned())
        })?;
        engine.compare_rgba(&exp, &act, w, h)?
    } else {
        return Err(GatewayError::InvalidRequest(
            "provide `expectedPngBase64`+`actualPngBase64` or `expectedRgbaBase64`+`actualRgbaBase64`+`width`+`height`".to_owned(),
        ));
    };

    let diff_png_base64 = report.encode_diff_png()?.map(|png| base64_encode_std(&png));

    Ok(DesignDiffResponse {
        success: true,
        phase: "phase2",
        width: report.width,
        height: report.height,
        total_pixels: report.total_pixels,
        diff_pixels: report.diff_pixels,
        aa_pixels: report.aa_pixels,
        mismatch_ratio: report.mismatch_ratio,
        mismatch_percent: report.mismatch_percent,
        ssim: report.ssim,
        bounding_boxes: report.bounding_boxes,
        diff_png_base64,
    })
}

pub async fn handle_design_kb(
    Json(req): Json<DesignKbRequest>,
) -> GatewayResult<Json<DesignKbResponse>> {
    let res = tokio::task::spawn_blocking(move || run_design_kb_sync(&req))
        .await
        .map_err(|e| GatewayError::Internal(format!("design kb join error: {e}")))??;
    Ok(Json(res))
}

pub async fn handle_design_tokens() -> GatewayResult<(axum::http::StatusCode, Json<Value>)> {
    let payload = tokio::task::spawn_blocking(|| {
        let req = DesignKbRequest {
            query: default_tokens_query(),
            project_name: default_project_name(),
            top_k: 5,
        };
        run_design_kb_sync(&req)
    })
    .await
    .map_err(|e| GatewayError::Internal(format!("design tokens join error: {e}")))??;
    let tokens_val: Value =
        serde_json::from_str(&payload.bundle.tokens_json).unwrap_or_else(|_| json!({}));
    Ok((
        axum::http::StatusCode::OK,
        Json(json!({
            "success": true,
            "phase": "phase2",
            "status": "ok",
            "endpoint": "/v2/design/tokens",
            "schema_version": "dtcg-2025",
            "counts": payload.counts,
            "bundle": payload.bundle,
            "tokens": tokens_val
        })),
    ))
}

pub async fn handle_design_tokens_post(
    Json(req): Json<DesignTokensRequest>,
) -> GatewayResult<Json<Value>> {
    let kb_req = DesignKbRequest {
        query: if req.query.trim().is_empty() {
            default_tokens_query()
        } else {
            req.query
        },
        project_name: if req.project_name.trim().is_empty() {
            default_project_name()
        } else {
            req.project_name
        },
        top_k: 5,
    };
    let payload = tokio::task::spawn_blocking(move || run_design_kb_sync(&kb_req))
        .await
        .map_err(|e| GatewayError::Internal(format!("design tokens join error: {e}")))??;
    let tokens_val: Value =
        serde_json::from_str(&payload.bundle.tokens_json).unwrap_or_else(|_| json!({}));
    Ok(Json(json!({
        "success": true,
        "phase": "phase2",
        "status": "ok",
        "endpoint": "/v2/design/tokens",
        "schema_version": "dtcg-2025",
        "counts": payload.counts,
        "bundle": payload.bundle,
        "tokens": tokens_val
    })))
}

pub async fn handle_design_audit(
    State(state): State<Arc<GatewayHttpState>>,
    Extension(tenant): Extension<AuthenticatedTenant>,
    Json(req): Json<DesignAuditRequest>,
) -> GatewayResult<Json<DesignAuditResponse>> {
    let max_html_bytes = state.engine.budget().max_html_bytes;
    let (html, uri) = if let Some(h) = req.html {
        if h.len() > max_html_bytes {
            return Err(GatewayError::PayloadTooLarge(format!(
                "HTML input {} bytes exceeds {} byte budget",
                h.len(),
                max_html_bytes
            )));
        }
        (
            h,
            req.url
                .unwrap_or_else(|| "inline://document.html".to_owned()),
        )
    } else if let Some(u) = req.url {
        let (page, _) = state
            .engine
            .scrape_url(
                &u,
                tenant.as_str(),
                &["markdown".to_owned()],
                None,
                false,
                false,
            )
            .await?;
        let text = String::from_utf8_lossy(&page.body).into_owned();
        (text, page.final_url)
    } else {
        return Err(GatewayError::InvalidRequest(
            "provide `html` or `url` to `/v2/design/audit`".to_owned(),
        ));
    };
    let include_sarif = req.include_sarif;
    let max_depth = req.max_depth;
    let res = tokio::task::spawn_blocking(move || {
        run_design_audit_sync(&html, &uri, include_sarif, max_depth)
    })
    .await
    .map_err(|e| GatewayError::Internal(format!("design audit join error: {e}")))??;
    Ok(Json(res))
}

pub async fn handle_design_diff(
    Json(req): Json<DesignDiffRequest>,
) -> GatewayResult<Json<DesignDiffResponse>> {
    let res = tokio::task::spawn_blocking(move || run_design_diff_sync(&req))
        .await
        .map_err(|e| GatewayError::Internal(format!("visual diff join error: {e}")))??;
    Ok(Json(res))
}

pub async fn handle_design_extract(
    State(state): State<Arc<GatewayHttpState>>,
    Extension(tenant): Extension<AuthenticatedTenant>,
    Json(req): Json<DesignExtractRequest>,
) -> GatewayResult<Json<DesignExtractResponse>> {
    let max_html_bytes = state.engine.budget().max_html_bytes;
    let (html, uri) = if let Some(h) = req.html {
        if h.len() > max_html_bytes {
            return Err(GatewayError::PayloadTooLarge(format!(
                "HTML input {} bytes exceeds {} byte budget",
                h.len(),
                max_html_bytes
            )));
        }
        let target_uri = if req.url.trim().is_empty() {
            "inline://document.html".to_owned()
        } else {
            req.url
        };
        (h, target_uri)
    } else if !req.url.trim().is_empty() {
        let (page, _) = state
            .engine
            .scrape_url(
                &req.url,
                tenant.as_str(),
                &["markdown".to_owned()],
                None,
                false,
                false,
            )
            .await?;
        (
            String::from_utf8_lossy(&page.body).into_owned(),
            page.final_url,
        )
    } else {
        return Err(GatewayError::InvalidRequest(
            "provide `html` or `url` to `/v2/design/extract`".to_owned(),
        ));
    };

    let query = req.query.unwrap_or_else(default_tokens_query);
    let (kb_res, audit, extracted) = tokio::task::spawn_blocking(move || -> GatewayResult<_> {
        let kb = run_design_kb_sync(&DesignKbRequest {
            query,
            project_name: default_project_name(),
            top_k: 3,
        })?;
        let extracted = extract_design_tokens_from_html(&html);
        let audit = run_design_audit_sync(&html, &uri, false, default_max_depth())?;
        Ok((kb, audit, extracted))
    })
    .await
    .map_err(|e| GatewayError::Internal(format!("design extract join error: {e}")))??;

    Ok(Json(DesignExtractResponse {
        success: true,
        phase: "phase2",
        status: "ok",
        tokens: DesignTokenBundle {
            colors: extracted.colors,
            font_families: extracted.font_families,
            spacing_scale: extracted.spacing_scale,
            radii: extracted.radii,
        },
        bundle: kb_res.bundle,
        audit,
    }))
}

pub async fn handle_design_compare(
    Json(req): Json<DesignCompareRequest>,
) -> GatewayResult<Json<DesignCompareResponse>> {
    let diff_req = DesignDiffRequest {
        expected_png_base64: req.expected_png_base64,
        actual_png_base64: req.actual_png_base64,
        expected_rgba_base64: None,
        actual_rgba_base64: None,
        width: None,
        height: None,
        threshold: req.threshold,
        include_aa: false,
        emit_diff_png: req.emit_diff_png,
    };
    let diff = tokio::task::spawn_blocking(move || run_design_diff_sync(&diff_req))
        .await
        .map_err(|e| GatewayError::Internal(format!("design compare join error: {e}")))??;
    Ok(Json(DesignCompareResponse {
        success: true,
        phase: "phase2",
        status: "ok",
        diff_score: Some(diff.mismatch_percent),
        ssim: Some(diff.ssim),
        bounding_boxes: diff.bounding_boxes,
        notes: vec![format!(
            "OKLab HyAB+AA mismatch={:.4}% ({} px), SSIM={:.4}",
            diff.mismatch_percent, diff.diff_pixels, diff.ssim
        )],
        diff_png_base64: diff.diff_png_base64,
    }))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn design_audit_001_deep_nesting_clips_cleanly_at_max_depth() {
        let normal = format!("{}<p>ok</p>{}", "<div>".repeat(12), "</div>".repeat(12));
        let ok_res = run_design_audit_sync(&normal, "inline://normal.html", false, 64)
            .expect("depth-12 html succeeds");
        assert_eq!(ok_res.summary.clipped_nodes, 0);

        // Contract per coordinator #52: iterative heap-backed DOM build stays bounded and
        // clips inside downstream audit rules (`clipped_nodes > 0`) with zero stack overflow.
        let deep = format!("{}x{}", "<div>".repeat(500), "</div>".repeat(500));
        let deep_res = run_design_audit_sync(&deep, "inline://deep.html", false, 64)
            .expect("depth-500 html with max_depth=64 must succeed cleanly with clipping");
        assert!(
            deep_res.summary.clipped_nodes > 0,
            "expected clipped_nodes > 0, got {:?}",
            deep_res.summary
        );
    }
}
