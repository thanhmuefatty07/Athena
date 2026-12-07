#![forbid(unsafe_code)]

use crate::error::GatewayError;
use axum::Json;
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};

/// Typed Phase 2 placeholder request for `/v2/design/extract`.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DesignExtractRequest {
    pub url: String,
    #[serde(default)]
    pub viewport_width: Option<u32>,
    #[serde(default)]
    pub viewport_height: Option<u32>,
    #[serde(default)]
    pub include_computed_styles: bool,
}

/// Typed Phase 2 placeholder model for extracted design tokens.
#[derive(Debug, Clone, Serialize, Deserialize, Default)]
pub struct DesignTokenBundle {
    pub colors: Vec<String>,
    pub font_families: Vec<String>,
    pub spacing_scale: Vec<String>,
    pub radii: Vec<String>,
}

/// Typed Phase 2 placeholder response for `/v2/design/extract` & `/v2/design/tokens`.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DesignExtractResponse {
    pub success: bool,
    pub phase: &'static str,
    pub status: &'static str,
    pub tokens: DesignTokenBundle,
    pub layout_tree: Option<Value>,
}

/// Typed Phase 2 placeholder request for `/v2/design/compare`.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DesignCompareRequest {
    pub baseline_url: String,
    pub candidate_url: String,
}

/// Typed Phase 2 placeholder response for `/v2/design/compare`.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DesignCompareResponse {
    pub success: bool,
    pub phase: &'static str,
    pub status: &'static str,
    pub diff_score: Option<f64>,
    pub notes: Vec<String>,
}

pub async fn handle_design_extract(Json(_req): Json<DesignExtractRequest>) -> GatewayError {
    GatewayError::NotImplemented(
        "Phase 2 `/v2/design/extract` placeholder: headless computed-style design extraction will be wired in Phase 2"
            .to_owned(),
    )
}

pub async fn handle_design_tokens() -> (axum::http::StatusCode, Json<Value>) {
    (
        axum::http::StatusCode::NOT_IMPLEMENTED,
        Json(json!({
            "success": false,
            "phase": "phase2",
            "status": "not_implemented",
            "endpoint": "/v2/design/tokens",
            "schema_version": "v2",
            "tokens": DesignTokenBundle::default()
        })),
    )
}

pub async fn handle_design_compare(Json(_req): Json<DesignCompareRequest>) -> GatewayError {
    GatewayError::NotImplemented(
        "Phase 2 `/v2/design/compare` placeholder: visual/layout diffing will be wired in Phase 2"
            .to_owned(),
    )
}
