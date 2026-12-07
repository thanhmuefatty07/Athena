#![forbid(unsafe_code)]

use crate::engine::{ExtractionResultPayload, FetchedPage, GatewayEngine, active_parser_backend};
use crate::error::{GatewayError, GatewayResult};
use crate::http::GatewayHttpState;
use athena_core::SearchRequest;
use athena_mcp::AuthenticatedTenant;
use axum::Json;
use axum::extract::{Extension, State};
use axum::http::StatusCode;
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use std::collections::{HashSet, VecDeque};
use std::sync::Arc;
use url::Url;

const MAX_CRAWL_LIMIT: usize = 50;
const MAX_CRAWL_DEPTH: usize = 4;
const MAX_EXTRACT_URLS: usize = 16;

#[derive(Debug, Clone, Deserialize)]
pub struct ScrapeRequest {
    pub url: String,
    #[serde(default)]
    pub formats: Vec<String>,
    #[serde(default, alias = "onlyMainContent")]
    pub only_main_content: Option<bool>,
    #[serde(default)]
    pub query: Option<String>,
    #[serde(default, alias = "bypassCache")]
    pub bypass_cache: bool,
    #[serde(default)]
    pub sandbox: bool,
}

#[derive(Debug, Clone, Deserialize)]
pub struct CrawlRequest {
    pub url: String,
    #[serde(default)]
    pub limit: Option<usize>,
    #[serde(default, alias = "maxDepth")]
    pub max_depth: Option<usize>,
    #[serde(default)]
    pub formats: Vec<String>,
    #[serde(default, alias = "onlyMainContent")]
    pub only_main_content: Option<bool>,
    #[serde(default, alias = "includePaths")]
    pub include_paths: Vec<String>,
    #[serde(default, alias = "excludePaths")]
    pub exclude_paths: Vec<String>,
}

#[derive(Debug, Clone, Deserialize)]
pub struct MapRequest {
    pub url: String,
    #[serde(default)]
    pub limit: Option<usize>,
    #[serde(default)]
    pub search: Option<String>,
}

#[derive(Debug, Clone, Deserialize)]
pub struct SearchV2Request {
    pub query: String,
    #[serde(default)]
    pub limit: Option<usize>,
    #[serde(default)]
    pub locale: Option<String>,
    #[serde(default, alias = "allowedDomains")]
    pub allowed_domains: Vec<String>,
    #[serde(default, alias = "excludedDomains")]
    pub excluded_domains: Vec<String>,
}

#[derive(Debug, Clone, Deserialize)]
pub struct ExtractV2Request {
    #[serde(default)]
    pub urls: Vec<String>,
    #[serde(default)]
    pub url: Option<String>,
    #[serde(default)]
    pub html: Option<String>,
    #[serde(default, alias = "baseUrl")]
    pub base_url: Option<String>,
    #[serde(default)]
    pub prompt: Option<String>,
    #[serde(default)]
    pub query: Option<String>,
    #[serde(default)]
    pub schema: Option<Value>,
    #[serde(default)]
    pub formats: Vec<String>,
    #[serde(default, alias = "onlyMainContent")]
    pub only_main_content: Option<bool>,
    #[serde(default)]
    pub sandbox: bool,
}

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct ScrapeDocumentData {
    #[serde(skip_serializing_if = "Option::is_none")]
    pub markdown: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub toon: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub aae_jsonl: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub raw_html: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub sandbox_toon: Option<String>,
    pub links: Vec<String>,
    pub metadata: ScrapeMetadata,
}

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct ScrapeMetadata {
    #[serde(skip_serializing_if = "Option::is_none")]
    pub title: Option<String>,
    #[serde(rename = "sourceURL")]
    pub source_url: String,
    pub status_code: u16,
    pub content_type: String,
    pub rights_state: String,
    pub content_blake3: String,
    pub parser_backend: String,
    pub chunks_count: usize,
    pub tables_count: usize,
}

#[must_use]
pub fn to_scrape_data(page: &FetchedPage, payload: &ExtractionResultPayload) -> ScrapeDocumentData {
    ScrapeDocumentData {
        markdown: payload.markdown.clone(),
        toon: payload.toon.clone(),
        aae_jsonl: payload.aae_jsonl.clone(),
        raw_html: payload.raw_html.clone(),
        sandbox_toon: None,
        links: payload.links.clone(),
        metadata: ScrapeMetadata {
            title: payload.title.clone(),
            source_url: payload.url.clone(),
            status_code: page.status_code,
            content_type: page.content_type.clone(),
            rights_state: page.rights_state.clone(),
            content_blake3: payload.content_blake3.clone(),
            parser_backend: payload.parser_backend.clone(),
            chunks_count: payload.chunks_count,
            tables_count: payload.tables_count,
        },
    }
}

fn wants_sandbox_toon(sandbox_flag: bool, formats: &[String]) -> bool {
    sandbox_flag
        || formats
            .iter()
            .any(|f| f.eq_ignore_ascii_case("toon-sandbox"))
}

pub async fn execute_scrape(
    engine: &GatewayEngine,
    tenant: &str,
    req: ScrapeRequest,
) -> GatewayResult<ScrapeDocumentData> {
    let only_main = req.only_main_content.unwrap_or(true);
    let use_sandbox = wants_sandbox_toon(req.sandbox, &req.formats);
    let (page, payload) = engine
        .scrape_url(
            &req.url,
            tenant,
            &req.formats,
            req.query.as_deref(),
            only_main,
            req.bypass_cache,
        )
        .await?;
    let mut data = to_scrape_data(&page, &payload);
    if use_sandbox {
        let out = engine.sandbox_filter_payload(&payload).await?;
        data.sandbox_toon = Some(out.toon);
    }
    Ok(data)
}

pub async fn execute_extract(
    engine: &GatewayEngine,
    tenant: &str,
    req: ExtractV2Request,
) -> GatewayResult<Value> {
    let query_or_prompt = req.query.as_deref().or(req.prompt.as_deref());
    let only_main = req.only_main_content.unwrap_or(true);

    let use_sandbox = wants_sandbox_toon(req.sandbox, &req.formats);
    if let Some(html) = req.html {
        let base = req
            .base_url
            .as_deref()
            .or(req.url.as_deref())
            .unwrap_or("https://example.invalid/");
        let payload = engine
            .extract_html(html, base, &req.formats, query_or_prompt, only_main)
            .await?;
        let sandbox_out = if use_sandbox {
            Some(engine.sandbox_filter_payload(&payload).await?)
        } else {
            None
        };
        return Ok(json!({
            "url": payload.url,
            "title": payload.title,
            "markdown": payload.markdown,
            "toon": payload.toon,
            "sandboxToon": sandbox_out.as_ref().map(|o| &o.toon),
            "sandboxMetrics": sandbox_out.as_ref().map(|o| json!({
                "fuelConsumed": o.fuel_consumed,
                "tokenReductionPct": o.token_reduction_pct_4char,
                "inputTokensEst": o.estimated_raw_tokens_4char,
                "outputTokensEst": o.estimated_toon_tokens_4char
            })),
            "aaeJsonl": payload.aae_jsonl,
            "links": payload.links,
            "chunks": payload.document.chunks,
            "tables": payload.document.tables,
            "schema": req.schema,
            "metadata": {
                "contentBlake3": payload.content_blake3,
                "parserBackend": payload.parser_backend,
                "rawBytes": payload.raw_bytes
            }
        }));
    }

    let mut targets = req.urls;
    if let Some(u) = req.url
        && !targets.contains(&u)
    {
        targets.push(u);
    }
    if targets.is_empty() {
        return Err(GatewayError::InvalidRequest(
            "provide `urls`, `url`, or `html` to `/v2/extract`".to_owned(),
        ));
    }
    if targets.len() > MAX_EXTRACT_URLS {
        return Err(GatewayError::PayloadTooLarge(format!(
            "extract url count {} exceeds max {MAX_EXTRACT_URLS}",
            targets.len()
        )));
    }

    let mut items = Vec::with_capacity(targets.len());
    for raw_url in targets {
        let (page, payload) = engine
            .scrape_url(
                &raw_url,
                tenant,
                &req.formats,
                query_or_prompt,
                only_main,
                false,
            )
            .await?;
        let sandbox_out = if use_sandbox {
            Some(engine.sandbox_filter_payload(&payload).await?)
        } else {
            None
        };
        items.push(json!({
            "url": payload.url,
            "title": payload.title,
            "markdown": payload.markdown,
            "toon": payload.toon,
            "sandboxToon": sandbox_out.as_ref().map(|o| &o.toon),
            "sandboxMetrics": sandbox_out.as_ref().map(|o| json!({
                "fuelConsumed": o.fuel_consumed,
                "tokenReductionPct": o.token_reduction_pct_4char,
                "inputTokensEst": o.estimated_raw_tokens_4char,
                "outputTokensEst": o.estimated_toon_tokens_4char
            })),
            "aaeJsonl": payload.aae_jsonl,
            "links": payload.links,
            "chunks": payload.document.chunks,
            "tables": payload.document.tables,
            "metadata": {
                "statusCode": page.status_code,
                "rightsState": page.rights_state,
                "contentBlake3": payload.content_blake3,
                "parserBackend": payload.parser_backend
            }
        }));
    }

    Ok(json!({
        "results": items,
        "schema": req.schema
    }))
}

pub async fn handle_v2_health(
    State(state): State<Arc<GatewayHttpState>>,
) -> (StatusCode, Json<Value>) {
    let draining = state.mcp_state.is_draining();
    let status = if draining {
        StatusCode::SERVICE_UNAVAILABLE
    } else {
        StatusCode::OK
    };
    (
        status,
        Json(json!({
            "success": !draining,
            "status": if draining { "draining" } else { "ok" },
            "version": env!("CARGO_PKG_VERSION"),
            "uptime_ms": state.engine.uptime_ms(),
            "parser_backend": active_parser_backend(),
            "tls_backend": athena_net::active_tls_backend().as_str(),
            "active_connections": state.mcp_state.active_connections(),
            "max_connections": state.mcp_state.max_connections(),
        })),
    )
}

pub async fn handle_v2_scrape(
    State(state): State<Arc<GatewayHttpState>>,
    Extension(tenant): Extension<AuthenticatedTenant>,
    Json(req): Json<ScrapeRequest>,
) -> GatewayResult<Json<Value>> {
    let data = execute_scrape(&state.engine, tenant.as_str(), req).await?;
    Ok(Json(json!({
        "success": true,
        "data": data
    })))
}

pub async fn handle_v2_extract(
    State(state): State<Arc<GatewayHttpState>>,
    Extension(tenant): Extension<AuthenticatedTenant>,
    Json(req): Json<ExtractV2Request>,
) -> GatewayResult<Json<Value>> {
    let data = execute_extract(&state.engine, tenant.as_str(), req).await?;
    Ok(Json(json!({
        "success": true,
        "data": data
    })))
}

pub async fn handle_v2_crawl(
    State(state): State<Arc<GatewayHttpState>>,
    Extension(tenant): Extension<AuthenticatedTenant>,
    Json(req): Json<CrawlRequest>,
) -> GatewayResult<Json<Value>> {
    let limit = req.limit.unwrap_or(10).clamp(1, MAX_CRAWL_LIMIT);
    let max_depth = req.max_depth.unwrap_or(2).min(MAX_CRAWL_DEPTH);
    let only_main = req.only_main_content.unwrap_or(true);

    let root_url = state.engine.validate_url_ssrf(&req.url).await?;
    let root_host = root_url.host_str().unwrap_or_default().to_ascii_lowercase();

    let mut visited = HashSet::new();
    let mut queue = VecDeque::new();
    visited.insert(root_url.as_str().to_owned());
    queue.push_back((root_url.as_str().to_owned(), 0usize));

    let mut docs = Vec::new();
    while let Some((next_url, depth)) = queue.pop_front() {
        if docs.len() >= limit {
            break;
        }
        let Ok((page, payload)) = state
            .engine
            .scrape_url(
                &next_url,
                tenant.as_str(),
                &req.formats,
                None,
                only_main,
                false,
            )
            .await
        else {
            if docs.is_empty() && depth == 0 {
                return state
                    .engine
                    .scrape_url(
                        &next_url,
                        tenant.as_str(),
                        &req.formats,
                        None,
                        only_main,
                        false,
                    )
                    .await
                    .map(|(p, pay)| {
                        Json(json!({ "success": true, "data": [to_scrape_data(&p, &pay)] }))
                    });
            }
            continue;
        };

        if depth < max_depth {
            for link in &payload.links {
                if visited.len() >= limit.saturating_mul(2) {
                    break;
                }
                let Ok(parsed_link) = Url::parse(link) else {
                    continue;
                };
                if parsed_link
                    .host_str()
                    .unwrap_or_default()
                    .to_ascii_lowercase()
                    != root_host
                {
                    continue;
                }
                let path = parsed_link.path();
                if !req.include_paths.is_empty()
                    && !req.include_paths.iter().any(|p| path.starts_with(p))
                {
                    continue;
                }
                if req.exclude_paths.iter().any(|p| path.starts_with(p)) {
                    continue;
                }
                let canonical = parsed_link.as_str().to_owned();
                if visited.insert(canonical.clone()) {
                    queue.push_back((canonical, depth + 1));
                }
            }
        }
        docs.push(to_scrape_data(&page, &payload));
    }

    let total = docs.len();
    Ok(Json(json!({
        "success": true,
        "status": "completed",
        "total": total,
        "completed": total,
        "data": docs
    })))
}

pub async fn handle_v2_map(
    State(state): State<Arc<GatewayHttpState>>,
    Extension(tenant): Extension<AuthenticatedTenant>,
    Json(req): Json<MapRequest>,
) -> GatewayResult<Json<Value>> {
    let limit = req.limit.unwrap_or(100).clamp(1, 500);
    let (_, payload) = state
        .engine
        .scrape_url(
            &req.url,
            tenant.as_str(),
            &["links".to_owned()],
            None,
            false,
            false,
        )
        .await?;

    let search_lc = req.search.as_deref().map(str::to_ascii_lowercase);
    let mut links = Vec::new();
    for link in payload.links {
        if let Some(ref needle) = search_lc
            && !link.to_ascii_lowercase().contains(needle)
        {
            continue;
        }
        if state.engine.validate_url_ssrf(&link).await.is_ok() {
            links.push(link);
            if links.len() >= limit {
                break;
            }
        }
    }

    Ok(Json(json!({
        "success": true,
        "links": links
    })))
}

pub async fn handle_v2_search(
    State(state): State<Arc<GatewayHttpState>>,
    Extension(tenant): Extension<AuthenticatedTenant>,
    Json(req): Json<SearchV2Request>,
) -> GatewayResult<Json<Value>> {
    let Some(provider) = state.engine.search_provider() else {
        return Err(GatewayError::NotImplemented(
            "no SearchProvider configured on this Athena gateway instance".to_owned(),
        ));
    };
    let search_req = SearchRequest {
        query: req.query,
        limit: req.limit.unwrap_or(10).clamp(1, 50),
        locale: req.locale,
        freshness_window_secs: None,
        allowed_domains: req.allowed_domains,
        excluded_domains: req.excluded_domains,
        tenant_partition: tenant.as_str().to_owned(),
    };
    let resp = provider.search(search_req).await?;
    Ok(Json(json!({
        "success": true,
        "data": resp.hits,
        "totalEstimated": resp.total_estimated,
        "provider": provider.name()
    })))
}
