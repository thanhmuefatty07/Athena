#![forbid(unsafe_code)]

use crate::crawl_jobs::{
    AsyncCrawlParams, CrawlWebhookRequest, DEFAULT_CRAWL_CONCURRENCY, MAX_ASYNC_CRAWL_DEPTH,
    MAX_ASYNC_CRAWL_LIMIT, MAX_CRAWL_CONCURRENCY, path_matches_exclude,
};
use crate::engine::{
    ExtractionResultPayload, FetchedPage, GatewayEngine, active_parser_backend,
    decode_base64_bounded,
};
use crate::error::{GatewayError, GatewayResult};
use crate::extract_schema::{CompiledSchema, StructuredExtractionOutcome, extract_deterministic};
use crate::http::GatewayHttpState;
use athena_core::SearchRequest;
use athena_legal::{MAX_ROBOTS_BYTES, RobotsTxtPolicy};
use athena_mcp::AuthenticatedTenant;
use athena_net::compression::{ContentEncoding, DecompressionBudget, decompress_body};
use axum::Json;
use axum::extract::{Extension, Path as AxumPath, Query, State};
use axum::http::StatusCode;
use axum::response::{IntoResponse, Response};
use futures_util::stream::{self, StreamExt};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use std::collections::{HashSet, VecDeque};
use std::sync::Arc;
use url::Url;

const MAX_CRAWL_LIMIT: usize = 50;
const MAX_CRAWL_DEPTH: usize = 4;
const MAX_EXTRACT_URLS: usize = 16;
const EXTRACT_CONCURRENCY: usize = 4;
const SEARCH_HYDRATE_CONCURRENCY: usize = 4;
pub const MAX_SEARCH_HYDRATE_TOP_K: usize = 10;
pub const MAX_MAP_LINKS: usize = 500;
pub const MAX_SITEMAP_XML_BYTES: usize = 512 * 1024;
pub const MAX_SITEMAP_HOPS: usize = 2;
pub const MAX_SITEMAP_FETCHES: usize = 8;
pub const SITEMAP_MAX_EXPANSION_RATIO: usize = 50;
pub const SITEMAP_MAX_GZIP_MEMBERS: usize = 4;
const MAX_SITEMAP_PARSED_URLS: usize = 2_048;
const MAX_ROBOTS_SITEMAP_DIRECTIVES: usize = 16;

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
    #[serde(default, rename = "async")]
    pub is_async: bool,
    #[serde(default)]
    pub concurrency: Option<usize>,
    #[serde(default)]
    pub webhook: Option<CrawlWebhookRequest>,
}

#[derive(Debug, Clone, Deserialize, Default)]
pub struct CrawlStatusQuery {
    #[serde(default)]
    pub cursor: Option<String>,
    #[serde(default)]
    pub limit: Option<usize>,
}

#[derive(Debug, Clone, Deserialize)]
pub struct MapRequest {
    pub url: String,
    #[serde(default)]
    pub limit: Option<usize>,
    #[serde(default)]
    pub search: Option<String>,
    #[serde(default, alias = "includeSitemap")]
    pub include_sitemap: Option<bool>,
}

#[derive(Debug, Clone, Deserialize, Default)]
pub struct SearchScrapeOptions {
    #[serde(default)]
    pub formats: Vec<String>,
    #[serde(default, alias = "onlyMainContent")]
    pub only_main_content: Option<bool>,
    #[serde(default, alias = "maxResults", alias = "topK")]
    pub max_results: Option<usize>,
    #[serde(default, alias = "bypassCache")]
    pub bypass_cache: bool,
    #[serde(default)]
    pub sandbox: bool,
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
    #[serde(default, alias = "scrapeOptions")]
    pub scrape_options: Option<SearchScrapeOptions>,
}

#[derive(Debug, Clone, Deserialize)]
pub struct ExtractV2Request {
    #[serde(default)]
    pub urls: Vec<String>,
    #[serde(default)]
    pub url: Option<String>,
    #[serde(default)]
    pub html: Option<String>,
    #[serde(default, alias = "contentBase64")]
    pub content_base64: Option<String>,
    #[serde(default, alias = "contentType")]
    pub content_type: Option<String>,
    #[serde(default)]
    pub filename: Option<String>,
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
    #[serde(default, alias = "extractionMode")]
    pub extraction_mode: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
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

#[derive(Debug, Clone, Serialize, Deserialize)]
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
    #[serde(skip_serializing_if = "Option::is_none")]
    pub selected_tier: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub provider_id: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub cost_usd_micro: Option<u64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub document_format: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub needs_ocr: Option<bool>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub page_count: Option<usize>,
}

#[must_use]
pub fn to_scrape_data(page: &FetchedPage, payload: &ExtractionResultPayload) -> ScrapeDocumentData {
    let cost_usd_micro = if page.selected_tier.is_some() || page.cost_micro_usd > 0 {
        Some(page.cost_micro_usd)
    } else {
        None
    };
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
            selected_tier: page.selected_tier.clone(),
            provider_id: page.provider_id.clone(),
            cost_usd_micro,
            document_format: payload.document_format.clone(),
            needs_ocr: payload.needs_ocr,
            page_count: payload.page_count,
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

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum ExtractModePreference {
    Auto,
    Deterministic,
    Llm,
}

impl ExtractModePreference {
    fn parse(raw: Option<&str>) -> GatewayResult<Self> {
        match raw.map(str::trim).filter(|s| !s.is_empty()) {
            None => Ok(Self::Auto),
            Some(s) if s.eq_ignore_ascii_case("auto") => Ok(Self::Auto),
            Some(s) if s.eq_ignore_ascii_case("deterministic") => Ok(Self::Deterministic),
            Some(s) if s.eq_ignore_ascii_case("llm") => Ok(Self::Llm),
            Some(other) => Err(GatewayError::InvalidRequest(format!(
                "unsupported extractionMode `{other}`; expected auto, deterministic, or llm"
            ))),
        }
    }
}

struct SchemaExtractionSpec<'a> {
    compiled: &'a Arc<CompiledSchema>,
    raw_schema: &'a Value,
    prompt: Option<&'a str>,
    tenant: &'a str,
    mode_pref: ExtractModePreference,
}

async fn run_schema_extraction(
    engine: &GatewayEngine,
    spec: SchemaExtractionSpec<'_>,
    payload: Arc<ExtractionResultPayload>,
    raw_html: Option<Vec<u8>>,
) -> GatewayResult<StructuredExtractionOutcome> {
    let use_llm = match spec.mode_pref {
        ExtractModePreference::Deterministic => false,
        ExtractModePreference::Llm => {
            if engine.llm_extractor().is_none() {
                return Err(GatewayError::NotImplemented(
                    "extractionMode=llm requested, but no --extract-llm-url extractor is configured"
                        .to_owned(),
                ));
            }
            true
        }
        ExtractModePreference::Auto => engine.llm_extractor().is_some(),
    };

    if use_llm && let Some(llm) = engine.llm_extractor() {
        return llm
            .extract_structured(
                spec.compiled,
                spec.raw_schema,
                &payload,
                spec.prompt,
                spec.tenant,
            )
            .await;
    }

    let compiled_arc = Arc::clone(spec.compiled);
    tokio::task::spawn_blocking(move || {
        extract_deterministic(&compiled_arc, &payload, raw_html.as_deref())
    })
    .await
    .map_err(|e| GatewayError::Internal(format!("schema extraction worker failed: {e}")))
}

fn attach_schema_outcome(target: &mut Value, outcome: Option<StructuredExtractionOutcome>) {
    if let (Some(obj), Some(out)) = (target.as_object_mut(), outcome) {
        obj.insert("extracted".to_owned(), out.extracted);
        obj.insert("schema_valid".to_owned(), json!(out.schema_valid));
        obj.insert("validation_errors".to_owned(), json!(out.validation_errors));
        obj.insert("extraction_mode".to_owned(), json!(out.extraction_mode));
    }
}

pub async fn execute_extract(
    engine: &GatewayEngine,
    tenant: &str,
    req: ExtractV2Request,
) -> GatewayResult<Value> {
    let query_or_prompt_owned = req.query.clone().or_else(|| req.prompt.clone());
    let query_or_prompt = query_or_prompt_owned.as_deref();
    let only_main = req.only_main_content.unwrap_or(true);
    let use_sandbox = wants_sandbox_toon(req.sandbox, &req.formats);
    let mode_pref = ExtractModePreference::parse(req.extraction_mode.as_deref())?;

    // Compile & security-check req.schema BEFORE fetching or invoking any LLM (FLAW-B).
    let compiled_schema = match req.schema {
        Some(ref raw_schema) => {
            if mode_pref == ExtractModePreference::Llm && engine.llm_extractor().is_none() {
                return Err(GatewayError::NotImplemented(
                    "extractionMode=llm requested, but no --extract-llm-url extractor is configured"
                        .to_owned(),
                ));
            }
            Some(Arc::new(CompiledSchema::compile(raw_schema)?))
        }
        None => None,
    };
    let will_use_llm = match mode_pref {
        ExtractModePreference::Deterministic => false,
        ExtractModePreference::Llm | ExtractModePreference::Auto => {
            engine.llm_extractor().is_some()
        }
    };

    if let Some(b64) = req.content_base64 {
        let decoded = decode_base64_bounded(&b64, engine.budget().max_html_bytes)?;
        let raw_html_for_schema = if compiled_schema.is_some()
            && !will_use_llm
            && athena_docs::sniff_is_html_fast(
                &decoded,
                req.content_type.as_deref(),
                req.filename.as_deref(),
            ) {
            Some(decoded.clone())
        } else {
            None
        };
        let base = req
            .base_url
            .as_deref()
            .or(req.url.as_deref())
            .unwrap_or("https://example.invalid/");
        let payload = engine
            .extract_bytes(
                decoded,
                base,
                req.content_type.as_deref(),
                req.filename.as_deref(),
                &req.formats,
                query_or_prompt,
                only_main,
            )
            .await?;
        let sandbox_out = if use_sandbox {
            Some(engine.sandbox_filter_payload(&payload).await?)
        } else {
            None
        };
        let schema_outcome = match (&compiled_schema, &req.schema) {
            (Some(compiled), Some(raw_schema)) => Some(
                run_schema_extraction(
                    engine,
                    SchemaExtractionSpec {
                        compiled,
                        raw_schema,
                        prompt: req.prompt.as_deref(),
                        tenant,
                        mode_pref,
                    },
                    Arc::clone(&payload),
                    raw_html_for_schema,
                )
                .await?,
            ),
            _ => None,
        };
        let mut meta = json!({
            "contentBlake3": payload.content_blake3,
            "parserBackend": payload.parser_backend,
            "rawBytes": payload.raw_bytes
        });
        if let Some(obj) = meta.as_object_mut() {
            if let Some(ref df) = payload.document_format {
                obj.insert("documentFormat".to_owned(), json!(df));
            }
            if let Some(ocr) = payload.needs_ocr {
                obj.insert("needsOcr".to_owned(), json!(ocr));
            }
            if let Some(pc) = payload.page_count {
                obj.insert("pageCount".to_owned(), json!(pc));
            }
        }
        let mut out = json!({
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
            "metadata": meta
        });
        attach_schema_outcome(&mut out, schema_outcome);
        return Ok(out);
    }

    if let Some(html) = req.html {
        let raw_html_for_schema = if compiled_schema.is_some()
            && !will_use_llm
            && athena_docs::sniff_is_html_fast(
                html.as_bytes(),
                req.content_type.as_deref(),
                req.filename.as_deref(),
            ) {
            Some(html.as_bytes().to_vec())
        } else {
            None
        };
        let base = req
            .base_url
            .as_deref()
            .or(req.url.as_deref())
            .unwrap_or("https://example.invalid/");
        let payload = if req.content_type.is_some()
            || req.filename.is_some()
            || !athena_docs::sniff_is_html_fast(html.as_bytes(), None, None)
        {
            engine
                .extract_bytes(
                    html.into_bytes(),
                    base,
                    req.content_type.as_deref(),
                    req.filename.as_deref(),
                    &req.formats,
                    query_or_prompt,
                    only_main,
                )
                .await?
        } else {
            engine
                .extract_html(html, base, &req.formats, query_or_prompt, only_main)
                .await?
        };
        let sandbox_out = if use_sandbox {
            Some(engine.sandbox_filter_payload(&payload).await?)
        } else {
            None
        };
        let schema_outcome = match (&compiled_schema, &req.schema) {
            (Some(compiled), Some(raw_schema)) => Some(
                run_schema_extraction(
                    engine,
                    SchemaExtractionSpec {
                        compiled,
                        raw_schema,
                        prompt: req.prompt.as_deref(),
                        tenant,
                        mode_pref,
                    },
                    Arc::clone(&payload),
                    raw_html_for_schema,
                )
                .await?,
            ),
            _ => None,
        };
        let mut meta = json!({
            "contentBlake3": payload.content_blake3,
            "parserBackend": payload.parser_backend,
            "rawBytes": payload.raw_bytes
        });
        if let Some(obj) = meta.as_object_mut() {
            if let Some(ref df) = payload.document_format {
                obj.insert("documentFormat".to_owned(), json!(df));
            }
            if let Some(ocr) = payload.needs_ocr {
                obj.insert("needsOcr".to_owned(), json!(ocr));
            }
            if let Some(pc) = payload.page_count {
                obj.insert("pageCount".to_owned(), json!(pc));
            }
        }
        let mut out = json!({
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
            "metadata": meta
        });
        attach_schema_outcome(&mut out, schema_outcome);
        return Ok(out);
    }

    let mut targets = req.urls;
    if let Some(u) = req.url
        && !targets.contains(&u)
    {
        targets.push(u);
    }
    if targets.is_empty() {
        return Err(GatewayError::InvalidRequest(
            "provide `urls`, `url`, `html`, or `content_base64` to `/v2/extract`".to_owned(),
        ));
    }
    if targets.len() > MAX_EXTRACT_URLS {
        return Err(GatewayError::PayloadTooLarge(format!(
            "extract url count {} exceeds max {MAX_EXTRACT_URLS}",
            targets.len()
        )));
    }

    let is_batch = targets.len() > 1;
    let formats = req.formats;
    let raw_schema_opt = req.schema;
    let prompt_opt = req.prompt;

    let mut indexed_outcomes: Vec<(usize, String, GatewayResult<Value>)> =
        stream::iter(targets.into_iter().enumerate())
            .map(|(idx, raw_url)| {
                let fmts = &formats;
                let compiled_ref = compiled_schema.as_ref();
                let raw_schema_ref = raw_schema_opt.as_ref();
                let prompt_ref = prompt_opt.as_deref();
                async move {
                    let res = async {
                        let (page, payload) = engine
                            .scrape_url(&raw_url, tenant, fmts, query_or_prompt, only_main, false)
                            .await?;
                        let payload = Arc::new(payload);
                        let sandbox_out = if use_sandbox {
                            Some(engine.sandbox_filter_payload(&payload).await?)
                        } else {
                            None
                        };
                        let schema_outcome = match (compiled_ref, raw_schema_ref) {
                            (Some(compiled), Some(raw_schema)) => {
                                let raw_html_for_schema = if !will_use_llm
                                    && athena_docs::sniff_is_html_fast(
                                        &page.body,
                                        Some(page.content_type.as_str()),
                                        None,
                                    ) {
                                    Some(page.body.clone())
                                } else {
                                    None
                                };
                                Some(
                                    run_schema_extraction(
                                        engine,
                                        SchemaExtractionSpec {
                                            compiled,
                                            raw_schema,
                                            prompt: prompt_ref,
                                            tenant,
                                            mode_pref,
                                        },
                                        Arc::clone(&payload),
                                        raw_html_for_schema,
                                    )
                                    .await?,
                                )
                            }
                            _ => None,
                        };
                        let mut item_meta = json!({
                            "statusCode": page.status_code,
                            "rightsState": page.rights_state,
                            "contentBlake3": payload.content_blake3,
                            "parserBackend": payload.parser_backend
                        });
                        if let Some(obj) = item_meta.as_object_mut() {
                            if let Some(ref df) = payload.document_format {
                                obj.insert("documentFormat".to_owned(), json!(df));
                            }
                            if let Some(ocr) = payload.needs_ocr {
                                obj.insert("needsOcr".to_owned(), json!(ocr));
                            }
                            if let Some(pc) = payload.page_count {
                                obj.insert("pageCount".to_owned(), json!(pc));
                            }
                        }
                        let mut item = json!({
                            "success": true,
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
                            "metadata": item_meta
                        });
                        attach_schema_outcome(&mut item, schema_outcome);
                        Ok(item)
                    }
                    .await;
                    (idx, raw_url, res)
                }
            })
            .buffer_unordered(EXTRACT_CONCURRENCY)
            .collect()
            .await;

    indexed_outcomes.sort_by_key(|(idx, _, _)| *idx);

    if !is_batch {
        let (_, _, single_res) = indexed_outcomes
            .into_iter()
            .next()
            .ok_or_else(|| GatewayError::Internal("empty extract target".to_owned()))?;
        let item = single_res?;
        return Ok(json!({
            "results": [item],
            "schema": raw_schema_opt
        }));
    }

    let mut items = Vec::with_capacity(indexed_outcomes.len());
    let mut partial_errors = Vec::new();
    let mut succeeded_count = 0usize;
    let mut failed_count = 0usize;

    for (_, raw_url, res) in indexed_outcomes {
        match res {
            Ok(item) => {
                succeeded_count += 1;
                items.push(item);
            }
            Err(err) => {
                failed_count += 1;
                let err_obj = json!({
                    "url": raw_url,
                    "code": err.error_code(),
                    "message": err.to_string()
                });
                partial_errors.push(err_obj.clone());
                items.push(json!({
                    "success": false,
                    "url": raw_url,
                    "error": {
                        "code": err.error_code(),
                        "message": err.to_string()
                    }
                }));
            }
        }
    }

    Ok(json!({
        "results": items,
        "errors": partial_errors,
        "succeededCount": succeeded_count,
        "failedCount": failed_count,
        "schema": raw_schema_opt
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
) -> GatewayResult<Response> {
    let requested_limit = req.limit.unwrap_or(10);
    let use_async = req.is_async || req.webhook.is_some() || requested_limit > MAX_CRAWL_LIMIT;
    let only_main = req.only_main_content.unwrap_or(true);

    if req.include_paths.len() > 64 || req.exclude_paths.len() > 64 {
        return Err(GatewayError::InvalidRequest(
            "includePaths and excludePaths each allow at most 64 entries".to_owned(),
        ));
    }
    if req
        .include_paths
        .iter()
        .chain(req.exclude_paths.iter())
        .any(|p| p.len() > 512 || p.bytes().any(|b| b.is_ascii_control()))
    {
        return Err(GatewayError::InvalidRequest(
            "crawl path filter entries must be <= 512 bytes with no control characters".to_owned(),
        ));
    }

    let mut root_url = state.engine.validate_url_ssrf(&req.url).await?;
    root_url.set_fragment(None);

    if use_async {
        let limit = requested_limit.clamp(1, MAX_ASYNC_CRAWL_LIMIT);
        let max_depth = req.max_depth.unwrap_or(2).min(MAX_ASYNC_CRAWL_DEPTH);
        let concurrency = req
            .concurrency
            .unwrap_or(DEFAULT_CRAWL_CONCURRENCY)
            .clamp(1, MAX_CRAWL_CONCURRENCY);
        let id = state
            .crawl_jobs
            .enqueue_job(
                Arc::clone(&state.engine),
                tenant.as_str().to_owned(),
                AsyncCrawlParams {
                    root_url,
                    limit,
                    max_depth,
                    concurrency,
                    formats: req.formats,
                    only_main_content: only_main,
                    include_paths: req.include_paths,
                    exclude_paths: req.exclude_paths,
                    webhook: req.webhook,
                },
            )
            .await?;
        return Ok((
            StatusCode::ACCEPTED,
            Json(json!({
                "success": true,
                "id": id,
                "status": "queued",
                "url": format!("/v2/crawl/{id}")
            })),
        )
            .into_response());
    }

    let body = execute_crawl_sync_validated(&state.engine, tenant.as_str(), root_url, req).await?;
    Ok((StatusCode::OK, Json(body)).into_response())
}

/// Executes a bounded synchronous same-origin crawl (shared by `/v2/crawl`, UTCP `athena_crawl`, and `--mcp-tools=full`).
pub async fn execute_crawl_sync(
    engine: &GatewayEngine,
    tenant: &str,
    req: CrawlRequest,
) -> GatewayResult<Value> {
    if req.include_paths.len() > 64 || req.exclude_paths.len() > 64 {
        return Err(GatewayError::InvalidRequest(
            "includePaths and excludePaths each allow at most 64 entries".to_owned(),
        ));
    }
    if req
        .include_paths
        .iter()
        .chain(req.exclude_paths.iter())
        .any(|p| p.len() > 512 || p.bytes().any(|b| b.is_ascii_control()))
    {
        return Err(GatewayError::InvalidRequest(
            "crawl path filter entries must be <= 512 bytes with no control characters".to_owned(),
        ));
    }
    let mut root_url = engine.validate_url_ssrf(&req.url).await?;
    root_url.set_fragment(None);
    execute_crawl_sync_validated(engine, tenant, root_url, req).await
}

async fn execute_crawl_sync_validated(
    engine: &GatewayEngine,
    tenant: &str,
    root_url: Url,
    req: CrawlRequest,
) -> GatewayResult<Value> {
    let requested_limit = req.limit.unwrap_or(10);
    let only_main = req.only_main_content.unwrap_or(true);
    let limit = requested_limit.clamp(1, MAX_CRAWL_LIMIT);
    let max_depth = req.max_depth.unwrap_or(2).min(MAX_CRAWL_DEPTH);
    let root_host = canonical_host_lc(&root_url);

    if req
        .exclude_paths
        .iter()
        .any(|p| path_matches_exclude(root_url.path(), p))
    {
        return Err(GatewayError::InvalidRequest(
            "root URL matched excludePaths".to_owned(),
        ));
    }

    let mut visited = HashSet::new();
    let mut recorded_final_urls = HashSet::new();
    let mut queue = VecDeque::new();
    visited.insert(root_url.as_str().to_owned());
    queue.push_back((root_url.as_str().to_owned(), 0usize));

    let mut docs = Vec::new();
    while let Some((next_url, depth)) = queue.pop_front() {
        if docs.len() >= limit {
            break;
        }
        let (page, payload) = match engine
            .scrape_url(&next_url, tenant, &req.formats, None, only_main, false)
            .await
        {
            Ok(res) => res,
            Err(err) => {
                if docs.is_empty() && depth == 0 {
                    return Err(err);
                }
                continue;
            }
        };

        // Enforce post-redirect same-origin, scheme-downgrade, and path-filter containment.
        let Ok(mut final_parsed) = Url::parse(&page.final_url) else {
            if docs.is_empty() && depth == 0 {
                return Err(GatewayError::Forbidden(
                    "root URL redirected to invalid URL".to_owned(),
                ));
            }
            continue;
        };
        final_parsed.set_fragment(None);
        if !is_same_host_safe_port(&final_parsed, &root_url, &root_host) {
            if docs.is_empty() && depth == 0 {
                return Err(GatewayError::Forbidden(
                    "root URL redirected off-origin".to_owned(),
                ));
            }
            continue;
        }
        let final_path = final_parsed.path();
        if req
            .exclude_paths
            .iter()
            .any(|p| path_matches_exclude(final_path, p))
        {
            if docs.is_empty() && depth == 0 {
                return Err(GatewayError::Forbidden(
                    "root URL redirected to path matched by excludePaths".to_owned(),
                ));
            }
            continue;
        }
        if depth > 0
            && !req.include_paths.is_empty()
            && !req.include_paths.iter().any(|p| final_path.starts_with(p))
        {
            continue;
        }
        let final_canonical = final_parsed.as_str().to_owned();
        if !recorded_final_urls.insert(final_canonical.clone()) {
            continue;
        }
        visited.insert(final_canonical);

        if depth < max_depth {
            for link in &payload.links {
                if visited.len() >= limit.saturating_mul(2) {
                    break;
                }
                let Ok(mut parsed_link) = Url::parse(link).or_else(|_| final_parsed.join(link))
                else {
                    continue;
                };
                parsed_link.set_fragment(None);
                if !is_same_host_safe_port(&parsed_link, &root_url, &root_host) {
                    continue;
                }
                let path = parsed_link.path();
                if !req.include_paths.is_empty()
                    && !req.include_paths.iter().any(|p| path.starts_with(p))
                {
                    continue;
                }
                if req
                    .exclude_paths
                    .iter()
                    .any(|p| path_matches_exclude(path, p))
                {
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
    Ok(json!({
        "success": true,
        "status": "completed",
        "total": total,
        "completed": total,
        "data": docs
    }))
}

pub async fn handle_v2_crawl_status(
    State(state): State<Arc<GatewayHttpState>>,
    Extension(tenant): Extension<AuthenticatedTenant>,
    AxumPath(id): AxumPath<String>,
    Query(query): Query<CrawlStatusQuery>,
) -> GatewayResult<Json<Value>> {
    let cursor = match query
        .cursor
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
    {
        None => 0usize,
        Some(raw) => raw.parse::<usize>().map_err(|_| {
            GatewayError::InvalidRequest(format!("invalid crawl pagination cursor `{raw}`"))
        })?,
    };
    let page_limit = query.limit.unwrap_or(50).clamp(1, 200);
    let body = state
        .crawl_jobs
        .get_job_page(&id, tenant.as_str(), cursor, page_limit)?;
    Ok(Json(body))
}

pub async fn handle_v2_crawl_cancel(
    State(state): State<Arc<GatewayHttpState>>,
    Extension(tenant): Extension<AuthenticatedTenant>,
    AxumPath(id): AxumPath<String>,
) -> GatewayResult<Json<Value>> {
    let body = state.crawl_jobs.cancel_job(&id, tenant.as_str()).await?;
    Ok(Json(body))
}
fn canonical_host_lc(url: &Url) -> String {
    url.host_str()
        .unwrap_or_default()
        .trim_end_matches('.')
        .to_ascii_lowercase()
}

fn is_same_host_safe_port(candidate: &Url, root: &Url, root_host: &str) -> bool {
    if !matches!(candidate.scheme(), "http" | "https")
        || (root.scheme() == "https" && candidate.scheme() != "https")
        || !candidate.username().is_empty()
        || candidate.password().is_some()
        || canonical_host_lc(candidate) != root_host
    {
        return false;
    }
    candidate.port_or_known_default() == root.port_or_known_default()
        || (candidate.port().is_none() && root.port().is_none())
}

fn skip_xml_decl_or_doctype(bytes: &[u8], start: usize) -> Option<usize> {
    let len = bytes.len();
    if bytes[start..].starts_with(b"<?") {
        let mut j = start + 2;
        while j + 1 < len {
            if bytes[j] == b'?' && bytes[j + 1] == b'>' {
                return Some(j + 2);
            }
            j += 1;
        }
        return None;
    }
    let mut j = start + 2;
    let mut bracket_depth = 0usize;
    let mut quote: Option<u8> = None;
    while j < len {
        let b = bytes[j];
        if let Some(q) = quote {
            if b == q {
                quote = None;
            }
            j += 1;
            continue;
        }
        if bytes[j..].starts_with(b"<!--") {
            let mut k = j + 4;
            while k + 2 < len {
                if bytes[k] == b'-' && bytes[k + 1] == b'-' && bytes[k + 2] == b'>' {
                    j = k + 3;
                    break;
                }
                k += 1;
            }
            if k + 2 >= len {
                return None;
            }
            continue;
        }
        match b {
            b'"' | b'\'' => quote = Some(b),
            b'[' => bracket_depth += 1,
            b']' => bracket_depth = bracket_depth.saturating_sub(1),
            b'>' if bracket_depth == 0 => return Some(j + 1),
            _ => {}
        }
        j += 1;
    }
    None
}

fn extract_loc_text(raw: &str) -> String {
    let bytes = raw.as_bytes();
    let len = bytes.len();
    let mut out = String::with_capacity(raw.len());
    let mut i = 0usize;
    while i < len {
        let Some(rel_lt) = bytes[i..].iter().position(|&b| b == b'<') else {
            out.push_str(&decode_xml_entities_basic(&raw[i..]));
            break;
        };
        if rel_lt > 0 {
            out.push_str(&decode_xml_entities_basic(&raw[i..i + rel_lt]));
        }
        let pos = i + rel_lt;
        if bytes[pos..].starts_with(b"<![CDATA[") {
            if let Some(end_rel) = raw[pos + 9..].find("]]>") {
                out.push_str(&raw[pos + 9..pos + 9 + end_rel]);
                i = pos + 9 + end_rel + 3;
                continue;
            }
            break;
        }
        if bytes[pos..].starts_with(b"<!--") {
            if let Some(end_rel) = raw[pos + 4..].find("-->") {
                i = pos + 4 + end_rel + 3;
                continue;
            }
            break;
        }
        out.push('<');
        i = pos + 1;
    }
    out.trim().to_owned()
}

fn origin_base_url(url: &Url) -> String {
    let scheme = url.scheme().to_ascii_lowercase();
    let host = url.host_str().unwrap_or_default();
    match url.port() {
        Some(port) => format!("{scheme}://{host}:{port}"),
        None => format!("{scheme}://{host}"),
    }
}

fn url_path_and_query(url: &Url) -> String {
    match url.query() {
        Some(q) => format!("{}?{q}", url.path()),
        None => url.path().to_owned(),
    }
}

/// Extracts `Sitemap:` directive URLs from an RFC 9309 `robots.txt` body (bounded at 500 KiB).
#[must_use]
pub fn extract_robots_sitemaps(raw_body: &[u8]) -> Vec<String> {
    let capped = &raw_body[..raw_body.len().min(MAX_ROBOTS_BYTES)];
    let no_bom = capped.strip_prefix(&[0xEF, 0xBB, 0xBF]).unwrap_or(capped);
    let text = String::from_utf8_lossy(no_bom);
    let mut out = Vec::new();
    let mut seen = HashSet::new();
    for raw_line in text.lines() {
        let line = raw_line
            .trim_start_matches('\u{FEFF}')
            .split('#')
            .next()
            .unwrap_or("")
            .trim();
        let Some((field, val)) = line.split_once(':') else {
            continue;
        };
        if !field.trim().eq_ignore_ascii_case("sitemap") {
            continue;
        }
        let candidate = val.trim();
        if candidate.is_empty() {
            continue;
        }
        if seen.insert(candidate.to_owned()) {
            out.push(candidate.to_owned());
            if out.len() >= MAX_ROBOTS_SITEMAP_DIRECTIVES {
                break;
            }
        }
    }
    out
}

fn decode_xml_entities_basic(raw: &str) -> String {
    let mut out = String::with_capacity(raw.len());
    let mut rest = raw;
    while let Some(amp) = rest.find('&') {
        out.push_str(&rest[..amp]);
        rest = &rest[amp + 1..];
        let Some(semi) = rest.find(';') else {
            out.push('&');
            break;
        };
        let ent = &rest[..semi];
        match ent {
            "amp" => out.push('&'),
            "lt" => out.push('<'),
            "gt" => out.push('>'),
            "quot" => out.push('"'),
            "apos" => out.push('\''),
            _ => {
                if let Some(hex) = ent.strip_prefix("#x").or_else(|| ent.strip_prefix("#X"))
                    && let Ok(code) = u32::from_str_radix(hex, 16)
                    && let Some(ch) = char::from_u32(code)
                {
                    out.push(ch);
                } else if let Some(dec) = ent.strip_prefix('#')
                    && let Ok(code) = dec.parse::<u32>()
                    && let Some(ch) = char::from_u32(code)
                {
                    out.push(ch);
                } else {
                    out.push('&');
                    out.push_str(ent);
                    out.push(';');
                }
            }
        }
        rest = &rest[semi + 1..];
    }
    out.push_str(rest);
    out
}

#[derive(Debug, Default, PartialEq, Eq)]
pub struct ParsedSitemapXml {
    pub child_sitemaps: Vec<String>,
    pub page_urls: Vec<String>,
}

/// Strictly iterative, zero-XXE XML `<loc>` extractor for `<urlset>` and `<sitemapindex>`.
/// Rejects payloads larger than [`MAX_SITEMAP_XML_BYTES`].
/// Sniffs gzip magic `[0x1F, 0x8B]` / `.gz` path / `application/*gzip` content type and
/// decompresses `.xml.gz` sitemaps through `athena-net`'s bomb-proof cumulative decoder
/// (`max_output_bytes <= MAX_SITEMAP_XML_BYTES`, `max_expansion_ratio = 50`, `max_gzip_members = 4`).
/// Returns `None` fail-closed on gzip bombs, corrupt streams, or oversized payloads.
#[must_use]
pub fn decode_sitemap_bytes_bounded(
    body: &[u8],
    content_type: &str,
    url_path: &str,
) -> Option<Vec<u8>> {
    if body.is_empty() || body.len() > MAX_SITEMAP_XML_BYTES {
        return None;
    }
    let has_gzip_magic = body.starts_with(&[0x1F, 0x8B]);
    let has_gz_path = url_path.to_ascii_lowercase().ends_with(".gz");
    let mime = content_type
        .split(';')
        .next()
        .unwrap_or("")
        .trim()
        .to_ascii_lowercase();
    let has_gzip_ct =
        mime == "application/gzip" || mime == "application/x-gzip" || mime.ends_with("+gzip");

    if has_gzip_magic {
        let effective_max_out = body
            .len()
            .max(64)
            .saturating_mul(SITEMAP_MAX_EXPANSION_RATIO)
            .min(MAX_SITEMAP_XML_BYTES);
        let budget = DecompressionBudget {
            max_output_bytes: effective_max_out,
            max_expansion_ratio: SITEMAP_MAX_EXPANSION_RATIO,
            max_gzip_members: SITEMAP_MAX_GZIP_MEMBERS,
            ..DecompressionBudget::default()
        };
        return decompress_body(body, ContentEncoding::Gzip, budget).ok();
    }

    if has_gz_path || has_gzip_ct {
        // Transport layer may have already transparently decoded `Content-Encoding: gzip`.
        let trimmed = body.strip_prefix(&[0xEF, 0xBB, 0xBF]).unwrap_or(body);
        let first_non_ws = trimmed.iter().copied().find(|b| !b.is_ascii_whitespace());
        if first_non_ws == Some(b'<') {
            return Some(body.to_vec());
        }
        return None;
    }

    Some(body.to_vec())
}

pub fn parse_sitemap_xml_bounded(raw: &[u8], max_urls: usize) -> Option<ParsedSitemapXml> {
    if raw.len() > MAX_SITEMAP_XML_BYTES {
        return None;
    }
    let no_bom = raw.strip_prefix(&[0xEF, 0xBB, 0xBF]).unwrap_or(raw);
    let text = std::str::from_utf8(no_bom).ok()?;
    let bytes = text.as_bytes();
    let len = bytes.len();

    let mut out = ParsedSitemapXml::default();
    let mut in_sitemap_entry = false;
    let mut in_url_entry = false;
    let mut saw_sitemap_root = false;
    let mut in_sitemapindex = false;
    let mut i = 0usize;

    while i < len
        && (out.page_urls.len() < max_urls || out.child_sitemaps.len() < MAX_SITEMAP_FETCHES * 4)
    {
        let Some(rel_lt) = bytes[i..].iter().position(|&b| b == b'<') else {
            break;
        };
        i += rel_lt;
        if bytes[i..].starts_with(b"<!--") {
            if let Some(end_rel) = text[i + 4..].find("-->") {
                i = i + 4 + end_rel + 3;
                continue;
            }
            break;
        }
        if bytes[i..].starts_with(b"<![CDATA[") {
            if let Some(end_rel) = text[i + 9..].find("]]>") {
                i = i + 9 + end_rel + 3;
                continue;
            }
            break;
        }
        if bytes[i..].starts_with(b"<?") || bytes[i..].starts_with(b"<!") {
            let Some(next_i) = skip_xml_decl_or_doctype(bytes, i) else {
                break;
            };
            i = next_i;
            continue;
        }

        let Some(gt_rel) = bytes[i..].iter().position(|&b| b == b'>') else {
            break;
        };
        let tag_end = i + gt_rel;
        let tag_inner = text[i + 1..tag_end].trim();
        let is_close = tag_inner.starts_with('/');
        let is_self_close = tag_inner.ends_with('/');
        let name_token = tag_inner
            .trim_start_matches('/')
            .split(|c: char| c.is_ascii_whitespace() || c == '/')
            .next()
            .unwrap_or("");
        let local = name_token.rsplit(':').next().unwrap_or(name_token);
        i = tag_end + 1;

        if local.eq_ignore_ascii_case("sitemapindex") {
            if !is_close {
                saw_sitemap_root = true;
            }
            in_sitemapindex = !is_close;
        } else if local.eq_ignore_ascii_case("urlset") && !is_close {
            saw_sitemap_root = true;
        } else if local.eq_ignore_ascii_case("sitemap") && !is_self_close {
            in_sitemap_entry = !is_close;
        } else if local.eq_ignore_ascii_case("url") && !is_self_close {
            in_url_entry = !is_close;
        } else if !is_close && !is_self_close && local.eq_ignore_ascii_case("loc") {
            let content_start = i;
            let mut cursor = i;
            let mut content_end = None;
            while cursor < len {
                let Some(next_lt_rel) = bytes[cursor..].iter().position(|&b| b == b'<') else {
                    break;
                };
                let lt_pos = cursor + next_lt_rel;
                if bytes[lt_pos..].starts_with(b"<![CDATA[") {
                    if let Some(cd_end) = text[lt_pos + 9..].find("]]>") {
                        cursor = lt_pos + 9 + cd_end + 3;
                        continue;
                    }
                    break;
                }
                if bytes[lt_pos..].starts_with(b"<!--") {
                    if let Some(cm_end) = text[lt_pos + 4..].find("-->") {
                        cursor = lt_pos + 4 + cm_end + 3;
                        continue;
                    }
                    break;
                }
                let Some(close_gt_rel) = bytes[lt_pos..].iter().position(|&b| b == b'>') else {
                    break;
                };
                let close_inner = text[lt_pos + 1..lt_pos + close_gt_rel].trim();
                if let Some(rest_close) = close_inner.strip_prefix('/') {
                    let close_name = rest_close
                        .split(|c: char| c.is_ascii_whitespace())
                        .next()
                        .unwrap_or("");
                    let close_local = close_name.rsplit(':').next().unwrap_or(close_name);
                    if close_local.eq_ignore_ascii_case("loc") {
                        content_end = Some((lt_pos, lt_pos + close_gt_rel + 1));
                        break;
                    }
                }
                cursor = lt_pos + close_gt_rel + 1;
            }
            let Some((end_pos, after_close)) = content_end else {
                break;
            };
            i = after_close;
            let raw_loc = text[content_start..end_pos].trim();
            let unwrapped = extract_loc_text(raw_loc);
            if unwrapped.is_empty() {
                continue;
            }
            if in_sitemap_entry || (in_sitemapindex && !in_url_entry) {
                if out.child_sitemaps.len() < MAX_SITEMAP_FETCHES * 4 {
                    out.child_sitemaps.push(unwrapped);
                }
            } else if out.page_urls.len() < max_urls {
                out.page_urls.push(unwrapped);
            }
        }
    }

    if saw_sitemap_root { Some(out) } else { None }
}

/// Executes same-origin link & XML/`.xml.gz` sitemap discovery (shared by `/v2/map`, UTCP, and `--mcp-tools=full`).
pub async fn execute_map(
    engine: &GatewayEngine,
    tenant: &str,
    req: MapRequest,
) -> GatewayResult<Value> {
    let limit = req.limit.unwrap_or(100).clamp(1, MAX_MAP_LINKS);
    let include_sitemap = req.include_sitemap.unwrap_or(true);
    let root_url = engine.validate_url_ssrf(&req.url).await?;
    let root_host = canonical_host_lc(&root_url);
    let origin = origin_base_url(&root_url);

    let (_, payload) = engine
        .scrape_url(
            root_url.as_str(),
            tenant,
            &["links".to_owned()],
            None,
            false,
            false,
        )
        .await?;

    let robots_url = format!("{origin}/robots.txt");
    let (robots_policy, robots_sitemaps) =
        match engine.fetch_page_raw(&robots_url, tenant, false).await {
            Ok(page) => {
                let policy = RobotsTxtPolicy::from_http_response(page.status_code, &page.body);
                let sitemaps = if (200..300).contains(&page.status_code) {
                    extract_robots_sitemaps(&page.body)
                } else {
                    Vec::new()
                };
                (policy, sitemaps)
            }
            Err(GatewayError::NotFound(_)) => {
                (RobotsTxtPolicy::from_http_response(404, &[]), Vec::new())
            }
            Err(_) => (RobotsTxtPolicy::from_http_response(503, &[]), Vec::new()),
        };

    let search_lc = req.search.as_deref().map(str::to_ascii_lowercase);
    let mut links: Vec<String> = Vec::new();
    let mut seen_links: HashSet<String> = HashSet::new();
    let mut validated_endpoints: HashSet<(String, Option<u16>)> = HashSet::new();
    validated_endpoints.insert((root_host.clone(), root_url.port_or_known_default()));
    let mut page_links_added = 0usize;
    let mut sitemap_links_added = 0usize;
    let mut sitemaps_fetched = 0usize;
    let mut sitemaps_attempted = 0usize;

    for link in payload.links {
        if links.len() >= limit {
            break;
        }
        let Ok(mut parsed) = Url::parse(&link) else {
            continue;
        };
        parsed.set_fragment(None);
        if !is_same_host_safe_port(&parsed, &root_url, &root_host) {
            continue;
        }
        if !robots_policy.is_allowed(&url_path_and_query(&parsed)) {
            continue;
        }
        let canonical = parsed.as_str().to_owned();
        if let Some(ref needle) = search_lc
            && !canonical.to_ascii_lowercase().contains(needle)
        {
            continue;
        }
        if seen_links.contains(&canonical) {
            continue;
        }
        let ep_key = (canonical_host_lc(&parsed), parsed.port_or_known_default());
        if !validated_endpoints.contains(&ep_key) {
            if engine.validate_url_ssrf(&canonical).await.is_err() {
                continue;
            }
            validated_endpoints.insert(ep_key);
        }
        seen_links.insert(canonical.clone());
        links.push(canonical);
        page_links_added += 1;
    }

    if include_sitemap && !robots_policy.disallow_all && links.len() < limit {
        let mut sm_queue: VecDeque<(String, usize)> = VecDeque::new();
        let mut visited_sitemaps: HashSet<String> = HashSet::new();

        for sm in robots_sitemaps {
            if let Ok(parsed) = Url::parse(&sm)
                && is_same_host_safe_port(&parsed, &root_url, &root_host)
            {
                let canon = parsed.as_str().to_owned();
                if visited_sitemaps.insert(canon.clone()) {
                    sm_queue.push_back((canon, 0));
                }
            }
        }
        let default_sitemap = format!("{origin}/sitemap.xml");
        let fallback_index_sitemap = format!("{origin}/sitemap_index.xml");
        let fallback_gz_sitemap = format!("{origin}/sitemap.xml.gz");
        let mut fallback_sitemap_pending = !visited_sitemaps.contains(&default_sitemap);
        if sm_queue.is_empty() && fallback_sitemap_pending {
            fallback_sitemap_pending = false;
            visited_sitemaps.insert(default_sitemap.clone());
            sm_queue.push_back((default_sitemap.clone(), 0));
        }

        while sitemaps_attempted < MAX_SITEMAP_FETCHES && links.len() < limit {
            let Some((sm_url, hop)) = sm_queue.pop_front().or_else(|| {
                if fallback_sitemap_pending {
                    fallback_sitemap_pending = false;
                    if visited_sitemaps.insert(default_sitemap.clone()) {
                        return Some((default_sitemap.clone(), 0));
                    }
                }
                None
            }) else {
                break;
            };
            if sitemaps_attempted >= MAX_SITEMAP_FETCHES || links.len() >= limit {
                break;
            }
            let Ok(parsed_sm) = Url::parse(&sm_url) else {
                continue;
            };
            if !is_same_host_safe_port(&parsed_sm, &root_url, &root_host)
                || !robots_policy.is_allowed(&url_path_and_query(&parsed_sm))
            {
                continue;
            }
            sitemaps_attempted += 1;
            let fetched = engine
                .fetch_page_raw(parsed_sm.as_str(), tenant, false)
                .await;
            let page = match fetched {
                Ok(p) if p.status_code == 404 => {
                    if sm_url == default_sitemap {
                        for alt in [&fallback_index_sitemap, &fallback_gz_sitemap] {
                            if visited_sitemaps.insert(alt.clone()) {
                                sm_queue.push_back((alt.clone(), 0));
                            }
                        }
                    }
                    continue;
                }
                Ok(p) => p,
                Err(GatewayError::NotFound(_)) => {
                    if sm_url == default_sitemap {
                        for alt in [&fallback_index_sitemap, &fallback_gz_sitemap] {
                            if visited_sitemaps.insert(alt.clone()) {
                                sm_queue.push_back((alt.clone(), 0));
                            }
                        }
                    }
                    continue;
                }
                Err(_) => continue,
            };
            if !(200..300).contains(&page.status_code) || page.body.len() > MAX_SITEMAP_XML_BYTES {
                continue;
            }
            let Ok(final_sm_url) = Url::parse(&page.final_url) else {
                continue;
            };
            if !is_same_host_safe_port(&final_sm_url, &root_url, &root_host)
                || !robots_policy.is_allowed(&url_path_and_query(&final_sm_url))
            {
                continue;
            }
            let sm_body = page.body;
            let sm_ct = page.content_type;
            let sm_path = final_sm_url.path().to_owned();
            let parsed_xml = tokio::task::spawn_blocking(move || {
                let xml_bytes = decode_sitemap_bytes_bounded(&sm_body, &sm_ct, &sm_path)?;
                parse_sitemap_xml_bounded(&xml_bytes, MAX_SITEMAP_PARSED_URLS)
            })
            .await
            .ok()
            .flatten();
            let Some(parsed_xml) = parsed_xml else {
                continue;
            };
            sitemaps_fetched += 1;

            if hop < MAX_SITEMAP_HOPS {
                for child_sm in parsed_xml.child_sitemaps {
                    let Ok(parsed_child) = Url::parse(&child_sm) else {
                        continue;
                    };
                    if !is_same_host_safe_port(&parsed_child, &root_url, &root_host)
                        || !robots_policy.is_allowed(&url_path_and_query(&parsed_child))
                    {
                        continue;
                    }
                    let canon = parsed_child.as_str().to_owned();
                    if visited_sitemaps.insert(canon.clone()) {
                        sm_queue.push_back((canon, hop + 1));
                    }
                }
            }

            for raw_loc in parsed_xml.page_urls {
                if links.len() >= limit {
                    break;
                }
                let Ok(mut parsed_loc) = Url::parse(&raw_loc) else {
                    continue;
                };
                parsed_loc.set_fragment(None);
                if !is_same_host_safe_port(&parsed_loc, &root_url, &root_host)
                    || !robots_policy.is_allowed(&url_path_and_query(&parsed_loc))
                {
                    continue;
                }
                let canonical = parsed_loc.as_str().to_owned();
                if let Some(ref needle) = search_lc
                    && !canonical.to_ascii_lowercase().contains(needle)
                {
                    continue;
                }
                if seen_links.contains(&canonical) {
                    continue;
                }
                let ep_key = (
                    canonical_host_lc(&parsed_loc),
                    parsed_loc.port_or_known_default(),
                );
                if !validated_endpoints.contains(&ep_key) {
                    if engine.validate_url_ssrf(&canonical).await.is_err() {
                        continue;
                    }
                    validated_endpoints.insert(ep_key);
                }
                seen_links.insert(canonical.clone());
                links.push(canonical);
                sitemap_links_added += 1;
            }
        }
    }

    Ok(json!({
        "success": true,
        "links": links,
        "sources": {
            "pageLinks": page_links_added,
            "sitemapLinks": sitemap_links_added,
            "sitemapsFetched": sitemaps_fetched
        }
    }))
}

pub async fn handle_v2_map(
    State(state): State<Arc<GatewayHttpState>>,
    Extension(tenant): Extension<AuthenticatedTenant>,
    Json(req): Json<MapRequest>,
) -> GatewayResult<Json<Value>> {
    Ok(Json(
        execute_map(&state.engine, tenant.as_str(), req).await?,
    ))
}

/// Executes pluggable web search with optional parallel scrape hydration (shared by `/v2/search`, UTCP, and `--mcp-tools=full`).
pub async fn execute_search(
    engine: &Arc<GatewayEngine>,
    tenant: &str,
    req: SearchV2Request,
) -> GatewayResult<Value> {
    let Some(provider) = engine.search_provider() else {
        return Err(GatewayError::NotImplemented(
            "no SearchProvider configured on this Athena gateway instance".to_owned(),
        ));
    };
    let query_copy = req.query.clone();
    let search_req = SearchRequest {
        query: req.query,
        limit: req.limit.unwrap_or(10).clamp(1, 50),
        locale: req.locale,
        freshness_window_secs: None,
        allowed_domains: req.allowed_domains,
        excluded_domains: req.excluded_domains,
        tenant_partition: tenant.to_owned(),
    };
    let resp = provider.search(search_req).await?;
    let cost_usd_micro = resp.provenance.cost_micro_usd;

    let Some(scrape_opts) = req.scrape_options else {
        return Ok(json!({
            "success": true,
            "data": resp.hits,
            "totalEstimated": resp.total_estimated,
            "provider": provider.name(),
            "costUsdMicro": cost_usd_micro
        }));
    };

    let top_k = scrape_opts
        .max_results
        .unwrap_or(resp.hits.len())
        .min(MAX_SEARCH_HYDRATE_TOP_K)
        .min(resp.hits.len());
    let only_main = scrape_opts.only_main_content.unwrap_or(true);
    let use_sandbox = wants_sandbox_toon(scrape_opts.sandbox, &scrape_opts.formats);
    let formats = scrape_opts.formats;
    let bypass_cache = scrape_opts.bypass_cache;

    let mut indexed_hydrated: Vec<(usize, Value, bool)> =
        stream::iter(resp.hits.into_iter().enumerate())
            .map(|(idx, hit)| {
                let engine = Arc::clone(engine);
                let ten = tenant.to_owned();
                let fmts = formats.clone();
                let q = query_copy.clone();
                async move {
                    let mut entry = serde_json::to_value(&hit).unwrap_or_else(|_| json!({}));
                    if idx >= top_k {
                        return (idx, entry, false);
                    }
                    let scrape_res = async {
                        let (page, payload) = engine
                            .scrape_url(
                                hit.url.as_str(),
                                &ten,
                                &fmts,
                                Some(q.as_str()),
                                only_main,
                                bypass_cache,
                            )
                            .await?;
                        let mut data = to_scrape_data(&page, &payload);
                        if use_sandbox {
                            let out = engine.sandbox_filter_payload(&payload).await?;
                            data.sandbox_toon = Some(out.toon);
                        }
                        Ok::<_, GatewayError>(data)
                    }
                    .await;

                    match scrape_res {
                        Ok(scraped) => {
                            if let Some(obj) = entry.as_object_mut() {
                                if let Some(ref md) = scraped.markdown {
                                    obj.insert("markdown".to_owned(), json!(md));
                                }
                                if let Some(ref toon) = scraped.toon {
                                    obj.insert("toon".to_owned(), json!(toon));
                                }
                                if let Some(ref stoon) = scraped.sandbox_toon {
                                    obj.insert("sandboxToon".to_owned(), json!(stoon));
                                }
                                obj.insert(
                                    "scraped".to_owned(),
                                    serde_json::to_value(&scraped).unwrap_or(Value::Null),
                                );
                            }
                            (idx, entry, true)
                        }
                        Err(err) => {
                            if let Some(obj) = entry.as_object_mut() {
                                obj.insert(
                                    "scrapeError".to_owned(),
                                    json!({
                                        "code": err.error_code(),
                                        "message": err.to_string()
                                    }),
                                );
                            }
                            (idx, entry, false)
                        }
                    }
                }
            })
            .buffer_unordered(SEARCH_HYDRATE_CONCURRENCY)
            .collect()
            .await;

    indexed_hydrated.sort_by_key(|(idx, _, _)| *idx);
    let mut hydrated_count = 0usize;
    let mut hydration_errors = 0usize;
    let mut data_out = Vec::with_capacity(indexed_hydrated.len());
    for (idx, val, ok) in indexed_hydrated {
        if idx < top_k {
            if ok {
                hydrated_count += 1;
            } else {
                hydration_errors += 1;
            }
        }
        data_out.push(val);
    }

    Ok(json!({
        "success": true,
        "data": data_out,
        "totalEstimated": resp.total_estimated,
        "provider": provider.name(),
        "costUsdMicro": cost_usd_micro,
        "hydratedCount": hydrated_count,
        "hydrationErrors": hydration_errors
    }))
}

pub async fn handle_v2_search(
    State(state): State<Arc<GatewayHttpState>>,
    Extension(tenant): Extension<AuthenticatedTenant>,
    Json(req): Json<SearchV2Request>,
) -> GatewayResult<Json<Value>> {
    Ok(Json(
        execute_search(&state.engine, tenant.as_str(), req).await?,
    ))
}
