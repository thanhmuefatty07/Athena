#![forbid(unsafe_code)]

use crate::engine::now_unix_ms;
use crate::error::{GatewayError, GatewayResult};
use crate::http::GatewayHttpState;
use crate::v2::{ExtractV2Request, ScrapeRequest, execute_extract, execute_scrape};
use athena_mcp::AuthenticatedTenant;
use axum::Json;
use axum::body::Body;
use axum::extract::{Extension, Query, State};
use axum::http::{HeaderValue, StatusCode, header};
use axum::response::Response;
use bytes::Bytes;
use futures_util::stream;
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use std::convert::Infallible;
use std::sync::Arc;
use tokio::sync::mpsc;

#[derive(Debug, Clone, Deserialize, Default)]
#[serde(rename_all = "camelCase")]
pub struct AgUiStreamRequest {
    #[serde(default, alias = "thread_id")]
    pub thread_id: Option<String>,
    #[serde(default, alias = "run_id")]
    pub run_id: Option<String>,
    #[serde(default)]
    pub url: Option<String>,
    #[serde(default)]
    pub html: Option<String>,
    #[serde(default, alias = "base_url")]
    pub base_url: Option<String>,
    #[serde(default)]
    pub query: Option<String>,
    #[serde(default)]
    pub formats: Vec<String>,
    #[serde(default)]
    pub prompt: Option<String>,
}

#[derive(Debug, Clone, Serialize)]
pub struct AgUiEvent {
    #[serde(rename = "type")]
    pub event_type: &'static str,
    #[serde(flatten)]
    pub fields: Value,
}

impl AgUiEvent {
    #[must_use]
    pub fn to_sse_bytes(&self) -> Bytes {
        let payload = serde_json::to_string(self).unwrap_or_else(|_| "{}".to_owned());
        Bytes::from(format!("event: {}\ndata: {payload}\n\n", self.event_type))
    }
}

async fn send_event(tx: &mpsc::Sender<Result<Bytes, Infallible>>, ev: AgUiEvent) -> bool {
    tx.send(Ok(ev.to_sse_bytes())).await.is_ok()
}

async fn start_ag_ui_stream(
    state: Arc<GatewayHttpState>,
    tenant: String,
    req: AgUiStreamRequest,
) -> GatewayResult<Response> {
    // Fail fast before opening the SSE response stream on invalid SSRF URLs or oversized HTML.
    if let Some(ref url) = req.url {
        state.engine.validate_url_ssrf(url).await?;
    }
    if let Some(ref html) = req.html
        && html.len() > state.engine.budget().max_html_bytes
    {
        return Err(GatewayError::PayloadTooLarge(format!(
            "HTML input {} bytes exceeds {} byte budget",
            html.len(),
            state.engine.budget().max_html_bytes
        )));
    }

    let (tx, rx) = mpsc::channel::<Result<Bytes, Infallible>>(32);

    tokio::spawn(async move {
        let ts = now_unix_ms();
        let thread_id = req.thread_id.unwrap_or_else(|| format!("thread-{ts}"));
        let run_id = req.run_id.unwrap_or_else(|| format!("run-{ts}"));
        let step_name = "athena_acquisition_and_projection";
        let tool_call_id = format!("call-{ts}");
        let message_id = format!("msg-{ts}");

        let (tool_name, tool_args) = if let Some(ref url) = req.url {
            ("athena_scrape", json!({ "url": url, "query": req.query }))
        } else if req.html.is_some() {
            let base = req
                .base_url
                .clone()
                .unwrap_or_else(|| "https://example.invalid/".to_owned());
            (
                "athena_extract",
                json!({ "base_url": base, "query": req.query }),
            )
        } else {
            ("athena_health", json!({}))
        };
        let args_delta = serde_json::to_string(&tool_args).unwrap_or_else(|_| "{}".to_owned());

        // Emit lifecycle + tool-start events IMMEDIATELY before blocking on scrape/extract!
        if !send_event(
            &tx,
            AgUiEvent {
                event_type: "RUN_STARTED",
                fields: json!({
                    "threadId": thread_id,
                    "runId": run_id,
                    "timestamp": ts
                }),
            },
        )
        .await
        {
            return;
        }
        if !send_event(
            &tx,
            AgUiEvent {
                event_type: "STEP_STARTED",
                fields: json!({
                    "stepName": step_name,
                    "timestamp": ts
                }),
            },
        )
        .await
        {
            return;
        }
        if !send_event(
            &tx,
            AgUiEvent {
                event_type: "TOOL_CALL_START",
                fields: json!({
                    "toolCallId": tool_call_id,
                    "toolCallName": tool_name,
                    "parentMessageId": message_id
                }),
            },
        )
        .await
        {
            return;
        }
        if !send_event(
            &tx,
            AgUiEvent {
                event_type: "TOOL_CALL_ARGS",
                fields: json!({
                    "toolCallId": tool_call_id,
                    "delta": args_delta
                }),
            },
        )
        .await
        {
            return;
        }

        let work = async {
            if let Some(url) = req.url {
                let formats = if req.formats.is_empty() {
                    vec!["markdown".to_owned()]
                } else {
                    req.formats
                };
                execute_scrape(
                    &state.engine,
                    &tenant,
                    ScrapeRequest {
                        url,
                        formats,
                        only_main_content: Some(true),
                        query: req.query,
                        bypass_cache: false,
                        sandbox: false,
                    },
                )
                .await
                .map(|data| {
                    let rendered = data
                        .markdown
                        .or(data.toon)
                        .or(data.aae_jsonl)
                        .unwrap_or_default();
                    (
                        rendered,
                        data.metadata.title,
                        Some(data.metadata.content_blake3),
                    )
                })
            } else if let Some(html) = req.html {
                let base = req
                    .base_url
                    .unwrap_or_else(|| "https://example.invalid/".to_owned());
                let formats = if req.formats.is_empty() {
                    vec!["markdown".to_owned()]
                } else {
                    req.formats
                };
                execute_extract(
                    &state.engine,
                    &tenant,
                    ExtractV2Request {
                        urls: Vec::new(),
                        url: None,
                        content_base64: None,
                        content_type: None,
                        filename: None,
                        html: Some(html),
                        base_url: Some(base),
                        prompt: req.prompt,
                        query: req.query,
                        schema: None,
                        formats,
                        only_main_content: Some(true),
                        sandbox: false,
                        extraction_mode: None,
                    },
                )
                .await
                .map(|val| {
                    let rendered = val
                        .get("markdown")
                        .and_then(Value::as_str)
                        .or_else(|| val.get("toon").and_then(Value::as_str))
                        .unwrap_or("")
                        .to_owned();
                    let title = val.get("title").and_then(Value::as_str).map(str::to_owned);
                    let blake = val
                        .get("metadata")
                        .and_then(|m| m.get("contentBlake3"))
                        .and_then(Value::as_str)
                        .map(str::to_owned);
                    (rendered, title, blake)
                })
            } else {
                let info = state.engine.build_info_json();
                Ok((
                    serde_json::to_string(&info).unwrap_or_else(|_| "{}".to_owned()),
                    Some("Athena Gateway Status".to_owned()),
                    None,
                ))
            }
        };

        let exec_res: GatewayResult<(String, Option<String>, Option<String>)> = tokio::select! {
            biased;
            _ = tx.closed() => return,
            res = work => res,
        };

        match exec_res {
            Ok((tool_result_text, title, content_blake3)) => {
                let summary_text = if tool_result_text.is_empty() {
                    "Completed Athena acquisition step.".to_owned()
                } else if tool_result_text.len() > 2_048 {
                    let mut cut = 2_048;
                    while cut > 0 && !tool_result_text.is_char_boundary(cut) {
                        cut -= 1;
                    }
                    tool_result_text[..cut].to_owned()
                } else {
                    tool_result_text.clone()
                };

                let tail = [
                    AgUiEvent {
                        event_type: "TOOL_CALL_END",
                        fields: json!({ "toolCallId": tool_call_id }),
                    },
                    AgUiEvent {
                        event_type: "TOOL_CALL_RESULT",
                        fields: json!({
                            "toolCallId": tool_call_id,
                            "messageId": message_id,
                            "role": "tool",
                            "content": tool_result_text
                        }),
                    },
                    AgUiEvent {
                        event_type: "STATE_DELTA",
                        fields: json!({
                            "delta": [
                                { "op": "replace", "path": "/status", "value": "extracted" },
                                { "op": "replace", "path": "/title", "value": title },
                                { "op": "replace", "path": "/contentBlake3", "value": content_blake3 }
                            ]
                        }),
                    },
                    AgUiEvent {
                        event_type: "TEXT_MESSAGE_START",
                        fields: json!({
                            "messageId": message_id,
                            "role": "assistant"
                        }),
                    },
                    AgUiEvent {
                        event_type: "TEXT_MESSAGE_CONTENT",
                        fields: json!({
                            "messageId": message_id,
                            "delta": summary_text
                        }),
                    },
                    AgUiEvent {
                        event_type: "TEXT_MESSAGE_END",
                        fields: json!({ "messageId": message_id }),
                    },
                    AgUiEvent {
                        event_type: "STEP_FINISHED",
                        fields: json!({
                            "stepName": step_name,
                            "timestamp": now_unix_ms()
                        }),
                    },
                    AgUiEvent {
                        event_type: "RUN_FINISHED",
                        fields: json!({
                            "threadId": thread_id,
                            "runId": run_id,
                            "timestamp": now_unix_ms()
                        }),
                    },
                ];
                for ev in tail {
                    if !send_event(&tx, ev).await {
                        break;
                    }
                }
            }
            Err(err) => {
                let _ = send_event(
                    &tx,
                    AgUiEvent {
                        event_type: "TOOL_CALL_END",
                        fields: json!({ "toolCallId": tool_call_id }),
                    },
                )
                .await;
                let _ = send_event(
                    &tx,
                    AgUiEvent {
                        event_type: "RUN_ERROR",
                        fields: json!({
                            "threadId": thread_id,
                            "runId": run_id,
                            "code": err.error_code(),
                            "message": err.to_string(),
                            "timestamp": now_unix_ms()
                        }),
                    },
                )
                .await;
            }
        }
    });

    let body_stream = stream::unfold(rx, |mut rx| async move {
        rx.recv().await.map(|item| (item, rx))
    });
    let mut resp = Response::new(Body::from_stream(body_stream));
    *resp.status_mut() = StatusCode::OK;
    let hdrs = resp.headers_mut();
    hdrs.insert(
        header::CONTENT_TYPE,
        HeaderValue::from_static("text/event-stream; charset=utf-8"),
    );
    hdrs.insert(
        header::CACHE_CONTROL,
        HeaderValue::from_static("no-cache, no-transform"),
    );
    hdrs.insert("x-accel-buffering", HeaderValue::from_static("no"));
    Ok(resp)
}

pub async fn handle_ag_ui_stream_post(
    State(state): State<Arc<GatewayHttpState>>,
    Extension(tenant): Extension<AuthenticatedTenant>,
    Json(req): Json<AgUiStreamRequest>,
) -> GatewayResult<Response> {
    start_ag_ui_stream(state, tenant.as_str().to_owned(), req).await
}

pub async fn handle_ag_ui_stream_get(
    State(state): State<Arc<GatewayHttpState>>,
    Extension(tenant): Extension<AuthenticatedTenant>,
    Query(req): Query<AgUiStreamRequest>,
) -> GatewayResult<Response> {
    tracing::warn!(
        tenant = %tenant.as_str(),
        "deprecated GET /v2/ag-ui/stream invoked; migrate callers to POST /v2/ag-ui/stream"
    );
    let mut resp = start_ag_ui_stream(state, tenant.as_str().to_owned(), req).await?;
    let hdrs = resp.headers_mut();
    hdrs.insert("deprecation", HeaderValue::from_static("true"));
    hdrs.insert(
        "sunset",
        HeaderValue::from_static("Wed, 30 Jun 2027 23:59:59 GMT"),
    );
    Ok(resp)
}
