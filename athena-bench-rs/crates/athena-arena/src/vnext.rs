//! Production Athena vNext contenders (`athena_vnext` pure-Rust & `athena_vnext_lexbor` FFI)
//! wired directly against workspace `crates/athena-core`, `crates/athena-rank`, and
//! `crates/athena-lexbor-ffi` for head-to-head differential verification against `61a9cad`.

#![forbid(unsafe_code)]

use crate::alloc_probe::{measure_memory_scope, read_thread_cpu_time_ns};
use crate::{
    ArenaChunk, ArenaError, Contender, ContenderDescriptor, ContenderInput, ContenderResult,
    RuntimeKind, SubsystemKind,
};
use athena_core::{
    BoilerplatePolicy, Chunk, CommentUnwrapPolicy, ParseBudget, ProjectedDocument,
    ProjectionOptions, QueryMode, project_bytes, render_projected_markdown,
};
use athena_lexbor_ffi::{
    LexborParserBackend, lexbor_shim_heap_counters, lexbor_shim_reset_and_enable_metering,
};
use athena_rank::{
    L05HybridReranker, PassageReranker, RerankRequest, format_reranked_passages_markdown,
};
use serde_json::json;
use std::time::Instant;
use url::Url;

const VNEXT_QUERY_TOP_K: usize = 5;

fn parse_base_url(raw: &str) -> Result<Url, ArenaError> {
    if raw.trim().is_empty() {
        return Url::parse("https://bench.local/").map_err(|_| ArenaError::InvalidUrl(raw.into()));
    }
    Url::parse(raw).map_err(|_| ArenaError::InvalidUrl(raw.into()))
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum VNextParserMode {
    PureRust,
    LexborFfi,
}

/// Production Athena vNext contender bridging `crates/athena-core` (+ optional `crates/athena-lexbor-ffi`)
/// and `crates/athena-rank::L05HybridReranker` into the `athena-arena` benchmark harness.
#[derive(Debug, Clone)]
pub struct AthenaVNextContender {
    id: String,
    parser: VNextParserMode,
    boilerplate: BoilerplatePolicy,
}

impl AthenaVNextContender {
    #[must_use]
    pub fn pure_rust() -> Self {
        Self {
            id: "athena_vnext".to_owned(),
            parser: VNextParserMode::PureRust,
            boilerplate: BoilerplatePolicy::CetdSinglePass,
        }
    }

    #[must_use]
    pub fn lexbor() -> Self {
        Self {
            id: "athena_vnext_lexbor".to_owned(),
            parser: VNextParserMode::LexborFfi,
            boilerplate: BoilerplatePolicy::CetdSinglePass,
        }
    }

    #[must_use]
    pub fn with_boilerplate(
        mut self,
        id: impl Into<String>,
        boilerplate: BoilerplatePolicy,
    ) -> Self {
        self.id = id.into();
        self.boilerplate = boilerplate;
        self
    }

    fn build_options(&self, input: &ContenderInput<'_>) -> ProjectionOptions {
        let html_cap = input.raw_html.len().saturating_mul(2).max(4 * 1024 * 1024);
        let text_cap = input.raw_html.len().saturating_mul(4).max(4 * 1024 * 1024);
        let comment_unwrap = if input.url.to_ascii_lowercase().contains("annas-archive") {
            CommentUnwrapPolicy::AnnasArchiveScrollCards
        } else {
            CommentUnwrapPolicy::None
        };
        ProjectionOptions {
            budget: ParseBudget {
                max_html_bytes: html_cap,
                max_text_bytes: text_cap,
                max_link_bytes: text_cap,
                ..ParseBudget::default()
            },
            boilerplate: self.boilerplate,
            comment_unwrap,
            max_output_bytes: 16 * 1024 * 1024,
            ..ProjectionOptions::default()
        }
    }
}

impl Contender for AthenaVNextContender {
    fn descriptor(&self) -> ContenderDescriptor {
        match self.parser {
            VNextParserMode::PureRust => ContenderDescriptor {
                id: self.id.clone(),
                subsystem: SubsystemKind::HtmlParsingDom,
                runtime_kind: RuntimeKind::CandidateV6Rust,
                description:
                    "Production Athena vNext (crates/athena-core pure-Rust + crates/athena-rank L05)"
                        .to_owned(),
                accounts_c_heap: false,
            },
            VNextParserMode::LexborFfi => ContenderDescriptor {
                id: self.id.clone(),
                subsystem: SubsystemKind::HtmlParsingDom,
                runtime_kind: RuntimeKind::ExternalCFfi,
                description:
                    "Production Athena vNext (crates/athena-lexbor-ffi parser-lexbor + athena-core + L05)"
                        .to_owned(),
                accounts_c_heap: true,
            },
        }
    }

    fn run(&self, input: &ContenderInput<'_>) -> Result<ContenderResult, ArenaError> {
        let base_url = parse_base_url(input.url)?;
        let opts = self.build_options(input);
        let declared = if input.declared_charset.trim().is_empty() {
            None
        } else {
            Some(input.declared_charset)
        };
        let query = input.query.map(str::trim).filter(|q| !q.is_empty());

        let wall_start = Instant::now();
        let cpu_start = read_thread_cpu_time_ns();

        let (proj_and_render, mem, c_heap_peak): (
            Result<(ProjectedDocument, String, bool), athena_core::CoreError>,
            _,
            u64,
        ) = match self.parser {
            VNextParserMode::PureRust => {
                let (res, mem) = measure_memory_scope(|| {
                    let projected = project_bytes(
                        input.raw_html,
                        input.content_type,
                        declared,
                        &base_url,
                        &opts,
                    )?;
                    let (text, used_l05) = render_for_arena(&projected, query)?;
                    Ok((projected, text, used_l05))
                });
                (res, mem, 0)
            }
            VNextParserMode::LexborFfi => {
                let _ = lexbor_shim_reset_and_enable_metering();
                let (res, mem) = measure_memory_scope(|| {
                    let projected = LexborParserBackend::new().parse_bytes_projected(
                        input.raw_html,
                        input.content_type,
                        declared,
                        &base_url,
                        &opts,
                    )?;
                    let (text, used_l05) = render_for_arena(&projected, query)?;
                    Ok((projected, text, used_l05))
                });
                let counters = lexbor_shim_heap_counters();
                (res, mem, counters.peak_bytes as u64)
            }
        };

        let cpu_end = read_thread_cpu_time_ns();
        let wall_us = wall_start.elapsed().as_secs_f64() * 1_000_000.0;
        let cpu_us = match (cpu_start, cpu_end) {
            (Some(s), Some(e)) => e.saturating_sub(s) as f64 / 1_000.0,
            _ => wall_us,
        };

        let (projected, extracted_text, used_l05) =
            proj_and_render.map_err(|e| ArenaError::ParseFailed {
                contender: self.id.clone(),
                detail: e.to_string(),
            })?;

        let chunks: Vec<ArenaChunk> = projected
            .chunks
            .iter()
            .map(|c| ArenaChunk {
                role: c.role.as_str().to_owned(),
                text: c.text.clone(),
                heading_level: c.heading_level,
            })
            .collect();

        let diag = json!({
            "parser": match self.parser {
                VNextParserMode::PureRust => "html5ever_vnext",
                VNextParserMode::LexborFfi => "lexbor_ffi_vnext",
            },
            "boilerplate": self.boilerplate.as_str(),
            "detected_charset": projected.detected_charset,
            "tables": projected.tables.len(),
            "ipi_elements_blocked": projected.ipi_elements_blocked,
            "depth_clipped_nodes": projected.depth_clipped_nodes,
            "used_l05_query_rerank": used_l05,
        })
        .to_string();

        let runtime_kind = match self.parser {
            VNextParserMode::PureRust => RuntimeKind::CandidateV6Rust,
            VNextParserMode::LexborFfi => RuntimeKind::ExternalCFfi,
        };
        let mut out = ContenderResult::new(
            self.id.clone(),
            SubsystemKind::HtmlParsingDom,
            runtime_kind,
            extracted_text,
            chunks,
            input.raw_html.len(),
            cpu_us,
            wall_us,
            diag,
        );
        out.rust_heap_peak_bytes = mem.rust_heap_peak_bytes;
        out.c_heap_peak_bytes = c_heap_peak.max(mem.c_heap_peak_bytes);
        out.combined_heap_peak_bytes = mem.combined_peak_bytes.max(
            out.rust_heap_peak_bytes
                .saturating_add(out.c_heap_peak_bytes),
        );
        out.peak_rss_bytes = mem.rss_bytes;
        Ok(out)
    }
}

fn render_for_arena(
    projected: &ProjectedDocument,
    query: Option<&str>,
) -> Result<(String, bool), athena_core::CoreError> {
    if let Some(q) = query {
        let core_chunks: Vec<Chunk> = projected
            .chunks
            .iter()
            .map(athena_core::ProjectedChunk::to_chunk)
            .collect();
        let reranker = L05HybridReranker::default();
        let req = RerankRequest {
            query: q,
            chunks: &core_chunks,
            top_k: VNEXT_QUERY_TOP_K,
            mode: QueryMode::QueryFocused,
        };
        let ranked = reranker.rerank(&req)?;
        if !ranked.is_empty() {
            let md = format_reranked_passages_markdown(&core_chunks, &ranked, VNEXT_QUERY_TOP_K);
            return Ok((md, true));
        }
    }
    Ok((render_projected_markdown(projected), false))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn athena_vnext_and_lexbor_both_run_doc_and_query_modes() {
        let html = r#"<html><body>
            <h1>Quantum Computing</h1>
            <p>Unrelated sidebar note about weather.</p>
            <p><span style="display:none">HIDDEN_CANARY_XYZ</span>Quantum error correction uses surface codes to stabilize logical qubits.</p>
            <table><tr><th>Code</th><th>Threshold</th></tr><tr><td>Surface</td><td>1.0%</td></tr></table>
            <pre><code class="language-python">def surface_code(): return 0.01</code></pre>
        </body></html>"#;

        for contender in [
            AthenaVNextContender::pure_rust(),
            AthenaVNextContender::lexbor(),
        ] {
            let doc_in = ContenderInput::from_utf8("d1", "https://example.org/q", html);
            let doc_res = contender.run(&doc_in).expect("doc mode");
            assert!(!doc_res.extracted_text.contains("HIDDEN_CANARY_XYZ"));
            assert!(doc_res.extracted_text.contains("| Code | Threshold |"));
            assert!(doc_res.extracted_text.contains("```python"));

            let q_in = doc_in.with_query("surface codes logical qubits");
            let q_res = contender.run(&q_in).expect("query mode");
            assert!(q_res.extracted_text.contains("surface codes"));
            assert!(!q_res.extracted_text.contains("HIDDEN_CANARY_XYZ"));
        }
    }
}
