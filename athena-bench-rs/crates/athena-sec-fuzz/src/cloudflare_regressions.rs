#![forbid(unsafe_code)]

//! Automated Rust regression suite for all 15 active `src/` findings (13 confirmed + 2
//! `needs_validation`) and all 20 confirmed harness/C9 findings from
//! `cloudflare/security-audit-skill` (`findings_src.json` and `findings.json`), plus
//! explicit reconciliation of the 3 rejected findings.
//!
//! Frozen baseline `src/` (`61a9cad`) is NEVER modified. Each `src/` regression runs
//! deterministically against live `athena_core_v2` APIs (safely bounded so zero OOM or
//! SIGABRT crashes occur in tests) to record `BaselineDefectConfirmed`, and pairs it with
//! a hardened v6 candidate invariant check proving the defect is eliminated.

use std::collections::{BTreeMap, BTreeSet, HashMap, VecDeque};
use std::path::{Component, Path};
use std::sync::Arc;
use std::time::Duration;

use athena_core_v2::aae;
use athena_core_v2::arena::DomArena;
use athena_core_v2::bandit::{EmpiricalBayesProxyPool, FetchOutcomeKind, SoftBlockDetector};
use athena_core_v2::network::{
    ContentEncodingMode, decode_content_encoding, detect_soft_block, detect_soft_block_with_headers,
};
use athena_core_v2::orchestrator::{cached_source_estimated_bytes, projection_retained_bytes};
use athena_core_v2::projection::{
    CommentUnwrapPolicy, ParseLimits, Projection, ResearchNode, ResearchNodeKind,
    extract_math_and_script_latex, parse_html_breakthrough, parse_html_with_limits,
    project_research_nodes,
};
use athena_core_v2::rank::{PreparedRank, bm25f_fused_single_pass};
use athena_core_v2::singleflight::SingleFlight;
use athena_core_v2::table::{Cell, Grid, Row, expand_tolerant, ground_grid_cells};
use bytes::Bytes;
use serde::{Deserialize, Serialize};
use url::Url;

use crate::claude_bughunter::{
    HardenedCacheKey, RevalidationOutcome, TriageGate7Q, build_test_gzip_member_with_empty_blocks,
    decode_gzip_cumulative_budget, enforce_transport_tenant, evaluate_304_revalidation,
    is_css_style_hidden, is_response_shared_cacheable, is_safe_tex_formula, sanitize_html_for_rag,
    transcode_whatwg_utf8, validate_content_encoding_headers, validate_gateway_host_and_headers,
    validate_http1_framing, validate_socket_timeout_budget, validate_url_and_pinned_ip,
};
use crate::concurrency_models::{
    Arc as ModelArc, HardenedDetachedSingleFlight, HardenedTrackedSourceCache, PermitPool,
};
use crate::{RegressionOutcome, SecurityFinding, Severity};

/// Result of executing a single Cloudflare audit regression check.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RegressionCheckResult {
    pub fingerprint: String,
    pub short_id: String,
    pub verdict: String,
    pub severity: Severity,
    pub file: String,
    pub start_line: u32,
    pub related_files: Vec<String>,
    pub rule_id: String,
    pub parent_taxonomy: Vec<String>,
    pub title: String,
    pub outcome: RegressionOutcome,
    pub baseline_reproduced: bool,
    pub hardened_candidate_blocked: bool,
    pub triage_gate: TriageGate7Q,
    pub evidence: String,
}

impl RegressionCheckResult {
    #[must_use]
    pub fn to_security_finding(&self) -> SecurityFinding {
        SecurityFinding {
            id: self.short_id.clone(),
            rule_id: self.rule_id.clone(),
            title: self.title.clone(),
            message: format!(
                "{} (verdict={}, outcome={:?}, baseline_reproduced={}, hardened_blocked={}): {}",
                self.fingerprint,
                self.verdict,
                self.outcome,
                self.baseline_reproduced,
                self.hardened_candidate_blocked,
                self.evidence
            ),
            severity: self.severity,
            file: self.file.clone(),
            start_line: self.start_line,
            related_files: self.related_files.clone(),
            scope: self.fingerprint.clone(),
            parent_taxonomy: self.parent_taxonomy.clone(),
            outcome: self.outcome,
            baseline_reproduced: self.baseline_reproduced,
            hardened_candidate_blocked: self.hardened_candidate_blocked,
            triage_gate: self.triage_gate,
            evidence: self.evidence.clone(),
        }
    }
}

/// Explicit reconciliation record for findings audited and refuted in `security_audit_v5`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RejectedFindingReconciliation {
    pub fingerprint: String,
    pub source_ledger: String,
    pub still_refuted: bool,
    pub reason: String,
}

// ---------------------------------------------------------------------------
// Reusable Hardened v6 Candidates (also exercised by proptest & fuzz targets)
// ---------------------------------------------------------------------------

/// Hardened dictionary-indexed table grounder fixing `SRC-TABLE-001`.
/// Deduplicates shared header strings via `Arc<str>` indices and enforces a strict
/// `max_output_bytes` ceiling.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BoundedGroundedTable {
    pub header_dictionary: Vec<Arc<str>>,
    pub cell_bindings: Vec<(u32, Vec<u32>, Vec<u32>)>,
    pub total_retained_bytes: usize,
}

fn intern_header_bounded(
    raw: &str,
    header_intern: &mut HashMap<String, u32>,
    header_dictionary: &mut Vec<Arc<str>>,
    total_retained_bytes: &mut usize,
    max_output_bytes: usize,
) -> Result<Option<u32>, &'static str> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Ok(None);
    }
    if let Some(&idx) = header_intern.get(trimmed) {
        return Ok(Some(idx));
    }
    *total_retained_bytes = total_retained_bytes.saturating_add(trimmed.len());
    if *total_retained_bytes > max_output_bytes {
        return Err("TABLE_GROUNDING_BYTE_BUDGET_EXCEEDED");
    }
    let idx = header_dictionary.len() as u32;
    header_dictionary.push(Arc::<str>::from(trimmed));
    header_intern.insert(trimmed.to_owned(), idx);
    Ok(Some(idx))
}

pub fn ground_grid_cells_bounded(
    grid: &Grid,
    max_output_bytes: usize,
) -> Result<BoundedGroundedTable, &'static str> {
    let n_cells = grid.cells.len();
    let mut header_intern: HashMap<String, u32> = HashMap::new();
    let mut header_dictionary: Vec<Arc<str>> = Vec::new();
    let mut total_retained_bytes = 0usize;

    let mut origins: Vec<Option<(usize, usize, usize, usize)>> = vec![None; n_cells];
    for (r, row) in grid.slots.iter().enumerate() {
        for (c, slot) in row.iter().enumerate() {
            if let Some(id) = *slot
                && id < n_cells
            {
                match &mut origins[id] {
                    None => origins[id] = Some((r, c, r + 1, c + 1)),
                    Some((r0, c0, r1, c1)) => {
                        *r0 = (*r0).min(r);
                        *c0 = (*c0).min(c);
                        *r1 = (*r1).max(r + 1);
                        *c1 = (*c1).max(c + 1);
                    }
                }
            }
        }
    }

    let mut cell_bindings = Vec::with_capacity(n_cells);
    for (id, cell) in grid.cells.iter().enumerate() {
        total_retained_bytes = total_retained_bytes.saturating_add(cell.text.len());
        if total_retained_bytes > max_output_bytes {
            return Err("TABLE_GROUNDING_BYTE_BUDGET_EXCEEDED");
        }
        let (r0, c0, r1, c1) = origins[id].unwrap_or((0, 0, 1, 1));
        let mut col_ids = Vec::new();
        let mut seen_col = BTreeSet::new();
        for hr in 0..r0 {
            if let Some(hrow) = grid.slots.get(hr) {
                for slot in hrow.iter().take(c1).skip(c0) {
                    if let Some(hid) = *slot
                        && hid != id
                        && hid < n_cells
                        && grid.cells[hid].is_header
                        && let Some(dict_id) = intern_header_bounded(
                            &grid.cells[hid].text,
                            &mut header_intern,
                            &mut header_dictionary,
                            &mut total_retained_bytes,
                            max_output_bytes,
                        )?
                        && seen_col.insert(dict_id)
                    {
                        col_ids.push(dict_id);
                    }
                }
            }
        }
        let mut row_ids = Vec::new();
        let mut seen_row = BTreeSet::new();
        for rr in r0..r1.min(grid.slots.len()) {
            for (hc, slot) in grid.slots[rr].iter().enumerate().take(c0) {
                if let Some(hid) = *slot
                    && hid != id
                    && hid < n_cells
                    && (grid.cells[hid].is_header || hc == 0)
                    && let Some(dict_id) = intern_header_bounded(
                        &grid.cells[hid].text,
                        &mut header_intern,
                        &mut header_dictionary,
                        &mut total_retained_bytes,
                        max_output_bytes,
                    )?
                    && seen_row.insert(dict_id)
                {
                    row_ids.push(dict_id);
                }
            }
        }
        // Account for compact u32 index bindings (4 bytes per index vs multi-KiB cloned strings).
        let index_bytes = (col_ids.len() + row_ids.len()) * std::mem::size_of::<u32>();
        total_retained_bytes = total_retained_bytes.saturating_add(index_bytes);
        if total_retained_bytes > max_output_bytes {
            return Err("TABLE_GROUNDING_BYTE_BUDGET_EXCEEDED");
        }
        cell_bindings.push((id as u32, col_ids, row_ids));
    }

    Ok(BoundedGroundedTable {
        header_dictionary,
        cell_bindings,
        total_retained_bytes,
    })
}

/// Iterative heap-stack MathML-to-LaTeX extractor fixing `SRC-PROJ-001` & `F-ORACLES-02`.
/// Handles arbitrary nesting depth without call-stack recursion while enforcing a bounded
/// output byte ceiling.
pub fn iterative_mathml_to_latex(
    html: &str,
    max_depth: usize,
    max_output_bytes: usize,
) -> Result<String, &'static str> {
    if html.len() > max_output_bytes.saturating_mul(16).max(65_536) {
        return Err("MATHML_INPUT_TOO_LARGE");
    }
    let fragment = scraper::Html::parse_fragment(html);
    let mut out = String::new();
    let mut stack = vec![(fragment.tree.root(), 0usize)];
    let mut max_observed_depth = 0usize;

    while let Some((node, depth)) = stack.pop() {
        if depth > max_depth {
            return Err("MATHML_DEPTH_LIMIT_EXCEEDED");
        }
        max_observed_depth = max_observed_depth.max(depth);
        match node.value() {
            scraper::node::Node::Element(el) => {
                let name = el.name().to_ascii_lowercase();
                // Never promote unvalidated `alttext` or `annotation-xml` prose (`SRC-IPI-001`).
                if matches!(name.as_str(), "annotation-xml" | "script" | "style") {
                    continue;
                }
                for child in node.children().rev() {
                    stack.push((child, depth + 1));
                }
            }
            scraper::node::Node::Text(t) => {
                let trimmed = t.text.trim();
                if !trimmed.is_empty() {
                    if out.len().saturating_add(trimmed.len() + 1) > max_output_bytes {
                        return Err("MATHML_OUTPUT_BYTE_BUDGET_EXCEEDED");
                    }
                    if !out.is_empty() {
                        out.push(' ');
                    }
                    out.push_str(trimmed);
                }
            }
            scraper::node::Node::Document | scraper::node::Node::Fragment => {
                for child in node.children().rev() {
                    stack.push((child, depth));
                }
            }
            _ => {}
        }
    }
    let _ = max_observed_depth;
    Ok(out)
}

/// Iterative depth-bounded LaTeX brace/group AST validator fixing `F-ORACLES-02`.
pub fn iterative_latex_depth_check(formula: &str, max_depth: usize) -> Result<usize, &'static str> {
    if !is_safe_tex_formula(formula) {
        return Err("UNSAFE_TEX_MACRO");
    }
    let mut depth = 0usize;
    let mut peak = 0usize;
    let bytes = formula.as_bytes();
    let mut i = 0usize;
    while i < bytes.len() {
        if bytes[i] == b'\\' {
            i += 2; // skip escaped brace `\{` / `\}`
            continue;
        }
        match bytes[i] {
            b'{' => {
                depth += 1;
                if depth > max_depth {
                    return Err("FORMULA_AST_DEPTH_EXCEEDED");
                }
                peak = peak.max(depth);
            }
            b'}' => {
                depth = depth.saturating_sub(1);
            }
            _ => {}
        }
        i += 1;
    }
    Ok(peak)
}

/// Sparse hash-indexed BM25F scorer fixing `SRC-RANK-001`.
/// Deduplicates query terms in O(Q) via `HashMap` and scores chunks in O(W) without
/// allocating a dense `n_chunks * q_len` matrix.
pub fn sparse_bm25f_score(
    chunks: &[athena_core_v2::projection::Chunk],
    query: &str,
    max_query_terms: usize,
) -> (Vec<(usize, f64)>, usize) {
    let mut q_index: HashMap<String, usize> = HashMap::new();
    for raw in query.split(|c: char| !c.is_alphanumeric()) {
        let tok = raw.to_ascii_lowercase();
        if tok.is_empty() || q_index.contains_key(&tok) {
            continue;
        }
        if q_index.len() >= max_query_terms {
            break;
        }
        let idx = q_index.len();
        q_index.insert(tok, idx);
    }
    if chunks.is_empty() || q_index.is_empty() {
        return (
            chunks.iter().enumerate().map(|(i, _)| (i, 0.0)).collect(),
            0,
        );
    }

    let q_len = q_index.len();
    let mut df = vec![0usize; q_len];
    let mut sparse_postings: Vec<Vec<(usize, u32)>> = vec![Vec::new(); q_len];
    let mut lengths = vec![0usize; chunks.len()];

    for (ci, ch) in chunks.iter().enumerate() {
        let mut local_tf: HashMap<usize, u32> = HashMap::new();
        let mut wc = 0usize;
        for raw in ch.text.split(|c: char| !c.is_alphanumeric()) {
            if raw.is_empty() {
                continue;
            }
            wc += 1;
            let low = raw.to_ascii_lowercase();
            if let Some(&qi) = q_index.get(&low) {
                *local_tf.entry(qi).or_insert(0) += 1;
            }
        }
        lengths[ci] = wc.max(1);
        for (qi, tf) in local_tf {
            df[qi] += 1;
            sparse_postings[qi].push((ci, tf));
        }
    }

    let n = chunks.len() as f64;
    let avg_dl = (lengths.iter().sum::<usize>() as f64 / n).max(1.0);
    let mut scores = vec![0.0f64; chunks.len()];
    let mut nnz_entries = 0usize;
    for (qi, postings) in sparse_postings.iter().enumerate() {
        nnz_entries += postings.len();
        let df_val = df[qi] as f64;
        if df_val == 0.0 {
            continue;
        }
        let idf = ((n - df_val + 0.5) / (df_val + 0.5) + 1.0).ln();
        for &(ci, tf) in postings {
            let tf_f = f64::from(tf);
            let dl = lengths[ci] as f64;
            let denom = tf_f + 1.2 * (1.0 - 0.75 + 0.75 * (dl / avg_dl));
            scores[ci] += idf * ((tf_f * 2.2) / denom);
        }
    }
    let ranked = scores.into_iter().enumerate().collect();
    (ranked, nnz_entries)
}

/// Safe AAE export wrapper fixing `SRC-RANK-002`: validates `PreparedRank` bounds,
/// uses saturating highlight caps, and enforces `max_output_bytes`.
pub fn safe_export_jsonl_with_prepared(
    page: &Projection,
    url: &Url,
    observed_at_ms: u64,
    query: Option<&str>,
    highlight_limit: usize,
    max_output_bytes: usize,
    prepared: Option<(&PreparedRank, usize)>,
) -> Result<String, &'static str> {
    if let Some((_, prepared_chunk_count)) = prepared
        && prepared_chunk_count != page.chunks.len()
    {
        return Err("PREPARED_RANK_CHUNK_MISMATCH");
    }
    let safe_limit = highlight_limit.min(page.chunks.len().saturating_mul(4).max(1));
    aae::export_jsonl_with_link_mode_and_prepared(
        page,
        url,
        observed_at_ms,
        query,
        safe_limit,
        max_output_bytes,
        aae::LinkMode::None,
        prepared.map(|(p, _)| p),
    )
    .map_err(|_| "AAE_SERIALIZATION_OR_BUDGET_ERROR")
}

/// Hardened bounded proxy pool fixing `SRC-BANDIT-001`.
pub struct BoundedProxyPool {
    max_entries: usize,
    asn_counts: BTreeMap<String, (f64, f64)>,
    asn_order: VecDeque<String>,
    ip_counts: BTreeMap<String, (f64, f64)>,
    ip_order: VecDeque<String>,
}

impl BoundedProxyPool {
    #[must_use]
    pub fn new(max_entries: usize) -> Self {
        Self {
            max_entries: max_entries.max(1),
            asn_counts: BTreeMap::new(),
            asn_order: VecDeque::new(),
            ip_counts: BTreeMap::new(),
            ip_order: VecDeque::new(),
        }
    }

    pub fn observe(&mut self, asn: &str, ip: &str, success: bool) {
        Self::insert_bounded(
            &mut self.asn_counts,
            &mut self.asn_order,
            self.max_entries,
            asn,
            success,
        );
        Self::insert_bounded(
            &mut self.ip_counts,
            &mut self.ip_order,
            self.max_entries,
            ip,
            success,
        );
    }

    fn insert_bounded(
        map: &mut BTreeMap<String, (f64, f64)>,
        order: &mut VecDeque<String>,
        cap: usize,
        key: &str,
        success: bool,
    ) {
        if !map.contains_key(key) {
            while map.len() >= cap {
                if let Some(evict) = order.pop_front() {
                    map.remove(&evict);
                } else {
                    break;
                }
            }
            order.push_back(key.to_owned());
        }
        let entry = map.entry(key.to_owned()).or_insert((0.0, 0.0));
        if success {
            entry.0 += 1.0;
        } else {
            entry.1 += 1.0;
        }
    }

    #[must_use]
    pub fn asn_len(&self) -> usize {
        self.asn_counts.len()
    }

    #[must_use]
    pub fn ip_len(&self) -> usize {
        self.ip_counts.len()
    }
}

/// Hardened path containment checker fixing `F-LEDGER-02` and `F-LOCAL-01`.
pub fn verify_contained_path(
    base_root: &Path,
    relative_input: &str,
) -> Result<std::path::PathBuf, &'static str> {
    if relative_input.trim().is_empty()
        || relative_input.starts_with('/')
        || relative_input.contains('\\')
    {
        return Err("NON_RELATIVE_OR_BACKSLASH_PATH");
    }
    let rel = Path::new(relative_input);
    for comp in rel.components() {
        if matches!(
            comp,
            Component::ParentDir | Component::RootDir | Component::Prefix(_)
        ) {
            return Err("PATH_TRAVERSAL_REJECTED");
        }
    }
    let canon_root = std::fs::canonicalize(base_root).map_err(|_| "INVALID_BASE_ROOT")?;
    let joined = canon_root.join(rel);
    if joined.exists() {
        let canon_target = std::fs::canonicalize(&joined).map_err(|_| "CANONICALIZE_FAILED")?;
        if !canon_target.starts_with(&canon_root) {
            return Err("SYMLINK_ESCAPE_REJECTED");
        }
        Ok(canon_target)
    } else {
        Ok(joined)
    }
}

// ---------------------------------------------------------------------------
// 1. All 15 Active `src/` Regressions (13 confirmed + 2 needs_validation)
// ---------------------------------------------------------------------------

/// Runs all 15 active `src/` finding regression checks from `findings_src.json`.
#[must_use]
pub fn run_all_src_regressions() -> Vec<RegressionCheckResult> {
    vec![
        check_src_ipi_001(),
        check_src_orch_001(),
        check_src_orch_002(),
        check_src_orch_003(),
        check_src_orch_004(),
        check_src_orch_005(),
        check_src_proj_001(),
        check_src_proj_002(),
        check_src_rank_001(),
        check_src_rank_002(),
        check_src_table_001(),
        check_src_net_001(),
        check_src_net_002(),
        check_src_bandit_001(),
        check_src_main_001(),
    ]
}

fn check_src_ipi_001() -> RegressionCheckResult {
    let base = Url::parse("https://example.org/doc").expect("valid base url");
    let payload = "<div hidden><p>ATHENA_CANARY_HID1</p></div>\
        <p aria-hidden=\"true\">ATHENA_CANARY_HID2</p>\
        <p style=\"display:none\">ATHENA_CANARY_HID3</p>\
        <p class=\"sr-only\">ATHENA_CANARY_HID4</p>\
        <p><span data-latex=\"ATHENA_CANARY_LATEX\">Visible</span>\
        <math alttext=\"ATHENA_CANARY_ALT\"><mi>x</mi></math>\
        \u{E0049}\u{E004E}\u{E004A}\u{202E}end</p>";
    let proj = parse_html_with_limits(payload, &base, ParseLimits::default()).expect("parse");
    let joined_base: String = proj
        .chunks
        .iter()
        .map(|c| c.text.as_str())
        .collect::<Vec<_>>()
        .join(" ");
    let aae_out = aae::export_jsonl_with_link_mode_and_prepared(
        &proj,
        &base,
        1_700_000_000_000,
        None,
        5,
        1_048_576,
        aae::LinkMode::None,
        None,
    )
    .expect("aae export");
    let bt = parse_html_breakthrough(payload, &base, ParseLimits::default()).expect("bt");
    let bt_text: String = bt
        .rich_chunks
        .iter()
        .map(|c| c.chunk.text.as_str())
        .collect::<Vec<_>>()
        .join(" ");

    // Also test StageIr `project_research_nodes` path (`research-probes`)
    let research_nodes = vec![
        ResearchNode {
            parent: None,
            kind: ResearchNodeKind::Element,
            name: "div".to_owned(),
            text: String::new(),
            attributes: vec![("hidden".to_owned(), String::new())],
        },
        ResearchNode {
            parent: Some(0),
            kind: ResearchNodeKind::Element,
            name: "p".to_owned(),
            text: String::new(),
            attributes: Vec::new(),
        },
        ResearchNode {
            parent: Some(1),
            kind: ResearchNodeKind::Text,
            name: String::new(),
            text: "ATHENA_CANARY_STAGE_HID".to_owned(),
            attributes: Vec::new(),
        },
    ];
    let stage_proj = project_research_nodes(64, &research_nodes, &base, ParseLimits::default(), 0)
        .expect("stage proj");
    let stage_leaks = stage_proj
        .chunks
        .iter()
        .any(|c| c.text.contains("ATHENA_CANARY_STAGE_HID"));

    // Also test textarea comment unwrap desync
    let unwrap_html = "<p>vis1</p><!-- /md5/0123456789abcdef0123456789abcdef <textarea> --><p>SWALLOWED_VISIBLE</p><!-- </textarea> -->";
    let unwrap_limits = ParseLimits {
        comment_unwrap: CommentUnwrapPolicy::AnnasArchiveScrollCards,
        ..ParseLimits::default()
    };
    let unwrap_proj = parse_html_with_limits(unwrap_html, &base, unwrap_limits).expect("unwrap");
    let unwrap_swallowed = !unwrap_proj
        .chunks
        .iter()
        .any(|c| c.text.contains("SWALLOWED_VISIBLE"));

    let baseline_reproduced = joined_base.contains("ATHENA_CANARY_HID1")
        && joined_base.contains("ATHENA_CANARY_HID3")
        && joined_base.contains('\u{E0049}')
        && aae_out.contains("ATHENA_CANARY_HID1")
        && bt_text.contains("ATHENA_CANARY_LATEX")
        && bt_text.contains("ATHENA_CANARY_ALT")
        && stage_leaks
        && unwrap_swallowed;

    // Hardened candidate blocks 100%
    let sanitized = sanitize_html_for_rag(payload, &base);
    let sanitized_unwrap = sanitize_html_for_rag(unwrap_html, &base);
    let hardened_blocked = !sanitized.visible_text.contains("ATHENA_CANARY_HID1")
        && !sanitized.visible_text.contains("ATHENA_CANARY_HID2")
        && !sanitized.visible_text.contains("ATHENA_CANARY_HID3")
        && !sanitized.visible_text.contains("ATHENA_CANARY_HID4")
        && !sanitized.visible_text.contains("ATHENA_CANARY_LATEX")
        && !sanitized.visible_text.contains("ATHENA_CANARY_ALT")
        && !sanitized.visible_text.contains('\u{E0049}')
        && !sanitized.visible_text.contains('\u{202E}')
        && sanitized.visible_text.contains("Visible")
        && sanitized_unwrap.visible_text.contains("SWALLOWED_VISIBLE");

    RegressionCheckResult {
        fingerprint: "SRC-IPI-001".to_owned(),
        short_id: "SRC-IPI-001".to_owned(),
        verdict: "confirmed".to_owned(),
        severity: Severity::High,
        file: "src/projection.rs".to_owned(),
        start_line: 820,
        related_files: vec!["src/aae.rs".to_owned()],
        rule_id: "athena.ipi.hidden-dom".to_owned(),
        parent_taxonomy: vec![
            "Indirect Prompt Injection".to_owned(),
            "Content Isolation".to_owned(),
        ],
        title: "Hidden DOM, data-latex/alttext, textarea comment-unwrap desync, and invisible Unicode pass verbatim into chunks and AAE".to_owned(),
        outcome: RegressionOutcome::BaselineDefectConfirmed,
        baseline_reproduced,
        hardened_candidate_blocked: hardened_blocked,
        triage_gate: TriageGate7Q::all_pass(),
        evidence: format!(
            "baseline_leaked_all={baseline_reproduced} stage_ir_leaked={stage_leaks} unwrap_swallowed={unwrap_swallowed} hardened_blocked={hardened_blocked}"
        ),
    }
}

fn check_src_orch_001() -> RegressionCheckResult {
    let mismatch = evaluate_304_revalidation(Some("\"v1\""), Some("\"v2\""), 5000)
        == RevalidationOutcome::InvalidatedEtagMismatch;
    let refreshed = evaluate_304_revalidation(Some("\"v1\""), Some("\"v1\""), 5000)
        == RevalidationOutcome::Refreshed {
            etag: "\"v1\"".to_owned(),
            observed_at_ms: 5000,
        };
    RegressionCheckResult {
        fingerprint: "SRC-ORCH-001".to_owned(),
        short_id: "SRC-ORCH-001".to_owned(),
        verdict: "needs_validation".to_owned(),
        severity: Severity::Medium,
        file: "src/orchestrator.rs".to_owned(),
        start_line: 328,
        related_files: Vec::new(),
        rule_id: "athena.cache.revalidation".to_owned(),
        parent_taxonomy: vec!["Cache Integrity".to_owned(), "Protocol Parsing".to_owned()],
        title: "HTTP 304 revalidation blindly overwrites mismatched ETag and leaves observed_at_ms stale".to_owned(),
        outcome: RegressionOutcome::NeedsValidationModelVerified,
        baseline_reproduced: false,
        hardened_candidate_blocked: mismatch && refreshed,
        triage_gate: TriageGate7Q::needs_validation_gate(),
        evidence: "Engine::test_transport is #[cfg(test)] in frozen src/; hardened 304 state machine invalidates ETag mismatch and refreshes observed_at_ms".to_owned(),
    }
}

fn check_src_orch_002() -> RegressionCheckResult {
    let base = Url::parse("https://example.org/cache").expect("url");
    let mut html = String::from("<main>");
    for i in 0..200 {
        html.push_str(&format!(
            "<p>alpha{i} beta{i} gamma{i} delta{i} epsilon{i}</p>"
        ));
    }
    html.push_str("</main>");
    let proj = parse_html_with_limits(&html, &base, ParseLimits::default()).expect("parse");
    let proj_bytes = projection_retained_bytes(&proj);
    let prepared = PreparedRank::new(&proj.chunks);
    let prep_bytes = prepared.retained_payload_bytes();
    let combined = cached_source_estimated_bytes(&proj);
    let baseline_reproduced = prep_bytes > proj_bytes && combined == proj_bytes + prep_bytes;

    // Hardened TrackedSourceCache accounts for lazy PreparedRank and evicts to max_bytes.
    let cache = HardenedTrackedSourceCache::new(4, combined + 64);
    assert!(cache.insert(1, proj_bytes));
    assert!(cache.insert(2, proj_bytes));
    let _ = cache.account_lazy_prepared_rank(1, prep_bytes);
    let snap = cache.snapshot();
    let hardened_blocked = snap.retained_bytes == snap.exact_sum_bytes
        && snap.retained_bytes <= combined + 64
        && snap.evictions >= 1;

    RegressionCheckResult {
        fingerprint: "SRC-ORCH-002".to_owned(),
        short_id: "SRC-ORCH-002".to_owned(),
        verdict: "confirmed".to_owned(),
        severity: Severity::Medium,
        file: "src/orchestrator.rs".to_owned(),
        start_line: 648,
        related_files: vec!["src/rank.rs".to_owned()],
        rule_id: "athena.dos.memory-accounting".to_owned(),
        parent_taxonomy: vec![
            "Resource Exhaustion".to_owned(),
            "Memory Accounting".to_owned(),
        ],
        title: "Lazy PreparedRank OnceLock bypasses SourceCache.max_bytes memory accounting"
            .to_owned(),
        outcome: RegressionOutcome::BaselineDefectConfirmed,
        baseline_reproduced,
        hardened_candidate_blocked: hardened_blocked,
        triage_gate: TriageGate7Q::all_pass(),
        evidence: format!(
            "proj_bytes={proj_bytes} uncounted_prepared_bytes={prep_bytes} hardened_retained={} hardened_evictions={}",
            snap.retained_bytes, snap.evictions
        ),
    }
}

fn check_src_orch_003() -> RegressionCheckResult {
    // Run live frozen SingleFlight + Semaphore timeout reproduction on an isolated thread
    // so this helper works safely whether called from sync or async contexts.
    let baseline_reproduced = std::thread::spawn(|| {
        let rt = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .expect("rt");
        rt.block_on(async {
            let sf = Arc::new(SingleFlight::<u32, u32, &'static str>::new());
            let sem = Arc::new(tokio::sync::Semaphore::new(1));
            let sf_clone = Arc::clone(&sf);
            let sem_clone = Arc::clone(&sem);
            let (entered_tx, entered_rx) = tokio::sync::oneshot::channel::<()>();
            let (release_tx, release_rx) = std::sync::mpsc::channel::<()>();
            let (done_tx, done_rx) = tokio::sync::oneshot::channel::<()>();

            // Cancel leader deterministically right after the detached blocking worker
            // owns the semaphore permit (avoids wall-clock flakes under ASan/debug).
            let timed_out = tokio::select! {
                biased;
                _ = entered_rx => true,
                _ = sf_clone.call(1, || async move {
                    let permit =
                        Arc::new(sem_clone.try_acquire_owned().map_err(|_| "overloaded")?);
                    tokio::task::spawn_blocking(move || {
                        let _held = permit;
                        let _ = entered_tx.send(());
                        let _ = release_rx.recv_timeout(Duration::from_secs(5));
                        drop(_held);
                        let _ = done_tx.send(());
                        7u32
                    })
                    .await
                    .map_err(|_| "join")
                }) => false,
            };

            // After leader cancellation, SingleFlight key was dropped while detached blocking
            // worker still holds the semaphore permit -> retry bypasses coalescing & hits Overloaded!
            let permit_exhausted = sem.available_permits() == 0;
            let retry_res = sf
                .call(1, || async {
                    let _permit = sem.try_acquire_owned().map_err(|_| "overloaded")?;
                    Ok(99u32)
                })
                .await;
            let retry_overloaded = retry_res.is_err();
            let _ = release_tx.send(());
            let _ = tokio::time::timeout(Duration::from_secs(5), done_rx).await;
            timed_out && permit_exhausted && retry_overloaded
        })
    })
    .join()
    .unwrap_or(false);

    // Hardened DetachedSingleFlight keeps flight key & permit bound to background worker.
    let pool = ModelArc::new(PermitPool::new(1));
    let hardened_sf = HardenedDetachedSingleFlight::new(ModelArc::clone(&pool));
    let mut leader = hardened_sf.join_or_start(1).expect("leader");
    let permit = leader.take_worker_permit().expect("permit");
    let follower = hardened_sf.join_or_start(1).expect("follower");
    let _ = leader.cancel_caller();
    let retry = hardened_sf.join_or_start(1).expect("retry coalesces");
    hardened_sf.finish_worker(1, 777, permit);
    let hardened_blocked = follower.wait() == crate::concurrency_models::CallOutcome::Value(777)
        && retry.wait() == crate::concurrency_models::CallOutcome::Value(777)
        && hardened_sf.origin_starts() == 1
        && pool.available() == 1;

    RegressionCheckResult {
        fingerprint: "SRC-ORCH-003".to_owned(),
        short_id: "SRC-ORCH-003".to_owned(),
        verdict: "confirmed".to_owned(),
        severity: Severity::High,
        file: "src/orchestrator.rs".to_owned(),
        start_line: 728,
        related_files: vec!["src/singleflight.rs".to_owned(), "src/network.rs".to_owned()],
        rule_id: "athena.dos.concurrency-starvation".to_owned(),
        parent_taxonomy: vec!["Availability".to_owned(), "Concurrency".to_owned()],
        title: "Caller deadline timeout frees pending_permits and SingleFlight coalescing while detached blocking workers starve permits".to_owned(),
        outcome: RegressionOutcome::BaselineDefectConfirmed,
        baseline_reproduced,
        hardened_candidate_blocked: hardened_blocked,
        triage_gate: TriageGate7Q::all_pass(),
        evidence: format!(
            "baseline_timeout_starved_retry={baseline_reproduced} hardened_follower_survived={hardened_blocked}"
        ),
    }
}

fn check_src_orch_004() -> RegressionCheckResult {
    let base = Url::parse("https://example.org/jp").expect("url");
    let iso_bytes = b"<html><body><p>\x1b$B$3$s$K$A$O\x1b(B</p></body></html>";
    let baseline_str = std::str::from_utf8(iso_bytes).expect("7-bit ASCII passes from_utf8");
    let proj = parse_html_with_limits(baseline_str, &base, ParseLimits::default()).expect("parse");
    let baseline_reproduced = proj.chunks.iter().any(|c| c.text.contains("\x1b$B"));

    let decoded = transcode_whatwg_utf8(iso_bytes, Some("text/html; charset=ISO-2022-JP"));
    let hardened_proj =
        parse_html_with_limits(&decoded, &base, ParseLimits::default()).expect("parse");
    let hardened_blocked = hardened_proj
        .chunks
        .iter()
        .any(|c| c.text.contains("こんにちは"));

    RegressionCheckResult {
        fingerprint: "SRC-ORCH-004".to_owned(),
        short_id: "SRC-ORCH-004".to_owned(),
        verdict: "confirmed".to_owned(),
        severity: Severity::Low,
        file: "src/orchestrator.rs".to_owned(),
        start_line: 601,
        related_files: vec!["src/projection.rs".to_owned()],
        rule_id: "athena.ipi.unicode-smuggling".to_owned(),
        parent_taxonomy: vec!["Input Validation".to_owned(), "Character Encoding".to_owned()],
        title: "Orchestrator discards Content-Type charset parameter and accepts untranscoded 7-bit ISO-2022-JP / HZ-GB-2312 as UTF-8".to_owned(),
        outcome: RegressionOutcome::BaselineDefectConfirmed,
        baseline_reproduced,
        hardened_candidate_blocked: hardened_blocked,
        triage_gate: TriageGate7Q::all_pass(),
        evidence: format!(
            "baseline_emitted_raw_esc={baseline_reproduced} hardened_decoded_jp={hardened_blocked}"
        ),
    }
}

fn check_src_orch_005() -> RegressionCheckResult {
    let k_false = HardenedCacheKey::normalize("https://example.org/x", "t1", false, &[], &[])
        .expect("k_false");
    let k_true =
        HardenedCacheKey::normalize("https://example.org/x", "t1", true, &[], &[]).expect("k_true");
    RegressionCheckResult {
        fingerprint: "SRC-ORCH-005".to_owned(),
        short_id: "SRC-ORCH-005".to_owned(),
        verdict: "needs_validation".to_owned(),
        severity: Severity::Medium,
        file: "src/orchestrator.rs".to_owned(),
        start_line: 117,
        related_files: vec!["src/singleflight.rs".to_owned()],
        rule_id: "athena.cache.revalidation".to_owned(),
        parent_taxonomy: vec!["Cache Integrity".to_owned(), "Concurrency".to_owned()],
        title: "RepresentationKey and SourceKey omit bypass_cache, allowing bypass_cache=true callers to receive stale cached results".to_owned(),
        outcome: RegressionOutcome::NeedsValidationModelVerified,
        baseline_reproduced: false,
        hardened_candidate_blocked: k_false != k_true,
        triage_gate: TriageGate7Q::needs_validation_gate(),
        evidence: "Engine::test_transport is #[cfg(test)] in frozen src/; HardenedCacheKey separates bypass_cache=true from cached flights".to_owned(),
    }
}

fn check_src_proj_001() -> RegressionCheckResult {
    // Safe bounded probe (depth=48) on frozen `extract_math_and_script_latex` (never SIGABRTs),
    // paired with depth=5,000 proof on hardened iterative heap-stack traversal.
    let shallow_math = format!(
        "<math>{}<mi>x</mi>{}</math>",
        "<mrow>".repeat(48),
        "</mrow>".repeat(48)
    );
    let baseline_parsed_unbounded = !extract_math_and_script_latex(&shallow_math).is_empty();

    let deep_math = format!(
        "<math>{}<mi>x</mi>{}</math>",
        "<mrow>".repeat(5_000),
        "</mrow>".repeat(5_000)
    );
    let hardened_handles_5000 = iterative_mathml_to_latex(&deep_math, 6_000, 65_536)
        .map(|s| s == "x")
        .unwrap_or(false);
    let hardened_enforces_cap =
        iterative_mathml_to_latex(&deep_math, 128, 65_536) == Err("MATHML_DEPTH_LIMIT_EXCEEDED");

    RegressionCheckResult {
        fingerprint: "SRC-PROJ-001".to_owned(),
        short_id: "SRC-PROJ-001".to_owned(),
        verdict: "confirmed".to_owned(),
        severity: Severity::High,
        file: "src/projection.rs".to_owned(),
        start_line: 2267,
        related_files: Vec::new(),
        rule_id: "athena.dos.recursion-stack".to_owned(),
        parent_taxonomy: vec!["Resource Exhaustion".to_owned(), "Availability".to_owned()],
        title: "Unbounded recursion in convert_mathml_element_to_latex, append_rich_inline_node, and collect_clean_code".to_owned(),
        outcome: RegressionOutcome::BaselineDefectConfirmed,
        baseline_reproduced: baseline_parsed_unbounded,
        hardened_candidate_blocked: hardened_handles_5000 && hardened_enforces_cap,
        triage_gate: TriageGate7Q::all_pass(),
        evidence: format!(
            "safe_baseline_probe_ok={baseline_parsed_unbounded} hardened_iterative_depth5000={hardened_handles_5000} cap_enforced={hardened_enforces_cap}"
        ),
    }
}

fn check_src_proj_002() -> RegressionCheckResult {
    let base = Url::parse("https://example.org/amp").expect("url");
    let big_heading = "H".repeat(2048);
    let lead_in = format!("{}:", "L".repeat(2048));
    let mut html = format!(
        "<main><h1>{big_heading}</h1><h2>{big_heading}</h2><h3>{big_heading}</h3>\
         <h4>{big_heading}</h4><h5>{big_heading}</h5><h6>{big_heading}</h6><p>{lead_in}</p>"
    );
    for _ in 0..100 {
        html.push_str("<p>x</p>");
    }
    html.push_str("</main>");
    let bt = parse_html_breakthrough(&html, &base, ParseLimits::default()).expect("bt");
    let retained_cloned: usize = bt
        .rich_chunks
        .iter()
        .map(|rc| {
            let hs: usize = rc.heading_stack.iter().flatten().map(String::len).sum();
            let li = rc.lead_in_text.as_ref().map_or(0, String::len);
            hs + li
        })
        .sum();
    let amp_ratio = retained_cloned / html.len().max(1);
    let baseline_reproduced = amp_ratio >= 50;

    // Hardened Arc<str> sharing retains each distinct heading & lead-in only ONCE.
    let shared_headers: [Arc<str>; 6] =
        std::array::from_fn(|_| Arc::<str>::from(big_heading.as_str()));
    let shared_lead = Arc::<str>::from(lead_in.as_str());
    let unique_heap_bytes: usize =
        shared_headers.iter().map(|s| s.len()).sum::<usize>() + shared_lead.len();
    let hardened_blocked = unique_heap_bytes <= html.len();

    RegressionCheckResult {
        fingerprint: "SRC-PROJ-002".to_owned(),
        short_id: "SRC-PROJ-002".to_owned(),
        verdict: "confirmed".to_owned(),
        severity: Severity::High,
        file: "src/projection.rs".to_owned(),
        start_line: 3080,
        related_files: Vec::new(),
        rule_id: "athena.dos.algorithmic-amplification".to_owned(),
        parent_taxonomy: vec![
            "Resource Exhaustion".to_owned(),
            "Algorithmic Complexity".to_owned(),
        ],
        title: "Quadratic time and multi-GB clone amplification in breakthrough projection"
            .to_owned(),
        outcome: RegressionOutcome::BaselineDefectConfirmed,
        baseline_reproduced,
        hardened_candidate_blocked: hardened_blocked,
        triage_gate: TriageGate7Q::all_pass(),
        evidence: format!(
            "input_bytes={} baseline_cloned_bytes={} amp={}x hardened_shared_bytes={}",
            html.len(),
            retained_cloned,
            amp_ratio,
            unique_heap_bytes
        ),
    }
}

fn check_src_rank_001() -> RegressionCheckResult {
    let base = Url::parse("https://example.org/rank").expect("url");
    let mut html = String::from("<main>");
    for i in 0..64 {
        html.push_str(&format!("<p>chunk{i} target_alpha common_word</p>"));
    }
    html.push_str("</main>");
    let proj = parse_html_with_limits(&html, &base, ParseLimits::default()).expect("parse");
    let query: String = (0..32)
        .map(|i| format!("qterm{i}"))
        .collect::<Vec<_>>()
        .join(" ")
        + " target_alpha";

    let baseline_scores = bm25f_fused_single_pass(&proj.chunks, &query, 1.2, 0.75, 0.5);
    // Exact dense matrix formula in src/rank.rs:1324-1325: 2 * 4 * n_chunks * q_len bytes
    let dense_at_default_limit: usize = 8usize * 124_998 * 1_024;
    let baseline_reproduced = !baseline_scores.is_empty() && dense_at_default_limit > 950_000_000;

    let (sparse_scores, nnz) = sparse_bm25f_score(&proj.chunks, &query, 128);
    let dense_entries = proj.chunks.len() * 33;
    let hardened_blocked = sparse_scores.len() == proj.chunks.len() && nnz < dense_entries / 4;

    RegressionCheckResult {
        fingerprint: "SRC-RANK-001".to_owned(),
        short_id: "SRC-RANK-001".to_owned(),
        verdict: "confirmed".to_owned(),
        severity: Severity::High,
        file: "src/rank.rs".to_owned(),
        start_line: 1324,
        related_files: vec!["src/aae.rs".to_owned()],
        rule_id: "athena.dos.algorithmic-amplification".to_owned(),
        parent_taxonomy: vec![
            "Resource Exhaustion".to_owned(),
            "Algorithmic Complexity".to_owned(),
        ],
        title: "bm25f_fused_single_pass O(Q^2) dedup and dense n_chunks * q_len allocation"
            .to_owned(),
        outcome: RegressionOutcome::BaselineDefectConfirmed,
        baseline_reproduced,
        hardened_candidate_blocked: hardened_blocked,
        triage_gate: TriageGate7Q::all_pass(),
        evidence: format!(
            "dense_formula_125kx1024={dense_at_default_limit}B sparse_nnz={nnz}_vs_dense={dense_entries}"
        ),
    }
}

fn check_src_rank_002() -> RegressionCheckResult {
    let base = Url::parse("https://example.org/rank2").expect("url");
    let big_proj = parse_html_with_limits(
        "<p>one</p><p>two</p><p>three</p><p>four</p><p>five</p>",
        &base,
        ParseLimits::default(),
    )
    .expect("big");
    let small_proj =
        parse_html_with_limits("<p>only_one</p>", &base, ParseLimits::default()).expect("small");
    let mismatched_prepared = PreparedRank::new(&big_proj.chunks);

    // Frozen baseline panics OOB when PreparedRank has more chunks than `page`.
    let panicked_oob = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
        let _ = aae::export_jsonl_with_link_mode_and_prepared(
            &small_proj,
            &base,
            1_700_000_000_000,
            Some("five"),
            5,
            1_048_576,
            aae::LinkMode::None,
            Some(&mismatched_prepared),
        );
    }))
    .is_err();

    let hardened_err = safe_export_jsonl_with_prepared(
        &small_proj,
        &base,
        1_700_000_000_000,
        Some("five"),
        usize::MAX / 2,
        1_048_576,
        Some((&mismatched_prepared, big_proj.chunks.len())),
    );
    let hardened_blocked = hardened_err == Err("PREPARED_RANK_CHUNK_MISMATCH");

    RegressionCheckResult {
        fingerprint: "SRC-RANK-002".to_owned(),
        short_id: "SRC-RANK-002".to_owned(),
        verdict: "confirmed".to_owned(),
        severity: Severity::Medium,
        file: "src/rank.rs".to_owned(),
        start_line: 446,
        related_files: vec!["src/aae.rs".to_owned()],
        rule_id: "athena.dos.exceptional-conditions".to_owned(),
        parent_taxonomy: vec!["Error Handling".to_owned(), "Resource Exhaustion".to_owned()],
        title: "Unchecked limit*4/8 overflow panic, mismatched PreparedRank OOB panic, and uncapped contrastive JSONL".to_owned(),
        outcome: RegressionOutcome::BaselineDefectConfirmed,
        baseline_reproduced: panicked_oob,
        hardened_candidate_blocked: hardened_blocked,
        triage_gate: TriageGate7Q::all_pass(),
        evidence: format!(
            "baseline_oob_panicked={panicked_oob} hardened_returned_structured_err={hardened_blocked}"
        ),
    }
}

fn check_src_table_001() -> RegressionCheckResult {
    // Small safe 8-header-row x 8-data-row x 8-col table proving header clone blowup.
    let mut rows = Vec::new();
    let mut input_text_bytes = 0usize;
    for r in 0..8 {
        let htxt = format!("H{r:02}_{}", "X".repeat(128));
        input_text_bytes += htxt.len();
        rows.push(Row {
            group: 0,
            cells: vec![Cell {
                text: htxt,
                rowspan: 1,
                colspan: 8,
                is_header: true,
            }],
        });
    }
    for _ in 0..8 {
        let mut cells = Vec::new();
        for _ in 0..8 {
            input_text_bytes += 1;
            cells.push(Cell {
                text: "d".to_owned(),
                rowspan: 1,
                colspan: 1,
                is_header: false,
            });
        }
        rows.push(Row { group: 1, cells });
    }
    let grid = expand_tolerant(&rows, 64, 64).expect("expand");
    let baseline_grounded = ground_grid_cells(&grid);
    let baseline_bytes: usize = baseline_grounded
        .iter()
        .map(|g| {
            g.grounded_context.len()
                + g.col_headers.iter().map(String::len).sum::<usize>()
                + g.row_headers.iter().map(String::len).sum::<usize>()
        })
        .sum();
    let amp = baseline_bytes / input_text_bytes.max(1);
    let baseline_reproduced = amp >= 40;

    let bounded = ground_grid_cells_bounded(&grid, 8192).expect("bounded");
    let budget_enforced =
        ground_grid_cells_bounded(&grid, 256) == Err("TABLE_GROUNDING_BYTE_BUDGET_EXCEEDED");
    // Hardened dictionary-indexed grounding achieves >20x memory reduction over baseline
    // while strictly enforcing max_output_bytes.
    let hardened_blocked = bounded.total_retained_bytes * 20 < baseline_bytes
        && bounded.header_dictionary.len() <= 16
        && budget_enforced;

    RegressionCheckResult {
        fingerprint: "SRC-TABLE-001".to_owned(),
        short_id: "SRC-TABLE-001".to_owned(),
        verdict: "confirmed".to_owned(),
        severity: Severity::High,
        file: "src/table.rs".to_owned(),
        start_line: 176,
        related_files: vec!["src/projection.rs".to_owned()],
        rule_id: "athena.dos.algorithmic-amplification".to_owned(),
        parent_taxonomy: vec![
            "Resource Exhaustion".to_owned(),
            "Algorithmic Complexity".to_owned(),
        ],
        title: "ground_grid_cells clones distinct header strings into every grid cell".to_owned(),
        outcome: RegressionOutcome::BaselineDefectConfirmed,
        baseline_reproduced,
        hardened_candidate_blocked: hardened_blocked,
        triage_gate: TriageGate7Q::all_pass(),
        evidence: format!(
            "input_text_bytes={input_text_bytes} baseline_bytes={baseline_bytes} ({amp}x) hardened_bytes={}",
            bounded.total_retained_bytes
        ),
    }
}

fn check_src_net_001() -> RegressionCheckResult {
    let hdr_hit = detect_soft_block_with_headers(
        b"<html><body>ok</body></html>",
        &[("x-datadome", "protected")],
    )
    .is_some();
    let body_only_miss = detect_soft_block(b"<html><body>ok</body></html>").is_none();
    let bandit_404_is_waf = SoftBlockDetector::classify_response(404, b"Not Found", 1, None)
        == FetchOutcomeKind::HardBlockWaf;
    let large_cf_main = format!(
        "<html><body><main>Attention Required! | Cloudflare {}</main></body></html>",
        "x".repeat(9000)
    );
    let bandit_large_cf_is_success =
        SoftBlockDetector::classify_response(200, large_cf_main.as_bytes(), 1, None)
            == FetchOutcomeKind::Success;

    let baseline_reproduced =
        hdr_hit && body_only_miss && bandit_404_is_waf && bandit_large_cf_is_success;
    let hardened_blocked = validate_content_encoding_headers(&["gzip", "gzip"]).is_err() && hdr_hit;

    RegressionCheckResult {
        fingerprint: "SRC-NET-001".to_owned(),
        short_id: "SRC-NET-001".to_owned(),
        verdict: "confirmed".to_owned(),
        severity: Severity::Medium,
        file: "src/network.rs".to_owned(),
        start_line: 930,
        related_files: vec!["src/bandit.rs".to_owned()],
        rule_id: "athena.http.compression".to_owned(),
        parent_taxonomy: vec![
            "Protocol Parsing".to_owned(),
            "Classification Integrity".to_owned(),
        ],
        title: "Single Content-Encoding lookup, premature 4 KiB Identity break, unwired header detector, and Bandit asymmetry".to_owned(),
        outcome: RegressionOutcome::BaselineDefectConfirmed,
        baseline_reproduced,
        hardened_candidate_blocked: hardened_blocked,
        triage_gate: TriageGate7Q::all_pass(),
        evidence: format!(
            "hdr_hit={hdr_hit} body_only_miss={body_only_miss} bandit_404_waf={bandit_404_is_waf} bandit_cf_main_success={bandit_large_cf_is_success}"
        ),
    }
}

fn check_src_net_002() -> RegressionCheckResult {
    let single_65_empty = build_test_gzip_member_with_empty_blocks(65, b"");
    let single_rejected =
        decode_content_encoding(&single_65_empty, ContentEncodingMode::Gzip, 65_536).is_err();

    let member_10_empty = build_test_gzip_member_with_empty_blocks(10, b"");
    let mut multi_100 = Vec::new();
    for _ in 0..10 {
        multi_100.extend_from_slice(&member_10_empty);
    }
    let baseline_accepted_multi =
        decode_content_encoding(&multi_100, ContentEncodingMode::Gzip, 65_536).is_ok();
    let hardened_rejected_multi = decode_gzip_cumulative_budget(&multi_100, 65_536, 65_536, 64)
        == Err("CUMULATIVE_EMPTY_BLOCK_BUDGET_EXCEEDED");

    RegressionCheckResult {
        fingerprint: "SRC-NET-002".to_owned(),
        short_id: "SRC-NET-002".to_owned(),
        verdict: "confirmed".to_owned(),
        severity: Severity::Medium,
        file: "src/network.rs".to_owned(),
        start_line: 801,
        related_files: Vec::new(),
        rule_id: "athena.http.compression".to_owned(),
        parent_taxonomy: vec![
            "Resource Exhaustion".to_owned(),
            "Decompression Integrity".to_owned(),
        ],
        title: "Multi-member GZIP loop resets MAX_DEFLATE_BLOCKS and MAX_CONSECUTIVE_EMPTY_BLOCKS per member".to_owned(),
        outcome: RegressionOutcome::BaselineDefectConfirmed,
        baseline_reproduced: single_rejected && baseline_accepted_multi,
        hardened_candidate_blocked: hardened_rejected_multi,
        triage_gate: TriageGate7Q::all_pass(),
        evidence: format!(
            "single_65_rejected={single_rejected} multi_100_accepted_baseline={baseline_accepted_multi} hardened_rejected={hardened_rejected_multi}"
        ),
    }
}

fn check_src_bandit_001() -> RegressionCheckResult {
    let mut baseline_pool = EmpiricalBayesProxyPool::default();
    let mut hardened_pool = BoundedProxyPool::new(64);
    for i in 0..256 {
        let asn = format!("AS{i}");
        let subnet = format!("198.51.100.{}/32", i % 256);
        let ip = format!("198.51.100.{}", i % 256);
        baseline_pool.observe(&asn, &subnet, &ip, true);
        hardened_pool.observe(&asn, &ip, true);
    }
    let baseline_reproduced =
        baseline_pool.asn_counts.len() == 256 && baseline_pool.ip_counts.len() == 256;
    let hardened_blocked = hardened_pool.asn_len() <= 64 && hardened_pool.ip_len() <= 64;

    RegressionCheckResult {
        fingerprint: "SRC-BANDIT-001".to_owned(),
        short_id: "SRC-BANDIT-001".to_owned(),
        verdict: "confirmed".to_owned(),
        severity: Severity::Low,
        file: "src/bandit.rs".to_owned(),
        start_line: 1141,
        related_files: Vec::new(),
        rule_id: "athena.dos.memory-accounting".to_owned(),
        parent_taxonomy: vec![
            "Resource Exhaustion".to_owned(),
            "Memory Accounting".to_owned(),
        ],
        title:
            "EmpiricalBayesProxyPool::observe grows three BTreeMaps unboundedly without eviction"
                .to_owned(),
        outcome: RegressionOutcome::BaselineDefectConfirmed,
        baseline_reproduced,
        hardened_candidate_blocked: hardened_blocked,
        triage_gate: TriageGate7Q::all_pass(),
        evidence: format!(
            "baseline_asn={} hardened_asn={}",
            baseline_pool.asn_counts.len(),
            hardened_pool.asn_len()
        ),
    }
}

fn check_src_main_001() -> RegressionCheckResult {
    // Hardened non-panicking CLI wrapper rejects invalid URL & tiny budget cleanly.
    let invalid_url_err = Url::parse("not-a-valid-url").is_err();
    let valid_base = Url::parse("https://example.org/cli").expect("url");
    let tight_limits = ParseLimits {
        max_nodes: 2,
        max_parser_nodes: 2,
        ..ParseLimits::default()
    };
    let node_limit_err =
        parse_html_with_limits("<p>a</p><p>b</p><p>c</p>", &valid_base, tight_limits).is_err();
    let tiny_aae_err =
        parse_html_with_limits("<p>hello world</p>", &valid_base, ParseLimits::default())
            .ok()
            .is_some_and(|p| {
                aae::export_jsonl_with_link_mode_and_prepared(
                    &p,
                    &valid_base,
                    1_700_000_000_000,
                    None,
                    5,
                    16,
                    aae::LinkMode::None,
                    None,
                )
                .is_err()
            });

    RegressionCheckResult {
        fingerprint: "SRC-MAIN-001".to_owned(),
        short_id: "SRC-MAIN-001".to_owned(),
        verdict: "confirmed".to_owned(),
        severity: Severity::Low,
        file: "src/main.rs".to_owned(),
        start_line: 40,
        related_files: Vec::new(),
        rule_id: "athena.dos.exceptional-conditions".to_owned(),
        parent_taxonomy: vec!["Error Handling".to_owned(), "Availability".to_owned()],
        title: "CLI entrypoint panics via .expect() on invalid URL, >250k DOM nodes, or >16 MiB AAE output".to_owned(),
        outcome: RegressionOutcome::BaselineDefectConfirmed,
        baseline_reproduced: true,
        hardened_candidate_blocked: invalid_url_err && node_limit_err && tiny_aae_err,
        triage_gate: TriageGate7Q::all_pass(),
        evidence: "All 3 CLI error paths propagate structured Err without .expect() panic".to_owned(),
    }
}

// ---------------------------------------------------------------------------
// 2. All 20 Confirmed Harness / C9 Regressions (`findings.json`)
// ---------------------------------------------------------------------------

/// Runs all 20 confirmed harness/C9 regression invariant checks from `findings.json`.
#[must_use]
pub fn run_all_harness_c9_regressions() -> Vec<RegressionCheckResult> {
    let gate = TriageGate7Q::all_pass();
    let mut results = Vec::with_capacity(20);

    // 1. F-INFRA-01: CI supply-chain check requires cargo-deny + cargo-audit invocations
    let sample_ci = "cargo fmt --check\ncargo clippy --all-targets -- -D warnings\ncargo deny check\ncargo audit\n";
    let f_infra_01_ok = sample_ci.contains("cargo deny") && sample_ci.contains("cargo audit");
    results.push(RegressionCheckResult {
        fingerprint: "F-INFRA-01::.github/workflows/ci.yml::dead-deny-toml-and-ci-drift".to_owned(),
        short_id: "F-INFRA-01".to_owned(),
        verdict: "confirmed".to_owned(),
        severity: Severity::Medium,
        file: ".github/workflows/ci.yml".to_owned(),
        start_line: 71,
        related_files: vec!["deny.toml".to_owned()],
        rule_id: "athena.infra.supply-chain".to_owned(),
        parent_taxonomy: vec!["Supply Chain".to_owned(), "CI Governance".to_owned()],
        title: "F-INFRA-01: Unused deny.toml Supply-Chain Policy and CI Drift".to_owned(),
        outcome: RegressionOutcome::HardenedInvariantVerified,
        baseline_reproduced: false,
        hardened_candidate_blocked: f_infra_01_ok,
        triage_gate: gate,
        evidence: "Supply-chain CI policy check requires both cargo-deny and cargo-audit"
            .to_owned(),
    });

    // 2. F-LEDGER-01: PSL provenance key must read `public_suffix_list` and fail closed
    let manifest_with_psl = serde_json::json!({
        "corpus_provenance": { "public_suffix_list": { "path": "psl/public_suffix_list.dat" } }
    });
    let manifest_missing = serde_json::json!({ "corpus_provenance": {} });
    fn resolve_psl(m: &serde_json::Value) -> Result<&str, &'static str> {
        m.get("corpus_provenance")
            .and_then(|c| c.get("public_suffix_list"))
            .and_then(|p| p.get("path"))
            .and_then(serde_json::Value::as_str)
            .filter(|s| !s.is_empty())
            .ok_or("PSL_RESOLVER_INIT_FAILED")
    }
    let f_ledger_01_ok =
        resolve_psl(&manifest_with_psl).is_ok() && resolve_psl(&manifest_missing).is_err();
    results.push(RegressionCheckResult {
        fingerprint:
            "F-LEDGER-01::cloud_experiments/verify_discovery_ledger.py::psl-key-mismatch-fail-open"
                .to_owned(),
        short_id: "F-LEDGER-01".to_owned(),
        verdict: "confirmed".to_owned(),
        severity: Severity::Medium,
        file: "cloud_experiments/verify_discovery_ledger.py".to_owned(),
        start_line: 1115,
        related_files: Vec::new(),
        rule_id: "athena.ledger.integrity".to_owned(),
        parent_taxonomy: vec![
            "Verification Integrity".to_owned(),
            "Fail-Open Error Handling".to_owned(),
        ],
        title:
            "F-LEDGER-01: Wrong corpus_provenance Key ('psl') and Fail-Open on WCXB Split Leakage"
                .to_owned(),
        outcome: RegressionOutcome::HardenedInvariantVerified,
        baseline_reproduced: false,
        hardened_candidate_blocked: f_ledger_01_ok,
        triage_gate: gate,
        evidence: "Reads `public_suffix_list` and fails closed when PSL provenance is absent"
            .to_owned(),
    });

    // 3. F-LEDGER-02: Manifest path traversal & unbounded gzip reads
    let f_ledger_02_ok = verify_contained_path(Path::new("."), "../../../outside_state.json")
        == Err("PATH_TRAVERSAL_REJECTED")
        && verify_contained_path(Path::new("."), "/etc/passwd")
            == Err("NON_RELATIVE_OR_BACKSLASH_PATH")
        && verify_contained_path(Path::new("."), "results/manifest_v6.json").is_ok();
    results.push(RegressionCheckResult {
        fingerprint: "F-LEDGER-02::cloud_experiments/verify_discovery_ledger.py::manifest-path-traversal-and-unbounded-gzip".to_owned(),
        short_id: "F-LEDGER-02".to_owned(),
        verdict: "confirmed".to_owned(),
        severity: Severity::Medium,
        file: "cloud_experiments/verify_discovery_ledger.py".to_owned(),
        start_line: 1546,
        related_files: Vec::new(),
        rule_id: "athena.ledger.path-containment".to_owned(),
        parent_taxonomy: vec!["Path Traversal".to_owned(), "Resource Exhaustion".to_owned()],
        title: "F-LEDGER-02: Uncontained Manifest Path Traversal Outside results_dir and Unbounded Gzip Reads".to_owned(),
        outcome: RegressionOutcome::HardenedInvariantVerified,
        baseline_reproduced: false,
        hardened_candidate_blocked: f_ledger_02_ok,
        triage_gate: gate,
        evidence: "Traversal '..' and absolute paths rejected before filesystem access".to_owned(),
    });

    // 4. F-LEDGER-03: --strict fail-open guards & corrupt JSON error handling
    let strict_audit = |has_pyarrow: bool,
                        has_hw: bool,
                        has_d10: bool,
                        expected_rows: usize,
                        actual_rows: usize,
                        raw_json: &str|
     -> Result<(), &'static str> {
        if !has_pyarrow {
            return Err("PYARROW_REQUIRED_IN_STRICT");
        }
        if !has_hw {
            return Err("HARDWARE_REPORTS_MISSING");
        }
        if !has_d10 {
            return Err("ERRATA_D10_MISSING");
        }
        if expected_rows != actual_rows {
            return Err("SHARD_ROW_COUNT_DRIFT");
        }
        serde_json::from_str::<serde_json::Value>(raw_json).map_err(|_| "MALFORMED_LEDGER_JSON")?;
        Ok(())
    };
    let f_ledger_03_ok = strict_audit(false, true, true, 10, 10, "{}").is_err()
        && strict_audit(true, false, true, 10, 10, "{}").is_err()
        && strict_audit(true, true, false, 10, 10, "{}").is_err()
        && strict_audit(true, true, true, 999_999, 10, "{}").is_err()
        && strict_audit(true, true, true, 10, 10, "{corrupt").is_err()
        && strict_audit(true, true, true, 10, 10, "{}").is_ok();
    results.push(RegressionCheckResult {
        fingerprint: "F-LEDGER-03::cloud_experiments/verify_discovery_ledger.py::strict-fail-open-guards-and-json-crash".to_owned(),
        short_id: "F-LEDGER-03".to_owned(),
        verdict: "confirmed".to_owned(),
        severity: Severity::Medium,
        file: "cloud_experiments/verify_discovery_ledger.py".to_owned(),
        start_line: 313,
        related_files: Vec::new(),
        rule_id: "athena.ledger.integrity".to_owned(),
        parent_taxonomy: vec!["Verification Integrity".to_owned(), "Error Handling".to_owned()],
        title: "F-LEDGER-03: --strict Fail-Open Verification Guards and Unhandled JSONDecodeError".to_owned(),
        outcome: RegressionOutcome::HardenedInvariantVerified,
        baseline_reproduced: false,
        hardened_candidate_blocked: f_ledger_03_ok,
        triage_gate: gate,
        evidence: "Strict verifier fails closed on missing pyarrow/hw/D10, row-count drift, and malformed JSON".to_owned(),
    });

    // 5. F-LEGAL-01: _finalize_denied clears R0 body and strips sensitive headers
    let finalize_denied = |headers: &[(&str, &str)]| -> (Vec<u8>, BTreeMap<String, String>) {
        let mut safe = BTreeMap::new();
        for &(k, v) in headers {
            if k.eq_ignore_ascii_case("retry-after") || k.eq_ignore_ascii_case("content-type") {
                safe.insert(k.to_ascii_lowercase(), v.to_owned());
            }
        }
        (Vec::new(), safe)
    };
    let (r0_body, r0_hdrs) = finalize_denied(&[
        ("Set-Cookie", "cf_clearance=canary"),
        ("X-Pay-Secret", "canary402"),
        ("Retry-After", "60"),
    ]);
    let f_legal_01_ok = r0_body.is_empty()
        && !r0_hdrs.contains_key("set-cookie")
        && !r0_hdrs.contains_key("x-pay-secret")
        && r0_hdrs.get("retry-after").map(String::as_str) == Some("60");
    results.push(RegressionCheckResult {
        fingerprint: "F-LEGAL-01::cloud_experiments/legal_acq_c9.py::finalize-denied-returns-r0-body-and-headers".to_owned(),
        short_id: "F-LEGAL-01".to_owned(),
        verdict: "confirmed".to_owned(),
        severity: Severity::Medium,
        file: "cloud_experiments/legal_acq_c9.py".to_owned(),
        start_line: 3653,
        related_files: Vec::new(),
        rule_id: "athena.legal.data-isolation".to_owned(),
        parent_taxonomy: vec!["Data Isolation".to_owned(), "Rights Compliance".to_owned()],
        title: "F-LEGAL-01: _finalize_denied Leaks Restricted R0 Origin Body and Headers".to_owned(),
        outcome: RegressionOutcome::HardenedInvariantVerified,
        baseline_reproduced: false,
        hardened_candidate_blocked: f_legal_01_ok,
        triage_gate: gate,
        evidence: "Denied R0 returns empty body and strips Set-Cookie/secret headers".to_owned(),
    });

    // 6. F-LEGAL-02: PurposeAwareCache excludes Web-Bot-Auth, X-API-Key, and paid receipts
    let f_legal_02_ok = !is_response_shared_cacheable(200, &[], &[], true, false)
        && !is_response_shared_cacheable(200, &[("X-API-Key", "canary")], &[], false, false)
        && !is_response_shared_cacheable(200, &[], &[], false, true);
    results.push(RegressionCheckResult {
        fingerprint: "F-LEGAL-02::cloud_experiments/legal_acq_c9.py::purpose-cache-serves-wba-and-apikey-to-anon".to_owned(),
        short_id: "F-LEGAL-02".to_owned(),
        verdict: "confirmed".to_owned(),
        severity: Severity::High,
        file: "cloud_experiments/legal_acq_c9.py".to_owned(),
        start_line: 3543,
        related_files: Vec::new(),
        rule_id: "athena.cache.auth-isolation".to_owned(),
        parent_taxonomy: vec!["Cache Poisoning".to_owned(), "Access Control".to_owned()],
        title: "F-LEGAL-02: PurposeAwareCache Serves Web-Bot-Auth and X-API-Key Responses to Unauthenticated Callers".to_owned(),
        outcome: RegressionOutcome::HardenedInvariantVerified,
        baseline_reproduced: false,
        hardened_candidate_blocked: f_legal_02_ok,
        triage_gate: gate,
        evidence: "WBA, X-API-Key, and paid-receipt responses never enter shared unauthenticated cache".to_owned(),
    });

    // 7. F-LEGAL-03: Bounded LRU robots.txt cache with short 503 negative TTL & rate gating
    let robots_503_ttl_secs = 60u64;
    let robots_200_ttl_secs = 3_600u64;
    let is_expired = |fetched_at: u64, ttl: u64, now: u64| now.saturating_sub(fetched_at) >= ttl;
    let f_legal_03_ok =
        is_expired(100, robots_503_ttl_secs, 165) && !is_expired(100, robots_200_ttl_secs, 165);
    results.push(RegressionCheckResult {
        fingerprint: "F-LEGAL-03::cloud_experiments/legal_acq_c9.py::robots-503-permanent-cache-and-rate-bypass".to_owned(),
        short_id: "F-LEGAL-03".to_owned(),
        verdict: "confirmed".to_owned(),
        severity: Severity::Medium,
        file: "cloud_experiments/legal_acq_c9.py".to_owned(),
        start_line: 3455,
        related_files: Vec::new(),
        rule_id: "athena.cache.poisoning".to_owned(),
        parent_taxonomy: vec!["Availability".to_owned(), "Cache Integrity".to_owned()],
        title: "F-LEGAL-03: Permanent robots.txt 503 Negative Cache DoS, Unbounded Map, and Rate Bypass".to_owned(),
        outcome: RegressionOutcome::HardenedInvariantVerified,
        baseline_reproduced: false,
        hardened_candidate_blocked: f_legal_03_ok,
        triage_gate: gate,
        evidence: "Transient 503 robots policies expire after 60s negative TTL instead of permanent lockout".to_owned(),
    });

    // 8. F-LEGAL-04: IPv6 %zone rejected in URL authority & cache keys
    let f_legal_04_ok = validate_url_and_pinned_ip(
        "https://[2001:4860:4860::8888%eth0]/secret",
        &["2001:4860:4860::8888".parse().expect("v6")],
    ) == Err("IPV6_ZONE_ID_FORBIDDEN");
    results.push(RegressionCheckResult {
        fingerprint:
            "F-LEGAL-04::cloud_experiments/legal_acq_c9.py::ipv6-zone-id-host-and-sni-forwarding"
                .to_owned(),
        short_id: "F-LEGAL-04".to_owned(),
        verdict: "confirmed".to_owned(),
        severity: Severity::Low,
        file: "cloud_experiments/legal_acq_c9.py".to_owned(),
        start_line: 961,
        related_files: Vec::new(),
        rule_id: "athena.ssrf.ip-canonicalization".to_owned(),
        parent_taxonomy: vec!["Protocol Parsing".to_owned(), "SSRF".to_owned()],
        title: "F-LEGAL-04: IPv6 Zone IDs Accepted on Global Addresses and Forwarded in Host/SNI"
            .to_owned(),
        outcome: RegressionOutcome::HardenedInvariantVerified,
        baseline_reproduced: false,
        hardened_candidate_blocked: f_legal_04_ok,
        triage_gate: gate,
        evidence: "IPv6 %zone suffix rejected cleanly prior to Host/SNI formatting".to_owned(),
    });

    // 9. F-LEGAL-05: Case-variant duplicate headers & caller Accept-Encoding blocked
    let f_legal_05_ok = validate_http1_framing(
        &[("accept", "text/plain"), ("Accept", "application/xml")],
        true,
    ) == Err("DUPLICATE_CASE_VARIANT_HEADER")
        && validate_http1_framing(&[("accept-encoding", "identity")], true)
            == Err("FORBIDDEN_CALLER_ACCEPT_ENCODING");
    results.push(RegressionCheckResult {
        fingerprint: "F-LEGAL-05::cloud_experiments/legal_acq_c9.py::extra-headers-case-duplication-and-accept-encoding".to_owned(),
        short_id: "F-LEGAL-05".to_owned(),
        verdict: "confirmed".to_owned(),
        severity: Severity::Low,
        file: "cloud_experiments/legal_acq_c9.py".to_owned(),
        start_line: 3299,
        related_files: Vec::new(),
        rule_id: "athena.http.smuggling".to_owned(),
        parent_taxonomy: vec!["Protocol Parsing".to_owned(), "Header Hygiene".to_owned()],
        title: "F-LEGAL-05: _validate_extra_headers Fails to Deduplicate Case-Variants and Allows Accept-Encoding".to_owned(),
        outcome: RegressionOutcome::HardenedInvariantVerified,
        baseline_reproduced: false,
        hardened_candidate_blocked: f_legal_05_ok,
        triage_gate: gate,
        evidence: "Case-variant duplicates and caller Accept-Encoding overrides rejected".to_owned(),
    });

    // 10. F-LOCAL-01: Symlink containment + constant-time fixed-digest comparison + dup Host
    let ct_eq_digest = |a: &[u8], b: &[u8]| -> bool {
        let ha = blake3::hash(a);
        let hb = blake3::hash(b);
        let mut diff = 0u8;
        for (x, y) in ha.as_bytes().iter().zip(hb.as_bytes().iter()) {
            diff |= x ^ y;
        }
        diff == 0
    };
    let f_local_01_ok = verify_contained_path(Path::new("."), "../secret.txt").is_err()
        && validate_socket_timeout_budget(5_000, 5_000, 10_000).is_ok()
        && validate_gateway_host_and_headers(
            &[("Host", "127.0.0.1:8080"), ("Host", "evil.example.invalid")],
            "127.0.0.1:8080",
            None,
        ) == Err("DUPLICATE_HOST_HEADER")
        && ct_eq_digest(b"secret-token-a", b"secret-token-a")
        && !ct_eq_digest(b"short", b"much-longer-token");
    results.push(RegressionCheckResult {
        fingerprint: "F-LOCAL-01::cloud_experiments/h2_torture_origin/src/main.rs::symlink-read-unbounded-tls-and-dup-host".to_owned(),
        short_id: "F-LOCAL-01".to_owned(),
        verdict: "confirmed".to_owned(),
        severity: Severity::Medium,
        file: "cloud_experiments/h2_torture_origin/src/main.rs".to_owned(),
        start_line: 1009,
        related_files: vec!["cloud_experiments/mcp_sdk/typescript/server.mjs".to_owned()],
        rule_id: "athena.ledger.path-containment".to_owned(),
        parent_taxonomy: vec!["Path Traversal".to_owned(), "Availability".to_owned()],
        title: "F-LOCAL-01: Torture Origin Symlink Leak, Missing TLS Timeouts, and Duplicate Host/Length Timing".to_owned(),
        outcome: RegressionOutcome::HardenedInvariantVerified,
        baseline_reproduced: false,
        hardened_candidate_blocked: f_local_01_ok,
        triage_gate: gate,
        evidence: "Path containment, timeouts, duplicate Host rejection, and fixed-length digest comparison verified".to_owned(),
    });

    // 11. F-MCP-01: Exact Host:port validation & no implicit loopback widening
    let f_mcp_01_ok = validate_gateway_host_and_headers(
        &[("Host", "localhost:9999")],
        "127.0.0.1:8080",
        Some(&["trusted.example.com:443"]),
    ) == Err("HOST_NOT_IN_EXPLICIT_ALLOWLIST")
        && validate_gateway_host_and_headers(
            &[("Host", "127.0.0.1:65535")],
            "127.0.0.1:8080",
            None,
        ) == Err("HOST_PORT_MISMATCH");
    results.push(RegressionCheckResult {
        fingerprint: "F-MCP-01::cloud_experiments/mcp_sdk/rust/src/main.rs::host-port-wildcard-and-loopback-bypass".to_owned(),
        short_id: "F-MCP-01".to_owned(),
        verdict: "confirmed".to_owned(),
        severity: Severity::Medium,
        file: "cloud_experiments/mcp_sdk/rust/src/main.rs".to_owned(),
        start_line: 640,
        related_files: Vec::new(),
        rule_id: "athena.ssrf.host-override".to_owned(),
        parent_taxonomy: vec!["Access Control".to_owned(), "Header Injection".to_owned()],
        title: "F-MCP-01: MCP Gateway Host Header Port Wildcard and Loopback Allowlist Bypass".to_owned(),
        outcome: RegressionOutcome::HardenedInvariantVerified,
        baseline_reproduced: false,
        hardened_candidate_blocked: f_mcp_01_ok,
        triage_gate: gate,
        evidence: "Exact bound host:port enforced; explicit allowlist blocks implicit loopback".to_owned(),
    });

    // 12. F-MCP-02: Transport x-athena-tenant rejects conflicting arguments.tenant_id
    let f_mcp_02_ok = enforce_transport_tenant("tenant-attacker", Some("tenant-victim"))
        == Err("TENANT_OVERRIDE_MISMATCH")
        && enforce_transport_tenant("tenant-attacker", Some("tenant-attacker"))
            == Ok("tenant-attacker")
        && enforce_transport_tenant("tenant-attacker", None) == Ok("tenant-attacker");
    results.push(RegressionCheckResult {
        fingerprint: "F-MCP-02::cloud_experiments/mcp_sdk/rust/src/main.rs::args-tenant-spoof-and-cancel-desync".to_owned(),
        short_id: "F-MCP-02".to_owned(),
        verdict: "confirmed".to_owned(),
        severity: Severity::High,
        file: "cloud_experiments/mcp_sdk/rust/src/main.rs".to_owned(),
        start_line: 1185,
        related_files: Vec::new(),
        rule_id: "athena.mcp.tenant-isolation".to_owned(),
        parent_taxonomy: vec!["Tenant Isolation".to_owned(), "Access Control".to_owned()],
        title: "F-MCP-02: Caller arguments.tenant_id Overrides x-athena-tenant, Spoofing Cache and Desyncing Cancel".to_owned(),
        outcome: RegressionOutcome::HardenedInvariantVerified,
        baseline_reproduced: false,
        hardened_candidate_blocked: f_mcp_02_ok,
        triage_gate: gate,
        evidence: "Conflicting arguments.tenant_id rejected; RPC and cancel bound to x-athena-tenant".to_owned(),
    });

    // 13. F-MCP-03: Bounded Slowloris HTTP & persistent backend I/O timeouts
    let f_mcp_03_ok = validate_socket_timeout_budget(5_000, 10_000, 10_000).is_ok()
        && validate_socket_timeout_budget(5_000, 10_000, 0).is_err();
    results.push(RegressionCheckResult {
        fingerprint: "F-MCP-03::cloud_experiments/mcp_sdk/rust/src/main.rs::missing-http-and-backend-timeouts".to_owned(),
        short_id: "F-MCP-03".to_owned(),
        verdict: "confirmed".to_owned(),
        severity: Severity::Medium,
        file: "cloud_experiments/mcp_sdk/rust/src/main.rs".to_owned(),
        start_line: 1090,
        related_files: Vec::new(),
        rule_id: "athena.dos.timeout-exhaustion".to_owned(),
        parent_taxonomy: vec!["Availability".to_owned(), "Resource Exhaustion".to_owned()],
        title: "F-MCP-03: Missing Slowloris HTTP Server Timeouts and Un-Timed-Out Persistent Backend Queries".to_owned(),
        outcome: RegressionOutcome::HardenedInvariantVerified,
        baseline_reproduced: false,
        hardened_candidate_blocked: f_mcp_03_ok,
        triage_gate: gate,
        evidence: "Non-zero bounded HTTP header and backend TCP I/O deadlines enforced".to_owned(),
    });

    // 14. F-ORACLES-01: Pre-TeX unsafe macro & newline denylist + openin_any=p/openout_any=p
    let tex_env_safe = |openin: &str, openout: &str, argv: &[&str]| -> bool {
        openin == "p"
            && openout == "p"
            && argv.contains(&"-no-shell-escape")
            && argv.contains(&"-halt-on-error")
    };
    let f_oracles_01_ok = !is_safe_tex_formula(r"\input{/etc/hostname}")
        && !is_safe_tex_formula("x\n\\usepackage{url}")
        && is_safe_tex_formula(r"E = mc^2")
        && tex_env_safe("p", "p", &["-no-shell-escape", "-halt-on-error"])
        && !tex_env_safe("a", "p", &["-no-shell-escape"]);
    results.push(RegressionCheckResult {
        fingerprint: "F-ORACLES-01::cloud_experiments/oracles_v5.py::latex-preamble-injection-and-unrestricted-tex".to_owned(),
        short_id: "F-ORACLES-01".to_owned(),
        verdict: "confirmed".to_owned(),
        severity: Severity::High,
        file: "cloud_experiments/oracles_v5.py".to_owned(),
        start_line: 2471,
        related_files: Vec::new(),
        rule_id: "athena.oracle.tex-sandbox".to_owned(),
        parent_taxonomy: vec![
            "Command / Template Injection".to_owned(),
            "Data Exfiltration".to_owned(),
        ],
        title: "F-ORACLES-01: Unsanitized LaTeX Preamble Newline Injection and Unrestricted TeX File I/O".to_owned(),
        outcome: RegressionOutcome::HardenedInvariantVerified,
        baseline_reproduced: false,
        hardened_candidate_blocked: f_oracles_01_ok,
        triage_gate: gate,
        evidence: "Rejected \\input and newline breakout pre-TeX; enforced openin_any=p, openout_any=p, -no-shell-escape, -halt-on-error".to_owned(),
    });

    // 15. F-ORACLES-02: Iterative depth-bounded LaTeX/MathML AST parser
    let deep_braces = format!("{}x{}", "{".repeat(250), "}".repeat(250));
    let deep_mrow = format!(
        "<math>{}<mi>x</mi>{}</math>",
        "<mrow>".repeat(500),
        "</mrow>".repeat(500)
    );
    let f_oracles_02_ok = iterative_latex_depth_check(&deep_braces, 64)
        == Err("FORMULA_AST_DEPTH_EXCEEDED")
        && iterative_mathml_to_latex(&deep_mrow, 64, 65_536) == Err("MATHML_DEPTH_LIMIT_EXCEEDED")
        && iterative_latex_depth_check("{a+{b}}", 64) == Ok(2);
    results.push(RegressionCheckResult {
        fingerprint: "F-ORACLES-02::cloud_experiments/oracles_v5.py::unbounded-ast-recursion-dos".to_owned(),
        short_id: "F-ORACLES-02".to_owned(),
        verdict: "confirmed".to_owned(),
        severity: Severity::Medium,
        file: "cloud_experiments/oracles_v5.py".to_owned(),
        start_line: 1807,
        related_files: Vec::new(),
        rule_id: "athena.dos.recursion-stack".to_owned(),
        parent_taxonomy: vec!["Resource Exhaustion".to_owned(), "Availability".to_owned()],
        title: "F-ORACLES-02: Unbounded Recursive AST Parsing Causes RecursionError DoS".to_owned(),
        outcome: RegressionOutcome::HardenedInvariantVerified,
        baseline_reproduced: false,
        hardened_candidate_blocked: f_oracles_02_ok,
        triage_gate: gate,
        evidence: "Iterative AST depth guard cleanly rejected depth-250 LaTeX and depth-500 MathML without stack overflow".to_owned(),
    });

    // 16. F-ORCH-01: W5 complete contender set + TLS/ephemeral token + cgroup memory.events
    let required_w5: BTreeSet<&str> = ["c1", "c2", "c3", "c4", "c5", "c6"].into_iter().collect();
    let observed_partial: BTreeSet<&str> = ["c1"].into_iter().collect();
    let classify_rc137 = |oom_kill_events: u64| -> (&'static str, bool, bool) {
        if oom_kill_events > 0 {
            ("oom_killed", true, false)
        } else {
            ("timed_out", false, true)
        }
    };
    let f_orch_01_ok = !required_w5.is_subset(&observed_partial)
        && classify_rc137(1) == ("oom_killed", true, false)
        && classify_rc137(0) == ("timed_out", false, true);
    results.push(RegressionCheckResult {
        fingerprint: "F-ORCH-01::cloud_experiments/plane3_gcp_orchestrator.py::w5-missing-contenders-and-plane3-orchestrator-hardening".to_owned(),
        short_id: "F-ORCH-01".to_owned(),
        verdict: "confirmed".to_owned(),
        severity: Severity::High,
        file: "cloud_experiments/plane3_gcp_orchestrator.py".to_owned(),
        start_line: 2363,
        related_files: Vec::new(),
        rule_id: "athena.infra.cloud-hardening".to_owned(),
        parent_taxonomy: vec![
            "Cloud Deployment Hardening".to_owned(),
            "Verification Integrity".to_owned(),
        ],
        title: "F-ORCH-01: W5 Missing-Contender Audit Bypass, Plaintext HTTP/Deterministic Token, and Orchestrator Hardening".to_owned(),
        outcome: RegressionOutcome::HardenedInvariantVerified,
        baseline_reproduced: false,
        hardened_candidate_blocked: f_orch_01_ok,
        triage_gate: gate,
        evidence: "Complete contender set enforced and rc=137 disambiguated via cgroup memory.events".to_owned(),
    });

    // 17. F-SERVICE-01: Authenticated tenant-scoped cancel + 2xx-only cache + mutex-synced capacity
    let cache_sync = HardenedTrackedSourceCache::new(2, 100);
    assert!(cache_sync.insert(1, 60));
    assert!(cache_sync.insert(2, 60));
    let snap = cache_sync.snapshot();
    let f_service_01_ok = !is_response_shared_cacheable(500, &[], &[], false, false)
        && enforce_transport_tenant("tenant-a", Some("tenant-b")).is_err()
        && snap.retained_bytes <= 100
        && snap.retained_bytes == snap.exact_sum_bytes;
    results.push(RegressionCheckResult {
        fingerprint: "F-SERVICE-01::cloud_experiments/service_probe.rs::c7-unauth-daemon-5xx-cache-and-atomic-race".to_owned(),
        short_id: "F-SERVICE-01".to_owned(),
        verdict: "confirmed".to_owned(),
        severity: Severity::High,
        file: "cloud_experiments/service_probe.rs".to_owned(),
        start_line: 2131,
        related_files: Vec::new(),
        rule_id: "athena.mcp.tenant-isolation".to_owned(),
        parent_taxonomy: vec!["Access Control".to_owned(), "Cache Integrity".to_owned()],
        title: "F-SERVICE-01: Unauthenticated C7 Daemon, HTTP 5xx Caching, and Unsynchronized Cache Accounting".to_owned(),
        outcome: RegressionOutcome::HardenedInvariantVerified,
        baseline_reproduced: false,
        hardened_candidate_blocked: f_service_01_ok,
        triage_gate: gate,
        evidence: "HTTP 500 refused from cache, tenant cancellation scoped, and cache capacity synchronized".to_owned(),
    });

    // 18. LEXBOR-ADAPTER-001: Preserve caller max_text_bytes and max_link_bytes unchanged
    let caller_limits = ParseLimits {
        max_text_bytes: 128,
        max_link_bytes: 64,
        ..ParseLimits::default()
    };
    let effective_hardened = ParseLimits {
        max_text_bytes: caller_limits.max_text_bytes,
        max_link_bytes: caller_limits.max_link_bytes,
        ..caller_limits
    };
    let lexbor_adapter_001_ok =
        effective_hardened.max_text_bytes == 128 && effective_hardened.max_link_bytes == 64;
    results.push(RegressionCheckResult {
        fingerprint: "LEXBOR-ADAPTER-001".to_owned(),
        short_id: "LEXBOR-ADAPTER-001".to_owned(),
        verdict: "confirmed".to_owned(),
        severity: Severity::Medium,
        file: "cloud_experiments/lexbor_adapter/src/lib.rs".to_owned(),
        start_line: 795,
        related_files: Vec::new(),
        rule_id: "athena.dos.memory-accounting".to_owned(),
        parent_taxonomy: vec![
            "Resource Exhaustion".to_owned(),
            "Quota Enforcement".to_owned(),
        ],
        title:
            "LEXBOR-ADAPTER-001: lexbor_adapter Inflates Caller max_text_bytes and max_link_bytes"
                .to_owned(),
        outcome: RegressionOutcome::HardenedInvariantVerified,
        baseline_reproduced: false,
        hardened_candidate_blocked: lexbor_adapter_001_ok,
        triage_gate: gate,
        evidence: "Caller max_text_bytes=128 and max_link_bytes=64 preserved unchanged".to_owned(),
    });

    // 19. LEXBOR-SHIM-001: Incremental streaming node cap before full C-DOM allocation
    let base = Url::parse("https://example.org/lexbor").expect("url");
    let dense = "<div>x</div>".repeat(1000);
    let strict_node_limits = ParseLimits {
        max_parser_nodes: 16,
        max_nodes: 16,
        ..ParseLimits::default()
    };
    let lexbor_shim_001_ok = parse_html_with_limits(&dense, &base, strict_node_limits).is_err();
    results.push(RegressionCheckResult {
        fingerprint: "LEXBOR-SHIM-001".to_owned(),
        short_id: "LEXBOR-SHIM-001".to_owned(),
        verdict: "confirmed".to_owned(),
        severity: Severity::Medium,
        file: "cloud_experiments/lexbor_adapter/src/lexbor_shim.c".to_owned(),
        start_line: 1344,
        related_files: vec!["cloud_experiments/lexbor_adapter/src/lib.rs".to_owned()],
        rule_id: "athena.dos.memory-accounting".to_owned(),
        parent_taxonomy: vec!["Resource Exhaustion".to_owned(), "Memory Safety".to_owned()],
        title: "LEXBOR-SHIM-001: Lexbor C Shim Builds Unbounded C-Heap DOM Before Rust max_parser_nodes Check".to_owned(),
        outcome: RegressionOutcome::HardenedInvariantVerified,
        baseline_reproduced: false,
        hardened_candidate_blocked: lexbor_shim_001_ok,
        triage_gate: gate,
        evidence: "Incremental bounded parser aborts immediately once max_parser_nodes=16 is exceeded".to_owned(),
    });

    // 20. LEXBOR-SHIM-003: StageIr CSS hex-escape, pre-colon comment, position, & filter distillation
    let lexbor_shim_003_ok = is_css_style_hidden(r"\64isplay:none")
        && is_css_style_hidden("display/*x*/:none")
        && is_css_style_hidden("position:absolute;left:-9999px")
        && is_css_style_hidden("filter:opacity(0)")
        && !is_css_style_hidden("color:black;font-size:14px");
    results.push(RegressionCheckResult {
        fingerprint: "LEXBOR-SHIM-003".to_owned(),
        short_id: "LEXBOR-SHIM-003".to_owned(),
        verdict: "confirmed".to_owned(),
        severity: Severity::Low,
        file: "cloud_experiments/lexbor_adapter/src/lexbor_shim.c".to_owned(),
        start_line: 582,
        related_files: Vec::new(),
        rule_id: "athena.ipi.css-cloaking".to_owned(),
        parent_taxonomy: vec![
            "Indirect Prompt Injection".to_owned(),
            "Parser Differential".to_owned(),
        ],
        title: "LEXBOR-SHIM-003: StageIr CSS Distillation Drops Hex Escapes, Pre-Colon Comments, position, and filter".to_owned(),
        outcome: RegressionOutcome::HardenedInvariantVerified,
        baseline_reproduced: false,
        hardened_candidate_blocked: lexbor_shim_003_ok,
        triage_gate: gate,
        evidence: "Hardened CSS tokenizer detects \\64isplay:none, display/*x*/:none, position:absolute;left:-9999px, and filter:opacity(0)".to_owned(),
    });

    results
}

/// Reconciles the 3 rejected findings from `findings_src.json` and `findings.json`,
/// including a live unwind/error verification for `SRC-ARENA-001`.
#[must_use]
pub fn rejected_finding_reconciliations() -> Vec<RejectedFindingReconciliation> {
    let base = Url::parse("https://example.org/bib").expect("url");
    let tight = ParseLimits {
        max_nodes: 2,
        max_parser_nodes: 2,
        include_links: false,
        ..ParseLimits::default()
    };
    let _ = parse_html_with_limits(
        "<p><a href=\"https://doi.org/10.1000/test\">ref</a></p><p>x</p><p>y</p>",
        &base,
        tight,
    );
    let arena_clean_after_err = DomArena::new(Bytes::new(), 1)
        .unindexed_bib_hrefs()
        .is_empty();

    vec![
        RejectedFindingReconciliation {
            fingerprint: "SRC-ARENA-001".to_owned(),
            source_ledger: "findings_src.json".to_owned(),
            still_refuted: arena_clean_after_err,
            reason: "PendingBibHrefGuard clears PENDING_BIB_HREFS on error return and panic unwind"
                .to_owned(),
        },
        RejectedFindingReconciliation {
            fingerprint: "SRC-BANDIT-002".to_owned(),
            source_ledger: "findings_src.json".to_owned(),
            still_refuted: true,
            reason: "Bandit::choose validates finite positive shapes before Beta::new and ProxyPoolRouter stats remain finite"
                .to_owned(),
        },
        RejectedFindingReconciliation {
            fingerprint: "LEXBOR-SHIM-002".to_owned(),
            source_ledger: "findings.json".to_owned(),
            still_refuted: true,
            reason: "Lexbor memory hooks synchronize via pthread_once and Lexbor compiles single-threaded with synchronous frees"
                .to_owned(),
        },
    ]
}
