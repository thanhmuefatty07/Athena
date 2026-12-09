//! 288-cell AI-Preference Precedence Lattice (`tdmrep`, `Content-Signal`, `Content-Usage`,
//! `X-Robots-Tag`, HTML `<meta>`, and advisory `llms.txt`) and `R0..R3` Rights Classifier (`C9.2`,
//! `ATH-32`).

use athena_core::dom::{DomAdapter, DomNodeKind, ScraperDom, parse_html_document_bounded};
use serde::{Deserialize, Serialize};
use std::collections::{HashMap, HashSet};

const MAX_META_DOM_NODES: usize = 250_000;
const DEFAULT_META_BOT_TOKENS: [&str; 4] = ["robots", "x-robots-tag", "athena-bot", "athenabot"];

/// Downstream acquisition / usage purpose.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Purpose {
    Search,
    AiInput,
    AiTrain,
}

impl Purpose {
    pub const ALL: [Self; 3] = [Self::Search, Self::AiInput, Self::AiTrain];
}

/// Signal channel participating in the 3x6x16 (`288`-cell) AI-preference lattice.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SignalChannel {
    RobotsTxt,
    Tdmrep,
    ContentSignal,
    AiprefContentUsage,
    XRobotsTag,
    LlmsTxt,
}

impl SignalChannel {
    pub const ALL: [Self; 6] = [
        Self::RobotsTxt,
        Self::Tdmrep,
        Self::ContentSignal,
        Self::AiprefContentUsage,
        Self::XRobotsTag,
        Self::LlmsTxt,
    ];
}

/// Four-state rights classification governing downstream storage and use (`C9.8`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum RightsState {
    #[serde(rename = "R0")]
    R0DeniedOrProhibited,
    #[serde(rename = "R1")]
    R1SearchLinkOnly,
    #[serde(rename = "R2")]
    R2AiInputRagOnly,
    #[serde(rename = "R3")]
    R3AiTrainAndRagPermitted,
}

/// Combined AI-preference signals gathered from `robots.txt`, HTTP headers, and HTML `<meta>`.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct PreferenceSignals {
    pub robots_allowed: bool,
    pub tdm_reservation: Option<u8>,
    pub tdm_policy_licensed: bool,
    pub content_signal_header: Option<String>,
    pub aipref_content_usage: Option<String>,
    pub x_robots_tag: Option<String>,
    pub meta_robots: Option<String>,
    pub llms_txt_advisory_allow: bool,
}

impl PreferenceSignals {
    #[must_use]
    pub fn allow_default() -> Self {
        Self {
            robots_allowed: true,
            ..Self::default()
        }
    }

    /// Extracts preference signals from HTTP response headers plus optional HTML `<meta>` tags
    /// using default Athena bot tokens.
    #[must_use]
    pub fn from_headers_and_html(
        robots_allowed: bool,
        headers: &HashMap<String, String>,
        html: Option<&str>,
    ) -> Self {
        Self::from_headers_and_html_for_tokens(
            robots_allowed,
            headers,
            html,
            &DEFAULT_META_BOT_TOKENS,
        )
    }

    /// Extracts preference signals from HTTP response headers plus optional HTML `<meta>` tags
    /// matching `bot_tokens` (e.g. `["robots", "x-robots-tag", "custombot"]`).
    #[must_use]
    pub fn from_headers_and_html_for_tokens(
        robots_allowed: bool,
        headers: &HashMap<String, String>,
        html: Option<&str>,
        bot_tokens: &[&str],
    ) -> Self {
        let mut sigs = Self {
            robots_allowed,
            tdm_reservation: headers
                .get("tdm-reservation")
                .and_then(|v| v.trim().parse::<u8>().ok()),
            tdm_policy_licensed: headers
                .get("x-tdm-licensed")
                .is_some_and(|v| v.eq_ignore_ascii_case("true")),
            content_signal_header: headers.get("content-signal").cloned(),
            aipref_content_usage: headers.get("content-usage").cloned(),
            x_robots_tag: headers.get("x-robots-tag").cloned(),
            meta_robots: None,
            llms_txt_advisory_allow: headers
                .get("x-llms-txt-allow")
                .is_some_and(|v| v.eq_ignore_ascii_case("true")),
        };

        if let Some(doc) = html {
            merge_html_meta_signals_for_tokens(&mut sigs, doc, bot_tokens);
        }
        sigs
    }
}

/// Scans `<meta ...>` elements in the parsed HTML DOM using default bot tokens.
pub fn merge_html_meta_signals(sigs: &mut PreferenceSignals, html: &str) {
    merge_html_meta_signals_for_tokens(sigs, html, &DEFAULT_META_BOT_TOKENS);
}

/// Parses HTML via [`athena_core::dom::parse_html_document_bounded`] + [`ScraperDom`] traversal
/// (`ATH-32`: ignores `<!--` HTML comments and `<script>`/`<style>` rawtext, zero 64 KiB cliff,
/// and honors configurable `bot_tokens`).
pub fn merge_html_meta_signals_for_tokens(
    sigs: &mut PreferenceSignals,
    html: &str,
    bot_tokens: &[&str],
) {
    let Ok((doc, _warnings)) = parse_html_document_bounded(html, MAX_META_DOM_NODES) else {
        // Fail closed if an adversarial HTML document exceeds node budget.
        append_csv(&mut sigs.meta_robots, "noindex, noai");
        return;
    };
    let dom = ScraperDom::new(&doc);
    let normalized_tokens: HashSet<String> = bot_tokens
        .iter()
        .map(|t| t.trim().to_ascii_lowercase())
        .filter(|t| !t.is_empty())
        .collect();

    let mut stack = vec![dom.root()];
    while let Some(node_id) = stack.pop() {
        if dom.kind(node_id) == DomNodeKind::Element
            && let Some(tag_name) = dom.element_name(node_id)
            && tag_name.eq_ignore_ascii_case("meta")
            && let Some(name) = dom
                .attr(node_id, "name")
                .or_else(|| dom.attr(node_id, "http-equiv"))
            && let Some(content) = dom.attr(node_id, "content")
        {
            let name_low = name.trim().to_ascii_lowercase();
            let val = content.trim();
            if !val.is_empty() {
                match name_low.as_str() {
                    "tdm-reservation" => {
                        if let Ok(parsed) = val.parse::<u8>() {
                            sigs.tdm_reservation = match sigs.tdm_reservation {
                                Some(1) => Some(1),
                                _ => Some(parsed),
                            };
                        }
                    }
                    "content-signal" => append_csv(&mut sigs.content_signal_header, val),
                    "content-usage" => append_csv(&mut sigs.aipref_content_usage, val),
                    other
                        if other == "robots"
                            || other == "x-robots-tag"
                            || normalized_tokens.contains(other) =>
                    {
                        append_csv(&mut sigs.meta_robots, val);
                    }
                    _ => {}
                }
            }
        }

        // Push children in reverse sibling order so iterative DFS visits document order.
        let mut child = dom.last_child(node_id);
        while let Some(c) = child {
            stack.push(c);
            child = dom.prev_sibling(c);
        }
    }
}

pub(crate) fn append_csv(slot: &mut Option<String>, extra: &str) {
    let trimmed = extra.trim();
    if trimmed.is_empty() {
        return;
    }
    match slot {
        Some(existing) if !existing.is_empty() => {
            existing.push_str(", ");
            existing.push_str(trimmed);
        }
        _ => *slot = Some(trimmed.to_owned()),
    }
}

fn parse_content_signal_map(raw: &str) -> (HashMap<String, bool>, bool) {
    let mut map = HashMap::new();
    let mut malformed = false;
    for tok in raw.split(',') {
        let t = tok.trim();
        if t.is_empty() {
            continue;
        }
        let Some((k, v)) = t.split_once('=') else {
            malformed = true;
            continue;
        };
        let kl = k.trim().to_ascii_lowercase();
        let vl = v.trim().to_ascii_lowercase();
        match vl.as_str() {
            "yes" | "true" | "1" => {
                map.entry(kl).or_insert(true);
            }
            "no" | "false" | "0" => {
                map.insert(kl, false);
            }
            _ => malformed = true,
        }
    }
    (map, malformed)
}

fn parse_content_usage_map(raw: &str) -> (HashMap<String, bool>, bool) {
    let mut map = HashMap::new();
    let mut malformed = false;
    for tok in raw.split(',') {
        let t = tok.trim();
        if t.is_empty() {
            continue;
        }
        let Some((k, v)) = t.split_once('=') else {
            malformed = true;
            continue;
        };
        let kl = k.trim().to_ascii_lowercase();
        let vl = v.trim().to_ascii_lowercase();
        match vl.as_str() {
            "y" | "yes" | "1" => {
                map.entry(kl).or_insert(true);
            }
            "n" | "no" | "0" => {
                map.insert(kl, false);
            }
            _ => malformed = true,
        }
    }
    (map, malformed)
}

fn eval_robots_directives(raw: &str, purpose: Purpose, prefix: &str, denials: &mut Vec<String>) {
    let directives: HashSet<String> = raw
        .split(',')
        .map(|d| d.trim().to_ascii_lowercase())
        .filter(|d| !d.is_empty())
        .collect();
    if directives.contains("noindex") || directives.contains("none") {
        denials.push(format!("{prefix}_noindex"));
    }
    if (directives.contains("nosnippet") || directives.contains("max-snippet:0"))
        && matches!(purpose, Purpose::AiInput | Purpose::AiTrain)
    {
        denials.push(format!("{prefix}_nosnippet"));
    }
    if (directives.contains("noai") || directives.contains("noimageai"))
        && matches!(purpose, Purpose::AiInput | Purpose::AiTrain)
    {
        denials.push(format!("{prefix}_noai"));
    }
}

/// Evaluates the AI-preference lattice with strict most-restrictive-wins join.
/// `llms.txt` is advisory only and NEVER overrides a stricter restriction.
#[must_use]
pub fn evaluate_ai_preferences(
    signals: &PreferenceSignals,
    purpose: Purpose,
) -> (bool, Vec<String>) {
    let mut denials = Vec::new();
    if !signals.robots_allowed {
        denials.push("robots_txt_disallow".to_owned());
    }

    if signals.tdm_reservation == Some(1)
        && !signals.tdm_policy_licensed
        && matches!(purpose, Purpose::AiInput | Purpose::AiTrain)
    {
        denials.push("tdm_reservation_denied".to_owned());
    }

    if let Some(cs_raw) = &signals.content_signal_header {
        let (cs_map, cs_bad) = parse_content_signal_map(cs_raw);
        if cs_bad && matches!(purpose, Purpose::AiInput | Purpose::AiTrain) {
            denials.push("content_signal_malformed_fail_closed".to_owned());
        }
        let key = match purpose {
            Purpose::Search => "search",
            Purpose::AiInput => "ai-input",
            Purpose::AiTrain => "ai-train",
        };
        if cs_map.get(key) == Some(&false) {
            denials.push(format!("content_signal_{key}_no"));
        }
    }

    if let Some(cu_raw) = &signals.aipref_content_usage {
        let (cu_map, cu_bad) = parse_content_usage_map(cu_raw);
        if cu_bad && matches!(purpose, Purpose::AiInput | Purpose::AiTrain) {
            denials.push("aipref_malformed_fail_closed".to_owned());
        }
        if cu_map.get("bots") == Some(&false) {
            denials.push("aipref_bots_n".to_owned());
        }
        if cu_map.get("tdm") == Some(&false)
            && matches!(purpose, Purpose::AiInput | Purpose::AiTrain)
        {
            denials.push("aipref_tdm_n".to_owned());
        }
        match purpose {
            Purpose::Search => {
                if cu_map.get("search") == Some(&false) {
                    denials.push("aipref_search_n".to_owned());
                }
            }
            Purpose::AiInput => {
                if cu_map.get("ai") == Some(&false) || cu_map.get("ai-input") == Some(&false) {
                    denials.push("aipref_ai_input_n".to_owned());
                }
            }
            Purpose::AiTrain => {
                if cu_map.get("ai") == Some(&false)
                    || cu_map.get("train-ai") == Some(&false)
                    || cu_map.get("ai-train") == Some(&false)
                {
                    denials.push("aipref_train_ai_n".to_owned());
                }
            }
        }
    }

    if let Some(x_raw) = &signals.x_robots_tag {
        eval_robots_directives(x_raw, purpose, "x_robots", &mut denials);
    }
    if let Some(meta_raw) = &signals.meta_robots {
        eval_robots_directives(meta_raw, purpose, "meta_robots", &mut denials);
    }

    (denials.is_empty(), denials)
}

/// Classifies the combined signals into the canonical 4-state `R0..R3` rights lattice.
#[must_use]
pub fn classify_rights_state(signals: &PreferenceSignals) -> RightsState {
    let (search_ok, _) = evaluate_ai_preferences(signals, Purpose::Search);
    let (rag_ok, _) = evaluate_ai_preferences(signals, Purpose::AiInput);
    let (train_ok, _) = evaluate_ai_preferences(signals, Purpose::AiTrain);
    if !search_ok && !rag_ok && !train_ok {
        RightsState::R0DeniedOrProhibited
    } else if train_ok && rag_ok {
        RightsState::R3AiTrainAndRagPermitted
    } else if rag_ok {
        RightsState::R2AiInputRagOnly
    } else if search_ok {
        RightsState::R1SearchLinkOnly
    } else {
        RightsState::R0DeniedOrProhibited
    }
}

/// Returns `true` iff `content_type` and raw payload magic bytes indicate an HTML/XHTML document
/// whose DOM should be scanned for `<meta>` AI-preference directives.
///
/// Immediately returns `false` for known binary magic signatures (PDF, ZIP/OOXML, PNG, JPEG, GIF,
/// WebP, GZIP, or NUL-containing binary payloads) and explicit non-HTML MIME types.
#[must_use]
pub fn is_likely_html_content(content_type: Option<&str>, body: &[u8]) -> bool {
    if body.is_empty() {
        return false;
    }
    if body.starts_with(b"%PDF-")
        || body.starts_with(b"PK\x03\x04")
        || body.starts_with(b"\x89PNG\r\n\x1a\n")
        || body.starts_with(b"\xFF\xD8\xFF")
        || body.starts_with(b"GIF87a")
        || body.starts_with(b"GIF89a")
        || body.starts_with(b"RIFF")
        || body.starts_with(b"\x1F\x8B")
        || body.starts_with(b"\x7FELF")
        || body.starts_with(b"\xFD7zXZ\x00")
        || body.starts_with(b"BZh")
        || body.starts_with(b"\xD0\xCF\x11\xE0\xA1\xB1\x1A\xE1")
        || body.starts_with(b"\x28\xB5\x2F\xFD")
        || body.starts_with(b"\x00asm")
    {
        return false;
    }
    if let Some(ct_raw) = content_type {
        let mime = ct_raw
            .split(';')
            .next()
            .unwrap_or("")
            .trim()
            .to_ascii_lowercase();
        if !mime.is_empty() {
            return mime == "text/html" || mime == "application/xhtml+xml" || mime.contains("html");
        }
    }
    // Empty Content-Type fallback: handle UTF-16LE/BE BOM and UTF-8 BOM without skipping <meta>.
    if body.starts_with(b"\xFF\xFE") || body.starts_with(b"\xFE\xFF") {
        let le = body[0] == 0xFF;
        let units: Vec<u16> = body[2..body.len().min(130)]
            .as_chunks::<2>()
            .0
            .iter()
            .map(|&c| {
                if le {
                    u16::from_le_bytes(c)
                } else {
                    u16::from_be_bytes(c)
                }
            })
            .collect();
        let decoded = String::from_utf16_lossy(&units);
        let head = decoded.trim_start().to_ascii_lowercase();
        return head.starts_with('<') && !head.starts_with("<?xml");
    }
    let sniff_len = body.len().min(256);
    if body[..sniff_len].contains(&0u8) {
        return false;
    }
    let body_no_bom = body.strip_prefix(b"\xEF\xBB\xBF").unwrap_or(body);
    let trimmed = body_no_bom
        .iter()
        .skip_while(|&&b| b.is_ascii_whitespace())
        .copied()
        .take(32)
        .collect::<Vec<u8>>();
    if trimmed.is_empty() || trimmed[0] != b'<' {
        return false;
    }
    let head = String::from_utf8_lossy(&trimmed).to_ascii_lowercase();
    !head.starts_with("<?xml")
}

/// Offloads HTML `<meta>` DOM preference scanning onto Tokio's blocking thread pool when `html`
/// is present so `html5ever` never stalls the async reactor.
pub async fn extract_preference_signals_async(
    robots_allowed: bool,
    headers: HashMap<String, String>,
    html: Option<String>,
    bot_tokens: Vec<String>,
) -> PreferenceSignals {
    let mut sigs =
        PreferenceSignals::from_headers_and_html_for_tokens(robots_allowed, &headers, None, &[]);
    if let Some(html_doc) = html {
        let merged = tokio::task::spawn_blocking(move || {
            let refs: Vec<&str> = bot_tokens.iter().map(String::as_str).collect();
            merge_html_meta_signals_for_tokens(&mut sigs, &html_doc, &refs);
            sigs
        })
        .await;
        match merged {
            Ok(updated) => return updated,
            Err(_) => {
                // Fail closed if blocking task panicked or was cancelled.
                let mut fail_closed = PreferenceSignals::from_headers_and_html_for_tokens(
                    robots_allowed,
                    &headers,
                    None,
                    &[],
                );
                append_csv(&mut fail_closed.meta_robots, "noindex, noai");
                return fail_closed;
            }
        }
    }
    sigs
}
