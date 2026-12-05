//! 288-cell AI-Preference Precedence Lattice (`tdmrep`, `Content-Signal`, `Content-Usage`,
//! `X-Robots-Tag`, HTML `<meta>`, and advisory `llms.txt`) and `R0..R3` Rights Classifier (`C9.2`).

use serde::{Deserialize, Serialize};
use std::collections::{HashMap, HashSet};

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

    /// Extracts preference signals from HTTP response headers plus optional HTML `<meta>` tags.
    #[must_use]
    pub fn from_headers_and_html(
        robots_allowed: bool,
        headers: &HashMap<String, String>,
        html: Option<&str>,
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
            merge_html_meta_signals(&mut sigs, doc);
        }
        sigs
    }
}

/// Scans `<meta ...>` elements in HTML head/body for `robots`, `tdm-reservation`,
/// `content-signal`, and `content-usage`, merging with strict most-restrictive-wins semantics.
pub fn merge_html_meta_signals(sigs: &mut PreferenceSignals, html: &str) {
    let mut scan_limit = html.len().min(65_536);
    while scan_limit > 0 && !html.is_char_boundary(scan_limit) {
        scan_limit -= 1;
    }
    let mut idx = 0usize;
    while idx < scan_limit {
        let Some(rel_lt) = html[idx..scan_limit].find('<') else {
            break;
        };
        let tag_start = idx + rel_lt;
        let Some(rel_gt) = html[tag_start..scan_limit].find('>') else {
            break;
        };
        let tag_end = tag_start + rel_gt + 1;
        let tag = &html[tag_start + 1..tag_end - 1];
        idx = tag_end;

        let trimmed = tag.trim_start();
        if trimmed.len() < 4 || !trimmed[..4].eq_ignore_ascii_case("meta") {
            continue;
        }
        if trimmed.len() > 4
            && !trimmed.as_bytes()[4].is_ascii_whitespace()
            && trimmed.as_bytes()[4] != b'/'
        {
            continue;
        }
        let attrs = parse_meta_attrs(&trimmed[4..]);
        let Some(name) = attrs.get("name").or_else(|| attrs.get("http-equiv")) else {
            continue;
        };
        let Some(content) = attrs.get("content") else {
            continue;
        };
        let name_low = name.trim().to_ascii_lowercase();
        let val = content.trim();
        if val.is_empty() {
            continue;
        }
        match name_low.as_str() {
            "robots" | "x-robots-tag" | "googlebot" | "athena-bot" => {
                append_csv(&mut sigs.meta_robots, val);
            }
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
            _ => {}
        }
    }
}

fn append_csv(slot: &mut Option<String>, extra: &str) {
    match slot {
        Some(existing) if !existing.is_empty() => {
            existing.push_str(", ");
            existing.push_str(extra);
        }
        _ => *slot = Some(extra.to_owned()),
    }
}

fn parse_meta_attrs(raw: &str) -> HashMap<String, String> {
    let mut map = HashMap::new();
    let bytes = raw.as_bytes();
    let mut i = 0usize;
    while i < bytes.len() {
        while i < bytes.len() && (bytes[i].is_ascii_whitespace() || bytes[i] == b'/') {
            i += 1;
        }
        let name_start = i;
        while i < bytes.len()
            && !bytes[i].is_ascii_whitespace()
            && bytes[i] != b'='
            && bytes[i] != b'/'
        {
            i += 1;
        }
        if i == name_start {
            break;
        }
        let name = raw[name_start..i].to_ascii_lowercase();
        while i < bytes.len() && bytes[i].is_ascii_whitespace() {
            i += 1;
        }
        if i >= bytes.len() || bytes[i] != b'=' {
            continue;
        }
        i += 1;
        while i < bytes.len() && bytes[i].is_ascii_whitespace() {
            i += 1;
        }
        if i >= bytes.len() {
            break;
        }
        let val = if bytes[i] == b'"' || bytes[i] == b'\'' {
            let quote = bytes[i];
            i += 1;
            let v_start = i;
            while i < bytes.len() && bytes[i] != quote {
                i += 1;
            }
            let slice = &raw[v_start..i];
            if i < bytes.len() {
                i += 1;
            }
            slice
        } else {
            let v_start = i;
            while i < bytes.len() && !bytes[i].is_ascii_whitespace() {
                i += 1;
            }
            &raw[v_start..i]
        };
        map.insert(name, val.to_owned());
    }
    map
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
