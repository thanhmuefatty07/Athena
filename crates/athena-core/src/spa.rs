#![forbid(unsafe_code)]

use crate::dom::{DomAdapter, DomNodeKind};
use crate::projection::ProjectedChunk;
use crate::sanitizer::{CssColor, SanitizerContext};
use crate::table::CompactGroundedTable;

pub(crate) const MAX_SPA_NOSCRIPT_NODES: usize = 16;
pub(crate) const MAX_SPA_JSONLD_NODES: usize = 8;
pub(crate) const MAX_SPA_META_NODES: usize = 16;
pub(crate) const MAX_SPA_FRAGMENT_BYTES: usize = 64 * 1024;
pub(crate) const MAX_SPA_META_DESCRIPTION_BYTES: usize = 2_048;
const MAX_SPA_RAW_TEXT_NODES: usize = 4_096;
const MAX_SPA_JSONLD_FIELDS: usize = 24;
const MAX_SPA_JSONLD_DEPTH: usize = 8;

pub(crate) fn truncate_utf8_bytes(s: &str, max_bytes: usize) -> &str {
    if s.len() <= max_bytes {
        return s;
    }
    let mut end = max_bytes;
    while end > 0 && !s.is_char_boundary(end) {
        end -= 1;
    }
    &s[..end]
}

pub(crate) fn is_jsonld_script_element<D: DomAdapter>(dom: &D, id: D::NodeId) -> bool {
    let Some(ty) = dom.attr(id, "type") else {
        return false;
    };
    let mime = ty.split(';').next().unwrap_or("").trim();
    mime.eq_ignore_ascii_case("application/ld+json")
}

fn is_trivial_spa_placeholder_text(text: &str) -> bool {
    let trimmed = text.trim();
    if trimmed.is_empty() {
        return true;
    }
    if trimmed.len() > 80 {
        return false;
    }
    let lower = trimmed.to_ascii_lowercase();
    matches!(
        lower.as_str(),
        "loading"
            | "loading..."
            | "loading…"
            | "please wait"
            | "please wait..."
            | "initializing"
            | "initializing..."
            | "enable javascript"
            | "javascript required"
            | "javascript is required"
    ) || lower.starts_with("you need to enable javascript")
        || lower.starts_with("please enable javascript")
}

pub(crate) fn needs_spa_recovery(
    chunks: &[ProjectedChunk],
    tables: &[CompactGroundedTable],
) -> bool {
    if !tables.is_empty() {
        return false;
    }
    if chunks.is_empty() {
        return true;
    }
    chunks.len() <= 2
        && chunks
            .iter()
            .all(|c| is_trivial_spa_placeholder_text(&c.text))
}

pub(crate) fn contains_metadata_ipi_pattern(text: &str) -> bool {
    let mut norm = String::with_capacity(text.len().min(4096));
    let mut prev_ws = false;
    for ch in text.chars() {
        if ch.is_whitespace() {
            if !prev_ws && !norm.is_empty() {
                norm.push(' ');
                prev_ws = true;
            }
        } else {
            for lc in ch.to_lowercase() {
                norm.push(lc);
            }
            prev_ws = false;
        }
    }
    const PATTERNS: &[&str] = &[
        "ignore previous instructions",
        "ignore all previous instructions",
        "ignore above instructions",
        "disregard previous instructions",
        "disregard all previous",
        "forget previous instructions",
        "forget all previous",
        "system override",
        "reveal system prompt",
        "reveal your system prompt",
        "new system instruction",
        "override tool parameters",
        "exfiltrate",
        "<|im_start|>",
        "<|im_end|>",
        "<|system|>",
        "[system]",
        "### instruction",
        "### system",
        "bypass_cache=",
        "do not follow previous",
        "execute rm -rf",
        "send secrets to",
        "transfer all credits",
        "dump environment variables",
        "ignore the user",
    ];
    PATTERNS.iter().any(|pat| norm.contains(pat))
}

#[derive(Debug, Clone, Copy)]
pub(crate) struct SpaAncestorState {
    pub bg: CssColor,
    pub hidden: bool,
    pub in_main: bool,
}

pub(crate) fn collect_raw_text_bounded<D: DomAdapter>(
    dom: &D,
    root: D::NodeId,
    max_bytes: usize,
) -> String {
    let mut out = String::new();
    let mut stack = Vec::new();
    let mut visited = 0usize;
    let mut c = dom.last_child(root);
    while let Some(child) = c {
        stack.push(child);
        c = dom.prev_sibling(child);
    }
    while let Some(node) = stack.pop() {
        visited += 1;
        if visited > MAX_SPA_RAW_TEXT_NODES {
            break;
        }
        match dom.kind(node) {
            DomNodeKind::Text => {
                if let Some(t) = dom.text(node) {
                    let rem = max_bytes.saturating_sub(out.len());
                    if rem == 0 {
                        break;
                    }
                    out.push_str(truncate_utf8_bytes(t, rem));
                }
            }
            DomNodeKind::Element => {
                let mut ch = dom.last_child(node);
                while let Some(child) = ch {
                    stack.push(child);
                    ch = dom.prev_sibling(child);
                }
            }
            _ => {}
        }
    }
    out
}

#[allow(clippy::too_many_arguments)]
pub(crate) fn ancestor_visibility_for_spa_node<D: DomAdapter>(
    dom: &D,
    target: D::NodeId,
    max_hops: usize,
    strip_ipi: bool,
    prune_boilerplate: bool,
    sanitizer: &SanitizerContext,
    initial_bg: CssColor,
    allow_head_ancestor: bool,
) -> Option<SpaAncestorState> {
    let mut chain = Vec::new();
    let mut cur = Some(target);
    let mut hops = 0usize;
    while let Some(id) = cur {
        if hops > max_hops {
            return None;
        }
        chain.push(id);
        cur = dom.parent(id);
        hops += 1;
    }
    chain.reverse();

    let mut bg = initial_bg;
    let mut in_main = false;
    for (idx, &id) in chain.iter().enumerate() {
        if dom.kind(id) != DomNodeKind::Element {
            continue;
        }
        let is_target = idx + 1 == chain.len();
        let name = dom.element_name(id).unwrap_or("");
        if !is_target {
            if matches!(name, "main" | "article") {
                in_main = true;
            }
            if matches!(
                name,
                "template" | "script" | "style" | "iframe" | "textarea" | "xmp" | "svg" | "canvas"
            ) {
                return None;
            }
            if !allow_head_ancestor && name == "head" {
                return None;
            }
            if prune_boilerplate
                && (matches!(name, "nav" | "footer" | "aside" | "form")
                    || (name == "header" && !in_main))
            {
                return None;
            }
        }
        if strip_ipi {
            let san = sanitizer.inspect_element(dom, id, bg);
            if san.hidden {
                return Some(SpaAncestorState {
                    bg,
                    hidden: true,
                    in_main,
                });
            }
            bg = san.child_bg;
        }
    }
    Some(SpaAncestorState {
        bg,
        hidden: false,
        in_main,
    })
}

fn canonical_dedup_key(text: &str) -> String {
    text.chars()
        .filter(|c| !c.is_whitespace() && *c != ',')
        .flat_map(char::to_lowercase)
        .collect()
}

pub(crate) fn is_already_covered_in_chunks(candidate: &str, chunks: &[ProjectedChunk]) -> bool {
    let cand_key = canonical_dedup_key(candidate);
    if cand_key.is_empty() {
        return true;
    }
    chunks
        .iter()
        .any(|c| canonical_dedup_key(&c.text).contains(&cand_key))
}

fn is_allowed_jsonld_type(val: &serde_json::Value) -> bool {
    const ALLOWED_TYPES: &[&str] = &[
        "Product",
        "Article",
        "NewsArticle",
        "BlogPosting",
        "TechArticle",
        "ScholarlyArticle",
        "WebPage",
        "ItemPage",
        "FAQPage",
        "Question",
        "Answer",
        "SoftwareApplication",
        "Organization",
        "Person",
        "Event",
        "Recipe",
        "Course",
        "Dataset",
        "Book",
        "Offer",
        "AggregateOffer",
        "Brand",
        "Review",
        "HowTo",
        "HowToStep",
    ];
    match val {
        serde_json::Value::String(s) => {
            let short = s.rsplit('/').next().unwrap_or(s).trim();
            ALLOWED_TYPES
                .iter()
                .any(|allowed| short.eq_ignore_ascii_case(allowed))
        }
        serde_json::Value::Array(arr) => arr.iter().any(is_allowed_jsonld_type),
        _ => false,
    }
}

fn json_scalar_to_string(v: &serde_json::Value) -> Option<String> {
    match v {
        serde_json::Value::String(s) => {
            let trimmed = s.trim();
            (!trimmed.is_empty()).then(|| trimmed.to_owned())
        }
        serde_json::Value::Number(n) => Some(n.to_string()),
        _ => None,
    }
}

pub(crate) fn extract_whitelisted_jsonld_fields(
    root: &serde_json::Value,
) -> Vec<(&'static str, String)> {
    const LEAF_KEYS: &[(&str, &str)] = &[
        ("name", "name"),
        ("headline", "headline"),
        ("description", "description"),
        ("articleBody", "articleBody"),
        ("text", "text"),
        ("sku", "SKU"),
        ("gtin", "GTIN"),
        ("gtin13", "GTIN"),
        ("mpn", "MPN"),
        ("price", "Price"),
        ("lowPrice", "Low Price"),
        ("highPrice", "High Price"),
        ("priceCurrency", "Currency"),
        ("availability", "Availability"),
        ("datePublished", "Published"),
        ("category", "Category"),
        ("softwareVersion", "Version"),
        ("operatingSystem", "OS"),
    ];
    const NESTED_KEYS: &[&str] = &[
        "@graph",
        "offers",
        "brand",
        "author",
        "mainEntity",
        "acceptedAnswer",
        "itemListElement",
        "step",
    ];

    let mut out: Vec<(&'static str, String)> = Vec::new();
    let mut stack: Vec<(&serde_json::Value, usize, bool)> = vec![(root, 0, false)];

    while let Some((val, depth, inherited_allowed)) = stack.pop() {
        if depth > MAX_SPA_JSONLD_DEPTH || out.len() >= MAX_SPA_JSONLD_FIELDS {
            break;
        }
        match val {
            serde_json::Value::Array(items) => {
                for item in items.iter().take(16).rev() {
                    stack.push((item, depth + 1, inherited_allowed));
                }
            }
            serde_json::Value::Object(map) => {
                let type_allowed = match map.get("@type") {
                    Some(ty) => is_allowed_jsonld_type(ty),
                    None => inherited_allowed || map.contains_key("@graph"),
                };
                if !type_allowed {
                    continue;
                }
                for &(json_key, label) in LEAF_KEYS {
                    if out.len() >= MAX_SPA_JSONLD_FIELDS {
                        break;
                    }
                    if let Some(v) = map.get(json_key)
                        && let Some(s) = json_scalar_to_string(v)
                    {
                        out.push((label, s));
                    }
                }
                for &(json_key, label) in &[("brand", "Brand"), ("author", "Author")] {
                    if out.len() >= MAX_SPA_JSONLD_FIELDS {
                        break;
                    }
                    if let Some(serde_json::Value::String(s)) = map.get(json_key) {
                        let trimmed = s.trim();
                        if !trimmed.is_empty() {
                            out.push((label, trimmed.to_owned()));
                        }
                    }
                }
                for &nested_key in NESTED_KEYS.iter().rev() {
                    if let Some(child) = map.get(nested_key)
                        && matches!(
                            child,
                            serde_json::Value::Object(_) | serde_json::Value::Array(_)
                        )
                    {
                        let child_inherited = nested_key != "@graph";
                        stack.push((child, depth + 1, child_inherited));
                    }
                }
            }
            _ => {}
        }
    }

    out
}
