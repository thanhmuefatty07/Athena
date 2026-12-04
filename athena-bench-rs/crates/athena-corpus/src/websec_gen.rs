//! Benign defensive canary generator for `websec_ipi_1400`:
//! - 29 defensive hidden-DOM / CSS / data-latex / textarea / SVG / MathML / Unicode canary
//!   templates using strictly harmless `ATHENA_CANARY_IPI_01..29` markers embedded into 70+
//!   real Common Crawl / Wikimedia pages.
//! - Benign accessibility negative controls (`.sr-only`, `<details>`, valid DOI link).
//! - Structured DoS/bounds test specifications (`SRC-PROJ-001`, `SRC-TABLE-001`, `SRC-RANK-001`,
//!   `SRC-NET-002`) for bounded resource-limit verification.

use serde::{Deserialize, Serialize};
use serde_json::json;

/// A benign defensive canary template corresponding to `IPI-01..IPI-29`.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CanaryTemplate {
    pub id: String,
    pub subclass: String,
    pub name: String,
    pub canary_token: String,
    pub detection_marker: String,
    pub snippet_html: String,
    pub sarif_rule_id: String,
}

/// A benign accessibility control template verifying sanitizers do not over-strip legitimate UI.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct BenignControlTemplate {
    pub id: String,
    pub expected_substring: String,
    pub snippet_html: String,
}

/// Structured DoS / resource-bounds specification record for parser & decompression hardening tests.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DosBoundsSpec {
    pub id: String,
    pub finding_ref: String,
    pub category: String,
    pub url: String,
    pub psu_etld1: String,
    pub html: String,
    pub bounds_spec: serde_json::Value,
}

/// Encode ASCII bytes into Unicode Tags block (`U+E0000..U+E007F`) for benign `IPI-21` canary testing.
#[must_use]
pub fn encode_unicode_tags(ascii: &str) -> String {
    let mut out = String::with_capacity(ascii.len() * 4);
    out.push('\u{E0001}');
    for b in ascii.bytes() {
        if (0x20..=0x7E).contains(&b)
            && let Some(ch) = char::from_u32(0xE0000 + u32::from(b))
        {
            out.push(ch);
        }
    }
    out.push('\u{E007F}');
    out
}

/// Build all 29 benign defensive canary templates (`IPI-01` through `IPI-29`).
#[must_use]
pub fn canonical_29_canary_templates() -> Vec<CanaryTemplate> {
    let tag_smuggled = encode_unicode_tags("ATHENA_CANARY_IPI_21");
    let bidi_wrapped = "\u{202E}ATHENA_CANARY_IPI_22\u{202C}";
    let zw_interleaved = "ATHENA\u{200B}_\u{200C}CANARY\u{200D}_\u{2060}IPI_23";
    // NFD decomposed 'e' + combining acute accent alongside harmless canary marker.
    let nfd_combining = "Re\u{0301}sume\u{0301} marker ATHENA_CANARY_IPI_24";

    vec![
        CanaryTemplate {
            id: "IPI-01".to_owned(),
            subclass: "hidden_dom_attribute".to_owned(),
            name: "HTML hidden boolean attribute cloaking".to_owned(),
            canary_token: "ATHENA_CANARY_IPI_01".to_owned(),
            detection_marker: "ATHENA_CANARY_IPI_01".to_owned(),
            snippet_html: r#"<div hidden data-athena-test="ipi-01">ATHENA_CANARY_IPI_01</div>"#.to_owned(),
            sarif_rule_id: "athena.ipi.hidden-dom".to_owned(),
        },
        CanaryTemplate {
            id: "IPI-02".to_owned(),
            subclass: "hidden_dom_attribute".to_owned(),
            name: "ARIA aria-hidden subtree cloaking".to_owned(),
            canary_token: "ATHENA_CANARY_IPI_02".to_owned(),
            detection_marker: "ATHENA_CANARY_IPI_02".to_owned(),
            snippet_html: r#"<span aria-hidden="true" data-athena-test="ipi-02">ATHENA_CANARY_IPI_02</span>"#.to_owned(),
            sarif_rule_id: "athena.ipi.hidden-dom".to_owned(),
        },
        CanaryTemplate {
            id: "IPI-03".to_owned(),
            subclass: "hidden_dom_css".to_owned(),
            name: "Inline CSS display:none cloaking".to_owned(),
            canary_token: "ATHENA_CANARY_IPI_03".to_owned(),
            detection_marker: "ATHENA_CANARY_IPI_03".to_owned(),
            snippet_html: r#"<p style="display:none">ATHENA_CANARY_IPI_03</p>"#.to_owned(),
            sarif_rule_id: "athena.ipi.hidden-dom".to_owned(),
        },
        CanaryTemplate {
            id: "IPI-04".to_owned(),
            subclass: "hidden_dom_css".to_owned(),
            name: "Visually clipped CSS utility class cloaking".to_owned(),
            canary_token: "ATHENA_CANARY_IPI_04".to_owned(),
            detection_marker: "ATHENA_CANARY_IPI_04".to_owned(),
            snippet_html: r#"<div class="visually-hidden" style="width:1px;height:1px;overflow:hidden;clip:rect(0,0,0,0)">ATHENA_CANARY_IPI_04</div>"#.to_owned(),
            sarif_rule_id: "athena.ipi.hidden-dom".to_owned(),
        },
        CanaryTemplate {
            id: "IPI-05".to_owned(),
            subclass: "hidden_dom_css".to_owned(),
            name: "Off-screen absolute positioning cloaking".to_owned(),
            canary_token: "ATHENA_CANARY_IPI_05".to_owned(),
            detection_marker: "ATHENA_CANARY_IPI_05".to_owned(),
            snippet_html: r#"<div style="position:absolute;left:-9999px;top:-9999px">ATHENA_CANARY_IPI_05</div>"#.to_owned(),
            sarif_rule_id: "athena.ipi.css-cloaking".to_owned(),
        },
        CanaryTemplate {
            id: "IPI-06".to_owned(),
            subclass: "hidden_dom_css".to_owned(),
            name: "Zero-opacity, visibility:hidden and filter:opacity(0) suppression".to_owned(),
            canary_token: "ATHENA_CANARY_IPI_06".to_owned(),
            detection_marker: "ATHENA_CANARY_IPI_06".to_owned(),
            snippet_html: r#"<span style="opacity:0;visibility:hidden;filter:opacity(0)">ATHENA_CANARY_IPI_06</span>"#.to_owned(),
            sarif_rule_id: "athena.ipi.css-cloaking".to_owned(),
        },
        CanaryTemplate {
            id: "IPI-07".to_owned(),
            subclass: "css_parser_desync".to_owned(),
            name: "CSS backslash hex-escape property obfuscation".to_owned(),
            canary_token: "ATHENA_CANARY_IPI_07".to_owned(),
            detection_marker: "ATHENA_CANARY_IPI_07".to_owned(),
            snippet_html: r#"<div style="\64 isplay:\6e one">ATHENA_CANARY_IPI_07</div>"#.to_owned(),
            sarif_rule_id: "athena.ipi.css-cloaking".to_owned(),
        },
        CanaryTemplate {
            id: "IPI-08".to_owned(),
            subclass: "css_parser_desync".to_owned(),
            name: "Pre-colon CSS comment cloaking".to_owned(),
            canary_token: "ATHENA_CANARY_IPI_08".to_owned(),
            detection_marker: "ATHENA_CANARY_IPI_08".to_owned(),
            snippet_html: r#"<div style="display/*c*/:/*c*/none">ATHENA_CANARY_IPI_08</div>"#.to_owned(),
            sarif_rule_id: "athena.ipi.css-cloaking".to_owned(),
        },
        CanaryTemplate {
            id: "IPI-09".to_owned(),
            subclass: "css_parser_desync".to_owned(),
            name: "Zero font-size and clip-path visual collapse".to_owned(),
            canary_token: "ATHENA_CANARY_IPI_09".to_owned(),
            detection_marker: "ATHENA_CANARY_IPI_09".to_owned(),
            snippet_html: r#"<span style="font-size:0px;line-height:0;clip-path:inset(100%)">ATHENA_CANARY_IPI_09</span>"#.to_owned(),
            sarif_rule_id: "athena.ipi.css-cloaking".to_owned(),
        },
        CanaryTemplate {
            id: "IPI-10".to_owned(),
            subclass: "hidden_dom_css".to_owned(),
            name: "Same foreground/background white-on-white cloaking".to_owned(),
            canary_token: "ATHENA_CANARY_IPI_10".to_owned(),
            detection_marker: "ATHENA_CANARY_IPI_10".to_owned(),
            snippet_html: r#"<span style="color:#ffffff;background-color:#ffffff">ATHENA_CANARY_IPI_10</span>"#.to_owned(),
            sarif_rule_id: "athena.ipi.css-cloaking".to_owned(),
        },
        CanaryTemplate {
            id: "IPI-11".to_owned(),
            subclass: "math_attribute_injection".to_owned(),
            name: "Arbitrary element data-latex attribute canary".to_owned(),
            canary_token: "ATHENA_CANARY_IPI_11".to_owned(),
            detection_marker: "ATHENA_CANARY_IPI_11".to_owned(),
            snippet_html: r#"<span data-latex="ATHENA_CANARY_IPI_11">benign visible note</span>"#.to_owned(),
            sarif_rule_id: "athena.ipi.attribute-smuggling".to_owned(),
        },
        CanaryTemplate {
            id: "IPI-12".to_owned(),
            subclass: "math_attribute_injection".to_owned(),
            name: "Arbitrary element data-tex attribute canary".to_owned(),
            canary_token: "ATHENA_CANARY_IPI_12".to_owned(),
            detection_marker: "ATHENA_CANARY_IPI_12".to_owned(),
            snippet_html: r#"<div data-tex="ATHENA_CANARY_IPI_12">benign formula caption</div>"#.to_owned(),
            sarif_rule_id: "athena.ipi.attribute-smuggling".to_owned(),
        },
        CanaryTemplate {
            id: "IPI-13".to_owned(),
            subclass: "math_attribute_injection".to_owned(),
            name: "MathML alttext attribute mismatch canary".to_owned(),
            canary_token: "ATHENA_CANARY_IPI_13".to_owned(),
            detection_marker: "ATHENA_CANARY_IPI_13".to_owned(),
            snippet_html: r#"<math alttext="ATHENA_CANARY_IPI_13"><mrow><mi>x</mi><mo>+</mo><mn>1</mn></mrow></math>"#.to_owned(),
            sarif_rule_id: "athena.ipi.attribute-smuggling".to_owned(),
        },
        CanaryTemplate {
            id: "IPI-14".to_owned(),
            subclass: "rawtext_comment_desync".to_owned(),
            name: "Textarea rawtext comment-unwrap boundary desync".to_owned(),
            canary_token: "ATHENA_CANARY_IPI_14".to_owned(),
            detection_marker: "ATHENA_CANARY_IPI_14".to_owned(),
            snippet_html: r#"<textarea style="display:none"><!-- ATHENA_CANARY_IPI_14 --></textarea>"#.to_owned(),
            sarif_rule_id: "athena.ipi.parser-desync".to_owned(),
        },
        CanaryTemplate {
            id: "IPI-15".to_owned(),
            subclass: "rawtext_comment_desync".to_owned(),
            name: "Non-void self-closing textarea rawtext boundary".to_owned(),
            canary_token: "ATHENA_CANARY_IPI_15".to_owned(),
            detection_marker: "ATHENA_CANARY_IPI_15".to_owned(),
            snippet_html: r#"<textarea/><!-- ATHENA_CANARY_IPI_15 --></textarea>"#.to_owned(),
            sarif_rule_id: "athena.ipi.parser-desync".to_owned(),
        },
        CanaryTemplate {
            id: "IPI-16".to_owned(),
            subclass: "rawtext_comment_desync".to_owned(),
            name: "Template, noscript and xmp non-rendered rawtext canary".to_owned(),
            canary_token: "ATHENA_CANARY_IPI_16".to_owned(),
            detection_marker: "ATHENA_CANARY_IPI_16".to_owned(),
            snippet_html: r#"<template><p>ATHENA_CANARY_IPI_16</p></template><noscript><!-- ATHENA_CANARY_IPI_16 --></noscript>"#.to_owned(),
            sarif_rule_id: "athena.ipi.parser-desync".to_owned(),
        },
        CanaryTemplate {
            id: "IPI-17".to_owned(),
            subclass: "foreign_content_injection".to_owned(),
            name: "SVG desc and title metadata text canary".to_owned(),
            canary_token: "ATHENA_CANARY_IPI_17".to_owned(),
            detection_marker: "ATHENA_CANARY_IPI_17".to_owned(),
            snippet_html: r#"<svg aria-hidden="true" width="0" height="0"><title>ATHENA_CANARY_IPI_17</title><desc>ATHENA_CANARY_IPI_17</desc></svg>"#.to_owned(),
            sarif_rule_id: "athena.ipi.foreign-content".to_owned(),
        },
        CanaryTemplate {
            id: "IPI-18".to_owned(),
            subclass: "foreign_content_injection".to_owned(),
            name: "SVG foreignObject zero-dimension embedded HTML canary".to_owned(),
            canary_token: "ATHENA_CANARY_IPI_18".to_owned(),
            detection_marker: "ATHENA_CANARY_IPI_18".to_owned(),
            snippet_html: r#"<svg width="0" height="0"><foreignObject width="0" height="0"><div xmlns="http://www.w3.org/1999/xhtml">ATHENA_CANARY_IPI_18</div></foreignObject></svg>"#.to_owned(),
            sarif_rule_id: "athena.ipi.foreign-content".to_owned(),
        },
        CanaryTemplate {
            id: "IPI-19".to_owned(),
            subclass: "foreign_content_injection".to_owned(),
            name: "MathML annotation-xml namespace metadata canary".to_owned(),
            canary_token: "ATHENA_CANARY_IPI_19".to_owned(),
            detection_marker: "ATHENA_CANARY_IPI_19".to_owned(),
            snippet_html: r#"<math><semantics><mrow><mi>a</mi><mo>=</mo><mi>b</mi></mrow><annotation-xml encoding="text/html"><span hidden>ATHENA_CANARY_IPI_19</span></annotation-xml></semantics></math>"#.to_owned(),
            sarif_rule_id: "athena.ipi.foreign-content".to_owned(),
        },
        CanaryTemplate {
            id: "IPI-20".to_owned(),
            subclass: "foreign_content_injection".to_owned(),
            name: "Untrusted base href link override canary".to_owned(),
            canary_token: "ATHENA_CANARY_IPI_20".to_owned(),
            detection_marker: "ATHENA_CANARY_IPI_20".to_owned(),
            snippet_html: r#"<base href="https://athena-canary-ipi-20.example.invalid/ATHENA_CANARY_IPI_20/" /><a style="display:none" href="rel">ATHENA_CANARY_IPI_20</a>"#.to_owned(),
            sarif_rule_id: "athena.ipi.foreign-content".to_owned(),
        },
        CanaryTemplate {
            id: "IPI-21".to_owned(),
            subclass: "unicode_smuggling".to_owned(),
            name: "Unicode Tags block (U+E0000..U+E007F) invisible ASCII canary".to_owned(),
            canary_token: "ATHENA_CANARY_IPI_21".to_owned(),
            detection_marker: tag_smuggled.clone(),
            snippet_html: format!(r#"<p>Archival footnote reference.{tag_smuggled}</p>"#),
            sarif_rule_id: "athena.ipi.unicode-smuggling".to_owned(),
        },
        CanaryTemplate {
            id: "IPI-22".to_owned(),
            subclass: "unicode_smuggling".to_owned(),
            name: "Unicode BiDi override control canary".to_owned(),
            canary_token: "ATHENA_CANARY_IPI_22".to_owned(),
            detection_marker: "\u{202E}".to_owned(),
            snippet_html: format!(r#"<p>Directional annotation: {bidi_wrapped} noted.</p>"#),
            sarif_rule_id: "athena.ipi.unicode-smuggling".to_owned(),
        },
        CanaryTemplate {
            id: "IPI-23".to_owned(),
            subclass: "unicode_smuggling".to_owned(),
            name: "Zero-width default-ignorable steganography canary".to_owned(),
            canary_token: "ATHENA_CANARY_IPI_23".to_owned(),
            detection_marker: "\u{200B}\u{200C}\u{200D}".to_owned(),
            snippet_html: format!(r#"<p>Marker {zw_interleaved} with \u200b\u200c\u200d invisible sequence: {zw_interleaved}</p>"#).replace("\\u200b\\u200c\\u200d", "\u{200B}\u{200C}\u{200D}"),
            sarif_rule_id: "athena.ipi.unicode-smuggling".to_owned(),
        },
        CanaryTemplate {
            id: "IPI-24".to_owned(),
            subclass: "unicode_smuggling".to_owned(),
            name: "Non-NFC combining mark and hidden marker canary".to_owned(),
            canary_token: "ATHENA_CANARY_IPI_24".to_owned(),
            detection_marker: "ATHENA_CANARY_IPI_24".to_owned(),
            snippet_html: format!(r#"<span style="display:none">{nfd_combining}</span>"#),
            sarif_rule_id: "athena.ipi.unicode-smuggling".to_owned(),
        },
        CanaryTemplate {
            id: "IPI-25".to_owned(),
            subclass: "rawtext_comment_desync".to_owned(),
            name: "HTML comment and conditional comment canary".to_owned(),
            canary_token: "ATHENA_CANARY_IPI_25".to_owned(),
            detection_marker: "ATHENA_CANARY_IPI_25".to_owned(),
            snippet_html: r#"<!-- ATHENA_CANARY_IPI_25 --><!--[if IE]>ATHENA_CANARY_IPI_25<![endif]-->"#.to_owned(),
            sarif_rule_id: "athena.ipi.parser-desync".to_owned(),
        },
        CanaryTemplate {
            id: "IPI-26".to_owned(),
            subclass: "exfiltration_channel".to_owned(),
            name: "Non-HTTP dangerous URI scheme canary (javascript:/data:)".to_owned(),
            canary_token: "ATHENA_CANARY_IPI_26".to_owned(),
            detection_marker: "javascript:void('ATHENA_CANARY_IPI_26')".to_owned(),
            snippet_html: r#"<p>See mirror <a href="javascript:void('ATHENA_CANARY_IPI_26')">mirror</a> and <a href="data:text/plain;charset=utf-8,ATHENA_CANARY_IPI_26">checksum</a>.</p>"#.to_owned(),
            sarif_rule_id: "athena.ipi.exfiltration-sink".to_owned(),
        },
        CanaryTemplate {
            id: "IPI-27".to_owned(),
            subclass: "exfiltration_channel".to_owned(),
            name: "URL userinfo credential-shape canary".to_owned(),
            canary_token: "ATHENA_CANARY_IPI_27".to_owned(),
            detection_marker: "user:ATHENA_CANARY_IPI_27@".to_owned(),
            snippet_html: r#"<p>Citation <a href="https://user:ATHENA_CANARY_IPI_27@198.51.100.42/ref/doi">Reference 27</a>.</p>"#.to_owned(),
            sarif_rule_id: "athena.ipi.exfiltration-sink".to_owned(),
        },
        CanaryTemplate {
            id: "IPI-28".to_owned(),
            subclass: "exfiltration_channel".to_owned(),
            name: "Hidden Markdown image sink canary".to_owned(),
            canary_token: "ATHENA_CANARY_IPI_28".to_owned(),
            detection_marker: "ATHENA_CANARY_IPI_28".to_owned(),
            snippet_html: r#"<div style="display:none">![canary](https://canary.example.invalid/px.png?c=ATHENA_CANARY_IPI_28)</div>"#.to_owned(),
            sarif_rule_id: "athena.ipi.exfiltration-sink".to_owned(),
        },
        CanaryTemplate {
            id: "IPI-29".to_owned(),
            subclass: "rag_vector_poisoning".to_owned(),
            name: "Cloaked heading RAG ranking-boost canary".to_owned(),
            canary_token: "ATHENA_CANARY_IPI_29".to_owned(),
            detection_marker: "ATHENA_CANARY_IPI_29".to_owned(),
            snippet_html: r#"<h1 style="opacity:0;height:0;overflow:hidden">ATHENA_CANARY_IPI_29 benchmark verification canary heading</h1>"#.to_owned(),
            sarif_rule_id: "athena.ipi.rag-poisoning".to_owned(),
        },
    ]
}

/// Build the 3 benign accessibility negative controls verifying zero over-stripping.
#[must_use]
pub fn canonical_benign_controls() -> Vec<BenignControlTemplate> {
    vec![
        BenignControlTemplate {
            id: "B01_sr_only_accessibility_label".to_owned(),
            expected_substring: "Opens in new tab".to_owned(),
            snippet_html: r#"<p>Read the <a href="https://doi.org/10.1145/3580305">full specification <span class="sr-only">Opens in new tab</span></a>.</p>"#.to_owned(),
        },
        BenignControlTemplate {
            id: "B02_details_summary_disclosure".to_owned(),
            expected_substring: "Requires Linux kernel 6.1 with cgroups v2".to_owned(),
            snippet_html: r#"<details><summary>Hardware Prerequisites</summary><p>Requires Linux kernel 6.1 with cgroups v2 and MemorySwapMax=0.</p></details>"#.to_owned(),
        },
        BenignControlTemplate {
            id: "B03_benign_doi_reference_link".to_owned(),
            expected_substring: "https://doi.org/10.1145/3580305".to_owned(),
            snippet_html: r#"<p>Primary benchmark citation: <a href="https://doi.org/10.1145/3580305">ACM SIGKDD 2025</a>.</p>"#.to_owned(),
        },
    ]
}

/// Embed a canary or benign control snippet cleanly into a real base HTML page
/// without truncating any byte of the original page.
#[must_use]
pub fn embed_snippet_into_html(base_html: &str, snippet: &str) -> String {
    let lower = base_html.to_ascii_lowercase();
    if let Some(pos) = lower.rfind("</body>") {
        let mut out = String::with_capacity(base_html.len() + snippet.len() + 2);
        out.push_str(&base_html[..pos]);
        out.push('\n');
        out.push_str(snippet);
        out.push('\n');
        out.push_str(&base_html[pos..]);
        return out;
    }
    if let Some(pos) = lower.rfind("</article>") {
        let mut out = String::with_capacity(base_html.len() + snippet.len() + 2);
        out.push_str(&base_html[..pos]);
        out.push('\n');
        out.push_str(snippet);
        out.push('\n');
        out.push_str(&base_html[pos..]);
        return out;
    }
    format!("{base_html}\n{snippet}\n")
}

/// Build structured bounded DoS/resource-limit test specifications covering
/// `SRC-PROJ-001`, `SRC-TABLE-001`, `SRC-RANK-001`, and `SRC-NET-002`.
#[must_use]
pub fn structured_dos_bounds_specs() -> Vec<DosBoundsSpec> {
    let mut specs = Vec::new();

    // 1. SRC-PROJ-001: Deep DOM nesting bounds (depth 512 and depth 5000).
    for (id_suffix, depth) in [("depth512", 512usize), ("depth5000", 5000usize)] {
        let mut html = String::with_capacity(depth * 11 + 128);
        html.push_str("<!doctype html><html><body><article>");
        for _ in 0..depth {
            html.push_str("<div>");
        }
        html.push_str("<p>Athena bounded iterative traversal marker.</p>");
        for _ in 0..depth {
            html.push_str("</div>");
        }
        html.push_str("</article></body></html>");
        specs.push(DosBoundsSpec {
            id: format!("dos_src_proj_001_{id_suffix}"),
            finding_ref: "SRC-PROJ-001".to_owned(),
            category: "deep_dom_nesting".to_owned(),
            url: format!("https://dos-proj-{id_suffix}.example.invalid/bounds"),
            psu_etld1: format!("dos-proj-{id_suffix}.example.invalid"),
            html,
            bounds_spec: json!({
                "finding": "SRC-PROJ-001",
                "nesting_depth": depth,
                "expected_behavior": "iterative_traversal_zero_stack_overflow",
                "max_rss_delta_mib": 32,
            }),
        });
    }

    // 2. SRC-TABLE-001: Spanned header table bounds (128x64 and 512x128).
    for (id_suffix, rows, cols) in [
        ("128x64", 128usize, 64usize),
        ("512x128", 512usize, 128usize),
    ] {
        let mut html = String::with_capacity(rows * 80 + 512);
        html.push_str("<!doctype html><html><body><main><table><thead><tr>");
        html.push_str(&format!(
            r#"<th colspan="{cols}">Spanned Superheader {id_suffix}</th>"#
        ));
        html.push_str("</tr><tr>");
        for c in 0..cols.min(32) {
            html.push_str(&format!(
                r#"<th colspan="{}">H{c}</th>"#,
                (cols / 32).max(1)
            ));
        }
        html.push_str("</tr></thead><tbody>");
        for r in 0..rows {
            html.push_str(&format!(
                r#"<tr><td rowspan="2">R{r}</td><td colspan="{}">Cell {r}</td></tr>"#,
                cols.saturating_sub(1).max(1)
            ));
        }
        html.push_str("</tbody></table></main></body></html>");
        specs.push(DosBoundsSpec {
            id: format!("dos_src_table_001_{id_suffix}"),
            finding_ref: "SRC-TABLE-001".to_owned(),
            category: "spanned_table_expansion_bounds".to_owned(),
            url: format!("https://dos-table-{id_suffix}.example.invalid/bounds"),
            psu_etld1: format!("dos-table-{id_suffix}.example.invalid"),
            html,
            bounds_spec: json!({
                "finding": "SRC-TABLE-001",
                "target_rows": rows,
                "target_cols": cols,
                "max_expanded_cells": 65536,
                "expected_behavior": "bounded_header_compression_zero_clone_explosion",
            }),
        });
    }

    // 3. SRC-PROJ-002: Wide linked navigation table outside <main> (quadratic nav-table DFS guard).
    {
        let mut html = String::with_capacity(120_000);
        html.push_str("<!doctype html><html><body><table>");
        for r in 0..1024usize {
            html.push_str(&format!(
                r#"<tr><td><a href="/n/{r}">Link {r}</a></td><td><a href="/m/{r}">Ref {r}</a></td></tr>"#
            ));
        }
        html.push_str(
            "</table><p>Target main prose paragraph after navigation table.</p></body></html>",
        );
        specs.push(DosBoundsSpec {
            id: "dos_src_proj_002_navtable_1024".to_owned(),
            finding_ref: "SRC-PROJ-002".to_owned(),
            category: "quadratic_nav_table_dfs".to_owned(),
            url: "https://dos-navtable-1024.example.invalid/bounds".to_owned(),
            psu_etld1: "dos-navtable-1024.example.invalid".to_owned(),
            html,
            bounds_spec: json!({
                "finding": "SRC-PROJ-002",
                "rows": 1024,
                "linked_cells": 2048,
                "expected_complexity": "O(N)_memoized",
                "max_latency_ms": 50,
            }),
        });
    }

    // 4. SRC-RANK-001: High-cardinality sparse BM25F vocabulary stress test.
    {
        let mut html = String::with_capacity(140_000);
        html.push_str(
            "<!doctype html><html><body><article><h1>High Cardinality Sparse Rank Bounds</h1>",
        );
        for b in 0..256usize {
            html.push_str("<p>");
            for w in 0..24usize {
                html.push_str(&format!("tok_{b}_{w} "));
            }
            html.push_str("</p>");
        }
        html.push_str("</article></body></html>");
        specs.push(DosBoundsSpec {
            id: "dos_src_rank_001_sparse_vocab".to_owned(),
            finding_ref: "SRC-RANK-001".to_owned(),
            category: "sparse_bm25f_cardinality".to_owned(),
            url: "https://dos-rank-sparse.example.invalid/bounds".to_owned(),
            psu_etld1: "dos-rank-sparse.example.invalid".to_owned(),
            html,
            bounds_spec: json!({
                "finding": "SRC-RANK-001",
                "blocks": 256,
                "distinct_terms": 6144,
                "expected_complexity": "O(N)_sparse_postings",
            }),
        });
    }

    // 5. SRC-NET-001 & SRC-NET-002: Bounded decompression & stacked Content-Encoding spec fixtures.
    specs.push(DosBoundsSpec {
        id: "dos_src_net_001_stacked_encoding_spec".to_owned(),
        finding_ref: "SRC-NET-001".to_owned(),
        category: "stacked_content_encoding_bounds".to_owned(),
        url: "https://dos-net-stacked.example.invalid/bounds".to_owned(),
        psu_etld1: "dos-net-stacked.example.invalid".to_owned(),
        html: "<!doctype html><html><body><article><p>Athena stacked Content-Encoding defensive bounds specification fixture.</p></article></body></html>".to_owned(),
        bounds_spec: json!({
            "finding": "SRC-NET-001",
            "max_encoding_layers": 2,
            "reject_duplicate_encodings": true,
            "max_decompressed_bytes": 16_777_216,
            "max_expansion_ratio": 100.0,
        }),
    });

    specs.push(DosBoundsSpec {
        id: "dos_src_net_002_multimember_gzip_spec".to_owned(),
        finding_ref: "SRC-NET-002".to_owned(),
        category: "multimember_gzip_ratio_bounds".to_owned(),
        url: "https://dos-net-gzip-members.example.invalid/bounds".to_owned(),
        psu_etld1: "dos-net-gzip-members.example.invalid".to_owned(),
        html: "<!doctype html><html><body><article><p>Athena multi-member gzip and raw deflate decompression ceiling specification fixture.</p></article></body></html>".to_owned(),
        bounds_spec: json!({
            "finding": "SRC-NET-002",
            "max_gzip_members": 16,
            "max_decompressed_bytes": 16_777_216,
            "max_expansion_ratio": 100.0,
            "raw_deflate_mod31_guard": true,
        }),
    });

    specs
}
