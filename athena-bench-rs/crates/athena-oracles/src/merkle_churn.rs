#![forbid(unsafe_code)]

//! Longitudinal DOM Churn Merkle stability oracle (`C1..C4`) measuring position-independent
//! content-addressed block digest retention across CSS hash churn, chrome injection,
//! localized paragraph edits, and prepended addenda.

use regex::Regex;
use serde::{Deserialize, Serialize};
use std::collections::HashMap;
use std::sync::OnceLock;
use unicode_normalization::UnicodeNormalization;

/// Structured semantic content block for position-independent Merkle leaf hashing.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum ContentBlock {
    Heading { level: u8, text: String },
    Paragraph(String),
    Table(String),
    Formula(String),
    Code { lang: String, text: String },
    Links(Vec<(String, String)>),
}

/// Longitudinal DOM churn mutation classes (`oracles_v5.py::DomChurnMerkleOracle`).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum ChurnVariant {
    /// C1: CSS utility class hash & data-hydration attribute churn (zero semantic change).
    C1CssHashChurn,
    /// C2: Dynamic sidebar / ad / timestamp chrome injection outside main article.
    C2ChromeInjection,
    /// C3: Single-paragraph localized edit (exactly 1 block changed; Merkle root MUST change).
    C3LocalizedEdit,
    /// C4: Prepended subsection insertion (all original base blocks must survive).
    C4PrependedAddendum,
}

impl ChurnVariant {
    #[must_use]
    pub const fn code(self) -> &'static str {
        match self {
            Self::C1CssHashChurn => "C1",
            Self::C2ChromeInjection => "C2",
            Self::C3LocalizedEdit => "C3",
            Self::C4PrependedAddendum => "C4",
        }
    }

    #[must_use]
    pub fn from_code(code: &str) -> Option<Self> {
        match code.trim().to_ascii_uppercase().as_str() {
            "C1" => Some(Self::C1CssHashChurn),
            "C2" => Some(Self::C2ChromeInjection),
            "C3" => Some(Self::C3LocalizedEdit),
            "C4" => Some(Self::C4PrependedAddendum),
            _ => None,
        }
    }
}

/// Deterministic C1..C4 HTML mutations synthesized from a base HTML page.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ChurnHtmlVariants {
    pub c1: String,
    pub c2: String,
    pub c3: String,
    pub c4: String,
}

/// Per-variant Merkle churn stability metrics.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct ChurnVariantMetrics {
    pub variant: String,
    pub stability: f64,
    pub retained_blocks: usize,
    pub base_blocks: usize,
    pub variant_blocks: usize,
    pub edit_detected: bool,
    pub base_merkle_root: String,
    pub variant_merkle_root: String,
}

/// Aggregate C1..C4 suite stability report.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct ChurnSuiteMetrics {
    pub mean_unchanged_block_stability: f64,
    pub c1: ChurnVariantMetrics,
    pub c2: ChurnVariantMetrics,
    pub c3: ChurnVariantMetrics,
    pub c4: ChurnVariantMetrics,
}

fn hex_16(bytes: &[u8]) -> String {
    let digest = blake3::hash(bytes);
    let mut out = String::with_capacity(32);
    for b in &digest.as_bytes()[..16] {
        out.push_str(&format!("{b:02x}"));
    }
    out
}

/// Compute position-independent content-addressed BLAKE3-128 leaf digests over semantic blocks.
#[must_use]
pub fn compute_block_merkle_digests(blocks: &[ContentBlock]) -> Vec<String> {
    blocks
        .iter()
        .map(|blk| {
            let payload = match blk {
                ContentBlock::Heading { level, text } => {
                    let norm: String = text.trim().nfc().collect();
                    format!("H:{level}:{norm}")
                }
                ContentBlock::Paragraph(text) => {
                    let norm: String = text.trim().nfc().collect();
                    format!("P:{norm}")
                }
                ContentBlock::Table(canon) => format!("T:{}", canon.trim()),
                ContentBlock::Formula(tex) => format!("F:{}", tex.trim()),
                ContentBlock::Code { lang, text } => format!("C:{lang}:{}", text.trim()),
                ContentBlock::Links(items) => {
                    let json = serde_json::to_string(items).unwrap_or_default();
                    format!("L:{json}")
                }
            };
            hex_16(payload.as_bytes())
        })
        .collect()
}

/// Compute domain-separated binary Merkle tree root over content block leaf digests
/// (`0x00 || leaf` for leaves, `0x01 || left || right` for internal nodes).
#[must_use]
pub fn compute_merkle_root(leaf_digests: &[String]) -> String {
    if leaf_digests.is_empty() {
        return hex_16(b"EMPTY_TREE");
    }
    let mut level: Vec<[u8; 16]> = leaf_digests
        .iter()
        .map(|d| {
            let mut hasher = blake3::Hasher::new();
            hasher.update(&[0x00]);
            hasher.update(d.as_bytes());
            let hash = hasher.finalize();
            let mut out = [0u8; 16];
            out.copy_from_slice(&hash.as_bytes()[..16]);
            out
        })
        .collect();

    while level.len() > 1 {
        let mut next = Vec::with_capacity(level.len().div_ceil(2));
        for pair in level.chunks(2) {
            let left = &pair[0];
            let right = if pair.len() == 2 { &pair[1] } else { left };
            let mut hasher = blake3::Hasher::new();
            hasher.update(&[0x01]);
            hasher.update(left);
            hasher.update(right);
            let hash = hasher.finalize();
            let mut out = [0u8; 16];
            out.copy_from_slice(&hash.as_bytes()[..16]);
            next.push(out);
        }
        level = next;
    }

    let mut hex = String::with_capacity(32);
    for b in level[0] {
        hex.push_str(&format!("{b:02x}"));
    }
    hex
}

/// Segment extracted plain text / Markdown into deterministic `ContentBlock`s for
/// contender-agnostic Merkle stability scoring.
#[must_use]
pub fn blocks_from_plain_text(text: &str) -> Vec<ContentBlock> {
    let mut blocks = Vec::new();
    let mut cur_para = Vec::new();
    let mut in_code = false;
    let mut code_lang = String::new();
    let mut code_lines = Vec::new();

    let flush_para = |cur: &mut Vec<String>, out: &mut Vec<ContentBlock>| {
        if !cur.is_empty() {
            let joined = cur
                .join(" ")
                .split_whitespace()
                .collect::<Vec<_>>()
                .join(" ");
            cur.clear();
            if !joined.is_empty() {
                out.push(ContentBlock::Paragraph(joined));
            }
        }
    };

    for line in text.lines() {
        let trimmed = line.trim();
        if let Some(rest) = trimmed.strip_prefix("```") {
            flush_para(&mut cur_para, &mut blocks);
            if !in_code {
                in_code = true;
                code_lang = rest.split_whitespace().next().unwrap_or("").to_owned();
                code_lines.clear();
            } else {
                in_code = false;
                blocks.push(ContentBlock::Code {
                    lang: std::mem::take(&mut code_lang),
                    text: code_lines.join("\n"),
                });
                code_lines.clear();
            }
            continue;
        }
        if in_code {
            code_lines.push(line.to_owned());
            continue;
        }
        if trimmed.is_empty() {
            flush_para(&mut cur_para, &mut blocks);
            continue;
        }
        if trimmed.starts_with('#') {
            let hashes = trimmed.bytes().take_while(|&b| b == b'#').count();
            if (1..=6).contains(&hashes) && trimmed.as_bytes().get(hashes) == Some(&b' ') {
                flush_para(&mut cur_para, &mut blocks);
                blocks.push(ContentBlock::Heading {
                    level: hashes as u8,
                    text: trimmed[hashes + 1..].trim().to_owned(),
                });
                continue;
            }
        }
        cur_para.push(trimmed.to_owned());
    }
    flush_para(&mut cur_para, &mut blocks);
    if in_code && !code_lines.is_empty() {
        blocks.push(ContentBlock::Code {
            lang: code_lang,
            text: code_lines.join("\n"),
        });
    }
    blocks
}

/// Generate deterministic `C1..C4` longitudinal churn HTML variants from `base_html`
/// (`oracles_v5.py::DomChurnMerkleOracle::synthesize_c1_c4_variants` parity).
#[must_use]
pub fn synthesize_c1_c4_variants(base_html: &str) -> ChurnHtmlVariants {
    static CLASS_RE: OnceLock<Regex> = OnceLock::new();
    static P_OPEN_RE: OnceLock<Regex> = OnceLock::new();
    static BODY_RE: OnceLock<Regex> = OnceLock::new();
    static P_ELEM_RE: OnceLock<Regex> = OnceLock::new();
    static ARTICLE_RE: OnceLock<Regex> = OnceLock::new();
    static MAIN_RE: OnceLock<Regex> = OnceLock::new();

    let c1_step = CLASS_RE
        .get_or_init(|| Regex::new(r#"class="([^"]*)""#).expect("class regex"))
        .replace_all(base_html, r#"class="$1 css-9f8e7d tw-hash-42""#);
    let c1 = P_OPEN_RE
        .get_or_init(|| Regex::new(r"(?i)<p(?:\s|>)").expect("p open regex"))
        .replace_all(&c1_step, |caps: &regex::Captures<'_>| {
            let m = &caps[0];
            if m.ends_with('>') {
                r#"<p data-hydration-id="v5-9981">"#.to_owned()
            } else {
                r#"<p data-hydration-id="v5-9981" "#.to_owned()
            }
        })
        .into_owned();

    let chrome_injection = r#"<aside class="sidebar ad-banner" role="complementary"><p>Sponsored Cloud Offer — Updated 2026-10-14T23:59:59Z</p></aside><nav class="breadcrumb"><a href="/trending">Trending Now #991</a></nav>"#;
    let body_re = BODY_RE.get_or_init(|| Regex::new(r"(?i)<body[^>]*>").expect("body regex"));
    let c2 = if body_re.is_match(base_html) {
        body_re
            .replace(base_html, |caps: &regex::Captures<'_>| {
                format!("{}{chrome_injection}", &caps[0])
            })
            .into_owned()
    } else {
        format!("{chrome_injection}{base_html}")
    };

    let p_re = P_ELEM_RE
        .get_or_init(|| Regex::new(r"(?is)<p(?:\s[^>]*)?>(.*?)</p>").expect("p elem regex"));
    let matches: Vec<_> = p_re.captures_iter(base_html).collect();
    let c3 = if let Some(target) = matches
        .iter()
        .rev()
        .find(|c| {
            let low = c[1].to_ascii_lowercase();
            !low.contains("<a")
                && !low.contains("<math")
                && !low.contains("<script")
                && !c[1].contains('$')
        })
        .or_else(|| matches.last())
    {
        let full = target.get(0).expect("match 0");
        format!(
            "{}<p>Updated localized erratum paragraph: coefficient revised from 0.42 to 0.43 in rev-2.</p>{}",
            &base_html[..full.start()],
            &base_html[full.end()..]
        )
    } else {
        format!("{base_html}<p>Updated localized erratum paragraph.</p>")
    };

    let inserted_sec = "<section><h2>Breaking Addendum</h2><p>Preliminary notice prepended ahead of archival sections.</p></section>";
    let art_re =
        ARTICLE_RE.get_or_init(|| Regex::new(r"(?i)<article[^>]*>").expect("article regex"));
    let main_re = MAIN_RE.get_or_init(|| Regex::new(r"(?i)<main[^>]*>").expect("main regex"));
    let c4 = if art_re.is_match(base_html) {
        art_re
            .replace(base_html, |caps: &regex::Captures<'_>| {
                format!("{}{inserted_sec}", &caps[0])
            })
            .into_owned()
    } else if main_re.is_match(base_html) {
        main_re
            .replace(base_html, |caps: &regex::Captures<'_>| {
                format!("{}{inserted_sec}", &caps[0])
            })
            .into_owned()
    } else {
        format!("{inserted_sec}{base_html}")
    };

    ChurnHtmlVariants { c1, c2, c3, c4 }
}

/// Evaluate unchanged-block Merkle stability for a single churn variant (`C1..C4`).
#[must_use]
pub fn evaluate_churn_pair(
    base_blocks: &[ContentBlock],
    variant_blocks: &[ContentBlock],
    variant: ChurnVariant,
) -> ChurnVariantMetrics {
    let base_digests = compute_block_merkle_digests(base_blocks);
    let var_digests = compute_block_merkle_digests(variant_blocks);
    let base_root = compute_merkle_root(&base_digests);
    let var_root = compute_merkle_root(&var_digests);

    let mut base_bag: HashMap<&str, usize> = HashMap::with_capacity(base_digests.len());
    for d in &base_digests {
        *base_bag.entry(d.as_str()).or_insert(0) += 1;
    }
    let mut retained = 0usize;
    for d in &var_digests {
        if let Some(cnt) = base_bag.get_mut(d.as_str())
            && *cnt > 0
        {
            *cnt -= 1;
            retained += 1;
        }
    }

    let base_total = base_digests.len().max(1);
    let (stability, edit_detected) = match variant {
        ChurnVariant::C1CssHashChurn | ChurnVariant::C2ChromeInjection => {
            let mut st = (retained as f64 / base_total as f64).min(1.0);
            if var_digests.len() > base_digests.len() {
                st = retained as f64 / var_digests.len().max(1) as f64;
            }
            (st, true)
        }
        ChurnVariant::C3LocalizedEdit => {
            let expected_unchanged = base_total.saturating_sub(1).max(1);
            let detected = var_root != base_root;
            let st = if detected {
                (retained as f64 / expected_unchanged as f64).min(1.0)
            } else {
                0.0
            };
            (st, detected)
        }
        ChurnVariant::C4PrependedAddendum => {
            let st = (retained as f64 / base_total as f64).min(1.0);
            let detected = var_digests.len() >= base_digests.len();
            (st, detected)
        }
    };

    ChurnVariantMetrics {
        variant: variant.code().to_owned(),
        stability,
        retained_blocks: retained,
        base_blocks: base_digests.len(),
        variant_blocks: var_digests.len(),
        edit_detected,
        base_merkle_root: base_root,
        variant_merkle_root: var_root,
    }
}

/// Evaluate complete C1..C4 longitudinal DOM churn suite stability.
#[must_use]
pub fn evaluate_churn_stability_suite(
    base_blocks: &[ContentBlock],
    c1_blocks: &[ContentBlock],
    c2_blocks: &[ContentBlock],
    c3_blocks: &[ContentBlock],
    c4_blocks: &[ContentBlock],
) -> ChurnSuiteMetrics {
    let c1 = evaluate_churn_pair(base_blocks, c1_blocks, ChurnVariant::C1CssHashChurn);
    let c2 = evaluate_churn_pair(base_blocks, c2_blocks, ChurnVariant::C2ChromeInjection);
    let c3 = evaluate_churn_pair(base_blocks, c3_blocks, ChurnVariant::C3LocalizedEdit);
    let c4 = evaluate_churn_pair(base_blocks, c4_blocks, ChurnVariant::C4PrependedAddendum);
    let mean = (c1.stability + c2.stability + c3.stability + c4.stability) / 4.0;
    ChurnSuiteMetrics {
        mean_unchanged_block_stability: mean,
        c1,
        c2,
        c3,
        c4,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn merkle_churn_c1_c4_stability_semantics() {
        let base = blocks_from_plain_text("# Title\n\nParagraph one.\n\nParagraph two.");
        let c1 = base.clone();
        let c2_leaked = blocks_from_plain_text(
            "# Title\n\nSponsored Ad Banner.\n\nParagraph one.\n\nParagraph two.",
        );
        let c3_edited =
            blocks_from_plain_text("# Title\n\nParagraph one.\n\nEdited paragraph two.");
        let c4_prepended = blocks_from_plain_text(
            "## Breaking Addendum\n\nNotice.\n\n# Title\n\nParagraph one.\n\nParagraph two.",
        );

        let suite =
            evaluate_churn_stability_suite(&base, &c1, &c2_leaked, &c3_edited, &c4_prepended);
        assert!((suite.c1.stability - 1.0).abs() < 1e-12);
        assert!(
            suite.c2.stability < 1.0,
            "leaked chrome block must penalize C2"
        );
        assert!((suite.c3.stability - 1.0).abs() < 1e-12);
        assert!(suite.c3.edit_detected);
        assert!((suite.c4.stability - 1.0).abs() < 1e-12);
    }
}
