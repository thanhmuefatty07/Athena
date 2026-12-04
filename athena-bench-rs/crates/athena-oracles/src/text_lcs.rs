#![forbid(unsafe_code)]

//! Untruncated UAX #29 tokenization, multi-limb bit-parallel token LCS,
//! ROUGE-L, ROUGE-n (WebMainBench Tier-0), and Line-Break Boundary F1.
//!
//! Provides both:
//! - Full parity with `cloud_experiments/athena_cloudbench/src/lcs_uax29.rs`
//!   (`uax29_word_tokens`, `compute_untruncated_uax29_metrics`, `compute_line_break_f1`), and
//! - Exact `< 1e-12` parity with `cloud_experiments/oracles_v5.py`
//!   (`tokenize_uniscript_uax29_v5`, `compute_untruncated_uax29_v5`, `compute_rouge_n`,
//!   `evaluate_main_html`).

use regex::Regex;
use serde::{Deserialize, Serialize};
use std::borrow::Cow;
use std::collections::HashMap;
use std::hash::Hash;
use std::sync::OnceLock;
use unicode_normalization::UnicodeNormalization;
use unicode_segmentation::UnicodeSegmentation;

/// Metrics emitted by `compute_untruncated_uax29_metrics` (exact port of `lcs_uax29.rs`).
#[derive(Clone, Copy, Debug, PartialEq, Serialize, Deserialize)]
pub struct UntruncatedLcsMetrics {
    pub pred_tokens: usize,
    pub gold_tokens: usize,
    pub token_lcs_len: usize,
    pub uax29_precision: f64,
    pub uax29_recall: f64,
    pub uax29_f1: f64,
    pub rouge_l_precision: f64,
    pub rouge_l_recall: f64,
    pub rouge_l_f1: f64,
    pub line_break_f1: f64,
}

/// Metrics emitted by `compute_rouge_n` (`TextRougeNgramMetric`).
#[derive(Clone, Copy, Debug, PartialEq, Serialize, Deserialize)]
pub struct RougeNMetrics {
    pub precision: f64,
    pub recall: f64,
    pub f1: f64,
}

/// Metrics emitted by `evaluate_main_html` (`MainHTMLEvaluator` parity with `oracles_v5.py`).
#[derive(Clone, Copy, Debug, PartialEq, Serialize, Deserialize)]
pub struct MainHtmlEvalMetrics {
    pub rouge5_f1: f64,
    pub rouge5_precision: f64,
    pub rouge5_recall: f64,
    pub rouge_l_f1: f64,
    pub rouge_l_precision: f64,
    pub rouge_l_recall: f64,
    pub uax29_f1: f64,
    pub uax29_precision: f64,
    pub uax29_recall: f64,
    pub line_break_f1: f64,
    pub cand_tokens: usize,
    pub ref_tokens: usize,
}

#[inline]
fn is_combining_or_extend(ch: char) -> bool {
    let u = ch as u32;
    if u < 0x0300 {
        return false;
    }
    if unicode_normalization::char::canonical_combining_class(ch) > 0 {
        return true;
    }
    matches!(
        u,
        0x0300..=0x036F
        | 0x0483..=0x0489
        | 0x0591..=0x05BD | 0x05BF | 0x05C1..=0x05C2 | 0x05C4..=0x05C5 | 0x05C7
        | 0x0610..=0x061A | 0x064B..=0x065F | 0x0670 | 0x06D6..=0x06ED
        | 0x0900..=0x0903 | 0x093A..=0x094F | 0x0951..=0x0957 | 0x0962..=0x0963
        | 0x0981..=0x0983 | 0x09BC | 0x09BE..=0x09CD | 0x09D7 | 0x09E2..=0x09E3
        | 0x0B82 | 0x0BBE..=0x0BCD | 0x0BD7
        | 0x0C00..=0x0C04 | 0x0C3E..=0x0C56 | 0x0C81..=0x0C83 | 0x0CBC..=0x0CD6
        | 0x0D00..=0x0D03 | 0x0D3B..=0x0D4D | 0x0D57
        | 0x0E31 | 0x0E34..=0x0E3A | 0x0E47..=0x0E4E
        | 0x0EB1 | 0x0EB4..=0x0EBC | 0x0EC8..=0x0ECD
        | 0x0F18..=0x0F19 | 0x0F35 | 0x0F37 | 0x0F39 | 0x0F3E..=0x0F3F | 0x0F71..=0x0F84
        | 0x0F86..=0x0F87 | 0x0F8D..=0x0F97 | 0x0F99..=0x0FBC | 0x0FC6
        | 0x102B..=0x103E | 0x1056..=0x1059 | 0x105E..=0x1060 | 0x1062..=0x1064
        | 0x1067..=0x106D | 0x1071..=0x1074 | 0x1082..=0x108D | 0x108F | 0x109A..=0x109D
        | 0x135D..=0x135F
        | 0x17B4..=0x17D3 | 0x17DD
        | 0x1AB0..=0x1AFF | 0x1DC0..=0x1DFF | 0x200C..=0x200D | 0x20D0..=0x20FF
        | 0x302E..=0x302F | 0x3099..=0x309A | 0xFE00..=0xFE0F | 0xFE20..=0xFE2F | 0xFF9E..=0xFF9F
    )
}

#[inline]
fn is_scriptio_continua_base(ch: char) -> bool {
    let u = ch as u32;
    matches!(
        u,
        0x3005..=0x3007
        | 0x3400..=0x4DBF
        | 0x4E00..=0x9FFF
        | 0xF900..=0xFAFF
        | 0x20000..=0x2FA1F
        | 0x30000..=0x323AF
        | 0x3041..=0x3096 | 0x309D..=0x309F
        | 0x30A1..=0x30FA | 0x30FC..=0x30FF | 0x31F0..=0x31FF | 0xFF66..=0xFF9D
        | 0x1100..=0x11FF | 0x3131..=0x318E | 0xA960..=0xA97C | 0xAC00..=0xD7A3 | 0xD7B0..=0xD7FB
        | 0x0E01..=0x0E30 | 0x0E32..=0x0E33 | 0x0E40..=0x0E46
        | 0x0E81..=0x0EB0 | 0x0EB2..=0x0EB3 | 0x0EC0..=0x0EC6 | 0x0EDC..=0x0EDF
        | 0x0F00 | 0x0F40..=0x0F47 | 0x0F49..=0x0F6C | 0x0F88..=0x0F8C
        | 0x1000..=0x102A | 0x103F | 0x1050..=0x1055 | 0x105A..=0x105D | 0x1061
        | 0x1065..=0x1066 | 0x106E..=0x1070 | 0x1075..=0x1081 | 0x108E
        | 0x1780..=0x17B3 | 0x17D7 | 0x17DC
    )
}

#[inline]
fn is_mid_word_connector(ch: char) -> bool {
    matches!(ch, '\'' | '\u{2019}' | '_')
}

#[inline]
fn push_lowercase(dst: &mut String, ch: char) {
    if ch.is_ascii() {
        dst.push(ch.to_ascii_lowercase());
    } else {
        for lc in ch.to_lowercase() {
            dst.push(lc);
        }
    }
}

fn uax29_word_tokens_ascii(bytes: &[u8]) -> Vec<String> {
    let mut tokens = Vec::with_capacity(bytes.len() / 5 + 4);
    let mut cur_word = String::new();
    for (idx, &b) in bytes.iter().enumerate() {
        if b.is_ascii_alphanumeric() {
            cur_word.push(b.to_ascii_lowercase() as char);
        } else if b == b'_' {
            cur_word.push('_');
        } else if b == b'\''
            && !cur_word.is_empty()
            && bytes.get(idx + 1).is_some_and(u8::is_ascii_alphanumeric)
        {
            cur_word.push('\'');
        } else if !cur_word.is_empty() {
            tokens.push(std::mem::take(&mut cur_word));
        }
    }
    if !cur_word.is_empty() {
        tokens.push(cur_word);
    }
    tokens
}

/// Multilingual UAX #29-aligned word tokenizer with Unicode NFC normalization and
/// scriptio-continua overlapping cluster bigrams + cluster unigrams (`lcs_uax29.rs` parity).
#[must_use]
pub fn uax29_word_tokens(text: &str) -> Vec<String> {
    if text.is_ascii() {
        return uax29_word_tokens_ascii(text.as_bytes());
    }
    uax29_word_tokens_unicode(text)
}

fn uax29_word_tokens_unicode(text: &str) -> Vec<String> {
    #[derive(Clone, Copy, PartialEq, Eq)]
    enum RunKind {
        None,
        AlphaNum,
        ScriptioContinua,
    }

    let chars: Vec<char> = text.nfc().collect();
    let mut tokens = Vec::new();
    let mut cur_word = String::new();
    let mut scriptio_clusters: Vec<String> = Vec::new();
    let mut kind = RunKind::None;

    let flush = |tokens: &mut Vec<String>,
                 cur_word: &mut String,
                 scriptio_clusters: &mut Vec<String>,
                 kind: &mut RunKind| {
        match *kind {
            RunKind::None => {}
            RunKind::AlphaNum => {
                if !cur_word.is_empty() {
                    tokens.push(std::mem::take(cur_word));
                }
            }
            RunKind::ScriptioContinua => {
                if scriptio_clusters.len() == 1 {
                    if let Some(only) = scriptio_clusters.pop() {
                        tokens.push(only);
                    }
                } else if scriptio_clusters.len() >= 2 {
                    for win in scriptio_clusters.windows(2) {
                        let mut bigram = String::with_capacity(win[0].len() + win[1].len());
                        bigram.push_str(&win[0]);
                        bigram.push_str(&win[1]);
                        tokens.push(bigram);
                    }
                    tokens.append(scriptio_clusters);
                }
            }
        }
        *kind = RunKind::None;
    };

    for (idx, &ch) in chars.iter().enumerate() {
        if is_combining_or_extend(ch) {
            match kind {
                RunKind::None => {}
                RunKind::AlphaNum => push_lowercase(&mut cur_word, ch),
                RunKind::ScriptioContinua => {
                    if let Some(last) = scriptio_clusters.last_mut() {
                        push_lowercase(last, ch);
                    }
                }
            }
            continue;
        }
        if is_scriptio_continua_base(ch) {
            if kind != RunKind::ScriptioContinua {
                flush(
                    &mut tokens,
                    &mut cur_word,
                    &mut scriptio_clusters,
                    &mut kind,
                );
                kind = RunKind::ScriptioContinua;
            }
            let mut cluster = String::new();
            push_lowercase(&mut cluster, ch);
            scriptio_clusters.push(cluster);
            continue;
        }
        if ch.is_alphanumeric() {
            if kind != RunKind::AlphaNum {
                flush(
                    &mut tokens,
                    &mut cur_word,
                    &mut scriptio_clusters,
                    &mut kind,
                );
                kind = RunKind::AlphaNum;
            }
            push_lowercase(&mut cur_word, ch);
            continue;
        }
        if ch == '_' {
            if kind != RunKind::AlphaNum {
                flush(
                    &mut tokens,
                    &mut cur_word,
                    &mut scriptio_clusters,
                    &mut kind,
                );
                kind = RunKind::AlphaNum;
            }
            cur_word.push('_');
            continue;
        }
        if is_mid_word_connector(ch)
            && kind == RunKind::AlphaNum
            && chars
                .get(idx + 1)
                .is_some_and(|next| next.is_alphanumeric())
        {
            cur_word.push('\'');
            continue;
        }
        flush(
            &mut tokens,
            &mut cur_word,
            &mut scriptio_clusters,
            &mut kind,
        );
    }
    flush(
        &mut tokens,
        &mut cur_word,
        &mut scriptio_clusters,
        &mut kind,
    );
    tokens
}

/// Unicode NFC + full case-folding matching Python's `unicodedata.normalize("NFC", text).casefold()`.
pub(crate) fn unicode_nfc_casefold(text: &str) -> String {
    if text.is_ascii() {
        return text.to_ascii_lowercase();
    }
    let mut out = String::with_capacity(text.len());
    for ch in text.nfc() {
        match ch {
            'A'..='Z' => out.push(ch.to_ascii_lowercase()),
            '\u{00DF}' | '\u{1E9E}' => out.push_str("ss"),
            '\u{0130}' => out.push_str("i\u{0307}"),
            '\u{03C2}' => out.push('\u{03C3}'),
            '\u{00B5}' => out.push('\u{03BC}'),
            '\u{017F}' => out.push('s'),
            '\u{FB00}' => out.push_str("ff"),
            '\u{FB01}' => out.push_str("fi"),
            '\u{FB02}' => out.push_str("fl"),
            '\u{FB03}' => out.push_str("ffi"),
            '\u{FB04}' => out.push_str("ffl"),
            '\u{FB05}' | '\u{FB06}' => out.push_str("st"),
            _ => {
                for lc in ch.to_lowercase() {
                    out.push(lc);
                }
            }
        }
    }
    out
}

fn word_graph_regex() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| Regex::new(r"[\p{L}\p{M}\p{N}]+").expect("valid word regex"))
}

fn scriptio_v5_regex() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| {
        Regex::new(
            r"[\p{Script=Han}\p{Script=Hiragana}\p{Script=Katakana}\p{Script=Thai}\p{Script=Lao}\p{Script=Khmer}\p{Script=Myanmar}]",
        )
        .expect("valid scriptio regex")
    })
}

/// Zero-copy slice tokenization matching `oracles_v5.py::tokenize_uniscript_uax29` verbatim.
///
/// For pure-ASCII inputs, borrows every token directly from `folded` with zero per-token
/// heap allocations.
fn tokenize_uniscript_uax29_v5_cow<'a>(folded: &'a str) -> Vec<Cow<'a, str>> {
    if folded.is_ascii() {
        let bytes = folded.as_bytes();
        let mut tokens = Vec::with_capacity(bytes.len() / 5 + 4);
        let mut idx = 0usize;
        let len = bytes.len();
        while idx < len {
            while idx < len && !bytes[idx].is_ascii_alphanumeric() {
                idx += 1;
            }
            let start = idx;
            while idx < len && bytes[idx].is_ascii_alphanumeric() {
                idx += 1;
            }
            if idx > start {
                tokens.push(Cow::Borrowed(&folded[start..idx]));
            }
        }
        return tokens;
    }

    let word_re = word_graph_regex();
    let scriptio_re = scriptio_v5_regex();
    let mut tokens = Vec::new();
    for m in word_re.find_iter(folded) {
        let span = m.as_str();
        if scriptio_re.is_match(span) {
            let graphemes: Vec<&str> = span
                .graphemes(true)
                .filter(|g| !g.chars().all(char::is_whitespace))
                .collect();
            if graphemes.len() == 1 {
                tokens.push(Cow::Borrowed(graphemes[0]));
            } else if graphemes.len() >= 2 {
                for win in graphemes.windows(2) {
                    let mut bg = String::with_capacity(win[0].len() + win[1].len());
                    bg.push_str(win[0]);
                    bg.push_str(win[1]);
                    tokens.push(Cow::Owned(bg));
                }
                for g in graphemes {
                    tokens.push(Cow::Borrowed(g));
                }
            }
        } else {
            tokens.push(Cow::Borrowed(span));
        }
    }
    tokens
}

/// Exact parity port of `oracles_v5.py::tokenize_uniscript_uax29`.
#[must_use]
pub fn tokenize_uniscript_uax29_v5(text: &str) -> Vec<String> {
    let folded = unicode_nfc_casefold(text);
    tokenize_uniscript_uax29_v5_cow(&folded)
        .into_iter()
        .map(Cow::into_owned)
        .collect()
}

/// Exact untruncated multi-limb `u64` Hyyrö / Allison-Dix bit-parallel token LCS length
/// (`0` `1,200`-word cap) with register-specialized `limbs == 1` and `limbs == 2` fast paths.
///
/// Time complexity: $O(|A| + |B| + N_{\cap} \cdot \lceil M_{\cap} / 64 \rceil)$ where
/// $M_{\cap} \le N_{\cap}$ are the shared-vocabulary filtered lengths.
pub fn exact_token_lcs_len<T: Eq + Hash>(a: &[T], b: &[T]) -> usize {
    if a.is_empty() || b.is_empty() {
        return 0;
    }
    let (smaller_raw, larger_raw) = if a.len() <= b.len() { (a, b) } else { (b, a) };

    let mut vocab: HashMap<&T, u32> = HashMap::with_capacity(smaller_raw.len());
    let mut next_id = 0u32;
    for tok in smaller_raw {
        vocab.entry(tok).or_insert_with(|| {
            let id = next_id;
            next_id += 1;
            id
        });
    }

    let mut present_in_large = vec![false; next_id as usize];
    let mut flarge: Vec<u32> = Vec::with_capacity(larger_raw.len().min(smaller_raw.len() * 2 + 8));
    for tok in larger_raw {
        if let Some(&id) = vocab.get(tok) {
            present_in_large[id as usize] = true;
            flarge.push(id);
        }
    }
    if flarge.is_empty() {
        return 0;
    }

    let mut fsmall: Vec<u32> = Vec::with_capacity(smaller_raw.len());
    for tok in smaller_raw {
        let id = vocab[tok];
        if present_in_large[id as usize] {
            fsmall.push(id);
        }
    }
    if fsmall.is_empty() {
        return 0;
    }

    let (short, long_seq) = if fsmall.len() <= flarge.len() {
        (&fsmall[..], &flarge[..])
    } else {
        (&flarge[..], &fsmall[..])
    };

    let m = short.len();
    let limbs = m.div_ceil(64);
    let last_mask = if m.is_multiple_of(64) {
        u64::MAX
    } else {
        (1u64 << (m % 64)) - 1
    };

    let mut dense_row: Vec<u32> = vec![u32::MAX; next_id as usize];
    let mut row_count = 0u32;
    for &sym in short {
        if dense_row[sym as usize] == u32::MAX {
            dense_row[sym as usize] = row_count;
            row_count += 1;
        }
    }
    let mut pmasks: Vec<u64> = vec![0u64; (row_count as usize) * limbs];
    for (pos, &sym) in short.iter().enumerate() {
        let row = dense_row[sym as usize] as usize;
        pmasks[row * limbs + (pos / 64)] |= 1u64 << (pos % 64);
    }

    if limbs == 1 {
        let mut v = last_mask;
        for &sym in long_seq {
            let row = dense_row[sym as usize];
            if row != u32::MAX {
                let p = pmasks[row as usize];
                let u = v & p;
                v = (v.wrapping_add(u) | (v ^ u)) & last_mask;
            }
        }
        return m - (v.count_ones() as usize);
    }

    if limbs == 2 {
        let mut v0 = u64::MAX;
        let mut v1 = last_mask;
        for &sym in long_seq {
            let row = dense_row[sym as usize];
            if row != u32::MAX {
                let base = (row as usize) * 2;
                let u0 = v0 & pmasks[base];
                let (s0, c0) = v0.overflowing_add(u0);
                v0 = s0 | (v0 ^ u0);

                let u1 = v1 & pmasks[base + 1];
                let (s1a, _) = v1.overflowing_add(u1);
                let (s1b, _) = s1a.overflowing_add(u64::from(c0));
                v1 = (s1b | (v1 ^ u1)) & last_mask;
            }
        }
        return m - (v0.count_ones() as usize + v1.count_ones() as usize);
    }

    let mut v = vec![u64::MAX; limbs];
    v[limbs - 1] = last_mask;

    for &sym in long_seq {
        let row = dense_row[sym as usize];
        if row == u32::MAX {
            continue;
        }
        let base = (row as usize) * limbs;
        let p = &pmasks[base..base + limbs];
        let mut carry = 0u64;
        for w in 0..limbs {
            let vw = v[w];
            let uw = vw & p[w];
            let (s1, c1) = vw.overflowing_add(uw);
            let (s2, c2) = s1.overflowing_add(carry);
            carry = u64::from(c1 | c2);
            v[w] = s2 | (vw ^ uw);
        }
        v[limbs - 1] &= last_mask;
    }

    let ones: usize = v.iter().map(|x| x.count_ones() as usize).sum();
    m - ones
}

fn compute_metrics_from_tokens<T: Eq + Hash>(
    p_toks: &[T],
    g_toks: &[T],
    pred_text: &str,
    gold_text: &str,
) -> UntruncatedLcsMetrics {
    if p_toks.is_empty() || g_toks.is_empty() {
        return UntruncatedLcsMetrics {
            pred_tokens: p_toks.len(),
            gold_tokens: g_toks.len(),
            token_lcs_len: 0,
            uax29_precision: 0.0,
            uax29_recall: 0.0,
            uax29_f1: 0.0,
            rouge_l_precision: 0.0,
            rouge_l_recall: 0.0,
            rouge_l_f1: 0.0,
            line_break_f1: 0.0,
        };
    }

    let mut p_counts: HashMap<&T, usize> = HashMap::with_capacity(p_toks.len());
    for t in p_toks {
        *p_counts.entry(t).or_insert(0) += 1;
    }
    let mut overlap = 0usize;
    for t in g_toks {
        if let Some(cnt) = p_counts.get_mut(t)
            && *cnt > 0
        {
            *cnt -= 1;
            overlap += 1;
        }
    }
    let uax29_precision = overlap as f64 / p_toks.len() as f64;
    let uax29_recall = overlap as f64 / g_toks.len() as f64;
    let uax29_f1 = if uax29_precision + uax29_recall > 0.0 {
        (2.0 * uax29_precision * uax29_recall) / (uax29_precision + uax29_recall)
    } else {
        0.0
    };

    let lcs = exact_token_lcs_len(p_toks, g_toks);
    let rouge_l_precision = lcs as f64 / p_toks.len() as f64;
    let rouge_l_recall = lcs as f64 / g_toks.len() as f64;
    let rouge_l_f1 = if rouge_l_precision + rouge_l_recall > 0.0 {
        (2.0 * rouge_l_precision * rouge_l_recall) / (rouge_l_precision + rouge_l_recall)
    } else {
        0.0
    };

    let line_break_f1 = compute_line_break_f1(pred_text, gold_text);

    UntruncatedLcsMetrics {
        pred_tokens: p_toks.len(),
        gold_tokens: g_toks.len(),
        token_lcs_len: lcs,
        uax29_precision,
        uax29_recall,
        uax29_f1,
        rouge_l_precision,
        rouge_l_recall,
        rouge_l_f1,
        line_break_f1,
    }
}

/// Computes untruncated UAX #29 Bag-of-Tokens F1, exact untruncated ROUGE-L Token-LCS F1,
/// and Line-Break Boundary F1 (`lcs_uax29.rs` exact parity).
#[must_use]
pub fn compute_untruncated_uax29_metrics(
    pred_text: &str,
    gold_text: &str,
) -> UntruncatedLcsMetrics {
    let p_toks = uax29_word_tokens(pred_text);
    let g_toks = uax29_word_tokens(gold_text);
    compute_metrics_from_tokens(&p_toks, &g_toks, pred_text, gold_text)
}

/// Computes untruncated UAX #29 Bag-of-Tokens F1 & exact ROUGE-L with exact
/// `oracles_v5.py::compute_untruncated_uax29_f1` tokenization parity (`< 1e-12`).
#[must_use]
pub fn compute_untruncated_uax29_v5(pred_text: &str, gold_text: &str) -> UntruncatedLcsMetrics {
    let p_folded = unicode_nfc_casefold(pred_text);
    let g_folded = unicode_nfc_casefold(gold_text);
    let p_toks = tokenize_uniscript_uax29_v5_cow(&p_folded);
    let g_toks = tokenize_uniscript_uax29_v5_cow(&g_folded);
    compute_metrics_from_tokens(&p_toks, &g_toks, pred_text, gold_text)
}

/// Exact parity port of `oracles_v5.py::TextRougeNgramMetric` (WebMainBench Tier-0 `ROUGE-n`).
#[must_use]
pub fn compute_rouge_n(pred_text: &str, gold_text: &str, n: usize) -> RougeNMetrics {
    let k = n.max(1);
    let p_folded = unicode_nfc_casefold(pred_text);
    let g_folded = unicode_nfc_casefold(gold_text);
    let p_toks = tokenize_uniscript_uax29_v5_cow(&p_folded);
    let g_toks = tokenize_uniscript_uax29_v5_cow(&g_folded);
    compute_rouge_n_from_tokens(&p_toks, &g_toks, k)
}

fn compute_rouge_n_from_tokens<'a>(
    p_toks: &[Cow<'a, str>],
    g_toks: &[Cow<'a, str>],
    k: usize,
) -> RougeNMetrics {
    if p_toks.len() < k || g_toks.len() < k {
        return RougeNMetrics {
            precision: 0.0,
            recall: 0.0,
            f1: 0.0,
        };
    }
    let c_tot = p_toks.len() - k + 1;
    let r_tot = g_toks.len() - k + 1;
    let mut c_ng: HashMap<&[Cow<'a, str>], usize> = HashMap::with_capacity(c_tot);
    for win in p_toks.windows(k) {
        *c_ng.entry(win).or_insert(0) += 1;
    }
    let mut ov = 0usize;
    for win in g_toks.windows(k) {
        if let Some(cnt) = c_ng.get_mut(win)
            && *cnt > 0
        {
            *cnt -= 1;
            ov += 1;
        }
    }
    let prec = ov as f64 / c_tot as f64;
    let rec = ov as f64 / r_tot as f64;
    let f1 = if prec + rec > 0.0 {
        (2.0 * prec * rec) / (prec + rec)
    } else {
        0.0
    };
    RougeNMetrics {
        precision: prec,
        recall: rec,
        f1,
    }
}

/// WebMainBench Tier-0 `MainHTMLEvaluator` combining `ROUGE-n` (`n = 5`) and exact untruncated
/// `ROUGE-L` + `UAX#29` F1 in a single tokenization pass.
#[must_use]
pub fn evaluate_main_html(pred_text: &str, gold_text: &str, ngram: usize) -> MainHtmlEvalMetrics {
    let k = ngram.max(1);
    let p_folded = unicode_nfc_casefold(pred_text);
    let g_folded = unicode_nfc_casefold(gold_text);
    let p_toks = tokenize_uniscript_uax29_v5_cow(&p_folded);
    let g_toks = tokenize_uniscript_uax29_v5_cow(&g_folded);
    let r5 = compute_rouge_n_from_tokens(&p_toks, &g_toks, k);
    let uax = compute_metrics_from_tokens(&p_toks, &g_toks, pred_text, gold_text);
    MainHtmlEvalMetrics {
        rouge5_f1: r5.f1,
        rouge5_precision: r5.precision,
        rouge5_recall: r5.recall,
        rouge_l_f1: uax.rouge_l_f1,
        rouge_l_precision: uax.rouge_l_precision,
        rouge_l_recall: uax.rouge_l_recall,
        uax29_f1: uax.uax29_f1,
        uax29_precision: uax.uax29_precision,
        uax29_recall: uax.uax29_recall,
        line_break_f1: uax.line_break_f1,
        cand_tokens: uax.pred_tokens,
        ref_tokens: uax.gold_tokens,
    }
}

/// Line-break boundary F1 measuring preservation of paragraph/line transitions across tokens.
#[must_use]
pub fn compute_line_break_f1(pred_text: &str, gold_text: &str) -> f64 {
    if !pred_text.contains('\n') || !gold_text.contains('\n') {
        return 0.0;
    }
    fn boundary_pairs(txt: &str) -> Vec<(String, String)> {
        let non_empty_lines: Vec<Vec<String>> = txt
            .lines()
            .map(uax29_word_tokens)
            .filter(|v| !v.is_empty())
            .collect();
        let mut pairs = Vec::with_capacity(non_empty_lines.len().saturating_sub(1));
        for win in non_empty_lines.windows(2) {
            if let (Some(last_prev), Some(first_next)) = (win[0].last(), win[1].first()) {
                pairs.push((last_prev.clone(), first_next.clone()));
            }
        }
        pairs
    }

    let p_pairs = boundary_pairs(pred_text);
    let g_pairs = boundary_pairs(gold_text);
    if p_pairs.is_empty() || g_pairs.is_empty() {
        return 0.0;
    }
    let mut counts: HashMap<&(String, String), usize> = HashMap::with_capacity(p_pairs.len());
    for pair in &p_pairs {
        *counts.entry(pair).or_insert(0) += 1;
    }
    let mut ov = 0usize;
    for pair in &g_pairs {
        if let Some(c) = counts.get_mut(pair)
            && *c > 0
        {
            *c -= 1;
            ov += 1;
        }
    }
    let prec = ov as f64 / p_pairs.len() as f64;
    let rec = ov as f64 / g_pairs.len() as f64;
    if prec + rec > 0.0 {
        (2.0 * prec * rec) / (prec + rec)
    } else {
        0.0
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn reference_dp_lcs<T: Eq>(a: &[T], b: &[T]) -> usize {
        let mut dp = vec![0usize; b.len() + 1];
        for x in a {
            let mut prev = 0usize;
            for (j, y) in b.iter().enumerate() {
                let cur = dp[j + 1];
                dp[j + 1] = if x == y { prev + 1 } else { cur.max(dp[j]) };
                prev = cur;
            }
        }
        dp[b.len()]
    }

    #[test]
    fn bit_parallel_lcs_matches_reference_dp_across_limb_boundaries() {
        for len in [0usize, 1, 2, 63, 64, 65, 127, 128, 129, 193] {
            let mut a = Vec::with_capacity(len);
            let mut b = Vec::with_capacity(len + 7);
            let mut state = 0x9E37_79B9_7F4A_7C15u64 ^ (len as u64);
            for _ in 0..len {
                state = state.wrapping_mul(6364136223846793005).wrapping_add(1);
                a.push((state >> 60) as u8);
            }
            for _ in 0..(len + 7) {
                state = state.wrapping_mul(6364136223846793005).wrapping_add(1);
                b.push((state >> 60) as u8);
            }
            assert_eq!(
                exact_token_lcs_len(&a, &b),
                reference_dp_lcs(&a, &b),
                "limb mismatch at len={len}"
            );
        }
    }

    #[test]
    fn zero_truncation_cap_beyond_2500_words() {
        let full: String = (0..2600)
            .map(|i| format!("word{i}"))
            .collect::<Vec<_>>()
            .join(" ");
        let tail_mutated: String = (0..2600)
            .map(|i| {
                if i >= 1500 {
                    format!("dropped{i}")
                } else {
                    format!("word{i}")
                }
            })
            .collect::<Vec<_>>()
            .join(" ");
        let m = compute_untruncated_uax29_v5(&tail_mutated, &full);
        assert_eq!(m.token_lcs_len, 1500);
        assert!((m.rouge_l_f1 - (1500.0 / 2600.0)).abs() < 1e-12);
    }

    #[test]
    fn nfc_and_casefold_parity() {
        let nfd = "cafe\u{0301} STRASSE";
        let nfc = "café straße";
        let m = compute_untruncated_uax29_v5(nfd, nfc);
        assert!((m.uax29_f1 - 1.0).abs() < 1e-12);
        assert!((m.rouge_l_f1 - 1.0).abs() < 1e-12);
    }
}
