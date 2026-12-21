//! Text tokenization, Unicode normalization, 256-bit `QueryFilter` bitmasks,
//! guarded morphological stemming, compound identifier splitting, and IDF priors.

use ahash::AHashMap;
use athena_core::ChunkRole;
use std::borrow::Cow;
use unicode_normalization::UnicodeNormalization;

/// Maximum unique query terms retained by sparse `SRC-RANK-001` rankers.
pub const DEFAULT_MAX_QUERY_TERMS: usize = 64;

/// Hard upper bound on caller-supplied `max_query_terms` (`SRC-RANK-001-RESIDUAL`).
pub const MAX_QUERY_TERMS_HARD: usize = 256;

/// Returns `true` if `c` is a Unicode combining mark that should stay attached to its base token.
#[inline]
pub fn is_combining_mark_char(c: char) -> bool {
    let u = c as u32;
    matches!(
        u,
        0x0300..=0x036F
            | 0x0483..=0x0489
            | 0x0591..=0x05BD
            | 0x05BF
            | 0x05C1..=0x05C2
            | 0x05C4..=0x05C5
            | 0x05C7
            | 0x0610..=0x061A
            | 0x064B..=0x065F
            | 0x0670
            | 0x06D6..=0x06DC
            | 0x06DF..=0x06E4
            | 0x06E7..=0x06E8
            | 0x06EA..=0x06ED
            | 0x0901..=0x0903
            | 0x093A..=0x094F
            | 0x0951..=0x0957
            | 0x0962..=0x0963
            | 0x0E31
            | 0x0E34..=0x0E3A
            | 0x0E47..=0x0E4E
            | 0x1AB0..=0x1AFF
            | 0x1DC0..=0x1DFF
            | 0x20D0..=0x20FF
            | 0xFE20..=0xFE2F
    )
}

/// Tokenizes `text` into alphanumeric (+ combining mark) word slices.
#[inline]
pub fn words(text: &str) -> impl Iterator<Item = &str> {
    text.split(|c: char| !c.is_alphanumeric() && !is_combining_mark_char(c))
        .filter(|w| !w.is_empty())
}

/// Lowercases a token with an ASCII fast path and NFC normalization for non-ASCII tokens.
#[inline]
pub fn lowercase(word: &str) -> Cow<'_, str> {
    if word
        .bytes()
        .all(|b| b.is_ascii() && !b.is_ascii_uppercase())
    {
        Cow::Borrowed(word)
    } else if word.is_ascii() {
        Cow::Owned(word.to_ascii_lowercase())
    } else {
        Cow::Owned(word.nfc().flat_map(char::to_lowercase).collect())
    }
}

/// Lowercases `word` into a reusable `String` buffer without per-token heap allocation.
#[inline]
pub fn lowercase_into(word: &str, buf: &mut String) {
    buf.clear();
    if word.is_ascii() {
        buf.reserve(word.len());
        for b in word.bytes() {
            buf.push(b.to_ascii_lowercase() as char);
        }
    } else {
        for ch in word.nfc().flat_map(char::to_lowercase) {
            buf.push(ch);
        }
    }
}

/// Zero-allocation ASCII case-insensitive substring check.
#[inline]
pub(crate) fn contains_ascii_case_insensitive(haystack: &str, needle_lower: &[u8]) -> bool {
    let h = haystack.as_bytes();
    let n = needle_lower.len();
    if n == 0 {
        return true;
    }
    if h.len() < n {
        return false;
    }
    h.windows(n).any(|win| {
        win.iter()
            .zip(needle_lower)
            .all(|(&a, &b)| a.to_ascii_lowercase() == b)
    })
}

/// Returns the structural BM25F field weight for a [`ChunkRole`].
#[inline]
pub const fn role_weight(role: ChunkRole) -> f64 {
    match role {
        ChunkRole::Heading => 2.2,
        ChunkRole::TableHeader => 1.6,
        ChunkRole::Preformatted | ChunkRole::MathAnnotation => 1.15,
        ChunkRole::Caption => 1.1,
        ChunkRole::Paragraph
        | ChunkRole::ListItem
        | ChunkRole::TableCell
        | ChunkRole::Quote
        | ChunkRole::Other => 1.0,
    }
}

/// Returns the structural BM25F field weight for a string role tag.
#[inline]
pub fn role_weight_str(role: &str) -> f64 {
    match role {
        "heading" => 2.2,
        "table_header" => 1.6,
        "preformatted" | "math_annotation" => 1.15,
        "caption" => 1.1,
        _ => 1.0,
    }
}

/// 256-bit first-byte and last-byte bitmask pre-filter for fast lexical query matching.
///
/// Rejects non-matching tokens in constant time before lowercasing or hash lookup.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct QueryFilter {
    min_len: usize,
    max_len: usize,
    first_mask: [u64; 4],
    last_mask: [u64; 4],
}

impl QueryFilter {
    /// Constructs a 256-bit first/last-byte filter from already-lowercased query terms.
    #[must_use]
    pub fn new(qterms: &[String]) -> Self {
        let mut min_len = usize::MAX;
        let mut max_len = 0usize;
        let mut first_mask = [0u64; 4];
        let mut last_mask = [0u64; 4];
        for term in qterms {
            let bytes = term.as_bytes();
            if bytes.is_empty() {
                continue;
            }
            min_len = min_len.min(bytes.len());
            max_len = max_len.max(bytes.len());
            let first = bytes[0];
            for b0 in [first, first.to_ascii_uppercase()] {
                first_mask[(b0 >> 6) as usize] |= 1u64 << (b0 & 63);
            }
            let last = bytes[bytes.len() - 1];
            for b1 in [last, last.to_ascii_uppercase()] {
                last_mask[(b1 >> 6) as usize] |= 1u64 << (b1 & 63);
            }
        }
        Self {
            min_len,
            max_len,
            first_mask,
            last_mask,
        }
    }

    /// Returns the minimum byte length among indexed query terms (`usize::MAX` if empty).
    #[inline]
    #[must_use]
    pub const fn min_len(&self) -> usize {
        self.min_len
    }

    /// Returns the maximum byte length among indexed query terms (`0` if empty).
    #[inline]
    #[must_use]
    pub const fn max_len(&self) -> usize {
        self.max_len
    }

    /// Returns the 256-bit first-byte bitmask.
    #[inline]
    #[must_use]
    pub const fn first_mask(&self) -> [u64; 4] {
        self.first_mask
    }

    /// Returns the 256-bit last-byte bitmask.
    #[inline]
    #[must_use]
    pub const fn last_mask(&self) -> [u64; 4] {
        self.last_mask
    }

    /// Fast raw-byte pre-check before lowercasing. Returns `false` only when guaranteed not to match.
    #[inline(always)]
    #[must_use]
    pub fn may_match_raw(&self, word: &str) -> bool {
        let raw = word.as_bytes();
        if raw.is_empty() || self.max_len == 0 {
            return false;
        }
        if !word.is_ascii() {
            // Defer to NFC + Unicode lowercase path so decomposed characters like `E\u{0301}`
            // still match NFC query terms like `é` with zero false negatives.
            return true;
        }
        if !(self.min_len..=self.max_len).contains(&raw.len()) {
            return false;
        }
        let first = raw[0];
        let last = raw[raw.len() - 1];
        (self.first_mask[(first >> 6) as usize] & (1u64 << (first & 63))) != 0
            && (self.last_mask[(last >> 6) as usize] & (1u64 << (last & 63))) != 0
    }

    /// Checks whether a lowercased UTF-8 token passes the length and first/last-byte bitmasks.
    #[inline(always)]
    #[must_use]
    pub fn matches_lowercased_bytes(&self, lower: &str) -> bool {
        let bytes = lower.as_bytes();
        if bytes.is_empty() || !(self.min_len..=self.max_len).contains(&bytes.len()) {
            return false;
        }
        let first = bytes[0];
        let last = bytes[bytes.len() - 1];
        (self.first_mask[(first >> 6) as usize] & (1u64 << (first & 63))) != 0
            && (self.last_mask[(last >> 6) as usize] & (1u64 << (last & 63))) != 0
    }

    /// Matches `word` against a sorted `qterms` slice using the 256-bit pre-filter.
    #[inline(always)]
    #[must_use]
    pub fn match_term(&self, word: &str, qterms: &[String]) -> Option<usize> {
        if !self.may_match_raw(word) {
            return None;
        }
        let key = lowercase(word);
        if !word.is_ascii() && !self.matches_lowercased_bytes(key.as_ref()) {
            return None;
        }
        qterms
            .binary_search_by(|t| t.as_str().cmp(key.as_ref()))
            .ok()
    }

    /// Matches `word` against an `AHashMap<String, usize>` using a reusable lowercase buffer
    /// (zero per-token heap allocation).
    #[inline(always)]
    #[must_use]
    pub fn match_term_hashed(
        &self,
        word: &str,
        term_map: &AHashMap<String, usize>,
        scratch: &mut String,
    ) -> Option<usize> {
        if !self.may_match_raw(word) {
            return None;
        }
        if word
            .bytes()
            .all(|b| b.is_ascii() && !b.is_ascii_uppercase())
        {
            return term_map.get(word).copied();
        }
        lowercase_into(word, scratch);
        if !word.is_ascii() && !self.matches_lowercased_bytes(scratch.as_str()) {
            return None;
        }
        term_map.get(scratch.as_str()).copied()
    }
}

/// First-byte 256-bit mask for guarded ASCII stems (all guarded stems are pure ASCII lowercase).
#[derive(Debug, Clone, Copy, Default)]
pub(crate) struct StemPrefixFilter {
    first_mask: [u64; 4],
    any: bool,
}

impl StemPrefixFilter {
    #[inline]
    pub(crate) fn insert_stem(&mut self, stem: &str) {
        if let Some(&first) = stem.as_bytes().first() {
            for b in [first, first.to_ascii_uppercase()] {
                self.first_mask[(b >> 6) as usize] |= 1u64 << (b & 63);
            }
            self.any = true;
        }
    }

    #[inline(always)]
    pub(crate) fn may_match_raw(&self, word: &str) -> bool {
        if !self.any || word.len() < 5 {
            return false;
        }
        let bytes = word.as_bytes();
        let first = bytes[0];
        first.is_ascii_alphabetic()
            && (self.first_mask[(first >> 6) as usize] & (1u64 << (first & 63))) != 0
    }
}

/// Extracts up to `max_terms` unique lowercased query terms in `O(Q)` time using `AHashMap`.
///
/// When `include_compounds` is `true`, compound identifiers (`camelCase`, `snake_case`, etc.)
/// also contribute their sub-tokens up to `max_terms`.
#[must_use]
pub fn extract_query_terms(
    query: &str,
    max_terms: usize,
    include_compounds: bool,
) -> (Vec<String>, AHashMap<String, usize>) {
    let cap = max_terms.clamp(1, MAX_QUERY_TERMS_HARD);
    let mut terms = Vec::<String>::new();
    let mut term_map = AHashMap::<String, usize>::new();

    for raw_w in words(query) {
        if terms.len() >= cap {
            break;
        }
        let low = lowercase(raw_w).into_owned();
        if !low.is_empty() && !term_map.contains_key(&low) {
            let id = terms.len();
            term_map.insert(low.clone(), id);
            terms.push(low);
        }
        if include_compounds && terms.len() < cap {
            for sub in split_compound_identifier(raw_w) {
                if terms.len() >= cap {
                    break;
                }
                if !term_map.contains_key(&sub) {
                    let id = terms.len();
                    term_map.insert(sub.clone(), id);
                    terms.push(sub);
                }
            }
        }
    }

    (terms, term_map)
}

/// Guarded light morphological stemmer (`R2-1`, `R2-2`).
///
/// Skips tokens `< 5` bytes or containing digits, uppercase letters, or non-ASCII characters.
/// Canonicalizes correlated verb/noun suffix families to a shared root while preserving technical
/// identifiers and short tokens intact.
#[must_use]
pub fn stem_token_guarded(token: &str) -> Cow<'_, str> {
    if token.len() < 5
        || !token
            .bytes()
            .all(|b| b.is_ascii_lowercase() && b.is_ascii_alphabetic())
    {
        return Cow::Borrowed(token);
    }
    for suffix in [
        "izability",
        "izations",
        "ization",
        "izable",
        "izing",
        "ized",
        "izes",
        "ize",
        "ations",
        "ation",
        "ating",
        "ated",
        "ates",
        "ate",
        "fulness",
        "ousness",
        "iveness",
        "ements",
        "ement",
        "ments",
        "ment",
        "ingly",
        "edly",
        "ings",
        "ing",
        "ness",
        "less",
        "able",
        "ible",
        "ally",
    ] {
        if let Some(stem) = token.strip_suffix(suffix)
            && stem.len() >= 4
        {
            return Cow::Borrowed(stem);
        }
    }
    if let Some(stem) = token.strip_suffix("ies")
        && stem.len() >= 3
    {
        let mut owned = String::with_capacity(stem.len() + 1);
        owned.push_str(stem);
        owned.push('y');
        return Cow::Owned(owned);
    }
    if let Some(stem) = token.strip_suffix("es")
        && stem.len() >= 4
        && !stem.ends_with('s')
    {
        return Cow::Borrowed(stem);
    }
    if let Some(stem) = token.strip_suffix('s')
        && stem.len() >= 4
        && !token.ends_with("ss")
        && !token.ends_with("us")
        && !token.ends_with("is")
    {
        return Cow::Borrowed(stem);
    }
    Cow::Borrowed(token)
}

/// Sub-unit morphological stem saturation (`R2-1`):
/// `f / (f + 0.5) in [0, 1)`, guaranteeing arbitrary stem repetition never overtakes an exact match.
#[inline]
#[must_use]
pub fn saturate_stem_tf(raw_stem_tf: f64) -> f64 {
    if raw_stem_tf <= 0.0 || !raw_stem_tf.is_finite() {
        0.0
    } else {
        raw_stem_tf / (raw_stem_tf + 0.5)
    }
}

/// Splits `snake_case`, `kebab-case`, `path/dot`, and `camelCase`/`PascalCase` compound
/// identifiers into lowercase sub-tokens (`>= 2` chars).
#[must_use]
pub fn split_compound_identifier(raw: &str) -> Vec<String> {
    let mut parts = Vec::<String>::new();
    for segment in raw.split(['_', '-', '/', '.']) {
        if segment.is_empty() {
            continue;
        }
        let mut cur = String::new();
        let mut prev_lower = false;
        for ch in segment.chars() {
            if ch.is_ascii_uppercase() && prev_lower && cur.len() >= 2 {
                parts.push(cur.to_lowercase());
                cur.clear();
            }
            cur.push(ch);
            prev_lower = ch.is_ascii_lowercase();
        }
        if cur.len() >= 2 {
            parts.push(cur.to_lowercase());
        }
    }
    parts
}

/// Returns `true` if `raw` contains an internal `lowercase -> UPPERCASE` camelCase boundary.
#[inline(always)]
pub(crate) fn has_camel_boundary(raw: &str) -> bool {
    let bytes = raw.as_bytes();
    if bytes.len() < 3 {
        return false;
    }
    let mut prev_lower = false;
    for (cur_len, &b) in bytes.iter().enumerate() {
        if b.is_ascii_uppercase() && prev_lower && cur_len >= 2 {
            return true;
        }
        prev_lower = b.is_ascii_lowercase();
    }
    false
}

/// Zero-allocation camelCase sub-token emitter for already word-split tokens.
#[inline]
pub(crate) fn for_each_camel_subtoken(raw: &str, buf: &mut String, mut f: impl FnMut(&str)) {
    buf.clear();
    let mut prev_lower = false;
    for ch in raw.chars() {
        if ch.is_ascii_uppercase() && prev_lower && buf.len() >= 2 {
            f(buf.as_str());
            buf.clear();
        }
        if ch.is_ascii() {
            buf.push(ch.to_ascii_lowercase());
        } else {
            for lc in ch.to_lowercase() {
                buf.push(lc);
            }
        }
        prev_lower = ch.is_ascii_lowercase();
    }
    if buf.len() >= 2 {
        f(buf.as_str());
    }
}

/// Returns `true` if `term` is a high-frequency English web stopword.
#[inline]
#[must_use]
pub fn is_common_web_stopword(term: &str) -> bool {
    matches!(
        term,
        "the"
            | "and"
            | "for"
            | "with"
            | "from"
            | "that"
            | "this"
            | "are"
            | "was"
            | "were"
            | "have"
            | "has"
            | "had"
            | "not"
            | "but"
            | "you"
            | "all"
            | "can"
            | "her"
            | "his"
            | "one"
            | "our"
            | "out"
            | "who"
            | "will"
            | "more"
            | "when"
            | "what"
            | "into"
            | "than"
            | "them"
            | "some"
            | "time"
            | "very"
            | "your"
            | "about"
            | "click"
            | "here"
            | "read"
            | "page"
            | "home"
            | "menu"
            | "next"
            | "prev"
    )
}

/// Blended Background-Corpus IDF Prior: combines within-document BM25 IDF (`0.70`) with a
/// deterministic specificity prior (`0.30`) so technical/numeric terms retain high IDF even
/// when present across many chunks of a single document.
#[inline]
#[must_use]
pub fn blended_background_idf(n_chunks: f64, df: f64, term: &str) -> f64 {
    let doc_idf = (1.0 + (n_chunks - df + 0.5) / (df + 0.5)).ln();
    let has_digit = term.bytes().any(|b| b.is_ascii_digit());
    let bg_prior = if is_common_web_stopword(term) {
        0.15
    } else if has_digit && term.len() >= 2 {
        3.10
    } else if term.len() >= 10 {
        2.85
    } else if term.len() >= 7 {
        2.35
    } else if term.len() >= 4 {
        1.75
    } else {
        1.05
    };
    0.70 * doc_idf + 0.30 * bg_prior
}

/// Returns `true` if a token contains any ASCII digit.
#[inline]
pub(crate) fn has_ascii_digit(term: &str) -> bool {
    term.bytes().any(|b| b.is_ascii_digit())
}
