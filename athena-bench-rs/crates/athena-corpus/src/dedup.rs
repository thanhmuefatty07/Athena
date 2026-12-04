//! Exact BLAKE3 + SimHash64 + MinHash128 near-deduplication, strict Mozilla PSL eTLD+1
//! extraction, and Union-Find disjoint `dev ∩ confirm == ∅` split partitioning.

use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet};
use std::fs;
use std::net::IpAddr;
use std::path::Path;
use std::sync::OnceLock;

use psl::Psl;
use url::Url;

use crate::{philox_4x32_10, philox_hash_unit};

/// Default MinHash128 Jaccard threshold for near-duplicate clustering.
pub const DEFAULT_MINHASH_JACCARD_THRESHOLD: f64 = 0.85;

/// Default SimHash64 Hamming distance threshold for near-duplicate candidate confirmation.
pub const DEFAULT_SIMHASH_HAMMING_THRESHOLD: u32 = 3;

/// Number of permutations in `MinHash128`.
pub const MINHASH_NUM_HASHES: usize = 128;

/// Number of LSH bands (16 bands x 8 hashes = 128).
pub const MINHASH_NUM_BANDS: usize = 16;

/// Number of hashes per LSH band.
pub const MINHASH_ROWS_PER_BAND: usize = 8;

/// 128-permutation MinHash signature for fast Jaccard similarity estimation and LSH banding.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MinHash128 {
    pub sig: [u32; MINHASH_NUM_HASHES],
}

impl MinHash128 {
    /// Compute `MinHash128` over a slice of 64-bit shingle hashes.
    #[must_use]
    pub fn compute(shingles: &[u64]) -> Self {
        let coeffs = minhash_coeffs();
        if shingles.is_empty() {
            return Self {
                sig: [0u32; MINHASH_NUM_HASHES],
            };
        }

        let mut sig = [u32::MAX; MINHASH_NUM_HASHES];
        for &h in shingles {
            for (idx, &(a, b)) in coeffs.iter().enumerate() {
                let perm = (a.wrapping_mul(h).wrapping_add(b) >> 32) as u32;
                if perm < sig[idx] {
                    sig[idx] = perm;
                }
            }
        }
        Self { sig }
    }

    /// Estimated Jaccard similarity in `[0.0, 1.0]`.
    #[must_use]
    pub fn jaccard(&self, other: &Self) -> f64 {
        let matches = self
            .sig
            .iter()
            .zip(other.sig.iter())
            .filter(|(a, b)| a == b)
            .count();
        matches as f64 / MINHASH_NUM_HASHES as f64
    }

    /// Compute 16 LSH band hashes (each hashing 8 consecutive 32-bit min-hashes).
    #[must_use]
    pub fn band_hashes(&self) -> [u64; MINHASH_NUM_BANDS] {
        let mut bands = [0u64; MINHASH_NUM_BANDS];
        let mut buf = [0u8; 4 + MINHASH_ROWS_PER_BAND * 4];
        for (band_idx, slot) in bands.iter_mut().enumerate() {
            buf[0..4].copy_from_slice(&(band_idx as u32).to_le_bytes());
            let base = band_idx * MINHASH_ROWS_PER_BAND;
            for r in 0..MINHASH_ROWS_PER_BAND {
                let off = 4 + r * 4;
                buf[off..off + 4].copy_from_slice(&self.sig[base + r].to_le_bytes());
            }
            let h = blake3::hash(&buf);
            let mut le = [0u8; 8];
            le.copy_from_slice(&h.as_bytes()[..8]);
            *slot = u64::from_le_bytes(le);
        }
        bands
    }

    /// Primary 64-bit LSH band signature stored in `DocRecord::minhash_band_sig`.
    #[must_use]
    pub fn band_sig_u64(&self) -> u64 {
        self.band_hashes()[0]
    }

    /// Compact lowercase hex encoding of all 128 32-bit hashes (1024 hex chars).
    #[must_use]
    pub fn to_hex(&self) -> String {
        use std::fmt::Write;
        let mut out = String::with_capacity(MINHASH_NUM_HASHES * 8);
        for v in &self.sig {
            let _ = write!(&mut out, "{v:08x}");
        }
        out
    }

    /// Parse a full 1024-hex-char `MinHash128` signature emitted by `to_hex`.
    #[must_use]
    pub fn from_hex(hex: &str) -> Option<Self> {
        if hex.len() != MINHASH_NUM_HASHES * 8 {
            return None;
        }
        let mut sig = [0u32; MINHASH_NUM_HASHES];
        for (i, slot) in sig.iter_mut().enumerate() {
            let chunk = &hex[i * 8..(i + 1) * 8];
            *slot = u32::from_str_radix(chunk, 16).ok()?;
        }
        Some(Self { sig })
    }
}

fn minhash_coeffs() -> &'static [(u64, u64); MINHASH_NUM_HASHES] {
    static COEFFS: OnceLock<[(u64, u64); MINHASH_NUM_HASHES]> = OnceLock::new();
    COEFFS.get_or_init(|| {
        let mut arr = [(0u64, 0u64); MINHASH_NUM_HASHES];
        for (i, slot) in arr.iter_mut().enumerate() {
            let q = philox_4x32_10(0xA74E_4A06_1280_0001, i as u64, 0x517C_C1B7, 0);
            let a = ((u64::from(q[0]) << 32) | u64::from(q[1])) | 1;
            let b = (u64::from(q[2]) << 32) | u64::from(q[3]);
            *slot = (a, b);
        }
        arr
    })
}

/// Compute a 64-bit SimHash fingerprint over 64-bit shingle hashes.
#[must_use]
pub fn compute_simhash64(shingles: &[u64]) -> u64 {
    if shingles.is_empty() {
        return 0;
    }
    let mut acc = [0i32; 64];
    for &h in shingles {
        for (bit, slot) in acc.iter_mut().enumerate() {
            if ((h >> bit) & 1) == 1 {
                *slot += 1;
            } else {
                *slot -= 1;
            }
        }
    }
    let mut out = 0u64;
    for (bit, &val) in acc.iter().enumerate() {
        if val >= 0 {
            out |= 1u64 << bit;
        }
    }
    out
}

/// Hamming distance between two 64-bit SimHash fingerprints.
#[must_use]
pub const fn simhash_hamming(a: u64, b: u64) -> u32 {
    (a ^ b).count_ones()
}

/// Fast single-pass visible-text shingler stripping `<script>`, `<style>`, and HTML tags,
/// producing deterministic 64-bit BLAKE3-hashed 5-word shingles (capped at 4096 strided
/// shingles for O(1) hashing on multi-megabyte documents).
#[must_use]
pub fn extract_text_shingles(decoded_html: &str) -> Vec<u64> {
    let visible = strip_html_for_shingles(decoded_html);
    let mut words: Vec<String> = Vec::new();
    let mut cur = String::new();
    for ch in visible.chars() {
        if ch.is_alphanumeric() {
            for lc in ch.to_lowercase() {
                cur.push(lc);
            }
        } else if !cur.is_empty() {
            words.push(std::mem::take(&mut cur));
            if words.len() >= 12_000 {
                break;
            }
        }
    }
    if !cur.is_empty() && words.len() < 12_000 {
        words.push(cur);
    }

    let mut raw_shingles: Vec<u64> = Vec::new();
    if words.len() >= 5 {
        let total = words.len() - 4;
        let stride = (total / 4096).max(1);
        let mut buf = String::with_capacity(96);
        let mut idx = 0;
        while idx < total && raw_shingles.len() < 4096 {
            buf.clear();
            for j in 0..5 {
                if j > 0 {
                    buf.push(' ');
                }
                buf.push_str(&words[idx + j]);
            }
            raw_shingles.push(hash_u64(buf.as_bytes()));
            idx += stride;
        }
    } else if !visible.is_empty() {
        let bytes = visible.as_bytes();
        let win = bytes.len().min(12);
        if bytes.len() <= win {
            raw_shingles.push(hash_u64(bytes));
        } else {
            let total = bytes.len() - win + 1;
            let stride = (total / 512).max(1);
            let mut idx = 0;
            while idx < total && raw_shingles.len() < 512 {
                raw_shingles.push(hash_u64(&bytes[idx..idx + win]));
                idx += stride;
            }
        }
    } else {
        raw_shingles.push(hash_u64(decoded_html.as_bytes()));
    }

    raw_shingles.sort_unstable();
    raw_shingles.dedup();
    raw_shingles
}

fn hash_u64(bytes: &[u8]) -> u64 {
    let h = blake3::hash(bytes);
    let mut buf = [0u8; 8];
    buf.copy_from_slice(&h.as_bytes()[..8]);
    u64::from_le_bytes(buf)
}

pub(crate) fn strip_html_for_shingles(html: &str) -> String {
    let bytes = html.as_bytes();
    let mut out = String::with_capacity(html.len().min(65536));
    let mut i = 0usize;
    let mut skip_end: Option<&[u8]> = None;

    while i < bytes.len() && out.len() < 262_144 {
        if let Some(end_tag) = skip_end {
            if let Some(rel) = find_ascii_case_insensitive(&bytes[i..], end_tag) {
                i += rel + end_tag.len();
                skip_end = None;
                out.push(' ');
                continue;
            }
            break;
        }

        if bytes[i] == b'<' {
            let rem = &bytes[i..];
            if rem.starts_with(b"<!--") {
                if let Some(rel) = find_bytes(&bytes[i + 4..], b"-->") {
                    i += 4 + rel + 3;
                    continue;
                }
                break;
            }
            if starts_with_tag(rem, b"script") {
                skip_end = Some(b"</script>");
                i = memchr::memchr(b'>', rem).map_or(bytes.len(), |r| i + r + 1);
                continue;
            }
            if starts_with_tag(rem, b"style") {
                skip_end = Some(b"</style>");
                i = memchr::memchr(b'>', rem).map_or(bytes.len(), |r| i + r + 1);
                continue;
            }
            if let Some(rel) = memchr::memchr(b'>', rem) {
                i += rel + 1;
                out.push(' ');
                continue;
            }
            break;
        }

        let next_lt = memchr::memchr(b'<', &bytes[i..]).map_or(bytes.len(), |r| i + r);
        let chunk = &html[i..next_lt];
        out.push_str(chunk);
        i = next_lt;
    }

    out
}

fn starts_with_tag(rem: &[u8], tag: &[u8]) -> bool {
    if rem.len() <= tag.len() + 1 || rem[0] != b'<' {
        return false;
    }
    if !rem[1..1 + tag.len()].eq_ignore_ascii_case(tag) {
        return false;
    }
    let after = rem[1 + tag.len()];
    after == b'>' || after == b'/' || after.is_ascii_whitespace()
}

fn find_bytes(haystack: &[u8], needle: &[u8]) -> Option<usize> {
    if needle.is_empty() || haystack.len() < needle.len() {
        return None;
    }
    let mut off = 0;
    while let Some(rel) = memchr::memchr(needle[0], &haystack[off..]) {
        let idx = off + rel;
        if idx + needle.len() > haystack.len() {
            return None;
        }
        if &haystack[idx..idx + needle.len()] == needle {
            return Some(idx);
        }
        off = idx + 1;
    }
    None
}

fn find_ascii_case_insensitive(haystack: &[u8], needle: &[u8]) -> Option<usize> {
    if needle.is_empty() || haystack.len() < needle.len() {
        return None;
    }
    let n0_lo = needle[0].to_ascii_lowercase();
    let n0_hi = needle[0].to_ascii_uppercase();
    let mut i = 0;
    while i + needle.len() <= haystack.len() {
        let rel = if n0_lo == n0_hi {
            memchr::memchr(n0_lo, &haystack[i..])
        } else {
            memchr::memchr2(n0_lo, n0_hi, &haystack[i..])
        };
        let r = rel?;
        let idx = i + r;
        if idx + needle.len() > haystack.len() {
            return None;
        }
        if haystack[idx..idx + needle.len()].eq_ignore_ascii_case(needle) {
            return Some(idx);
        }
        i = idx + 1;
    }
    None
}

/// Offline Mozilla Public Suffix List (`eTLD+1`) resolver supporting both the embedded
/// `psl` crate rules and optional pinned `public_suffix_list.dat` files.
#[derive(Debug, Clone)]
pub struct PslResolver {
    custom_rules: Option<CustomPslRules>,
}

#[derive(Debug, Clone)]
struct CustomPslRules {
    exact: HashSet<Vec<String>>,
    wildcards: HashSet<Vec<String>>,
    exceptions: HashSet<Vec<String>>,
}

impl Default for PslResolver {
    fn default() -> Self {
        Self::new()
    }
}

impl PslResolver {
    /// Construct a resolver backed by the embedded Mozilla PSL (`psl::List`).
    #[must_use]
    pub const fn new() -> Self {
        Self { custom_rules: None }
    }

    /// Load a pinned Mozilla `public_suffix_list.dat` file (e.g. `v5_pinned/psl/public_suffix_list.dat`).
    pub fn from_dat_file(path: impl AsRef<Path>) -> std::io::Result<Self> {
        let text = fs::read_to_string(path)?;
        let mut exact = HashSet::new();
        let mut wildcards = HashSet::new();
        let mut exceptions = HashSet::new();

        for raw_line in text.lines() {
            let line = raw_line.trim();
            if line.is_empty() || line.starts_with("//") {
                continue;
            }
            let Some(mut token) = line.split_whitespace().next() else {
                continue;
            };
            let is_exception = if let Some(rest) = token.strip_prefix('!') {
                token = rest;
                true
            } else {
                false
            };
            let labels: Vec<String> = token
                .trim_matches('.')
                .split('.')
                .filter(|l| !l.is_empty())
                .map(normalize_dns_label)
                .collect();
            if labels.is_empty() {
                continue;
            }
            if is_exception {
                let mut rev = labels;
                rev.reverse();
                exceptions.insert(rev);
            } else if labels[0] == "*" {
                let mut rev = labels[1..].to_vec();
                rev.reverse();
                wildcards.insert(rev);
            } else {
                let mut rev = labels;
                rev.reverse();
                exact.insert(rev);
            }
        }

        Ok(Self {
            custom_rules: Some(CustomPslRules {
                exact,
                wildcards,
                exceptions,
            }),
        })
    }

    /// Extract the canonical Mozilla PSL `eTLD+1` (registrable domain) from a URL or hostname.
    #[must_use]
    pub fn etld_plus_one(&self, url_or_host: &str) -> String {
        let unescaped = html_unescape_basic(url_or_host.trim());
        let host = extract_normalized_host(&unescaped);
        if host.is_empty() {
            return "unknown-host".to_owned();
        }
        if host.parse::<IpAddr>().is_ok() {
            return host;
        }
        if !host.contains('.') {
            return host;
        }

        if let Some(ref rules) = self.custom_rules {
            return rules.etld_plus_one(&host);
        }

        if let Some(domain) = psl::List.domain(host.as_bytes())
            && let Ok(s) = std::str::from_utf8(domain.as_bytes())
        {
            return s.to_ascii_lowercase();
        }

        // Unlisted TLD fallback: last 2 labels.
        let labels: Vec<&str> = host.split('.').filter(|l| !l.is_empty()).collect();
        if labels.len() >= 2 {
            format!("{}.{}", labels[labels.len() - 2], labels[labels.len() - 1])
        } else {
            host
        }
    }

    /// Canonicalize single-site Wikipedia / Wikibooks article PSU URLs so disjoint splits
    /// partition cleanly across articles (or books when `book_level == true`).
    #[must_use]
    pub fn canonicalize_wiki_psu(&self, raw_url: &str, book_level: bool) -> String {
        let unescaped = html_unescape_basic(raw_url.trim());
        let candidate = if unescaped.contains("://") {
            unescaped
        } else {
            format!("https://{}", unescaped.trim_start_matches('/'))
        };
        let Ok(parsed) = Url::parse(&candidate) else {
            return self.etld_plus_one(raw_url);
        };
        let mut host = parsed
            .host_str()
            .unwrap_or("unknown.wikipedia.org")
            .to_ascii_lowercase();
        if let Some(pos) = host.find(".m.") {
            host = format!("{}.{}", &host[..pos], &host[pos + 3..]);
        }

        let collapsed_path = collapse_slashes(parsed.path());
        let mut title: Option<String> = None;

        if collapsed_path == "/w/index.php" {
            for (k, v) in parsed.query_pairs() {
                if k == "title" && !v.is_empty() {
                    title = Some(v.into_owned());
                    break;
                }
            }
        } else if let Some(rest) = collapsed_path.strip_prefix("/wiki/") {
            title = Some(percent_decode_utf8(rest));
        } else if let Some(rest) = collapsed_path.strip_prefix("/api/rest_v1/page/html/") {
            let seg = rest.split('/').next().unwrap_or_default();
            title = Some(percent_decode_utf8(seg));
        }

        if let Some(raw_title) = title {
            let mut clean = raw_title
                .split('#')
                .next()
                .unwrap_or_default()
                .trim()
                .replace(' ', "_");
            if book_level && let Some((book, _)) = clean.split_once('/') {
                clean = book.to_owned();
            }
            if !clean.is_empty() {
                let mut chars = clean.chars();
                if let Some(first) = chars.next() {
                    let cap: String = first.to_uppercase().collect();
                    clean = format!("{cap}{}", chars.as_str());
                }
                return format!("https://{host}/wiki/{clean}");
            }
        }

        let clean_path = collapsed_path.trim_end_matches('/');
        if clean_path.is_empty() {
            format!("https://{host}/")
        } else {
            format!("https://{host}{clean_path}")
        }
    }
}

impl CustomPslRules {
    fn etld_plus_one(&self, host: &str) -> String {
        let labels: Vec<String> = host
            .split('.')
            .filter(|l| !l.is_empty())
            .map(normalize_dns_label)
            .collect();
        let n = labels.len();
        if n <= 1 {
            return host.to_owned();
        }

        let mut rev = labels.clone();
        rev.reverse();

        let mut best_suffix_len = 1usize;
        for k in 1..=n {
            let prefix = &rev[..k];
            if self.exceptions.contains(prefix) {
                best_suffix_len = (k - 1).max(1);
                break;
            }
            if self.exact.contains(prefix) && k > best_suffix_len {
                best_suffix_len = k;
            }
            if k >= 2 && self.wildcards.contains(&rev[..k - 1]) && k > best_suffix_len {
                best_suffix_len = k;
            }
        }

        if n <= best_suffix_len {
            labels.join(".")
        } else {
            labels[n - (best_suffix_len + 1)..].join(".")
        }
    }
}

fn normalize_dns_label(label: &str) -> String {
    if label.is_ascii() {
        return label.to_ascii_lowercase();
    }
    let probe = format!("https://{label}.example");
    if let Ok(u) = Url::parse(&probe)
        && let Some(h) = u.host_str()
        && let Some(first) = h.split('.').next()
    {
        return first.to_ascii_lowercase();
    }
    label.to_lowercase()
}

fn extract_normalized_host(raw: &str) -> String {
    let candidate = if raw.contains("://") {
        raw.to_owned()
    } else if let Some(rest) = raw.strip_prefix("//") {
        format!("https://{rest}")
    } else {
        format!("https://{raw}")
    };
    if let Ok(parsed) = Url::parse(&candidate)
        && let Some(host) = parsed.host_str()
    {
        return host
            .trim()
            .trim_start_matches('[')
            .trim_end_matches(']')
            .trim_end_matches('.')
            .to_ascii_lowercase();
    }
    raw.split('/')
        .next()
        .unwrap_or_default()
        .split(':')
        .next()
        .unwrap_or_default()
        .trim()
        .trim_end_matches('.')
        .to_ascii_lowercase()
}

fn html_unescape_basic(s: &str) -> String {
    s.replace("&amp;", "&")
        .replace("&lt;", "<")
        .replace("&gt;", ">")
        .replace("&quot;", "\"")
        .replace("&#39;", "'")
}

fn collapse_slashes(path: &str) -> String {
    let mut out = String::with_capacity(path.len());
    let mut prev_slash = false;
    for ch in path.chars() {
        if ch == '/' {
            if !prev_slash {
                out.push('/');
            }
            prev_slash = true;
        } else {
            out.push(ch);
            prev_slash = false;
        }
    }
    out
}

fn percent_decode_utf8(input: &str) -> String {
    let bytes = input.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'%'
            && i + 2 < bytes.len()
            && let Ok(hex_str) = std::str::from_utf8(&bytes[i + 1..i + 3])
            && let Ok(val) = u8::from_str_radix(hex_str, 16)
        {
            out.push(val);
            i += 3;
            continue;
        }
        out.push(bytes[i]);
        i += 1;
    }
    String::from_utf8_lossy(&out).into_owned()
}

/// Disjoint-set (Union-Find) structure with path compression and union by rank.
#[derive(Debug, Clone)]
pub struct UnionFind {
    parent: Vec<usize>,
    rank: Vec<u8>,
}

impl UnionFind {
    #[must_use]
    pub fn new(n: usize) -> Self {
        Self {
            parent: (0..n).collect(),
            rank: vec![0; n],
        }
    }

    pub fn find(&mut self, mut x: usize) -> usize {
        let mut root = x;
        while self.parent[root] != root {
            root = self.parent[root];
        }
        while self.parent[x] != root {
            let next = self.parent[x];
            self.parent[x] = root;
            x = next;
        }
        root
    }

    pub fn union(&mut self, a: usize, b: usize) {
        let ra = self.find(a);
        let rb = self.find(b);
        if ra == rb {
            return;
        }
        match self.rank[ra].cmp(&self.rank[rb]) {
            std::cmp::Ordering::Less => self.parent[ra] = rb,
            std::cmp::Ordering::Greater => self.parent[rb] = ra,
            std::cmp::Ordering::Equal => {
                self.parent[rb] = ra;
                self.rank[ra] = self.rank[ra].saturating_add(1);
            }
        }
    }
}

/// Lightweight fingerprint descriptor for exact+near deduplication and split partitioning.
#[derive(Debug, Clone)]
pub struct DedupFingerprint {
    pub doc_id: String,
    pub psu_etld1: String,
    pub blake3_hex: String,
    pub simhash64: u64,
    pub minhash: MinHash128,
    pub minhash_band_sig: u64,
    pub raw_byte_len: u64,
    /// Optional split hint (`Some("dev")` or `Some("confirm")`), honored only when a cluster
    /// has zero conflicting hints.
    pub preferred_split: Option<String>,
}

/// Summary of exact & near-duplicate removal.
#[derive(Debug, Clone, Default)]
pub struct DedupReport {
    pub input_count: usize,
    pub kept_indices: Vec<usize>,
    pub exact_dupes_removed: usize,
    pub near_dupes_removed: usize,
}

/// Perform deterministic exact BLAKE3 + MinHash128/SimHash64 near-deduplication.
/// Keeps one canonical representative per duplicate cluster.
#[must_use]
pub fn deduplicate_exact_and_near(
    items: &[DedupFingerprint],
    jaccard_threshold: f64,
    simhash_hamming_threshold: u32,
) -> DedupReport {
    let n = items.len();
    if n == 0 {
        return DedupReport::default();
    }

    // Stage 1: Exact BLAKE3 deduplication (deterministic canonical order by doc_id).
    let mut order: Vec<usize> = (0..n).collect();
    order.sort_by(|&a, &b| items[a].doc_id.cmp(&items[b].doc_id));

    let mut seen_blake3: HashSet<&str> = HashSet::with_capacity(n);
    let mut exact_survivors: Vec<usize> = Vec::with_capacity(n);
    let mut exact_dupes_removed = 0usize;

    for idx in order {
        if seen_blake3.insert(items[idx].blake3_hex.as_str()) {
            exact_survivors.push(idx);
        } else {
            exact_dupes_removed += 1;
        }
    }

    // Stage 2: Near-duplicate clustering via MinHash128 16-band LSH + SimHash64 4-band index.
    let m = exact_survivors.len();
    let mut uf = UnionFind::new(m);

    let mut band_buckets: Vec<HashMap<u64, Vec<usize>>> =
        (0..MINHASH_NUM_BANDS).map(|_| HashMap::new()).collect();
    let mut sim_buckets: [HashMap<u16, Vec<usize>>; 4] = [
        HashMap::new(),
        HashMap::new(),
        HashMap::new(),
        HashMap::new(),
    ];

    for (local_i, &orig_i) in exact_survivors.iter().enumerate() {
        let fp = &items[orig_i];
        let bands = fp.minhash.band_hashes();
        for (b_idx, &bh) in bands.iter().enumerate() {
            band_buckets[b_idx].entry(bh).or_default().push(local_i);
        }
        for (sb_idx, bucket) in sim_buckets.iter_mut().enumerate() {
            let key = ((fp.simhash64 >> (sb_idx * 16)) & 0xFFFF) as u16;
            bucket.entry(key).or_default().push(local_i);
        }
    }

    for bucket_map in &band_buckets {
        for members in bucket_map.values() {
            if members.len() < 2 {
                continue;
            }
            let anchors = members.len().min(32);
            for i in 0..anchors {
                let a = members[i];
                let fp_a = &items[exact_survivors[a]];
                for &b in &members[i + 1..] {
                    if uf.find(a) == uf.find(b) {
                        continue;
                    }
                    let fp_b = &items[exact_survivors[b]];
                    if fp_a.minhash.jaccard(&fp_b.minhash) >= jaccard_threshold {
                        uf.union(a, b);
                    }
                }
            }
        }
    }

    for bucket_map in &sim_buckets {
        for members in bucket_map.values() {
            if members.len() < 2 {
                continue;
            }
            let anchors = members.len().min(32);
            for i in 0..anchors {
                let a = members[i];
                let fp_a = &items[exact_survivors[a]];
                for &b in &members[i + 1..] {
                    if uf.find(a) == uf.find(b) {
                        continue;
                    }
                    let fp_b = &items[exact_survivors[b]];
                    let dist = simhash_hamming(fp_a.simhash64, fp_b.simhash64);
                    if dist <= simhash_hamming_threshold {
                        let min_len = fp_a.raw_byte_len.min(fp_b.raw_byte_len) as f64;
                        let max_len = fp_a.raw_byte_len.max(fp_b.raw_byte_len).max(1) as f64;
                        if (min_len / max_len) >= 0.70
                            && fp_a.minhash.jaccard(&fp_b.minhash)
                                >= (jaccard_threshold - 0.10).max(0.75)
                        {
                            uf.union(a, b);
                        }
                    }
                }
            }
        }
    }

    let mut chosen_roots: HashSet<usize> = HashSet::with_capacity(m);
    let mut kept_indices: Vec<usize> = Vec::with_capacity(m);
    let mut near_dupes_removed = 0usize;

    for (local_i, &orig_i) in exact_survivors.iter().enumerate() {
        let root = uf.find(local_i);
        if chosen_roots.insert(root) {
            kept_indices.push(orig_i);
        } else {
            near_dupes_removed += 1;
        }
    }

    DedupReport {
        input_count: n,
        kept_indices,
        exact_dupes_removed,
        near_dupes_removed,
    }
}

/// Audit summary proving strict zero cross-split leakage.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SplitAudit {
    pub dev_count: usize,
    pub confirm_count: usize,
    pub psu_overlap: usize,
    pub blake3_overlap: usize,
    pub minhash_band_overlap: usize,
    pub near_dup_overlap: usize,
}

impl SplitAudit {
    #[must_use]
    pub const fn is_clean(&self) -> bool {
        self.psu_overlap == 0
            && self.blake3_overlap == 0
            && self.minhash_band_overlap == 0
            && self.near_dup_overlap == 0
    }
}

/// Partition items into `"dev"` and `"confirm"` such that EVERY cluster sharing a `psu_etld1`,
/// `blake3_hex`, `minhash_band_sig`, or confirmed MinHash128 near-duplicate pair is assigned
/// atomically to a single split (`dev ∩ confirm == ∅`).
#[must_use]
pub fn partition_disjoint_splits(
    items: &[DedupFingerprint],
    corpus_name: &str,
    seed: u64,
    dev_fraction: f64,
    jaccard_threshold: f64,
) -> (Vec<String>, SplitAudit) {
    let n = items.len();
    if n == 0 {
        return (
            Vec::new(),
            SplitAudit {
                dev_count: 0,
                confirm_count: 0,
                psu_overlap: 0,
                blake3_overlap: 0,
                minhash_band_overlap: 0,
                near_dup_overlap: 0,
            },
        );
    }

    let mut uf = UnionFind::new(n);

    let mut psu_first: HashMap<&str, usize> = HashMap::with_capacity(n);
    let mut b3_first: HashMap<&str, usize> = HashMap::with_capacity(n);
    let mut band0_first: HashMap<u64, usize> = HashMap::with_capacity(n);
    let mut lsh_bands: Vec<HashMap<u64, Vec<usize>>> =
        (0..MINHASH_NUM_BANDS).map(|_| HashMap::new()).collect();

    for (i, fp) in items.iter().enumerate() {
        if let Some(&prev) = psu_first.get(fp.psu_etld1.as_str()) {
            uf.union(prev, i);
        } else {
            psu_first.insert(fp.psu_etld1.as_str(), i);
        }
        if let Some(&prev) = b3_first.get(fp.blake3_hex.as_str()) {
            uf.union(prev, i);
        } else {
            b3_first.insert(fp.blake3_hex.as_str(), i);
        }
        if let Some(&prev) = band0_first.get(&fp.minhash_band_sig) {
            uf.union(prev, i);
        } else {
            band0_first.insert(fp.minhash_band_sig, i);
        }
        for (b_idx, &bh) in fp.minhash.band_hashes().iter().enumerate() {
            lsh_bands[b_idx].entry(bh).or_default().push(i);
        }
    }

    for bucket_map in &lsh_bands {
        for members in bucket_map.values() {
            if members.len() < 2 {
                continue;
            }
            let anchors = members.len().min(32);
            for a_pos in 0..anchors {
                let a = members[a_pos];
                for &b in &members[a_pos + 1..] {
                    if uf.find(a) == uf.find(b) {
                        continue;
                    }
                    if items[a].minhash.jaccard(&items[b].minhash) >= jaccard_threshold {
                        uf.union(a, b);
                    }
                }
            }
        }
    }

    let mut components: BTreeMap<usize, Vec<usize>> = BTreeMap::new();
    for i in 0..n {
        let root = uf.find(i);
        components.entry(root).or_default().push(i);
    }

    let mut comp_entries: Vec<(String, Vec<usize>, Option<String>)> = components
        .into_values()
        .map(|members| {
            let canonical_key = members
                .iter()
                .map(|&i| format!("{}::{}", items[i].psu_etld1, items[i].doc_id))
                .min()
                .unwrap_or_default();

            let mut pref_dev = false;
            let mut pref_confirm = false;
            for &i in &members {
                match items[i].preferred_split.as_deref() {
                    Some("dev") => pref_dev = true,
                    Some("confirm") => pref_confirm = true,
                    _ => {}
                }
            }
            let unconflicted_pref = match (pref_dev, pref_confirm) {
                (true, false) => Some("dev".to_owned()),
                (false, true) => Some("confirm".to_owned()),
                _ => None,
            };
            (canonical_key, members, unconflicted_pref)
        })
        .collect();
    comp_entries.sort_by(|a, b| a.0.cmp(&b.0));

    let mut splits = vec![String::new(); n];
    let mut dev_count = 0usize;
    let mut confirm_count = 0usize;

    for (key, members, pref) in &comp_entries {
        let assigned = if let Some(p) = pref {
            p.as_str()
        } else {
            let u = philox_hash_unit(seed, &format!("{corpus_name}:{key}"));
            if u < dev_fraction { "dev" } else { "confirm" }
        };
        for &i in members {
            splits[i] = assigned.to_owned();
        }
        if assigned == "dev" {
            dev_count += members.len();
        } else {
            confirm_count += members.len();
        }
    }

    if comp_entries.len() >= 2 && (dev_count == 0 || confirm_count == 0) {
        let target_split = if dev_count == 0 { "dev" } else { "confirm" };
        let (_, members, _) = &comp_entries[0];
        for &i in members {
            splits[i] = target_split.to_owned();
        }
    }

    let audit = audit_split_disjointness(items, &splits, jaccard_threshold);
    (splits, audit)
}

/// Independently audit a `(items, splits)` assignment for any cross-split leakage.
#[must_use]
pub fn audit_split_disjointness(
    items: &[DedupFingerprint],
    splits: &[String],
    jaccard_threshold: f64,
) -> SplitAudit {
    let mut dev_psus: BTreeSet<&str> = BTreeSet::new();
    let mut confirm_psus: BTreeSet<&str> = BTreeSet::new();
    let mut dev_b3: BTreeSet<&str> = BTreeSet::new();
    let mut confirm_b3: BTreeSet<&str> = BTreeSet::new();
    let mut dev_band0: BTreeSet<u64> = BTreeSet::new();
    let mut confirm_band0: BTreeSet<u64> = BTreeSet::new();

    let mut dev_count = 0usize;
    let mut confirm_count = 0usize;
    let mut dev_indices = Vec::new();
    let mut confirm_band_map: Vec<HashMap<u64, Vec<usize>>> =
        (0..MINHASH_NUM_BANDS).map(|_| HashMap::new()).collect();

    for (i, (fp, sp)) in items.iter().zip(splits.iter()).enumerate() {
        if sp == "dev" {
            dev_count += 1;
            dev_psus.insert(fp.psu_etld1.as_str());
            dev_b3.insert(fp.blake3_hex.as_str());
            dev_band0.insert(fp.minhash_band_sig);
            dev_indices.push(i);
        } else {
            confirm_count += 1;
            confirm_psus.insert(fp.psu_etld1.as_str());
            confirm_b3.insert(fp.blake3_hex.as_str());
            confirm_band0.insert(fp.minhash_band_sig);
            for (b_idx, &bh) in fp.minhash.band_hashes().iter().enumerate() {
                confirm_band_map[b_idx].entry(bh).or_default().push(i);
            }
        }
    }

    let psu_overlap = dev_psus.intersection(&confirm_psus).count();
    let blake3_overlap = dev_b3.intersection(&confirm_b3).count();
    let minhash_band_overlap = dev_band0.intersection(&confirm_band0).count();

    let mut near_dup_overlap = 0usize;
    for &di in &dev_indices {
        let fp_d = &items[di];
        let mut checked = HashSet::new();
        'outer: for (b_idx, &bh) in fp_d.minhash.band_hashes().iter().enumerate() {
            if let Some(cands) = confirm_band_map[b_idx].get(&bh) {
                for &ci in cands.iter().take(64) {
                    if checked.insert(ci)
                        && fp_d.minhash.jaccard(&items[ci].minhash) >= jaccard_threshold
                    {
                        near_dup_overlap += 1;
                        break 'outer;
                    }
                }
            }
        }
    }

    SplitAudit {
        dev_count,
        confirm_count,
        psu_overlap,
        blake3_overlap,
        minhash_band_overlap,
        near_dup_overlap,
    }
}
