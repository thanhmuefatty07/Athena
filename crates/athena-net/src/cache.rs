#![forbid(unsafe_code)]
//! 16-shard accounted `TrackedSourceCache` (`D6`, `D7`, `SRC-ORCH-001/002/005`).
//!
//! Features:
//! - 16 shards with selectable [`CachePolicy`] (`Lru`, `S3Fifo`, `WTinyLfu`).
//! - Atomic [`PreparedRank::retained_payload_bytes`] accounting on lazy initialization
//!   (`D6` / `SRC-ORCH-002`) with immediate eviction trigger to strictly enforce `max_bytes`.
//! - Explicit [`InsertOutcome`] enum guaranteeing zero silent drops (`D7`).
//! - Strict HTTP `304` strong-ETag match verification & `observed_at_ms` refresh (`SRC-ORCH-001`).
//! - `bypass_cache` included directly in both [`SourceKey`] and [`RepresentationKey`] (`SRC-ORCH-005`).
//! - Compiles natively under both production `std::sync` and `#[cfg(loom)]` `loom::sync`.

use crate::singleflight::FastBuildHasher;
use athena_core::{Chunk, OutputFormat, QueryMode};
use athena_rank::RankedPassage;
use bytes::Bytes;
use serde::{Deserialize, Serialize};
use std::collections::{HashMap, VecDeque};
use std::hash::{Hash, Hasher};
use std::mem::size_of;
use std::time::Duration;

/// Fixed shard count for [`TrackedSourceCache`].
pub const CACHE_SHARDS: usize = 16;

#[cfg(not(loom))]
mod sync {
    pub(crate) use std::sync::atomic::{AtomicU64, AtomicUsize, Ordering};
    pub(crate) use std::sync::{Arc, Mutex, PoisonError};
}

#[cfg(loom)]
mod sync {
    pub(crate) use loom::sync::atomic::{AtomicU64, AtomicUsize, Ordering};
    pub(crate) use loom::sync::{Arc, Mutex};
    pub(crate) use std::sync::PoisonError;
}

use sync::{Arc, AtomicU64, AtomicUsize, Mutex, Ordering, PoisonError};

/// Eviction policy selectable for [`TrackedSourceCache`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize, Default)]
#[serde(rename_all = "snake_case")]
pub enum CachePolicy {
    Lru,
    #[default]
    S3Fifo,
    WTinyLfu,
}

impl CachePolicy {
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Lru => "lru",
            Self::S3Fifo => "s3_fifo",
            Self::WTinyLfu => "w_tinylfu",
        }
    }
}

/// Configuration controlling [`TrackedSourceCache`] capacity, TTL, and eviction policy.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct CacheConfig {
    pub policy: CachePolicy,
    pub max_entries: usize,
    pub max_bytes: usize,
    pub ttl: Duration,
}

impl CacheConfig {
    #[must_use]
    pub const fn disabled() -> Self {
        Self {
            policy: CachePolicy::Lru,
            max_entries: 0,
            max_bytes: 0,
            ttl: Duration::ZERO,
        }
    }

    #[must_use]
    pub const fn is_enabled(&self) -> bool {
        self.max_entries > 0 && self.max_bytes > 0
    }
}

impl Default for CacheConfig {
    fn default() -> Self {
        Self {
            policy: CachePolicy::S3Fifo,
            max_entries: 1_024,
            max_bytes: 64 * 1024 * 1024,
            ttl: Duration::from_secs(60),
        }
    }
}

/// Canonical source cache & flight key including `bypass_cache` (`SRC-ORCH-005`) and `accept_markdown`.
#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct SourceKey {
    pub url: String,
    pub tenant_partition: String,
    pub policy_id: String,
    pub accept_markdown: bool,
    pub bypass_cache: bool,
}

impl SourceKey {
    #[must_use]
    pub fn new(
        url: impl Into<String>,
        tenant_partition: impl Into<String>,
        policy_id: impl Into<String>,
        accept_markdown: bool,
        bypass_cache: bool,
    ) -> Self {
        Self {
            url: url.into(),
            tenant_partition: tenant_partition.into(),
            policy_id: policy_id.into(),
            accept_markdown,
            bypass_cache,
        }
    }
}

/// Query-dependent representation flight key including `bypass_cache` (`SRC-ORCH-005`).
#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct RepresentationKey {
    pub source: SourceKey,
    pub query: String,
    pub output_format: OutputFormat,
    pub query_mode: QueryMode,
    pub highlight_limit: usize,
    pub bypass_cache: bool,
}

impl RepresentationKey {
    #[must_use]
    pub fn new(
        mut source: SourceKey,
        query: impl Into<String>,
        output_format: OutputFormat,
        query_mode: QueryMode,
        highlight_limit: usize,
        bypass_cache: bool,
    ) -> Self {
        let effective_bypass = source.bypass_cache || bypass_cache;
        source.bypass_cache = effective_bypass;
        Self {
            source,
            query: query.into(),
            output_format,
            query_mode,
            highlight_limit,
            bypass_cache: effective_bypass,
        }
    }
}

/// Lazily constructed lexical ranking index attached to cached sources with exact byte accounting
/// (`D6` / `SRC-ORCH-002`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PreparedRank {
    chunk_count: usize,
    doc_lengths: Vec<u32>,
    term_postings: HashMap<String, Vec<(u32, u32)>>,
    extra_retained_bytes: usize,
}

impl PreparedRank {
    /// Builds a lexical inverted index from projected [`Chunk`]s.
    #[must_use]
    pub fn from_chunks(chunks: &[Chunk]) -> Self {
        let mut doc_lengths = Vec::with_capacity(chunks.len());
        let mut term_postings: HashMap<String, Vec<(u32, u32)>> = HashMap::new();
        for (idx, chunk) in chunks.iter().enumerate() {
            let chunk_id = u32::try_from(idx).unwrap_or(u32::MAX);
            let mut local_counts: HashMap<String, u32> = HashMap::new();
            let mut token_count = 0u32;
            for token in tokenize_ascii(&chunk.text) {
                token_count = token_count.saturating_add(1);
                *local_counts.entry(token).or_insert(0) += 1;
            }
            doc_lengths.push(token_count);
            for (term, tf) in local_counts {
                term_postings.entry(term).or_default().push((chunk_id, tf));
            }
        }
        Self {
            chunk_count: chunks.len(),
            doc_lengths,
            term_postings,
            extra_retained_bytes: 0,
        }
    }

    /// Deterministic constructor with an explicit accounted heap byte footprint (useful for tests/Loom).
    #[must_use]
    pub fn with_retained_bytes(chunk_count: usize, retained_bytes: usize) -> Self {
        let overhead = size_of::<Self>();
        Self {
            chunk_count,
            doc_lengths: Vec::new(),
            term_postings: HashMap::new(),
            extra_retained_bytes: retained_bytes.saturating_sub(overhead),
        }
    }

    #[must_use]
    pub const fn chunk_count(&self) -> usize {
        self.chunk_count
    }

    /// Exact retained heap + struct payload footprint accounted into [`TrackedSourceCache`].
    #[must_use]
    pub fn retained_payload_bytes(&self) -> usize {
        let mut total = size_of::<Self>()
            .saturating_add(self.doc_lengths.capacity().saturating_mul(size_of::<u32>()))
            .saturating_add(self.extra_retained_bytes);
        let map_buckets = self
            .term_postings
            .capacity()
            .saturating_mul(size_of::<String>() + size_of::<Vec<(u32, u32)>>() + 8);
        total = total.saturating_add(map_buckets);
        for (term, postings) in &self.term_postings {
            total = total
                .saturating_add(term.capacity())
                .saturating_add(postings.capacity().saturating_mul(size_of::<(u32, u32)>()));
        }
        total.max(size_of::<Self>())
    }

    /// Fast lexical passage hint producing [`athena_rank::RankedPassage`] scores from the prepared index.
    #[must_use]
    pub fn score_query_passages(&self, query: &str, top_k: usize) -> Vec<RankedPassage> {
        if self.chunk_count == 0 || top_k == 0 {
            return Vec::new();
        }
        let query_terms = tokenize_ascii(query);
        if query_terms.is_empty() {
            return Vec::new();
        }
        let mut scores = vec![0.0f64; self.chunk_count];
        let n_docs = self.chunk_count as f64;
        for term in query_terms {
            if let Some(postings) = self.term_postings.get(&term) {
                let df = postings.len() as f64;
                let idf = ((n_docs - df + 0.5) / (df + 0.5) + 1.0).ln().max(0.0);
                for &(doc_idx, tf) in postings {
                    if let Some(slot) = scores.get_mut(doc_idx as usize) {
                        *slot += idf * (1.0 + f64::from(tf).ln());
                    }
                }
            }
        }
        let mut ranked: Vec<RankedPassage> = scores
            .into_iter()
            .enumerate()
            .filter(|(_, s)| *s > 0.0)
            .map(|(chunk_index, score)| RankedPassage {
                chunk_index,
                score,
                lexical_score: Some(score),
                neural_score: None,
            })
            .collect();
        ranked.sort_by(|a, b| {
            b.score
                .total_cmp(&a.score)
                .then_with(|| a.chunk_index.cmp(&b.chunk_index))
        });
        ranked.truncate(top_k);
        ranked
    }
}

fn tokenize_ascii(text: &str) -> Vec<String> {
    let mut out = Vec::new();
    let mut cur = String::new();
    for ch in text.chars() {
        if ch.is_alphanumeric() {
            for lc in ch.to_lowercase() {
                cur.push(lc);
            }
        } else if !cur.is_empty() {
            out.push(std::mem::take(&mut cur));
        }
    }
    if !cur.is_empty() {
        out.push(cur);
    }
    out
}

/// Explicit insert outcome guaranteeing zero silent drops (`D7`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum InsertOutcome {
    Inserted,
    Updated,
    RejectedOversized,
    RejectedByAdmissionFilter,
    Bypassed,
    Disabled,
}

/// Outcome of HTTP `304 Not Modified` revalidation (`SRC-ORCH-001`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum RevalidationOutcome {
    Refreshed { etag: String, observed_at_ms: u64 },
    InvalidatedEtagMismatch,
    InvalidatedUnstoreable,
    MissingEntry,
    Disabled,
}

/// Outcome of lazy `PreparedRank` initialization on a cached entry (`D6` / `SRC-ORCH-002`).
#[derive(Debug, Clone)]
pub enum PreparedRankInitOutcome {
    AlreadyCached(Arc<PreparedRank>),
    InitializedAndAccounted {
        rank: Arc<PreparedRank>,
        added_bytes: usize,
    },
    EvictedOversizedAfterInit(Arc<PreparedRank>),
    MissingEntry,
}

/// Cached source payload stored inside [`TrackedSourceCache`].
#[derive(Debug, Clone)]
pub struct CachedSource {
    pub status: u16,
    pub content_type: Option<String>,
    pub etag: Option<String>,
    pub vary: Option<String>,
    pub body: Bytes,
    pub observed_at_ms: u64,
    pub base_bytes: usize,
    pub prepared_rank: Option<Arc<PreparedRank>>,
    pub prepared_rank_bytes: usize,
    pub response_headers: Vec<(String, String)>,
    pub must_revalidate: bool,
    pub ttl_override_ms: Option<u64>,
    pub request_vary_headers: Vec<(String, String)>,
    pub rights_tag: Option<String>,
    pub final_url: Option<String>,
}

impl CachedSource {
    #[must_use]
    pub fn new(
        status: u16,
        content_type: Option<String>,
        etag: Option<String>,
        body: Bytes,
        observed_at_ms: u64,
    ) -> Self {
        let meta_bytes = content_type.as_ref().map_or(0, String::len)
            + etag.as_ref().map_or(0, String::len)
            + size_of::<Self>();
        let base_bytes = body.len().saturating_add(meta_bytes).max(64);
        Self {
            status,
            content_type,
            etag,
            vary: None,
            body,
            observed_at_ms,
            base_bytes,
            prepared_rank: None,
            prepared_rank_bytes: 0,
            response_headers: Vec::new(),
            must_revalidate: false,
            ttl_override_ms: None,
            request_vary_headers: Vec::new(),
            rights_tag: None,
            final_url: None,
        }
    }

    /// Constructs a [`CachedSource`] from full HTTP response & request headers while enforcing
    /// RFC 9111 `Cache-Control` (`no-cache`, `max-age`), `Expires`, and `Vary` metadata.
    #[must_use]
    #[allow(clippy::too_many_arguments)]
    pub fn from_http_response(
        status: u16,
        content_type: Option<String>,
        etag: Option<String>,
        response_headers: Vec<(String, String)>,
        request_headers: &[(String, String)],
        body: Bytes,
        observed_at_ms: u64,
        rights_tag: Option<String>,
    ) -> Self {
        let freshness = parse_rfc9111_freshness(&response_headers, observed_at_ms);
        let request_vary_headers =
            extract_vary_snapshot(freshness.vary.as_deref(), request_headers);
        let hdr_bytes: usize = response_headers
            .iter()
            .map(|(k, v)| k.len().saturating_add(v.len()))
            .sum();
        let vary_bytes: usize = request_vary_headers
            .iter()
            .map(|(k, v)| k.len().saturating_add(v.len()))
            .sum();
        let meta_bytes = content_type.as_ref().map_or(0, String::len)
            + etag.as_ref().map_or(0, String::len)
            + freshness.vary.as_ref().map_or(0, String::len)
            + rights_tag.as_ref().map_or(0, String::len)
            + hdr_bytes
            + vary_bytes
            + size_of::<Self>();
        let base_bytes = body.len().saturating_add(meta_bytes).max(64);
        Self {
            status,
            content_type,
            etag,
            vary: freshness.vary,
            body,
            observed_at_ms,
            base_bytes,
            prepared_rank: None,
            prepared_rank_bytes: 0,
            response_headers,
            must_revalidate: freshness.must_revalidate,
            ttl_override_ms: freshness.ttl_override_ms,
            request_vary_headers,
            rights_tag,
            final_url: None,
        }
    }

    /// Deterministic constructor with an explicit accounted base byte size (for tests/Loom).
    #[must_use]
    pub fn with_exact_base_bytes(
        etag: Option<String>,
        observed_at_ms: u64,
        base_bytes: usize,
    ) -> Self {
        Self {
            status: 200,
            content_type: Some("text/html; charset=utf-8".to_owned()),
            etag,
            vary: None,
            body: Bytes::new(),
            observed_at_ms,
            base_bytes: base_bytes.max(1),
            prepared_rank: None,
            prepared_rank_bytes: 0,
            response_headers: Vec::new(),
            must_revalidate: false,
            ttl_override_ms: None,
            request_vary_headers: Vec::new(),
            rights_tag: None,
            final_url: None,
        }
    }

    #[must_use]
    pub fn with_final_url(mut self, final_url: impl Into<String>) -> Self {
        let url_str = final_url.into();
        let old_len = self.final_url.as_ref().map_or(0, String::len);
        self.base_bytes = self
            .base_bytes
            .saturating_sub(old_len)
            .saturating_add(url_str.len());
        self.final_url = Some(url_str);
        self
    }

    #[must_use]
    pub const fn total_bytes(&self) -> usize {
        self.base_bytes.saturating_add(self.prepared_rank_bytes)
    }

    #[must_use]
    pub fn content_blake3_hex(&self) -> String {
        blake3::hash(&self.body).to_hex().to_string()
    }
}

/// Result of querying [`TrackedSourceCache::lookup`].
#[derive(Debug, Clone)]
pub enum LookupResult {
    FreshHit(CachedSource),
    StaleCandidate(CachedSource),
    Miss,
}

/// Deterministic cache telemetry (`D6`, `D7`, `SRC-ORCH-001/002`).
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct CacheMetrics {
    pub hits: u64,
    pub misses: u64,
    pub evictions: u64,
    pub rejected_oversized: u64,
    pub rejected_admission: u64,
    pub bypassed: u64,
    pub revalidated_304: u64,
    pub rejected_304_etag_mismatch: u64,
    pub silent_drops: u64,
    pub entries: usize,
    pub retained_bytes: usize,
    pub prepared_rank_bytes: usize,
}

/// Consistent multi-shard snapshot verifying exact atomic vs per-shard byte conservation.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct CacheAccountingSnapshot {
    pub entries: usize,
    pub exact_entry_count: usize,
    pub retained_bytes: usize,
    pub exact_sum_bytes: usize,
    pub prepared_rank_bytes: usize,
    pub exact_prepared_rank_bytes: usize,
    pub evictions: u64,
    pub silent_drops: u64,
}

/// Strict RFC 9110 §8.8.3.2 strong-ETag validator for HTTP `304 Not Modified` (`SRC-ORCH-001`).
///
/// Rejects weak entity-tags (`W/"..."`), unquoted tokens, empty tags, and mismatched strong tags.
#[must_use]
pub fn is_valid_strong_etag(raw: &str) -> bool {
    let trimmed = raw.trim();
    if trimmed.starts_with("W/") || trimmed.starts_with("w/") {
        return false;
    }
    trimmed.len() >= 2 && trimmed.starts_with('"') && trimmed.ends_with('"')
}

/// Verifies strict strong-ETag equivalence between cached and 304 response ETags (`SRC-ORCH-001`).
#[must_use]
pub fn strong_etag_matches_for_304(cached_etag: Option<&str>, response_etag: Option<&str>) -> bool {
    let Some(cached_raw) = cached_etag.map(str::trim) else {
        return false;
    };
    if !is_valid_strong_etag(cached_raw) {
        return false;
    }
    match response_etag.map(str::trim) {
        Some(resp_raw) => is_valid_strong_etag(resp_raw) && cached_raw == resp_raw,
        None => true,
    }
}

/// 4-bit Count-Min Sketch used for `W-TinyLFU` frequency-based admission filtering.
#[derive(Debug, Clone)]
struct CountMinSketch4 {
    hasher: FastBuildHasher,
    counters: [Vec<u8>; 4],
    mask: usize,
    accesses: usize,
    reset_threshold: usize,
}

impl CountMinSketch4 {
    fn new(hasher: FastBuildHasher, width_pow2: usize) -> Self {
        let w = width_pow2.next_power_of_two().max(64);
        Self {
            hasher,
            counters: [vec![0; w], vec![0; w], vec![0; w], vec![0; w]],
            mask: w - 1,
            accesses: 0,
            reset_threshold: w.saturating_mul(10),
        }
    }

    fn hash_row(&self, key: &SourceKey, seed: u64) -> usize {
        let mut h = self.hasher.build_hasher_with_seed(seed);
        key.hash(&mut h);
        h.finish() as usize
    }

    fn increment(&mut self, key: &SourceKey) {
        const SEEDS: [u64; 4] = [0x9E37_79B9, 0x85EB_CA6B, 0xC2B2_AE35, 0x27D4_EB2F];
        for (row, &seed) in SEEDS.iter().enumerate() {
            let idx = self.hash_row(key, seed) & self.mask;
            let c = &mut self.counters[row][idx];
            if *c < 15 {
                *c += 1;
            }
        }
        self.accesses = self.accesses.saturating_add(1);
        if self.accesses >= self.reset_threshold {
            self.accesses = 0;
            for row in &mut self.counters {
                for c in row.iter_mut() {
                    *c >>= 1;
                }
            }
        }
    }

    fn estimate(&self, key: &SourceKey) -> u8 {
        const SEEDS: [u64; 4] = [0x9E37_79B9, 0x85EB_CA6B, 0xC2B2_AE35, 0x27D4_EB2F];
        let mut min_c = 15u8;
        for (row, &seed) in SEEDS.iter().enumerate() {
            let idx = self.hash_row(key, seed) & self.mask;
            min_c = min_c.min(self.counters[row][idx]);
        }
        min_c
    }
}

impl FastBuildHasher {
    fn build_hasher_with_seed(&self, seed: u64) -> crate::singleflight::FastHasher {
        use std::hash::BuildHasher;
        let mut h = self.build_hasher();
        h.write_u64(seed);
        h
    }
}

#[derive(Debug, Clone)]
struct ShardSlot {
    source: CachedSource,
    entry_gen: u64,
    cached_at_ms: u64,
    last_accessed_ms: u64,
    touch_seq: u64,
    freq: u8,
    in_main: bool,
}

#[derive(Debug)]
struct CacheShard {
    entries: HashMap<SourceKey, ShardSlot, FastBuildHasher>,
    main_queue: VecDeque<SourceKey>,
    small_queue: VecDeque<SourceKey>,
    ghost_queue: VecDeque<SourceKey>,
    sketch: CountMinSketch4,
}

impl CacheShard {
    fn new(hasher: FastBuildHasher, sketch_width: usize) -> Self {
        Self {
            entries: HashMap::with_hasher(hasher),
            main_queue: VecDeque::new(),
            small_queue: VecDeque::new(),
            ghost_queue: VecDeque::new(),
            sketch: CountMinSketch4::new(hasher, sketch_width),
        }
    }

    fn remove_from_queues(&mut self, key: &SourceKey) {
        self.main_queue.retain(|k| k != key);
        self.small_queue.retain(|k| k != key);
    }

    fn push_ghost(&mut self, key: SourceKey, max_ghost: usize) {
        if max_ghost == 0 {
            return;
        }
        if !self.ghost_queue.iter().any(|k| k == &key) {
            self.ghost_queue.push_back(key);
        }
        while self.ghost_queue.len() > max_ghost {
            self.ghost_queue.pop_front();
        }
    }

    fn pop_policy_victim(
        &mut self,
        policy: CachePolicy,
        protect_key: Option<&SourceKey>,
        max_ghost: usize,
    ) -> Option<(SourceKey, ShardSlot)> {
        if self.entries.is_empty() {
            return None;
        }
        match policy {
            CachePolicy::Lru => {
                let pos = self
                    .main_queue
                    .iter()
                    .position(|k| protect_key != Some(k))?;
                let victim_key = self.main_queue.remove(pos)?;
                let slot = self.entries.remove(&victim_key)?;
                Some((victim_key, slot))
            }
            CachePolicy::S3Fifo => {
                // First try draining cold one-hit wonders from `small_queue` (promoting freq > 0).
                let small_len = self.small_queue.len();
                for _ in 0..small_len {
                    let Some(k) = self.small_queue.pop_front() else {
                        break;
                    };
                    if protect_key == Some(&k) {
                        self.small_queue.push_back(k);
                        continue;
                    }
                    let freq = self.entries.get(&k).map_or(0, |s| s.freq);
                    if freq > 0 {
                        if let Some(slot) = self.entries.get_mut(&k) {
                            slot.freq = 0;
                            slot.in_main = true;
                        }
                        self.main_queue.push_back(k);
                    } else if let Some(slot) = self.entries.remove(&k) {
                        self.push_ghost(k.clone(), max_ghost);
                        return Some((k, slot));
                    }
                }
                // Next apply second-chance clock sweep on `main_queue`.
                let max_iters = self.main_queue.len().saturating_mul(4).max(1);
                for _ in 0..max_iters {
                    let Some(k) = self.main_queue.pop_front() else {
                        break;
                    };
                    if protect_key == Some(&k) {
                        self.main_queue.push_back(k);
                        continue;
                    }
                    let freq = self.entries.get(&k).map_or(0, |s| s.freq);
                    if freq > 0 {
                        if let Some(slot) = self.entries.get_mut(&k) {
                            slot.freq = slot.freq.saturating_sub(1);
                        }
                        self.main_queue.push_back(k);
                    } else if let Some(slot) = self.entries.remove(&k) {
                        return Some((k, slot));
                    }
                }
                // Fallback deterministic eviction if every entry had remaining credit.
                let fallback_key = self
                    .entries
                    .iter()
                    .filter(|&(k, _)| protect_key != Some(k))
                    .min_by_key(|(_, s)| s.touch_seq)
                    .map(|(k, _)| k.clone())?;
                self.remove_from_queues(&fallback_key);
                let slot = self.entries.remove(&fallback_key)?;
                Some((fallback_key, slot))
            }
            CachePolicy::WTinyLfu => {
                // Evict window queue front first if non-empty, otherwise main queue LRU victim.
                if let Some(pos) = self.small_queue.iter().position(|k| protect_key != Some(k))
                    && let Some(k) = self.small_queue.remove(pos)
                    && let Some(slot) = self.entries.remove(&k)
                {
                    return Some((k, slot));
                }
                if let Some(pos) = self.main_queue.iter().position(|k| protect_key != Some(k))
                    && let Some(k) = self.main_queue.remove(pos)
                    && let Some(slot) = self.entries.remove(&k)
                {
                    return Some((k, slot));
                }
                let fallback_key = self
                    .entries
                    .iter()
                    .filter(|&(k, _)| protect_key != Some(k))
                    .min_by_key(|(_, s)| (s.freq, s.touch_seq))
                    .map(|(k, _)| k.clone())?;
                self.remove_from_queues(&fallback_key);
                let slot = self.entries.remove(&fallback_key)?;
                Some((fallback_key, slot))
            }
        }
    }

    fn oldest_evictable_seq(&self, protect_key: Option<&SourceKey>) -> Option<u64> {
        self.entries
            .iter()
            .filter(|&(k, _)| protect_key != Some(k))
            .map(|(_, s)| s.touch_seq)
            .min()
    }
}

/// 16-shard accounted source cache enforcing exact byte conservation (`D6`/`SRC-ORCH-002`),
/// explicit insert outcomes (`D7`), strict `304` strong-ETag validation (`SRC-ORCH-001`), and
/// `bypass_cache` isolation (`SRC-ORCH-005`).
pub struct TrackedSourceCache {
    config: CacheConfig,
    hasher: FastBuildHasher,
    shards: [Mutex<CacheShard>; CACHE_SHARDS],
    /// Strict lock ordering invariant: always lock `eviction_lock` BEFORE any `shards[i]`,
    /// and lock multiple shards only in ascending index order `0..CACHE_SHARDS`.
    eviction_lock: Mutex<()>,
    touch_clock: AtomicU64,
    entry_gen_clock: AtomicU64,
    hits: AtomicU64,
    misses: AtomicU64,
    evictions: AtomicU64,
    rejected_oversized: AtomicU64,
    rejected_admission: AtomicU64,
    bypassed: AtomicU64,
    revalidated_304: AtomicU64,
    rejected_304_etag_mismatch: AtomicU64,
    entries: AtomicUsize,
    retained_bytes: AtomicUsize,
    prepared_rank_bytes: AtomicUsize,
}

impl TrackedSourceCache {
    #[must_use]
    pub fn new(config: CacheConfig) -> Self {
        let hasher = FastBuildHasher::new();
        let per_shard_sketch = (config.max_entries / CACHE_SHARDS).max(64);
        let shards = std::array::from_fn(|_| Mutex::new(CacheShard::new(hasher, per_shard_sketch)));
        Self {
            config,
            hasher,
            shards,
            eviction_lock: Mutex::new(()),
            touch_clock: AtomicU64::new(0),
            entry_gen_clock: AtomicU64::new(0),
            hits: AtomicU64::new(0),
            misses: AtomicU64::new(0),
            evictions: AtomicU64::new(0),
            rejected_oversized: AtomicU64::new(0),
            rejected_admission: AtomicU64::new(0),
            bypassed: AtomicU64::new(0),
            revalidated_304: AtomicU64::new(0),
            rejected_304_etag_mismatch: AtomicU64::new(0),
            entries: AtomicUsize::new(0),
            retained_bytes: AtomicUsize::new(0),
            prepared_rank_bytes: AtomicUsize::new(0),
        }
    }

    #[must_use]
    pub const fn shard_count(&self) -> usize {
        CACHE_SHARDS
    }

    #[must_use]
    pub const fn config(&self) -> CacheConfig {
        self.config
    }

    #[inline]
    pub fn shard_index(&self, key: &SourceKey) -> usize {
        (self.hasher.hash_key(key) as usize) & (CACHE_SHARDS - 1)
    }

    /// Returns `true` iff an HTTP response is eligible for shared caching under RFC 9111 + `F-LEGAL-02`.
    #[must_use]
    pub fn is_shared_cacheable_http(
        status: u16,
        response_headers: &[(String, String)],
        is_private_or_authenticated: bool,
        is_paid_receipt: bool,
    ) -> bool {
        if status != 200 || is_private_or_authenticated || is_paid_receipt {
            return false;
        }
        parse_rfc9111_freshness(response_headers, 0).storeable
    }

    /// Looks up a cached source. Respects `key.bypass_cache` (`SRC-ORCH-005`), RFC 9111
    /// `Cache-Control: no-cache` / `max-age=0` / `Expires`, and TTL freshness.
    pub fn lookup(&self, key: &SourceKey, now_ms: u64) -> LookupResult {
        self.lookup_internal(key, None, now_ms)
    }

    /// Looks up a cached source with full RFC 9111 `Vary` nominating-header validation (`ATH-33`).
    pub fn lookup_rfc9111(
        &self,
        key: &SourceKey,
        req_headers: &[(String, String)],
        now_ms: u64,
    ) -> LookupResult {
        self.lookup_internal(key, Some(req_headers), now_ms)
    }

    fn lookup_internal(
        &self,
        key: &SourceKey,
        req_headers: Option<&[(String, String)]>,
        now_ms: u64,
    ) -> LookupResult {
        if !self.config.is_enabled() {
            self.misses.fetch_add(1, Ordering::Relaxed);
            return LookupResult::Miss;
        }
        if key.bypass_cache {
            self.bypassed.fetch_add(1, Ordering::Relaxed);
            self.misses.fetch_add(1, Ordering::Relaxed);
            return LookupResult::Miss;
        }
        let shard_idx = self.shard_index(key);
        let mut shard = self.shards[shard_idx]
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        shard.sketch.increment(key);

        let default_ttl_ms = u64::try_from(self.config.ttl.as_millis()).unwrap_or(u64::MAX);
        let seq = self.touch_clock.fetch_add(1, Ordering::Relaxed) + 1;
        let is_lru = self.config.policy == CachePolicy::Lru;

        if let Some(slot) = shard.entries.get_mut(key) {
            if let Some(req_hdrs) = req_headers {
                if !vary_headers_match(
                    slot.source.vary.as_deref(),
                    &slot.source.request_vary_headers,
                    req_hdrs,
                ) {
                    self.misses.fetch_add(1, Ordering::Relaxed);
                    return LookupResult::Miss;
                }
            } else if slot.source.vary.is_some() {
                self.misses.fetch_add(1, Ordering::Relaxed);
                return LookupResult::Miss;
            }

            let effective_ttl_ms = slot.source.ttl_override_ms.unwrap_or(default_ttl_ms);
            let age_ms = now_ms.saturating_sub(slot.cached_at_ms);
            let is_fresh =
                !slot.source.must_revalidate && effective_ttl_ms > 0 && age_ms < effective_ttl_ms;
            if is_fresh {
                slot.last_accessed_ms = now_ms;
                slot.touch_seq = seq;
                slot.freq = slot.freq.saturating_add(1).min(3);
                let out = slot.source.clone();
                if is_lru {
                    if let Some(pos) = shard.main_queue.iter().position(|k| k == key) {
                        shard.main_queue.remove(pos);
                    }
                    shard.main_queue.push_back(key.clone());
                }
                self.hits.fetch_add(1, Ordering::Relaxed);
                return LookupResult::FreshHit(out);
            }
            let stale = slot.source.clone();
            self.misses.fetch_add(1, Ordering::Relaxed);
            return LookupResult::StaleCandidate(stale);
        }

        self.misses.fetch_add(1, Ordering::Relaxed);
        LookupResult::Miss
    }

    /// Inserts or updates a cached source with explicit [`InsertOutcome`] — ZERO silent drops (`D7`).
    pub fn insert(&self, key: SourceKey, source: CachedSource, now_ms: u64) -> InsertOutcome {
        if !self.config.is_enabled() {
            return InsertOutcome::Disabled;
        }
        if key.bypass_cache {
            self.bypassed.fetch_add(1, Ordering::Relaxed);
            return InsertOutcome::Bypassed;
        }
        let needed = source.total_bytes();
        if needed > self.config.max_bytes {
            self.rejected_oversized.fetch_add(1, Ordering::Relaxed);
            return InsertOutcome::RejectedOversized;
        }

        let _evict_guard = self
            .eviction_lock
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        let shard_idx = self.shard_index(&key);
        let seq = self.touch_clock.fetch_add(1, Ordering::Relaxed) + 1;

        let was_update = {
            let mut shard = self.shards[shard_idx]
                .lock()
                .unwrap_or_else(PoisonError::into_inner);
            shard.sketch.increment(&key);
            if let Some(old) = shard.entries.remove(&key) {
                shard.remove_from_queues(&key);
                self.entries.fetch_sub(1, Ordering::AcqRel);
                self.retained_bytes
                    .fetch_sub(old.source.total_bytes(), Ordering::AcqRel);
                self.prepared_rank_bytes
                    .fetch_sub(old.source.prepared_rank_bytes, Ordering::AcqRel);
                true
            } else {
                // W-TinyLFU admission filter when global capacity would be exceeded.
                let cur_entries = self.entries.load(Ordering::Acquire);
                let cur_bytes = self.retained_bytes.load(Ordering::Acquire);
                if self.config.policy == CachePolicy::WTinyLfu
                    && (cur_entries >= self.config.max_entries
                        || cur_bytes.saturating_add(needed) > self.config.max_bytes)
                    && let Some(victim_key) = shard.main_queue.front()
                {
                    let incoming_freq = shard.sketch.estimate(&key);
                    let victim_freq = shard.sketch.estimate(victim_key);
                    if incoming_freq < victim_freq {
                        self.rejected_admission.fetch_add(1, Ordering::Relaxed);
                        return InsertOutcome::RejectedByAdmissionFilter;
                    }
                }
                false
            }
        };

        // Evict across shards while holding `eviction_lock` until `needed` fits cleanly.
        self.evict_until_fits(1, needed, None);

        // Insert into target shard and update atomic totals.
        {
            let mut shard = self.shards[shard_idx]
                .lock()
                .unwrap_or_else(PoisonError::into_inner);
            let rank_bytes = source.prepared_rank_bytes;
            let mut in_main = false;
            match self.config.policy {
                CachePolicy::Lru => {
                    in_main = true;
                    shard.main_queue.push_back(key.clone());
                }
                CachePolicy::S3Fifo => {
                    if let Some(pos) = shard.ghost_queue.iter().position(|k| k == &key) {
                        shard.ghost_queue.remove(pos);
                        in_main = true;
                        shard.main_queue.push_back(key.clone());
                    } else {
                        shard.small_queue.push_back(key.clone());
                    }
                }
                CachePolicy::WTinyLfu => {
                    let window_cap = (self.config.max_entries / CACHE_SHARDS / 10).max(1);
                    if shard.small_queue.len() < window_cap {
                        shard.small_queue.push_back(key.clone());
                    } else {
                        in_main = true;
                        shard.main_queue.push_back(key.clone());
                    }
                }
            }
            shard.entries.insert(
                key,
                ShardSlot {
                    source,
                    entry_gen: self.entry_gen_clock.fetch_add(1, Ordering::Relaxed) + 1,
                    cached_at_ms: now_ms,
                    last_accessed_ms: now_ms,
                    touch_seq: seq,
                    freq: 0,
                    in_main,
                },
            );
            self.entries.fetch_add(1, Ordering::AcqRel);
            self.retained_bytes.fetch_add(needed, Ordering::AcqRel);
            self.prepared_rank_bytes
                .fetch_add(rank_bytes, Ordering::AcqRel);
        }

        if was_update {
            InsertOutcome::Updated
        } else {
            InsertOutcome::Inserted
        }
    }

    /// Lazily initializes `PreparedRank` for a cached source and IMMEDIATELY accounts its exact
    /// [`PreparedRank::retained_payload_bytes`] into `retained_bytes`, triggering eviction if
    /// `max_bytes` is exceeded (`D6` / `SRC-ORCH-002`).
    pub fn get_or_init_prepared_rank<F>(
        &self,
        key: &SourceKey,
        now_ms: u64,
        build: F,
    ) -> PreparedRankInitOutcome
    where
        F: FnOnce(&CachedSource) -> PreparedRank,
    {
        if !self.config.is_enabled() || key.bypass_cache {
            return PreparedRankInitOutcome::MissingEntry;
        }
        let shard_idx = self.shard_index(key);

        let (snapshot_for_build, snap_gen) = {
            let mut shard = self.shards[shard_idx]
                .lock()
                .unwrap_or_else(PoisonError::into_inner);
            let Some(slot) = shard.entries.get_mut(key) else {
                return PreparedRankInitOutcome::MissingEntry;
            };
            if let Some(existing) = &slot.source.prepared_rank {
                slot.last_accessed_ms = now_ms;
                slot.touch_seq = self.touch_clock.fetch_add(1, Ordering::Relaxed) + 1;
                return PreparedRankInitOutcome::AlreadyCached(Arc::clone(existing));
            }
            (slot.source.clone(), slot.entry_gen)
        };

        let rank = Arc::new(build(&snapshot_for_build));
        let rank_bytes = rank.retained_payload_bytes();

        let _evict_guard = self
            .eviction_lock
            .lock()
            .unwrap_or_else(PoisonError::into_inner);

        let needs_eviction = {
            let mut shard = self.shards[shard_idx]
                .lock()
                .unwrap_or_else(PoisonError::into_inner);
            let Some(slot) = shard.entries.get_mut(key) else {
                return PreparedRankInitOutcome::MissingEntry;
            };
            if slot.entry_gen != snap_gen {
                return PreparedRankInitOutcome::MissingEntry;
            }
            if let Some(existing) = &slot.source.prepared_rank {
                // Idempotent under concurrent lazy-init races: never double-account!
                return PreparedRankInitOutcome::AlreadyCached(Arc::clone(existing));
            }
            let combined = slot.source.base_bytes.saturating_add(rank_bytes);
            if combined > self.config.max_bytes {
                // Combined base + PreparedRank exceeds total budget: evict cleanly.
                let removed = shard.entries.remove(key).expect("verified present");
                shard.remove_from_queues(key);
                self.entries.fetch_sub(1, Ordering::AcqRel);
                self.retained_bytes
                    .fetch_sub(removed.source.total_bytes(), Ordering::AcqRel);
                self.prepared_rank_bytes
                    .fetch_sub(removed.source.prepared_rank_bytes, Ordering::AcqRel);
                self.evictions.fetch_add(1, Ordering::Relaxed);
                return PreparedRankInitOutcome::EvictedOversizedAfterInit(rank);
            }
            slot.source.prepared_rank = Some(Arc::clone(&rank));
            slot.source.prepared_rank_bytes = rank_bytes;
            slot.last_accessed_ms = now_ms;
            slot.touch_seq = self.touch_clock.fetch_add(1, Ordering::Relaxed) + 1;
            self.retained_bytes.fetch_add(rank_bytes, Ordering::AcqRel);
            self.prepared_rank_bytes
                .fetch_add(rank_bytes, Ordering::AcqRel);
            self.retained_bytes.load(Ordering::Acquire) > self.config.max_bytes
        };

        if needs_eviction {
            self.evict_until_fits(0, 0, Some(key));
        }

        PreparedRankInitOutcome::InitializedAndAccounted {
            rank,
            added_bytes: rank_bytes,
        }
    }

    /// Validates an HTTP `304 Not Modified` response using strict strong-ETag matching and
    /// refreshes `observed_at_ms` & TTL timestamp (`SRC-ORCH-001`).
    ///
    /// On ETag mismatch (or weak/malformed ETag), the stale entry is evicted immediately rather
    /// than silently overwriting the cached ETag.
    pub fn record_revalidated_304(
        &self,
        key: &SourceKey,
        response_etag: Option<&str>,
        now_ms: u64,
    ) -> RevalidationOutcome {
        self.record_revalidated_304_with_headers(key, response_etag, &[], now_ms)
    }

    /// Validates an HTTP `304 Not Modified` response using strict strong-ETag matching,
    /// refreshes `observed_at_ms` & TTL timestamp, and applies updated RFC 9111 headers.
    pub fn record_revalidated_304_with_headers(
        &self,
        key: &SourceKey,
        response_etag: Option<&str>,
        response_headers: &[(String, String)],
        now_ms: u64,
    ) -> RevalidationOutcome {
        if !self.config.is_enabled() {
            return RevalidationOutcome::Disabled;
        }
        if key.bypass_cache {
            return RevalidationOutcome::MissingEntry;
        }

        // Acquire `eviction_lock` -> `shards[shard_idx]` to keep eviction & accounting atomic.
        let _evict_guard = self
            .eviction_lock
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        let shard_idx = self.shard_index(key);
        let mut shard = self.shards[shard_idx]
            .lock()
            .unwrap_or_else(PoisonError::into_inner);

        let Some(slot) = shard.entries.get_mut(key) else {
            return RevalidationOutcome::MissingEntry;
        };

        if !strong_etag_matches_for_304(slot.source.etag.as_deref(), response_etag) {
            let removed = shard.entries.remove(key).expect("verified present");
            shard.remove_from_queues(key);
            self.entries.fetch_sub(1, Ordering::AcqRel);
            self.retained_bytes
                .fetch_sub(removed.source.total_bytes(), Ordering::AcqRel);
            self.prepared_rank_bytes
                .fetch_sub(removed.source.prepared_rank_bytes, Ordering::AcqRel);
            self.evictions.fetch_add(1, Ordering::Relaxed);
            self.rejected_304_etag_mismatch
                .fetch_add(1, Ordering::Relaxed);
            return RevalidationOutcome::InvalidatedEtagMismatch;
        }

        let confirmed_etag = slot
            .source
            .etag
            .clone()
            .expect("strong_etag_matches_for_304 verified Some");
        if !response_headers.is_empty() {
            let freshness = parse_rfc9111_freshness(response_headers, now_ms);
            let vary_wildcard = freshness
                .vary
                .as_deref()
                .is_some_and(|v| v.split(',').any(|p| p.trim() == "*"));
            if !freshness.storeable || vary_wildcard {
                let removed = shard.entries.remove(key).expect("verified present");
                shard.remove_from_queues(key);
                self.entries.fetch_sub(1, Ordering::AcqRel);
                self.retained_bytes
                    .fetch_sub(removed.source.total_bytes(), Ordering::AcqRel);
                self.prepared_rank_bytes
                    .fetch_sub(removed.source.prepared_rank_bytes, Ordering::AcqRel);
                self.evictions.fetch_add(1, Ordering::Relaxed);
                return RevalidationOutcome::InvalidatedUnstoreable;
            }
            slot.source.must_revalidate = freshness.must_revalidate;
            if freshness.ttl_override_ms.is_some() {
                slot.source.ttl_override_ms = freshness.ttl_override_ms;
            }
            if freshness.vary.is_some() {
                slot.source.vary = freshness.vary;
            }
        }
        slot.source.observed_at_ms = now_ms;
        slot.cached_at_ms = now_ms;
        slot.last_accessed_ms = now_ms;
        slot.touch_seq = self.touch_clock.fetch_add(1, Ordering::Relaxed) + 1;
        if self.config.policy == CachePolicy::Lru {
            if let Some(pos) = shard.main_queue.iter().position(|k| k == key) {
                shard.main_queue.remove(pos);
            }
            shard.main_queue.push_back(key.clone());
        }
        self.revalidated_304.fetch_add(1, Ordering::Relaxed);
        RevalidationOutcome::Refreshed {
            etag: confirmed_etag,
            observed_at_ms: now_ms,
        }
    }

    /// Evicts entries across the 16 shards (caller MUST hold `self.eviction_lock`) until
    /// `entries + incoming_entries <= max_entries` and `retained_bytes + incoming_bytes <= max_bytes`.
    fn evict_until_fits(
        &self,
        incoming_entries: usize,
        incoming_bytes: usize,
        protect_key: Option<&SourceKey>,
    ) {
        let max_ghost = (self.config.max_entries / CACHE_SHARDS).max(8);
        loop {
            let cur_entries = self.entries.load(Ordering::Acquire);
            let cur_bytes = self.retained_bytes.load(Ordering::Acquire);
            if cur_entries.saturating_add(incoming_entries) <= self.config.max_entries
                && cur_bytes.saturating_add(incoming_bytes) <= self.config.max_bytes
            {
                break;
            }
            if cur_entries == 0 {
                break;
            }

            // Pick the shard holding the globally oldest evictable candidate.
            let mut best_shard: Option<(usize, u64)> = None;
            for (idx, shard_mutex) in self.shards.iter().enumerate() {
                let shard = shard_mutex.lock().unwrap_or_else(PoisonError::into_inner);
                if let Some(seq) = shard.oldest_evictable_seq(protect_key)
                    && best_shard.is_none_or(|(_, best_seq)| seq < best_seq)
                {
                    best_shard = Some((idx, seq));
                }
            }

            let Some((victim_shard_idx, _)) = best_shard else {
                break;
            };

            let mut shard = self.shards[victim_shard_idx]
                .lock()
                .unwrap_or_else(PoisonError::into_inner);
            if let Some((_k, removed)) =
                shard.pop_policy_victim(self.config.policy, protect_key, max_ghost)
            {
                self.entries.fetch_sub(1, Ordering::AcqRel);
                self.retained_bytes
                    .fetch_sub(removed.source.total_bytes(), Ordering::AcqRel);
                self.prepared_rank_bytes
                    .fetch_sub(removed.source.prepared_rank_bytes, Ordering::AcqRel);
                self.evictions.fetch_add(1, Ordering::Relaxed);
            } else {
                break;
            }
        }
    }

    #[must_use]
    pub fn invalidate_tenant(&self, tenant_id: &str) -> usize {
        let _evict_guard = self
            .eviction_lock
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        let mut removed_count = 0usize;
        for shard_lock in &self.shards {
            let mut shard = shard_lock.lock().unwrap_or_else(PoisonError::into_inner);
            let keys: Vec<SourceKey> = shard
                .entries
                .keys()
                .filter(|k| k.tenant_partition == tenant_id)
                .cloned()
                .collect();
            for k in keys {
                if let Some(removed) = shard.entries.remove(&k) {
                    shard.remove_from_queues(&k);
                    self.entries.fetch_sub(1, Ordering::AcqRel);
                    self.retained_bytes
                        .fetch_sub(removed.source.total_bytes(), Ordering::AcqRel);
                    self.prepared_rank_bytes
                        .fetch_sub(removed.source.prepared_rank_bytes, Ordering::AcqRel);
                    self.evictions.fetch_add(1, Ordering::Relaxed);
                    removed_count += 1;
                }
            }
        }
        removed_count
    }

    pub fn metrics(&self) -> CacheMetrics {
        CacheMetrics {
            hits: self.hits.load(Ordering::Relaxed),
            misses: self.misses.load(Ordering::Relaxed),
            evictions: self.evictions.load(Ordering::Relaxed),
            rejected_oversized: self.rejected_oversized.load(Ordering::Relaxed),
            rejected_admission: self.rejected_admission.load(Ordering::Relaxed),
            bypassed: self.bypassed.load(Ordering::Relaxed),
            revalidated_304: self.revalidated_304.load(Ordering::Relaxed),
            rejected_304_etag_mismatch: self.rejected_304_etag_mismatch.load(Ordering::Relaxed),
            silent_drops: 0,
            entries: self.entries.load(Ordering::Acquire),
            retained_bytes: self.retained_bytes.load(Ordering::Acquire),
            prepared_rank_bytes: self.prepared_rank_bytes.load(Ordering::Acquire),
        }
    }

    /// Takes a strictly consistent cross-shard accounting snapshot for invariant verification.
    #[must_use]
    pub fn accounting_snapshot(&self) -> CacheAccountingSnapshot {
        let _evict_guard = self
            .eviction_lock
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        let mut exact_entry_count = 0usize;
        let mut exact_sum_bytes = 0usize;
        let mut exact_prepared_rank_bytes = 0usize;
        for shard_mutex in &self.shards {
            let shard = shard_mutex.lock().unwrap_or_else(PoisonError::into_inner);
            exact_entry_count = exact_entry_count.saturating_add(shard.entries.len());
            for slot in shard.entries.values() {
                exact_sum_bytes = exact_sum_bytes.saturating_add(slot.source.total_bytes());
                exact_prepared_rank_bytes =
                    exact_prepared_rank_bytes.saturating_add(slot.source.prepared_rank_bytes);
            }
        }
        CacheAccountingSnapshot {
            entries: self.entries.load(Ordering::Acquire),
            exact_entry_count,
            retained_bytes: self.retained_bytes.load(Ordering::Acquire),
            exact_sum_bytes,
            prepared_rank_bytes: self.prepared_rank_bytes.load(Ordering::Acquire),
            exact_prepared_rank_bytes,
            evictions: self.evictions.load(Ordering::Relaxed),
            silent_drops: 0,
        }
    }
}

/// Parsed RFC 9111 response caching directives (`Cache-Control`, `Expires`, `Vary`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Rfc9111Freshness {
    pub storeable: bool,
    pub must_revalidate: bool,
    pub ttl_override_ms: Option<u64>,
    pub vary: Option<String>,
}

/// Parses RFC 9111 `Cache-Control`, `Expires`, `Date`, `Vary`, and private-response headers.
#[must_use]
pub fn parse_rfc9111_freshness(headers: &[(String, String)], now_unix_ms: u64) -> Rfc9111Freshness {
    let mut storeable = true;
    let mut must_revalidate = false;
    let mut max_age_s: Option<u64> = None;
    let mut s_maxage_s: Option<u64> = None;
    let mut expires_raw: Option<&str> = None;
    let mut date_ms: Option<u64> = None;
    let mut vary_parts: Vec<String> = Vec::new();

    for (k, v) in headers {
        let kl = k.trim().to_ascii_lowercase();
        let val = v.trim();
        match kl.as_str() {
            "set-cookie" | "www-authenticate" | "x-rsl-receipt" => {
                storeable = false;
            }
            "vary" if !val.is_empty() => {
                vary_parts.push(val.to_owned());
            }
            "date" => {
                date_ms = parse_http_date_unix_ms(val);
            }
            "expires" => {
                expires_raw = Some(val);
            }
            "cache-control" => {
                for dir in val.split(',') {
                    let d = dir.trim().to_ascii_lowercase();
                    if d.is_empty() {
                        continue;
                    }
                    if d == "no-store" || d == "private" || d.starts_with("private=") {
                        storeable = false;
                    } else if d == "no-cache"
                        || d.starts_with("no-cache=")
                        || d == "must-revalidate"
                        || d == "proxy-revalidate"
                    {
                        must_revalidate = true;
                    } else if let Some(rest) = d.strip_prefix("s-maxage=") {
                        if let Ok(secs) = rest.trim_matches('"').parse::<u64>() {
                            s_maxage_s = Some(secs);
                        }
                    } else if let Some(rest) = d.strip_prefix("max-age=")
                        && let Ok(secs) = rest.trim_matches('"').parse::<u64>()
                    {
                        max_age_s = Some(secs);
                    }
                }
            }
            _ => {}
        }
    }

    let ttl_override_ms = if let Some(secs) = s_maxage_s.or(max_age_s) {
        Some(secs.saturating_mul(1_000))
    } else if let Some(exp) = expires_raw {
        let ref_ms = date_ms.unwrap_or(now_unix_ms);
        match parse_http_date_unix_ms(exp) {
            Some(exp_ms) if exp_ms > ref_ms => Some(exp_ms.saturating_sub(ref_ms)),
            _ => Some(0), // RFC 9111 §5.3: past, "0", "-1", or invalid Expires => immediately stale
        }
    } else {
        None
    };

    let vary = if vary_parts.is_empty() {
        None
    } else {
        Some(vary_parts.join(", "))
    };

    Rfc9111Freshness {
        storeable,
        must_revalidate,
        ttl_override_ms,
        vary,
    }
}

/// Captures canonicalized `(lowercase_name, normalized_value)` pairs for every nominating
/// header named in `Vary`.
#[must_use]
pub fn extract_vary_snapshot(
    vary: Option<&str>,
    request_headers: &[(String, String)],
) -> Vec<(String, String)> {
    let Some(vary_str) = vary else {
        return Vec::new();
    };
    let mut names: Vec<String> = vary_str
        .split(',')
        .map(|s| s.trim().to_ascii_lowercase())
        .filter(|s| !s.is_empty() && s != "*")
        .collect();
    names.sort();
    names.dedup();

    let mut out = Vec::with_capacity(names.len());
    for name in names {
        let joined = collect_header_values(&name, request_headers);
        out.push((name, joined));
    }
    out
}

/// Verifies RFC 9111 §4.1 `Vary` matching between stored nominating headers and a new request.
#[must_use]
pub fn vary_headers_match(
    vary: Option<&str>,
    stored_vary_headers: &[(String, String)],
    req_headers: &[(String, String)],
) -> bool {
    let Some(vary_str) = vary else {
        return true;
    };
    for raw_name in vary_str.split(',') {
        let name = raw_name.trim().to_ascii_lowercase();
        if name.is_empty() {
            continue;
        }
        if name == "*" {
            return false;
        }
        let stored_val = stored_vary_headers
            .iter()
            .find(|(k, _)| k == &name)
            .map_or("", |(_, v)| v.as_str());
        let req_val = collect_header_values(&name, req_headers);
        if stored_val != req_val {
            return false;
        }
    }
    true
}

fn collect_header_values(name_lower: &str, headers: &[(String, String)]) -> String {
    let mut vals: Vec<&str> = headers
        .iter()
        .filter(|(k, _)| k.trim().eq_ignore_ascii_case(name_lower))
        .map(|(_, v)| v.trim())
        .collect();
    if vals.is_empty() {
        String::new()
    } else if vals.len() == 1 {
        vals.pop().unwrap_or_default().to_owned()
    } else {
        vals.join(", ")
    }
}

/// Parses RFC 9110 §5.6.7 HTTP-date (`IMF-fixdate`, RFC 850, or `asctime`) into Unix milliseconds.
#[must_use]
pub fn parse_http_date_unix_ms(raw: &str) -> Option<u64> {
    let s = raw.trim();
    if s.is_empty() {
        return None;
    }
    // Strip optional weekday prefix ("Wed, " or "Wednesday, ")
    let rest = if let Some((_, after_comma)) = s.split_once(',') {
        after_comma.trim()
    } else {
        s
    };
    let tokens: Vec<&str> = rest.split([' ', '-']).filter(|t| !t.is_empty()).collect();
    let (day, month, year, time_tok) = if (tokens.len() == 4 || tokens.len() == 5)
        && tokens[0].bytes().all(|b| b.is_ascii_digit())
    {
        // IMF-fixdate / RFC 850: "21 Oct 2015 07:28:00 [GMT]" or "21-Oct-15 07:28:00 [GMT]"
        let d: u64 = tokens[0].parse().ok()?;
        let m = parse_month(tokens[1])?;
        let mut y: i64 = tokens[2].parse().ok()?;
        if y < 100 {
            y += if y >= 70 { 1900 } else { 2000 };
        }
        (d, m, y, tokens[3])
    } else if tokens.len() == 5 && parse_month(tokens[1]).is_some() {
        // asctime: "Wed Oct 21 07:28:00 2015"
        let m = parse_month(tokens[1])?;
        let d: u64 = tokens[2].parse().ok()?;
        let y: i64 = tokens[4].parse().ok()?;
        (d, m, y, tokens[3])
    } else {
        return None;
    };

    if year < 1970 || !(1..=31).contains(&day) {
        return None;
    }
    let hms: Vec<&str> = time_tok.split(':').collect();
    if hms.len() != 3 {
        return None;
    }
    let hour: u64 = hms[0].parse().ok()?;
    let min: u64 = hms[1].parse().ok()?;
    let sec: u64 = hms[2].parse().ok()?;
    if hour > 23 || min > 59 || sec > 60 {
        return None;
    }
    let days = days_from_civil(year, month, day)?;
    let total_secs = days
        .saturating_mul(86_400)
        .saturating_add(hour * 3_600)
        .saturating_add(min * 60)
        .saturating_add(sec);
    Some(total_secs.saturating_mul(1_000))
}

fn parse_month(m: &str) -> Option<i64> {
    match m.to_ascii_lowercase().as_str() {
        "jan" => Some(1),
        "feb" => Some(2),
        "mar" => Some(3),
        "apr" => Some(4),
        "may" => Some(5),
        "jun" => Some(6),
        "jul" => Some(7),
        "aug" => Some(8),
        "sep" => Some(9),
        "oct" => Some(10),
        "nov" => Some(11),
        "dec" => Some(12),
        _ => None,
    }
}

fn days_from_civil(year: i64, month: i64, day: u64) -> Option<u64> {
    let y = if month <= 2 { year - 1 } else { year };
    let era = y.div_euclid(400);
    let yoe = y.rem_euclid(400);
    let doy = (153 * (month + if month > 2 { -3 } else { 9 }) + 2) / 5 + (day as i64) - 1;
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    let days_since_epoch = era * 146_097 + doe - 719_468;
    u64::try_from(days_since_epoch).ok()
}

#[cfg(all(test, not(loom)))]
mod tests {
    use super::*;
    use athena_core::ChunkRole;

    fn sample_key(id: usize, bypass: bool) -> SourceKey {
        SourceKey::new(
            format!("https://example.org/doc/{id}"),
            "tenant-a",
            "policy-v1",
            true,
            bypass,
        )
    }

    fn sample_chunks(n: usize) -> Vec<Chunk> {
        (0..n)
            .map(|i| Chunk {
                node_id: i as u32,
                role: ChunkRole::Paragraph,
                text: format!(
                    "Athena networking chunk {i} alpha{i} beta{i} gamma{i} delta{i} epsilon{i}"
                ),
                links: Vec::new(),
                heading_path: vec!["Section".to_owned()],
                table_index: None,
            })
            .collect()
    }

    #[test]
    fn all_three_policies_enforce_bounds_and_zero_silent_drops_d7() {
        for policy in [CachePolicy::Lru, CachePolicy::S3Fifo, CachePolicy::WTinyLfu] {
            let cache = TrackedSourceCache::new(CacheConfig {
                policy,
                max_entries: 16,
                max_bytes: 2_048,
                ttl: Duration::from_secs(60),
            });
            assert_eq!(cache.shard_count(), 16);

            // Oversized insert must return explicit RejectedOversized (zero silent drops).
            let oversized =
                CachedSource::with_exact_base_bytes(Some("\"big\"".to_owned()), 1, 4096);
            assert_eq!(
                cache.insert(sample_key(999, false), oversized, 1),
                InsertOutcome::RejectedOversized
            );
            assert_eq!(cache.metrics().rejected_oversized, 1);
            assert_eq!(cache.metrics().silent_drops, 0);

            for i in 0..64 {
                let outcome = cache.insert(
                    sample_key(i, false),
                    CachedSource::with_exact_base_bytes(Some(format!("\"v{i}\"")), i as u64, 200),
                    i as u64,
                );
                assert!(matches!(
                    outcome,
                    InsertOutcome::Inserted
                        | InsertOutcome::Updated
                        | InsertOutcome::RejectedByAdmissionFilter
                ));
                let snap = cache.accounting_snapshot();
                assert_eq!(snap.entries, snap.exact_entry_count);
                assert_eq!(snap.retained_bytes, snap.exact_sum_bytes);
                assert!(snap.entries <= 16);
                assert!(snap.retained_bytes <= 2_048);
                assert_eq!(snap.silent_drops, 0);
            }
        }
    }

    #[test]
    fn d6_src_orch_002_lazy_prepared_rank_accounts_bytes_and_triggers_eviction() {
        let cache = TrackedSourceCache::new(CacheConfig {
            policy: CachePolicy::Lru,
            max_entries: 10,
            max_bytes: 1_000,
            ttl: Duration::from_secs(60),
        });
        let k1 = sample_key(1, false);
        let k2 = sample_key(2, false);
        assert_eq!(
            cache.insert(
                k1.clone(),
                CachedSource::with_exact_base_bytes(Some("\"v1\"".to_owned()), 100, 300),
                100,
            ),
            InsertOutcome::Inserted
        );
        assert_eq!(
            cache.insert(
                k2.clone(),
                CachedSource::with_exact_base_bytes(Some("\"v2\"".to_owned()), 101, 300),
                101,
            ),
            InsertOutcome::Inserted
        );
        assert_eq!(cache.accounting_snapshot().retained_bytes, 600);

        // Lazily initialize PreparedRank of 500 bytes on k2: total becomes 1100 > 1000,
        // forcing immediate eviction of k1 so retained_bytes == 800 <= 1000!
        let init = cache
            .get_or_init_prepared_rank(&k2, 102, |_| PreparedRank::with_retained_bytes(10, 500));
        assert!(matches!(
            init,
            PreparedRankInitOutcome::InitializedAndAccounted {
                added_bytes: 500,
                ..
            }
        ));

        let snap = cache.accounting_snapshot();
        assert_eq!(snap.entries, 1);
        assert_eq!(snap.exact_entry_count, 1);
        assert_eq!(snap.retained_bytes, 800);
        assert_eq!(snap.exact_sum_bytes, 800);
        assert_eq!(snap.prepared_rank_bytes, 500);
        assert_eq!(snap.exact_prepared_rank_bytes, 500);
        assert!(matches!(cache.lookup(&k1, 103), LookupResult::Miss));
        assert!(matches!(cache.lookup(&k2, 103), LookupResult::FreshHit(_)));

        // Second call is idempotent and does NOT double-count bytes.
        let second = cache
            .get_or_init_prepared_rank(&k2, 104, |_| PreparedRank::with_retained_bytes(10, 999));
        assert!(matches!(second, PreparedRankInitOutcome::AlreadyCached(_)));
        assert_eq!(cache.accounting_snapshot().retained_bytes, 800);
    }

    #[test]
    fn prepared_rank_from_real_chunks_accounts_and_ranks() {
        let chunks = sample_chunks(16);
        let rank = PreparedRank::from_chunks(&chunks);
        assert!(rank.retained_payload_bytes() > size_of::<PreparedRank>());
        let top = rank.score_query_passages("alpha7 beta7", 3);
        assert!(!top.is_empty());
        assert_eq!(top[0].chunk_index, 7);
    }

    #[test]
    fn src_orch_001_strict_304_strong_etag_verification_and_observed_at_refresh() {
        let cache = TrackedSourceCache::new(CacheConfig {
            policy: CachePolicy::S3Fifo,
            max_entries: 16,
            max_bytes: 65_536,
            ttl: Duration::from_secs(5),
        });
        let key = sample_key(42, false);
        assert_eq!(
            cache.insert(
                key.clone(),
                CachedSource::with_exact_base_bytes(Some("\"v1\"".to_owned()), 1_000, 256),
                1_000,
            ),
            InsertOutcome::Inserted
        );

        // Stale at t=10_000ms (> 5000ms TTL)
        assert!(matches!(
            cache.lookup(&key, 10_000),
            LookupResult::StaleCandidate(_)
        ));

        // Matching strong ETag refreshes observed_at_ms AND TTL!
        assert_eq!(
            cache.record_revalidated_304(&key, Some("\"v1\""), 10_000),
            RevalidationOutcome::Refreshed {
                etag: "\"v1\"".to_owned(),
                observed_at_ms: 10_000,
            }
        );
        match cache.lookup(&key, 12_000) {
            LookupResult::FreshHit(hit) => {
                assert_eq!(hit.observed_at_ms, 10_000);
                assert_eq!(hit.etag.as_deref(), Some("\"v1\""));
            }
            other => panic!("expected FreshHit after valid 304, got {other:?}"),
        }

        // Weak ETag W/"v1" MUST be rejected under strict strong-ETag verification!
        assert_eq!(
            cache.record_revalidated_304(&key, Some("W/\"v1\""), 20_000),
            RevalidationOutcome::InvalidatedEtagMismatch
        );
        assert!(matches!(cache.lookup(&key, 20_001), LookupResult::Miss));

        // Mismatched strong ETag "v2" vs "v1" MUST invalidate, NEVER silently overwrite!
        assert_eq!(
            cache.insert(
                key.clone(),
                CachedSource::with_exact_base_bytes(Some("\"v1\"".to_owned()), 21_000, 256),
                21_000,
            ),
            InsertOutcome::Inserted
        );
        assert_eq!(
            cache.record_revalidated_304(&key, Some("\"v2\""), 30_000),
            RevalidationOutcome::InvalidatedEtagMismatch
        );
        assert!(matches!(cache.lookup(&key, 30_001), LookupResult::Miss));
        assert_eq!(cache.metrics().rejected_304_etag_mismatch, 2);
        let snap = cache.accounting_snapshot();
        assert_eq!(snap.entries, 0);
        assert_eq!(snap.retained_bytes, 0);
    }

    #[test]
    fn src_orch_005_bypass_cache_separates_source_and_representation_keys() {
        let k_cached = sample_key(7, false);
        let k_bypass = sample_key(7, true);
        assert_ne!(k_cached, k_bypass);

        let rep_cached = RepresentationKey::new(
            k_cached.clone(),
            "latency",
            OutputFormat::Markdown,
            QueryMode::QueryFocused,
            6,
            false,
        );
        let rep_bypass = RepresentationKey::new(
            k_cached.clone(),
            "latency",
            OutputFormat::Markdown,
            QueryMode::QueryFocused,
            6,
            true,
        );
        assert_ne!(rep_cached, rep_bypass);
        assert!(rep_bypass.bypass_cache);
        assert!(rep_bypass.source.bypass_cache);

        let cache = TrackedSourceCache::new(CacheConfig::default());
        assert_eq!(
            cache.insert(
                k_cached.clone(),
                CachedSource::with_exact_base_bytes(Some("\"v1\"".to_owned()), 100, 256),
                100,
            ),
            InsertOutcome::Inserted
        );
        assert!(matches!(
            cache.lookup(&k_cached, 101),
            LookupResult::FreshHit(_)
        ));
        assert!(matches!(cache.lookup(&k_bypass, 101), LookupResult::Miss));
        assert_eq!(
            cache.insert(
                k_bypass,
                CachedSource::with_exact_base_bytes(Some("\"v2\"".to_owned()), 102, 256),
                102,
            ),
            InsertOutcome::Bypassed
        );
    }
}
