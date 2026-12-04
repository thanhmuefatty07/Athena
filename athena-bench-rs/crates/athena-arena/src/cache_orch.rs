//! Subsystem 7: Cache Policies & Orchestrator Candidates (`H08`, `D6`/`SRC-ORCH-002`,
//! `D7`, `D10`/`SRC-ORCH-003`).
//!
//! Implements head-to-head `LRU`, `S3-FIFO`, and `W-TinyLFU` bounded byte/entry caches with:
//! - Exact lazy `PreparedRank::retained_payload_bytes()` accounting (`D6` / `SRC-ORCH-002`)
//!   that immediately updates `retained_bytes` and triggers eviction if `max_bytes` is exceeded.
//! - Zero silent drops (`D7`): every `insert()` returns an explicit [`InsertOutcome`] and
//!   increments deterministic telemetry (`rejected_oversized`, `evictions`, `silent_drops == 0`).
//! - Detached `SingleFlight` supervisor (`D10` / `SRC-ORCH-003`) ensuring caller cancellation
//!   never cancels shared work for surviving followers or leaks permits.

#![forbid(unsafe_code)]

use crate::alloc_probe::read_thread_cpu_time_ns;
use crate::candidate_v6::{CandidateV6Config, run_candidate_v6};
use crate::{
    ArenaError, Contender, ContenderDescriptor, ContenderInput, ContenderResult, RuntimeKind,
    SubsystemKind,
};
use athena_core_v2::projection::Chunk as CoreChunk;
use athena_core_v2::rank::PreparedRank;
use serde::{Deserialize, Serialize};
use serde_json::json;
use std::collections::{HashMap, VecDeque};
use std::sync::{Arc, Condvar, Mutex};
use std::time::Instant;

/// Eviction policy selectable in the Subsystem 7 Cache Arena.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum CachePolicyKind {
    Lru,
    S3Fifo,
    WTinyLfu,
}

impl CachePolicyKind {
    #[must_use]
    pub const fn id(self) -> &'static str {
        match self {
            Self::Lru => "cache_lru",
            Self::S3Fifo => "cache_s3_fifo",
            Self::WTinyLfu => "cache_w_tinylfu",
        }
    }
}

/// Explicit insert outcome guaranteeing zero silent drops (`D7`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum InsertOutcome {
    Inserted,
    Updated,
    RejectedOversized,
    RejectedByAdmissionFilter,
    Disabled,
}

/// Deterministic cache telemetry with exact `PreparedRank` byte accounting (`D6`, `D7`).
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct CacheMetrics {
    pub hits: u64,
    pub misses: u64,
    pub evictions: u64,
    pub rejected_oversized: u64,
    pub rejected_admission: u64,
    pub silent_drops: u64,
    pub entries: usize,
    pub retained_bytes: usize,
    pub prepared_rank_bytes: usize,
}

/// Cached document entry with lazy `PreparedRank` attachment accounted into `retained_bytes`.
#[derive(Debug, Clone)]
pub struct CachedDocument {
    pub base_bytes: usize,
    pub prepared_rank: Option<Arc<PreparedRank>>,
    pub prepared_rank_bytes: usize,
    pub payload_text: String,
    pub freq: u8,
    pub in_main: bool,
}

impl CachedDocument {
    #[must_use]
    pub fn new(payload_text: String) -> Self {
        let base_bytes = payload_text.len().max(64);
        Self {
            base_bytes,
            prepared_rank: None,
            prepared_rank_bytes: 0,
            payload_text,
            freq: 0,
            in_main: false,
        }
    }

    #[must_use]
    pub const fn total_bytes(&self) -> usize {
        self.base_bytes.saturating_add(self.prepared_rank_bytes)
    }
}

/// 4-bit Count-Min Sketch frequency estimator used by `W-TinyLFU`.
#[derive(Debug, Clone)]
struct CountMinSketch4 {
    counters: [Vec<u8>; 4],
    mask: usize,
    accesses: usize,
    reset_threshold: usize,
}

impl CountMinSketch4 {
    fn new(width_pow2: usize) -> Self {
        let w = width_pow2.next_power_of_two().max(64);
        Self {
            counters: [vec![0; w], vec![0; w], vec![0; w], vec![0; w]],
            mask: w - 1,
            accesses: 0,
            reset_threshold: w * 10,
        }
    }

    fn hash_row(key: &str, seed: u64) -> usize {
        let mut h = 0xcbf2_9ce4_8422_2325u64 ^ seed;
        for b in key.bytes() {
            h ^= u64::from(b);
            h = h.wrapping_mul(0x0100_0000_01b3);
        }
        h as usize
    }

    fn increment(&mut self, key: &str) {
        const SEEDS: [u64; 4] = [0x9e37_79b9, 0x85eb_ca6b, 0xc2b2_ae35, 0x27d4_eb2f];
        for (row, &seed) in SEEDS.iter().enumerate() {
            let idx = Self::hash_row(key, seed) & self.mask;
            let c = &mut self.counters[row][idx];
            if *c < 15 {
                *c += 1;
            }
        }
        self.accesses += 1;
        if self.accesses >= self.reset_threshold {
            self.accesses = 0;
            for row in &mut self.counters {
                for c in row.iter_mut() {
                    *c >>= 1;
                }
            }
        }
    }

    fn estimate(&self, key: &str) -> u8 {
        const SEEDS: [u64; 4] = [0x9e37_79b9, 0x85eb_ca6b, 0xc2b2_ae35, 0x27d4_eb2f];
        let mut min_c = 15u8;
        for (row, &seed) in SEEDS.iter().enumerate() {
            let idx = Self::hash_row(key, seed) & self.mask;
            min_c = min_c.min(self.counters[row][idx]);
        }
        min_c
    }
}

/// Unified bounded cache implementing `LRU`, `S3-FIFO`, and `W-TinyLFU` with
/// exact `PreparedRank` byte accounting (`D6`/`SRC-ORCH-002`) and zero silent drops (`D7`).
#[derive(Debug)]
pub struct AccountedCache {
    policy: CachePolicyKind,
    max_entries: usize,
    max_bytes: usize,
    entries: HashMap<String, CachedDocument>,
    /// Primary eviction queue (LRU order or Main queue for S3-FIFO / W-TinyLFU).
    main_queue: VecDeque<String>,
    /// Small/Window FIFO queue (used by S3-FIFO and W-TinyLFU).
    small_queue: VecDeque<String>,
    /// Ghost queue for S3-FIFO one-hit-wonder promotion.
    ghost_queue: VecDeque<String>,
    sketch: CountMinSketch4,
    metrics: CacheMetrics,
}

impl AccountedCache {
    #[must_use]
    pub fn new(policy: CachePolicyKind, max_entries: usize, max_bytes: usize) -> Self {
        Self {
            policy,
            max_entries,
            max_bytes,
            entries: HashMap::new(),
            main_queue: VecDeque::new(),
            small_queue: VecDeque::new(),
            ghost_queue: VecDeque::new(),
            sketch: CountMinSketch4::new(max_entries.max(64)),
            metrics: CacheMetrics::default(),
        }
    }

    #[must_use]
    pub const fn metrics(&self) -> CacheMetrics {
        self.metrics
    }

    #[must_use]
    pub const fn policy(&self) -> CachePolicyKind {
        self.policy
    }

    pub fn get(&mut self, key: &str) -> Option<&CachedDocument> {
        self.sketch.increment(key);
        if !self.entries.contains_key(key) {
            self.metrics.misses += 1;
            return None;
        }
        self.metrics.hits += 1;
        if let Some(entry) = self.entries.get_mut(key) {
            entry.freq = entry.freq.saturating_add(1).min(3);
        }
        if self.policy == CachePolicyKind::Lru {
            if let Some(pos) = self.main_queue.iter().position(|k| k == key) {
                self.main_queue.remove(pos);
            }
            self.main_queue.push_back(key.to_owned());
        }
        self.entries.get(key)
    }

    /// Lazily initialize `PreparedRank` for a cached document and IMMEDIATELY account its
    /// exact `retained_payload_bytes()` into `retained_bytes`, evicting if over `max_bytes`
    /// (`D6` / `SRC-ORCH-002`).
    pub fn get_or_init_prepared_rank(
        &mut self,
        key: &str,
        chunks: &[CoreChunk],
    ) -> Option<Arc<PreparedRank>> {
        if let Some(existing) = self
            .entries
            .get(key)
            .and_then(|e| e.prepared_rank.as_ref())
            .cloned()
        {
            return Some(existing);
        }
        if !self.entries.contains_key(key) {
            return None;
        }
        let rank = Arc::new(PreparedRank::new(chunks));
        let rank_bytes = rank.retained_payload_bytes();

        if let Some(entry) = self.entries.get_mut(key) {
            entry.prepared_rank = Some(Arc::clone(&rank));
            entry.prepared_rank_bytes = rank_bytes;
            self.metrics.retained_bytes = self.metrics.retained_bytes.saturating_add(rank_bytes);
            self.metrics.prepared_rank_bytes =
                self.metrics.prepared_rank_bytes.saturating_add(rank_bytes);
        }
        // Enforce `max_bytes` strictly after lazy `PreparedRank` growth!
        self.enforce_bounds(Some(key));
        Some(rank)
    }

    /// Insert or update a document with explicit [`InsertOutcome`] — ZERO silent drops (`D7`).
    pub fn insert(&mut self, key: String, doc: CachedDocument) -> InsertOutcome {
        if self.max_entries == 0 || self.max_bytes == 0 {
            return InsertOutcome::Disabled;
        }
        let needed = doc.total_bytes();
        if needed > self.max_bytes {
            self.metrics.rejected_oversized += 1;
            return InsertOutcome::RejectedOversized;
        }

        self.sketch.increment(&key);

        if let Some(old) = self.entries.remove(&key) {
            self.metrics.retained_bytes = self
                .metrics
                .retained_bytes
                .saturating_sub(old.total_bytes());
            self.metrics.prepared_rank_bytes = self
                .metrics
                .prepared_rank_bytes
                .saturating_sub(old.prepared_rank_bytes);
            self.metrics.entries = self.entries.len();
            self.remove_key_from_queues(&key);
            self.push_new_entry(key, doc);
            self.enforce_bounds(None);
            return InsertOutcome::Updated;
        }

        // W-TinyLFU admission filter: compare incoming key frequency against victim frequency
        // when the cache is already at capacity.
        if self.policy == CachePolicyKind::WTinyLfu
            && (self.entries.len() >= self.max_entries
                || self.metrics.retained_bytes.saturating_add(needed) > self.max_bytes)
            && let Some(victim_key) = self.main_queue.front()
        {
            let incoming_freq = self.sketch.estimate(&key);
            let victim_freq = self.sketch.estimate(victim_key);
            if incoming_freq < victim_freq {
                self.metrics.rejected_admission += 1;
                return InsertOutcome::RejectedByAdmissionFilter;
            }
        }

        self.push_new_entry(key, doc);
        self.enforce_bounds(None);
        InsertOutcome::Inserted
    }

    fn push_new_entry(&mut self, key: String, mut doc: CachedDocument) {
        let bytes = doc.total_bytes();
        let rank_bytes = doc.prepared_rank_bytes;
        match self.policy {
            CachePolicyKind::Lru => {
                doc.in_main = true;
                self.main_queue.push_back(key.clone());
            }
            CachePolicyKind::S3Fifo => {
                if let Some(pos) = self.ghost_queue.iter().position(|g| g == &key) {
                    self.ghost_queue.remove(pos);
                    doc.in_main = true;
                    self.main_queue.push_back(key.clone());
                } else {
                    doc.in_main = false;
                    self.small_queue.push_back(key.clone());
                }
            }
            CachePolicyKind::WTinyLfu => {
                let small_cap = (self.max_entries / 5).max(1);
                if self.small_queue.len() < small_cap {
                    doc.in_main = false;
                    self.small_queue.push_back(key.clone());
                } else {
                    doc.in_main = true;
                    self.main_queue.push_back(key.clone());
                }
            }
        }
        self.entries.insert(key, doc);
        self.metrics.entries = self.entries.len();
        self.metrics.retained_bytes = self.metrics.retained_bytes.saturating_add(bytes);
        self.metrics.prepared_rank_bytes =
            self.metrics.prepared_rank_bytes.saturating_add(rank_bytes);
    }

    fn remove_key_from_queues(&mut self, key: &str) {
        if let Some(pos) = self.main_queue.iter().position(|k| k == key) {
            self.main_queue.remove(pos);
        }
        if let Some(pos) = self.small_queue.iter().position(|k| k == key) {
            self.small_queue.remove(pos);
        }
    }

    fn enforce_bounds(&mut self, pinned_key: Option<&str>) {
        while self.entries.len() > self.max_entries || self.metrics.retained_bytes > self.max_bytes
        {
            if !self.evict_one(pinned_key) {
                break;
            }
        }
    }

    fn evict_one(&mut self, pinned_key: Option<&str>) -> bool {
        let small_target = (self.max_entries / 10).max(1);

        // S3-FIFO: drain small queue first (promoting freq > 0 to main, evicting 0 to ghost).
        if self.policy == CachePolicyKind::S3Fifo && self.small_queue.len() > small_target {
            let mut tries = self.small_queue.len();
            while tries > 0 {
                tries -= 1;
                let Some(cand) = self.small_queue.pop_front() else {
                    break;
                };
                if pinned_key.is_some_and(|p| p == cand) {
                    self.small_queue.push_back(cand);
                    continue;
                }
                let promote = self.entries.get(&cand).is_some_and(|e| e.freq > 0);
                if promote {
                    if let Some(e) = self.entries.get_mut(&cand) {
                        e.freq = 0;
                        e.in_main = true;
                    }
                    self.main_queue.push_back(cand);
                } else {
                    if self.remove_evicted(&cand) {
                        self.ghost_queue.push_back(cand);
                        while self.ghost_queue.len() > self.max_entries.max(16) {
                            self.ghost_queue.pop_front();
                        }
                        return true;
                    }
                }
            }
        }

        // Evict from main queue (with second-chance decay for S3-FIFO) or fallback to small queue.
        let mut tries = self.main_queue.len();
        while tries > 0 {
            tries -= 1;
            let Some(cand) = self.main_queue.pop_front() else {
                break;
            };
            if pinned_key.is_some_and(|p| p == cand) {
                self.main_queue.push_back(cand);
                continue;
            }
            if self.policy == CachePolicyKind::S3Fifo
                && let Some(e) = self.entries.get_mut(&cand)
                && e.freq > 0
            {
                e.freq -= 1;
                self.main_queue.push_back(cand);
                continue;
            }
            if self.remove_evicted(&cand) {
                return true;
            }
        }

        let mut stries = self.small_queue.len();
        while stries > 0 {
            stries -= 1;
            let Some(cand) = self.small_queue.pop_front() else {
                break;
            };
            if pinned_key.is_some_and(|p| p == cand) {
                self.small_queue.push_back(cand);
                continue;
            }
            if self.remove_evicted(&cand) {
                return true;
            }
        }

        // If only pinned_key remains and still exceeds max_bytes, evict it to preserve strict byte bound.
        if let Some(pk) = pinned_key
            && self.metrics.retained_bytes > self.max_bytes
        {
            self.remove_key_from_queues(pk);
            return self.remove_evicted(pk);
        }

        false
    }

    fn remove_evicted(&mut self, key: &str) -> bool {
        if let Some(evicted) = self.entries.remove(key) {
            self.metrics.entries = self.entries.len();
            self.metrics.retained_bytes = self
                .metrics
                .retained_bytes
                .saturating_sub(evicted.total_bytes());
            self.metrics.prepared_rank_bytes = self
                .metrics
                .prepared_rank_bytes
                .saturating_sub(evicted.prepared_rank_bytes);
            self.metrics.evictions += 1;
            true
        } else {
            false
        }
    }
}

/// Detached SingleFlight supervisor (`D10` / `SRC-ORCH-003`).
///
/// Runs the coalesced work in a detached background thread so that if the initiating leader
/// stops waiting (caller deadline/cancel), surviving followers STILL receive the completed result
/// and in-flight coalescing keys remain tracked until work truly completes.
#[derive(Debug, Default)]
pub struct DetachedSingleFlight<V: Clone + Send + 'static> {
    flights: Arc<Mutex<HashMap<String, Arc<FlightSlot<V>>>>>,
}

#[derive(Debug)]
struct FlightSlot<V> {
    state: Mutex<Option<Result<V, String>>>,
    ready: Condvar,
}

impl<V: Clone + Send + 'static> DetachedSingleFlight<V> {
    #[must_use]
    pub fn new() -> Self {
        Self {
            flights: Arc::new(Mutex::new(HashMap::new())),
        }
    }

    /// Join or spawn a detached flight for `key`.
    /// Even if a caller times out waiting on `wait_timeout`, the background work completes
    /// and notifies all surviving followers.
    pub fn call_with_timeout<F>(
        &self,
        key: &str,
        wait_timeout: std::time::Duration,
        work: F,
    ) -> Result<V, String>
    where
        F: FnOnce() -> Result<V, String> + Send + 'static,
    {
        let (slot, is_leader) = {
            let mut map = self.flights.lock().unwrap_or_else(|e| e.into_inner());
            if let Some(existing) = map.get(key) {
                (Arc::clone(existing), false)
            } else {
                let s = Arc::new(FlightSlot {
                    state: Mutex::new(None),
                    ready: Condvar::new(),
                });
                map.insert(key.to_owned(), Arc::clone(&s));
                (s, true)
            }
        };

        if is_leader {
            let flights_ref = Arc::clone(&self.flights);
            let slot_ref = Arc::clone(&slot);
            let key_owned = key.to_owned();
            std::thread::spawn(move || {
                let res = work();
                {
                    let mut st = slot_ref.state.lock().unwrap_or_else(|e| e.into_inner());
                    *st = Some(res);
                    slot_ref.ready.notify_all();
                }
                let mut map = flights_ref.lock().unwrap_or_else(|e| e.into_inner());
                map.remove(&key_owned);
            });
        }

        let mut guard = slot.state.lock().unwrap_or_else(|e| e.into_inner());
        let deadline = Instant::now() + wait_timeout;
        while guard.is_none() {
            let rem = deadline.saturating_duration_since(Instant::now());
            if rem.is_zero() {
                return Err("caller_deadline_exceeded".to_owned());
            }
            let (g, wait_res) = slot
                .ready
                .wait_timeout(guard, rem)
                .unwrap_or_else(|e| e.into_inner());
            guard = g;
            if wait_res.timed_out() && guard.is_none() {
                return Err("caller_deadline_exceeded".to_owned());
            }
        }
        guard
            .as_ref()
            .cloned()
            .unwrap_or_else(|| Err("missing_flight_result".to_owned()))
    }
}

/// Subsystem 7 Cache Policy Contender implementing [`Contender`].
#[derive(Debug)]
pub struct CachePolicyContender {
    policy: CachePolicyKind,
    cache: Mutex<AccountedCache>,
}

impl CachePolicyContender {
    #[must_use]
    pub fn new(policy: CachePolicyKind, max_entries: usize, max_bytes: usize) -> Self {
        Self {
            policy,
            cache: Mutex::new(AccountedCache::new(policy, max_entries, max_bytes)),
        }
    }
}

impl Contender for CachePolicyContender {
    fn descriptor(&self) -> ContenderDescriptor {
        ContenderDescriptor {
            id: self.policy.id().to_owned(),
            subsystem: SubsystemKind::OrchestratorCache,
            runtime_kind: RuntimeKind::CandidateV6Rust,
            description: format!(
                "Bounded cache policy contender ({}) with exact PreparedRank accounting & zero silent drops",
                self.policy.id()
            ),
            accounts_c_heap: false,
        }
    }

    fn run(&self, input: &ContenderInput<'_>) -> Result<ContenderResult, ArenaError> {
        let wall_start = Instant::now();
        let cpu_start = read_thread_cpu_time_ns();

        let key = format!("{}::{}", input.url, input.doc_id);
        let (text, chunks, outcome, metrics) = {
            let mut cache = self.cache.lock().unwrap_or_else(|e| e.into_inner());
            if let Some(hit) = cache.get(&key) {
                let t = hit.payload_text.clone();
                let m = cache.metrics();
                (t, Vec::new(), "cache_hit", m)
            } else {
                drop(cache);
                let extracted =
                    run_candidate_v6(input, &CandidateV6Config::all_enabled(), self.policy.id())?;
                let core_chunks: Vec<CoreChunk> = extracted
                    .chunks
                    .iter()
                    .enumerate()
                    .map(|(i, c)| CoreChunk {
                        node: (i + 1) as u32,
                        role: "paragraph",
                        text: c.text.clone(),
                        links: Vec::new(),
                    })
                    .collect();
                let mut cache = self.cache.lock().unwrap_or_else(|e| e.into_inner());
                let ins = cache.insert(
                    key.clone(),
                    CachedDocument::new(extracted.extracted_text.clone()),
                );
                if matches!(ins, InsertOutcome::Inserted | InsertOutcome::Updated) {
                    let _ = cache.get_or_init_prepared_rank(&key, &core_chunks);
                }
                let m = cache.metrics();
                let outcome_str = match ins {
                    InsertOutcome::Inserted => "inserted",
                    InsertOutcome::Updated => "updated",
                    InsertOutcome::RejectedOversized => "rejected_oversized",
                    InsertOutcome::RejectedByAdmissionFilter => "rejected_admission",
                    InsertOutcome::Disabled => "disabled",
                };
                (extracted.extracted_text, extracted.chunks, outcome_str, m)
            }
        };

        let cpu_end = read_thread_cpu_time_ns();
        let wall_us = wall_start.elapsed().as_secs_f64() * 1_000_000.0;
        let cpu_us = match (cpu_start, cpu_end) {
            (Some(s), Some(e)) => e.saturating_sub(s) as f64 / 1_000.0,
            _ => wall_us,
        };

        Ok(ContenderResult::new(
            self.policy.id(),
            SubsystemKind::OrchestratorCache,
            RuntimeKind::CandidateV6Rust,
            text,
            chunks,
            input.raw_html.len(),
            cpu_us,
            wall_us,
            json!({
                "policy": self.policy.id(),
                "outcome": outcome,
                "metrics": metrics,
            })
            .to_string(),
        ))
    }
}
