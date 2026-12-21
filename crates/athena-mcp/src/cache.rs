//! `F-SERVICE-01` Fix: Tenant-isolated, HTTP `2xx`-only response cache with mutex-synchronized
//! atomic byte accounting (zero TOCTOU capacity drift, zero `4xx`/`5xx` cache poisoning).

use serde_json::Value;
use std::collections::{HashMap, VecDeque};
use std::sync::Mutex;
use std::sync::atomic::{AtomicUsize, Ordering};

/// Explicit outcome of a [`ResponseCache::insert`] operation.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CacheInsertOutcome {
    Inserted,
    RejectedNon2xx,
    RejectedOversize,
}

/// Snapshot of synchronized cache accounting metrics for diagnostics and assertions.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct CacheAccountingSnapshot {
    pub entries: usize,
    pub retained_bytes_atomic: usize,
    pub exact_sum_bytes: usize,
    pub max_bytes: usize,
    pub max_entries: usize,
}

#[derive(Debug, Clone)]
struct CacheRecord {
    payload: Value,
    approx_bytes: usize,
    last_tick: u64,
}

#[derive(Debug)]
struct CacheInner {
    tick: u64,
    retained_bytes: usize,
    entries: HashMap<(String, String), CacheRecord>,
    lru_queue: VecDeque<((String, String), u64)>,
}

/// Tenant-partitioned response cache storing HTTP `2xx` responses ONLY (`F-SERVICE-01`),
/// with `retained_bytes_atomic` updated strictly under the mutex guard.
#[derive(Debug)]
pub struct ResponseCache {
    max_entries: usize,
    max_bytes: usize,
    retained_bytes_atomic: AtomicUsize,
    inner: Mutex<CacheInner>,
}

impl ResponseCache {
    #[must_use]
    pub fn new(max_entries: usize, max_bytes: usize) -> Self {
        Self {
            max_entries: max_entries.max(1),
            max_bytes: max_bytes.max(1),
            retained_bytes_atomic: AtomicUsize::new(0),
            inner: Mutex::new(CacheInner {
                tick: 0,
                retained_bytes: 0,
                entries: HashMap::new(),
                lru_queue: VecDeque::new(),
            }),
        }
    }

    /// Looks up a cached `2xx` response strictly within `tenant_id`'s partition.
    #[must_use]
    pub fn get(&self, tenant_id: &str, key: &str) -> Option<Value> {
        let mut guard = self
            .inner
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let k = (tenant_id.to_owned(), key.to_owned());
        guard.tick = guard.tick.wrapping_add(1);
        let t = guard.tick;
        let payload = {
            let rec = guard.entries.get_mut(&k)?;
            rec.last_tick = t;
            rec.payload.clone()
        };
        guard.lru_queue.push_back((k, t));
        compact_lru_if_needed(&mut guard, self.max_entries);
        Some(payload)
    }

    /// Inserts a response iff `http_status` is `2xx` (`200..=299`) and `approx_bytes <= max_bytes`.
    /// Synchronizes `retained_bytes_atomic` inside the mutex so atomic accounting NEVER races.
    pub fn insert(
        &self,
        tenant_id: &str,
        key: &str,
        http_status: u16,
        payload: Value,
        approx_bytes: usize,
    ) -> CacheInsertOutcome {
        if !(200..300).contains(&http_status) {
            return CacheInsertOutcome::RejectedNon2xx;
        }
        let cost = approx_bytes.max(1);
        if cost > self.max_bytes {
            return CacheInsertOutcome::RejectedOversize;
        }

        let mut guard = self
            .inner
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let k = (tenant_id.to_owned(), key.to_owned());

        if let Some(prev) = guard.entries.remove(&k) {
            guard.retained_bytes = guard.retained_bytes.saturating_sub(prev.approx_bytes);
        }

        while guard.entries.len() >= self.max_entries
            || guard.retained_bytes.saturating_add(cost) > self.max_bytes
        {
            if let Some((old_k, old_t)) = guard.lru_queue.pop_front() {
                let is_live = guard
                    .entries
                    .get(&old_k)
                    .is_some_and(|rec| rec.last_tick == old_t);
                if is_live && let Some(evicted) = guard.entries.remove(&old_k) {
                    guard.retained_bytes =
                        guard.retained_bytes.saturating_sub(evicted.approx_bytes);
                }
            } else {
                break;
            }
        }

        guard.tick = guard.tick.wrapping_add(1);
        let t = guard.tick;
        guard.entries.insert(
            k.clone(),
            CacheRecord {
                payload,
                approx_bytes: cost,
                last_tick: t,
            },
        );
        guard.retained_bytes = guard.retained_bytes.saturating_add(cost);
        guard.lru_queue.push_back((k, t));
        compact_lru_if_needed(&mut guard, self.max_entries);

        // Synchronized update strictly inside the mutex lock (`F-SERVICE-01`).
        self.retained_bytes_atomic
            .store(guard.retained_bytes, Ordering::Release);
        CacheInsertOutcome::Inserted
    }

    #[must_use]
    pub fn retained_bytes(&self) -> usize {
        self.retained_bytes_atomic.load(Ordering::Acquire)
    }

    /// Removes all cached entries owned by `tenant_id` (`OMEGA-MCP-001`).
    pub fn invalidate_tenant(&self, tenant_id: &str) -> usize {
        let mut guard = self
            .inner
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let keys: Vec<(String, String)> = guard
            .entries
            .keys()
            .filter(|(t, _)| t == tenant_id)
            .cloned()
            .collect();
        let mut removed = 0usize;
        for k in keys {
            if let Some(prev) = guard.entries.remove(&k) {
                guard.retained_bytes = guard.retained_bytes.saturating_sub(prev.approx_bytes);
                removed += 1;
            }
        }
        if removed > 0 {
            guard.lru_queue.retain(|(k, _)| k.0 != tenant_id);
            self.retained_bytes_atomic
                .store(guard.retained_bytes, Ordering::Release);
        }
        removed
    }

    #[must_use]
    pub fn snapshot(&self) -> CacheAccountingSnapshot {
        let guard = self
            .inner
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let exact_sum_bytes: usize = guard.entries.values().map(|r| r.approx_bytes).sum();
        let atomic = self.retained_bytes_atomic.load(Ordering::Acquire);
        CacheAccountingSnapshot {
            entries: guard.entries.len(),
            retained_bytes_atomic: atomic,
            exact_sum_bytes,
            max_bytes: self.max_bytes,
            max_entries: self.max_entries,
        }
    }
}

fn compact_lru_if_needed(inner: &mut CacheInner, max_entries: usize) {
    if inner.lru_queue.len() > max_entries.saturating_mul(4) {
        let mut live: Vec<(u64, (String, String))> = inner
            .entries
            .iter()
            .map(|(k, v)| (v.last_tick, k.clone()))
            .collect();
        live.sort_unstable_by_key(|(tk, _)| *tk);
        inner.lru_queue.clear();
        for (tk, k) in live {
            inner.lru_queue.push_back((k, tk));
        }
    }
}
