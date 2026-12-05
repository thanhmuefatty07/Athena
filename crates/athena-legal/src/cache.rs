//! Purpose-aware conditional cache (`C9.5`, `F-LEGAL-02`, `SRC-ORCH-001`).

use crate::preferences::{Purpose, RightsState};
use std::collections::{HashMap, VecDeque};

/// Default maximum cached representations in `PurposeAwareCache`.
pub const DEFAULT_PURPOSE_CACHE_ENTRIES: usize = 4_096;

/// Cached unauthenticated representation bound to `(url, purpose, accept_key)`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CachedEntry {
    pub etag: Option<String>,
    pub content_type: String,
    pub body: Vec<u8>,
    pub headers: HashMap<String, String>,
    pub rights_state: RightsState,
    pub observed_at_ms: u64,
}

#[derive(Debug, Clone)]
struct CacheRecord {
    entry: CachedEntry,
    last_tick: u64,
}

/// Shared cache partitioned by `(url, Purpose, accept_key)` with strict `F-LEGAL-02`
/// auth/paid-receipt bypass and `SRC-ORCH-001` strong-ETag `304` validation.
#[derive(Debug)]
pub struct PurposeAwareCache {
    max_entries: usize,
    tick: u64,
    entries: HashMap<(String, Purpose, String), CacheRecord>,
    lru_queue: VecDeque<((String, Purpose, String), u64)>,
}

impl Default for PurposeAwareCache {
    fn default() -> Self {
        Self::new(DEFAULT_PURPOSE_CACHE_ENTRIES)
    }
}

impl PurposeAwareCache {
    #[must_use]
    pub fn new(max_entries: usize) -> Self {
        Self {
            max_entries: max_entries.max(1),
            tick: 0,
            entries: HashMap::new(),
            lru_queue: VecDeque::new(),
        }
    }

    #[must_use]
    pub fn len(&self) -> usize {
        self.entries.len()
    }

    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.entries.is_empty()
    }

    /// Returns a cached unauthenticated entry only if its rights state is not `R0`.
    #[must_use]
    pub fn get(&self, url: &str, purpose: Purpose, accept_key: &str) -> Option<CachedEntry> {
        let rec = self
            .entries
            .get(&(url.to_owned(), purpose, accept_key.to_owned()))?;
        if rec.entry.rights_state == RightsState::R0DeniedOrProhibited {
            return None;
        }
        Some(rec.entry.clone())
    }

    /// Evaluates whether an HTTP response is eligible to enter the shared cache (`F-LEGAL-02`).
    /// Refuses non-200 responses, authenticated/WBA/API-Key/paid-receipt responses, `R0` rights,
    /// and responses carrying `Cache-Control: no-store|private` or `Set-Cookie`.
    #[must_use]
    pub fn is_shared_cacheable(
        http_status: u16,
        headers: &HashMap<String, String>,
        rights_state: RightsState,
        is_private_or_authenticated: bool,
        is_paid_receipt: bool,
    ) -> bool {
        if http_status != 200
            || is_private_or_authenticated
            || is_paid_receipt
            || rights_state == RightsState::R0DeniedOrProhibited
        {
            return false;
        }
        if headers.keys().any(|k| {
            let low = k.to_ascii_lowercase();
            low == "set-cookie" || low == "www-authenticate" || low == "x-rsl-receipt"
        }) {
            return false;
        }
        if let Some((_, cc)) = headers
            .iter()
            .find(|(k, _)| k.eq_ignore_ascii_case("cache-control"))
        {
            let low = cc.to_ascii_lowercase();
            if low.contains("no-store") || low.contains("private") {
                return false;
            }
        }
        true
    }

    /// Inserts an entry into the shared cache iff `F-LEGAL-02` eligibility passes.
    /// Returns `true` if stored, `false` if bypassed.
    pub fn put(
        &mut self,
        url: &str,
        purpose: Purpose,
        accept_key: &str,
        entry: CachedEntry,
        is_private_or_authenticated: bool,
        is_paid_receipt: bool,
    ) -> bool {
        if !Self::is_shared_cacheable(
            200,
            &entry.headers,
            entry.rights_state,
            is_private_or_authenticated,
            is_paid_receipt,
        ) {
            return false;
        }

        let key = (url.to_owned(), purpose, accept_key.to_owned());
        self.tick = self.tick.wrapping_add(1);
        let t = self.tick;

        if !self.entries.contains_key(&key) {
            while self.entries.len() >= self.max_entries {
                if let Some((old_k, old_t)) = self.lru_queue.pop_front() {
                    if self
                        .entries
                        .get(&old_k)
                        .is_some_and(|rec| rec.last_tick == old_t)
                    {
                        self.entries.remove(&old_k);
                    }
                } else {
                    break;
                }
            }
        }

        self.entries.insert(
            key.clone(),
            CacheRecord {
                entry,
                last_tick: t,
            },
        );
        self.lru_queue.push_back((key, t));
        if self.lru_queue.len() > self.max_entries.saturating_mul(4) {
            let mut live: Vec<(u64, (String, Purpose, String))> = self
                .entries
                .iter()
                .map(|(k, v)| (v.last_tick, k.clone()))
                .collect();
            live.sort_unstable_by_key(|(tk, _)| *tk);
            self.lru_queue.clear();
            for (tk, k) in live {
                self.lru_queue.push_back((k, tk));
            }
        }
        true
    }

    /// Validates HTTP `304 Not Modified` strong-ETag compatibility (`SRC-ORCH-001`) and refreshes
    /// `observed_at_ms`. Rejects mismatched strong ETags by returning `None`.
    pub fn refresh_304(
        &mut self,
        url: &str,
        purpose: Purpose,
        accept_key: &str,
        resp_etag: Option<&str>,
        now_ms: u64,
    ) -> Option<CachedEntry> {
        let rec = self
            .entries
            .get_mut(&(url.to_owned(), purpose, accept_key.to_owned()))?;
        if let (Some(cached_etag), Some(new_etag)) = (&rec.entry.etag, resp_etag)
            && !etag_compatible_for_304(cached_etag, new_etag)
        {
            return None;
        }
        rec.entry.observed_at_ms = now_ms;
        Some(rec.entry.clone())
    }
}

/// RFC 9110 weak/strong ETag comparison for `304 Not Modified` revalidation:
/// strong tags must match byte-for-byte; weak `W/` tags compare opaque tag value.
#[must_use]
pub fn etag_compatible_for_304(cached_etag: &str, response_etag: &str) -> bool {
    let c = cached_etag.trim();
    let r = response_etag.trim();
    let c_weak = c.strip_prefix("W/").or_else(|| c.strip_prefix("w/"));
    let r_weak = r.strip_prefix("W/").or_else(|| r.strip_prefix("w/"));
    match (c_weak, r_weak) {
        (None, None) => c == r,
        (Some(cv), Some(rv)) => cv == rv,
        (Some(cv), None) => cv == r,
        (None, Some(rv)) => c == rv,
    }
}
