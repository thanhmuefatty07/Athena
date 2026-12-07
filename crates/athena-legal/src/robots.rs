//! RFC 9309 `robots.txt` parser/matcher and bounded TTL cache (`F-LEGAL-03`, `C9.1`,
//! `ATH-25`, `ATH-27`, `ATH-30`).

use std::collections::{HashMap, VecDeque};
use url::Url;

/// RFC 9309 §2.5 maximum `robots.txt` body parsed (`500 KiB`).
pub const MAX_ROBOTS_BYTES: usize = 500 * 1024;
/// Bounded LRU capacity for `BoundedRobotsCache` (`F-LEGAL-03`).
pub const MAX_ROBOTS_CACHE_ENTRIES: usize = 1_024;
/// Positive TTL for `200`/`404`/`410` `robots.txt` responses (`1 hour`).
pub const ROBOTS_POSITIVE_TTL_MS: u64 = 3_600_000;
/// Short negative TTL for transient `503`/`429`/network-error `robots.txt` responses (`60 s`, `F-LEGAL-03`).
pub const ROBOTS_NEGATIVE_TTL_MS: u64 = 60_000;
/// Maximum `Crawl-delay` cap (`60 s`) to prevent malicious multi-hour stalls.
pub const MAX_CRAWL_DELAY_MS: u64 = 60_000;

/// Canonical `(scheme, host, port)` origin cache key per RFC 9309 §2.1 (`ATH-27`).
#[must_use]
pub fn robots_origin_key(url: &Url) -> String {
    let scheme = url.scheme().to_ascii_lowercase();
    let host = url
        .host_str()
        .unwrap_or("")
        .trim_end_matches('.')
        .to_ascii_lowercase();
    let port = url
        .port_or_known_default()
        .unwrap_or(match scheme.as_str() {
            "http" => 80,
            _ => 443,
        });
    format!("{scheme}://{host}:{port}")
}

/// Extracts the normalized RFC 9309 product token from a `User-Agent` header value.
#[must_use]
pub fn extract_ua_product_token(user_agent: &str) -> String {
    user_agent
        .split('/')
        .next()
        .unwrap_or(user_agent)
        .split_whitespace()
        .next()
        .unwrap_or("")
        .trim()
        .to_ascii_lowercase()
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct RobotsRule {
    allow: bool,
    pattern: String,
    specificity: usize,
}

/// Parsed RFC 9309 `robots.txt` policy for a single `(scheme, host, port)` origin.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RobotsTxtPolicy {
    pub allow_all: bool,
    pub disallow_all: bool,
    pub crawl_delay_ms: Option<u64>,
    pub content_signal: Option<String>,
    rules: Vec<RobotsRule>,
}

impl RobotsTxtPolicy {
    /// Parses an HTTP response for `/robots.txt` using default `athena-bot` token.
    #[must_use]
    pub fn from_http_response(status: u16, raw_body: &[u8]) -> Self {
        Self::from_http_response_for_agent(status, raw_body, "athena-bot")
    }

    /// Parses an HTTP response for `/robots.txt` for a specific product user-agent token.
    ///
    /// Enforces RFC 9309:
    /// - `404` / `410` => allow all
    /// - `429` / `4xx` / `5xx` => fail-closed (`disallow_all = true`)
    /// - Strips leading UTF-8 BOM `\u{FEFF}` (`ATH-25`)
    /// - Isolates groups strictly across `Crawl-delay:`, `Sitemap:`, and `Content-Signal:` (`ATH-25`)
    /// - Honors ONLY the configured `user_agent` token and `*` (specific takes precedence over `*`)
    /// - Parses `Crawl-delay:` and `Content-Signal: ai-train / ai-input / search`
    /// - Body capped strictly at `MAX_ROBOTS_BYTES` (`500 KiB`)
    #[must_use]
    pub fn from_http_response_for_agent(status: u16, raw_body: &[u8], user_agent: &str) -> Self {
        if status == 404 || status == 410 {
            return Self {
                allow_all: true,
                disallow_all: false,
                crawl_delay_ms: None,
                content_signal: None,
                rules: Vec::new(),
            };
        }
        if status >= 400 || !(200..300).contains(&status) {
            return Self {
                allow_all: false,
                disallow_all: true,
                crawl_delay_ms: None,
                content_signal: None,
                rules: Vec::new(),
            };
        }

        let agent_token = extract_ua_product_token(user_agent);
        let capped = &raw_body[..raw_body.len().min(MAX_ROBOTS_BYTES)];
        let without_bom_bytes = capped.strip_prefix(&[0xEF, 0xBB, 0xBF]).unwrap_or(capped);
        let lossy = String::from_utf8_lossy(without_bom_bytes);
        let text = lossy.trim_start_matches('\u{FEFF}');

        let mut specific_active = false;
        let mut wildcard_active = false;
        let mut seen_non_ua_directive = false;
        let mut specific_group_seen = false;

        let mut specific_rules = Vec::new();
        let mut wildcard_rules = Vec::new();
        let mut specific_delay: Option<u64> = None;
        let mut wildcard_delay: Option<u64> = None;
        let mut specific_signals: Vec<String> = Vec::new();
        let mut wildcard_signals: Vec<String> = Vec::new();
        let mut global_signals: Vec<String> = Vec::new();

        for raw_line in text.lines() {
            let line = raw_line
                .trim_start_matches('\u{FEFF}')
                .split('#')
                .next()
                .unwrap_or("")
                .trim();
            if line.is_empty() {
                continue;
            }
            let Some((field, val)) = line.split_once(':') else {
                continue;
            };
            let key = field.trim().to_ascii_lowercase();
            let value = val.trim();

            if key == "user-agent" {
                if seen_non_ua_directive {
                    specific_active = false;
                    wildcard_active = false;
                    seen_non_ua_directive = false;
                }
                let ua = value.to_ascii_lowercase();
                if ua == "*" {
                    wildcard_active = true;
                } else if !agent_token.is_empty() && ua == agent_token {
                    specific_active = true;
                    specific_group_seen = true;
                }
                continue;
            }

            // RFC 9309 §2.2.1: any non-User-agent directive (Allow, Disallow, Crawl-delay,
            // Content-Signal, Sitemap, Host, etc.) closes the group's User-agent header block.
            seen_non_ua_directive = true;

            match key.as_str() {
                "allow" | "disallow" if specific_active || wildcard_active => {
                    if value.is_empty() {
                        continue;
                    }
                    let norm = normalize_robots_percent(value);
                    let rule = RobotsRule {
                        allow: key == "allow",
                        specificity: norm.len(),
                        pattern: norm,
                    };
                    if specific_active {
                        specific_rules.push(rule.clone());
                    }
                    if wildcard_active {
                        wildcard_rules.push(rule);
                    }
                }
                "crawl-delay" if specific_active || wildcard_active => {
                    if let Ok(secs) = value.parse::<f64>()
                        && secs.is_finite()
                        && secs >= 0.0
                    {
                        let ms = (secs * 1_000.0).round().min(MAX_CRAWL_DELAY_MS as f64) as u64;
                        if specific_active {
                            specific_delay = Some(specific_delay.map_or(ms, |d| d.max(ms)));
                        }
                        if wildcard_active {
                            wildcard_delay = Some(wildcard_delay.map_or(ms, |d| d.max(ms)));
                        }
                    }
                }
                "content-signal" if !value.is_empty() => {
                    if specific_active {
                        specific_signals.push(value.to_owned());
                    } else if wildcard_active {
                        wildcard_signals.push(value.to_owned());
                    } else {
                        global_signals.push(value.to_owned());
                    }
                }
                _ => {}
            }
        }

        let (rules, crawl_delay_ms, mut sig_parts) = if specific_group_seen {
            (specific_rules, specific_delay, specific_signals)
        } else {
            (wildcard_rules, wildcard_delay, wildcard_signals)
        };
        if !global_signals.is_empty() {
            global_signals.extend(sig_parts);
            sig_parts = global_signals;
        }
        let content_signal = (!sig_parts.is_empty()).then(|| sig_parts.join(", "));

        Self {
            allow_all: false,
            disallow_all: false,
            crawl_delay_ms,
            content_signal,
            rules,
        }
    }

    /// Evaluates whether `raw_path` (including optional `?query`) is allowed.
    /// Uses longest-match specificity with `Allow` winning ties per RFC 9309 §2.2.2.
    #[must_use]
    pub fn is_allowed(&self, raw_path: &str) -> bool {
        if self.disallow_all {
            return false;
        }
        if self.allow_all {
            return true;
        }
        let path = normalize_robots_percent(if raw_path.is_empty() { "/" } else { raw_path });
        let mut best: Option<(usize, bool)> = None;
        for rule in &self.rules {
            if robots_pattern_matches(&rule.pattern, &path) {
                best = match best {
                    None => Some((rule.specificity, rule.allow)),
                    Some((best_len, best_allow)) => {
                        if rule.specificity > best_len
                            || (rule.specificity == best_len && rule.allow && !best_allow)
                        {
                            Some((rule.specificity, rule.allow))
                        } else {
                            Some((best_len, best_allow))
                        }
                    }
                };
            }
        }
        best.is_none_or(|(_, allow)| allow)
    }
}

/// RFC 9309 §2.2.2 percent-normalization (`ATH-30`):
/// - decodes unreserved ASCII bytes (`%7E` -> `~`)
/// - keeps reserved percent-encodings (`%2F`) literal and uppercase
/// - percent-encodes raw UTF-8 bytes `>= 0x80` as `%XX` uppercase hex.
pub(crate) fn normalize_robots_percent(input: &str) -> String {
    let bytes = input.as_bytes();
    let mut out = String::with_capacity(input.len());
    let mut i = 0usize;
    while i < bytes.len() {
        if bytes[i] == b'%'
            && i + 2 < bytes.len()
            && let Ok(hex_str) = std::str::from_utf8(&bytes[i + 1..i + 3])
            && let Ok(val) = u8::from_str_radix(hex_str, 16)
        {
            let is_unreserved =
                val.is_ascii_alphanumeric() || matches!(val, b'-' | b'.' | b'_' | b'~');
            if is_unreserved {
                out.push(val as char);
            } else {
                out.push('%');
                out.push_str(&format!("{val:02X}"));
            }
            i += 3;
            continue;
        }
        if bytes[i] >= 0x80 {
            out.push('%');
            out.push_str(&format!("{:02X}", bytes[i]));
        } else {
            out.push(bytes[i] as char);
        }
        i += 1;
    }
    out
}

fn robots_pattern_matches(pattern: &str, path: &str) -> bool {
    let (core, anchored_end) = match pattern.strip_suffix('$') {
        Some(stripped) => (stripped, true),
        None => (pattern, false),
    };
    let parts: Vec<&str> = core.split('*').collect();
    if parts.len() == 1 {
        return if anchored_end {
            path == core
        } else {
            path.starts_with(core)
        };
    }
    let mut pos = 0usize;
    for (idx, part) in parts.iter().enumerate() {
        if part.is_empty() {
            continue;
        }
        if idx == 0 {
            if !path.starts_with(part) {
                return false;
            }
            pos = part.len();
        } else if let Some(found) = path[pos..].find(part) {
            pos += found + part.len();
        } else {
            return false;
        }
    }
    if anchored_end {
        if let Some(last) = parts.last() {
            if last.is_empty() {
                true
            } else {
                path.ends_with(last)
            }
        } else {
            true
        }
    } else {
        true
    }
}

#[derive(Debug, Clone)]
struct RobotsCacheEntry {
    policy: RobotsTxtPolicy,
    expires_at_ms: u64,
    last_tick: u64,
    is_negative: bool,
}

/// Bounded LRU + TTL cache for per-origin `(scheme, host, port)` `robots.txt` policies (`F-LEGAL-03`, `ATH-27`).
#[derive(Debug)]
pub struct BoundedRobotsCache {
    max_entries: usize,
    tick: u64,
    pub evictions: u64,
    entries: HashMap<String, RobotsCacheEntry>,
    lru_queue: VecDeque<(String, u64)>,
}

impl Default for BoundedRobotsCache {
    fn default() -> Self {
        Self::new(MAX_ROBOTS_CACHE_ENTRIES)
    }
}

impl BoundedRobotsCache {
    #[must_use]
    pub fn new(max_entries: usize) -> Self {
        Self {
            max_entries: max_entries.max(1),
            tick: 0,
            evictions: 0,
            entries: HashMap::new(),
            lru_queue: VecDeque::new(),
        }
    }

    #[must_use]
    pub fn capacity(&self) -> usize {
        self.max_entries
    }

    #[must_use]
    pub fn len(&self) -> usize {
        self.entries.len()
    }

    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.entries.is_empty()
    }

    /// Looks up a non-expired cached policy, updating LRU recency.
    pub fn get(&mut self, origin: &str, now_ms: u64) -> Option<RobotsTxtPolicy> {
        let expired = self
            .entries
            .get(origin)
            .is_some_and(|e| now_ms >= e.expires_at_ms);
        if expired {
            self.entries.remove(origin);
            return None;
        }
        let entry = self.entries.get_mut(origin)?;
        self.tick = self.tick.wrapping_add(1);
        entry.last_tick = self.tick;
        let policy = entry.policy.clone();
        self.lru_queue.push_back((origin.to_owned(), self.tick));
        self.compact_lru_if_needed();
        Some(policy)
    }

    /// Returns whether the currently cached (non-expired) entry for `origin` is a negative TTL entry.
    #[must_use]
    pub fn is_negative_cached(&self, origin: &str, now_ms: u64) -> bool {
        self.entries
            .get(origin)
            .is_some_and(|e| now_ms < e.expires_at_ms && e.is_negative)
    }

    /// Inserts a policy with explicit TTL (`ROBOTS_POSITIVE_TTL_MS` or `ROBOTS_NEGATIVE_TTL_MS`).
    pub fn put(
        &mut self,
        origin: &str,
        policy: RobotsTxtPolicy,
        ttl_ms: u64,
        now_ms: u64,
        is_negative: bool,
    ) {
        self.tick = self.tick.wrapping_add(1);
        let t = self.tick;
        if !self.entries.contains_key(origin) {
            while self.entries.len() >= self.max_entries {
                if let Some((old_k, old_t)) = self.lru_queue.pop_front() {
                    if self
                        .entries
                        .get(&old_k)
                        .is_some_and(|e| e.last_tick == old_t)
                    {
                        self.entries.remove(&old_k);
                        self.evictions += 1;
                    }
                } else {
                    break;
                }
            }
        }
        self.entries.insert(
            origin.to_owned(),
            RobotsCacheEntry {
                policy,
                expires_at_ms: now_ms.saturating_add(ttl_ms),
                last_tick: t,
                is_negative,
            },
        );
        self.lru_queue.push_back((origin.to_owned(), t));
        self.compact_lru_if_needed();
    }

    fn compact_lru_if_needed(&mut self) {
        if self.lru_queue.len() > self.max_entries.saturating_mul(4) {
            let mut live: Vec<(u64, String)> = self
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
    }
}
