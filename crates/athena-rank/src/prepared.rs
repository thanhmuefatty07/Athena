//! Reusable inverted lexical index (`PreparedRank`) with exact retained heap-byte accounting
//! (`SRC-ORCH-002`) and chunk-slice length validation (`SRC-RANK-002`).

use crate::sketch::{hamming_distance_64, simhash_64};
use crate::text::{lowercase_into, words};
use ahash::{AHashMap, AHashSet};
use athena_core::{Chunk, CoreError, CoreResult};

type PreparedPostingList = (Box<str>, Box<[(u32, u32)]>);

/// Precomputed per-document inverted lexical index designed for lazy attachment inside
/// `TrackedSourceCache` with exact byte accounting (`SRC-ORCH-002`).
#[derive(Debug, Clone)]
pub struct PreparedRank {
    terms: Box<[PreparedPostingList]>,
    lengths: Box<[u32]>,
    fingerprints: Box<[Box<str>]>,
    avg_len: f64,
    retained_bytes: usize,
}

impl PreparedRank {
    /// Builds a compact inverted index over `chunks` and calculates exact heap payload bytes.
    #[must_use]
    pub fn new(chunks: &[Chunk]) -> Self {
        let n = chunks.len();
        if n == 0 {
            return Self {
                terms: Box::new([]),
                lengths: Box::new([]),
                fingerprints: Box::new([]),
                avg_len: 1.0,
                retained_bytes: 0,
            };
        }

        let mut vocab = AHashMap::<String, Vec<(u32, u32)>>::new();
        let mut lengths = Vec::<u32>::with_capacity(n);
        let mut fingerprints = Vec::<Box<str>>::with_capacity(n);
        let mut total_len = 0usize;
        let mut scratch = String::new();

        for (doc_idx, chunk) in chunks.iter().enumerate() {
            let doc_id = u32::try_from(doc_idx).unwrap_or(u32::MAX);
            let mut len = 0u32;
            for word in words(&chunk.text) {
                len = len.saturating_add(1);
                lowercase_into(word, &mut scratch);
                if let Some(postings) = vocab.get_mut(scratch.as_str()) {
                    if let Some((last_doc, freq)) = postings.last_mut()
                        && *last_doc == doc_id
                    {
                        *freq = freq.saturating_add(1);
                    } else {
                        postings.push((doc_id, 1));
                    }
                } else {
                    vocab.insert(scratch.clone(), vec![(doc_id, 1)]);
                }
            }
            total_len = total_len.saturating_add(len as usize);
            lengths.push(len);
            fingerprints.push(chunk.text.to_lowercase().into_boxed_str());
        }

        let mut sorted_vocab: Vec<(String, Vec<(u32, u32)>)> = vocab.into_iter().collect();
        sorted_vocab.sort_unstable_by(|(a, _), (b, _)| a.cmp(b));

        let mut retained_bytes = lengths.len().saturating_mul(std::mem::size_of::<u32>());
        for fp in &fingerprints {
            retained_bytes = retained_bytes
                .saturating_add(std::mem::size_of::<Box<str>>())
                .saturating_add(fp.len());
        }

        let mut terms_vec = Vec::<PreparedPostingList>::with_capacity(sorted_vocab.len());
        for (term, list) in sorted_vocab {
            let boxed_term = term.into_boxed_str();
            let boxed_list = list.into_boxed_slice();
            retained_bytes = retained_bytes
                .saturating_add(std::mem::size_of::<PreparedPostingList>())
                .saturating_add(boxed_term.len())
                .saturating_add(
                    boxed_list
                        .len()
                        .saturating_mul(std::mem::size_of::<(u32, u32)>()),
                );
            terms_vec.push((boxed_term, boxed_list));
        }

        let avg_len = (total_len as f64 / n as f64).max(1.0);
        Self {
            terms: terms_vec.into_boxed_slice(),
            lengths: lengths.into_boxed_slice(),
            fingerprints: fingerprints.into_boxed_slice(),
            avg_len,
            retained_bytes,
        }
    }

    /// Exact heap payload bytes retained by this index (for `TrackedSourceCache` accounting).
    #[inline]
    #[must_use]
    pub const fn retained_payload_bytes(&self) -> usize {
        self.retained_bytes
    }

    /// Number of indexed chunks.
    #[inline]
    #[must_use]
    pub fn chunk_count(&self) -> usize {
        self.lengths.len()
    }

    /// Returns the number of unique indexed vocabulary terms.
    #[inline]
    #[must_use]
    pub fn vocab_len(&self) -> usize {
        self.terms.len()
    }

    /// Validates that this index matches `expected_chunks` (`SRC-RANK-002`).
    pub fn validate_len(&self, expected_chunks: usize) -> CoreResult<()> {
        if self.lengths.len() != expected_chunks {
            return Err(CoreError::Internal(format!(
                "PreparedRank chunk length mismatch: index has {} chunks, caller provided {}",
                self.lengths.len(),
                expected_chunks
            )));
        }
        Ok(())
    }

    /// Validates that this index matches `chunks.len()` (`SRC-RANK-002`).
    pub fn validate_against_chunks(&self, chunks: &[Chunk]) -> CoreResult<()> {
        self.validate_len(chunks.len())
    }

    /// Scores all indexed chunks using Okapi BM25 (`k1`, `b`), sorted descending by score
    /// with ascending `doc_idx` tie-breaking.
    #[must_use]
    pub fn scores(&self, query: &str, k1: f64, b: f64) -> Vec<(usize, f64)> {
        let n_chunks = self.lengths.len();
        if n_chunks == 0 {
            return Vec::new();
        }
        let (mut qterms, _) =
            crate::text::extract_query_terms(query, crate::text::DEFAULT_MAX_QUERY_TERMS, false);
        qterms.sort_unstable();
        qterms.dedup();
        if qterms.is_empty() {
            return (0..n_chunks).map(|i| (i, 0.0)).collect();
        }

        let n = n_chunks as f64;
        let mut scores = vec![0.0f64; n_chunks];
        let mut any_positive = false;

        for q in &qterms {
            if let Ok(idx) = self
                .terms
                .binary_search_by(|(term, _)| term.as_ref().cmp(q.as_str()))
            {
                let postings = &self.terms[idx].1;
                let df = postings.len() as f64;
                let idf = (1.0 + (n - df + 0.5) / (df + 0.5)).ln();
                for &(doc_id, frequency) in postings.iter() {
                    let i = doc_id as usize;
                    if i >= n_chunks {
                        continue;
                    }
                    let freq = f64::from(frequency);
                    let norm = k1 * (1.0 - b + b * f64::from(self.lengths[i]) / self.avg_len);
                    let gain = idf * freq * (k1 + 1.0) / (freq + norm);
                    if gain > 0.0 {
                        scores[i] += gain;
                        any_positive = true;
                    }
                }
            }
        }

        if !any_positive {
            return (0..n_chunks).map(|i| (i, 0.0)).collect();
        }

        sort_scores_fast(&scores)
    }

    /// Validated variant of [`Self::scores`] that verifies `self.chunk_count() == chunks.len()`.
    pub fn scores_checked(
        &self,
        chunks: &[Chunk],
        query: &str,
        k1: f64,
        b: f64,
    ) -> CoreResult<Vec<(usize, f64)>> {
        self.validate_against_chunks(chunks)?;
        Ok(self.scores(query, k1, b))
    }

    /// Selects up to `limit` exact-deduplicated top chunk indices for `query`.
    #[must_use]
    pub fn top_indices(&self, query: &str, limit: usize) -> Vec<usize> {
        if limit == 0 || self.lengths.is_empty() {
            return Vec::new();
        }
        let effective_limit = limit.min(self.lengths.len());
        let ranked = self.scores(query, 1.2, 0.75);
        let mut selected = Vec::with_capacity(effective_limit.min(ranked.len()));
        let mut seen = AHashSet::<&str>::new();
        for (index, score) in ranked {
            if selected.len() >= effective_limit || score <= 0.0 {
                break;
            }
            if seen.insert(self.fingerprints[index].as_ref()) {
                selected.push(index);
            }
        }
        selected
    }

    /// Validated variant of [`Self::top_indices`].
    pub fn top_indices_checked(
        &self,
        chunks: &[Chunk],
        query: &str,
        limit: usize,
    ) -> CoreResult<Vec<usize>> {
        self.validate_against_chunks(chunks)?;
        Ok(self.top_indices(query, limit))
    }

    /// Selects up to `limit` top chunk indices deduplicated by exact match and 64-bit SimHash.
    #[must_use]
    pub fn top_indices_simhash(&self, query: &str, limit: usize, max_hamming: u32) -> Vec<usize> {
        if limit == 0 || self.lengths.is_empty() {
            return Vec::new();
        }
        let effective_limit = limit.min(self.lengths.len());
        let ranked = self.scores(query, 1.2, 0.75);
        let mut selected = Vec::with_capacity(effective_limit.min(ranked.len()));
        let mut seen = AHashSet::<&str>::new();
        let mut sketches = Vec::<u64>::new();
        for (index, score) in ranked {
            if selected.len() >= effective_limit || score <= 0.0 {
                break;
            }
            let fp = self.fingerprints[index].as_ref();
            if !seen.insert(fp) {
                continue;
            }
            let sketch = simhash_64(fp);
            if sketches
                .iter()
                .any(|&prev| hamming_distance_64(prev, sketch) <= max_hamming)
            {
                continue;
            }
            sketches.push(sketch);
            selected.push(index);
        }
        selected
    }

    /// Validated variant of [`Self::top_indices_simhash`].
    pub fn top_indices_simhash_checked(
        &self,
        chunks: &[Chunk],
        query: &str,
        limit: usize,
        max_hamming: u32,
    ) -> CoreResult<Vec<usize>> {
        self.validate_against_chunks(chunks)?;
        Ok(self.top_indices_simhash(query, limit, max_hamming))
    }
}

/// Partitions positive scores to the front (`O(N)`), sorts only the positive prefix (`O(K log K)`),
/// and appends zero scores in ascending index order — exact identical output to full `O(N log N)` sort.
pub(crate) fn sort_scores_fast(scores: &[f64]) -> Vec<(usize, f64)> {
    let mut positives = Vec::<(usize, f64)>::new();
    for (i, &s) in scores.iter().enumerate() {
        if s.is_finite() && s > 0.0 {
            positives.push((i, s));
        }
    }
    positives.sort_unstable_by(|(a, sa), (b, sb)| sb.total_cmp(sa).then_with(|| a.cmp(b)));

    let mut out = Vec::with_capacity(scores.len());
    out.extend_from_slice(&positives);
    for (i, &s) in scores.iter().enumerate() {
        if !(s.is_finite() && s > 0.0) {
            out.push((i, 0.0));
        }
    }
    out
}
