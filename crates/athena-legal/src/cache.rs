//! Conditional ETag helper delegating directly to canonical [`athena_net::cache`]
//! (`ATH-33`: `PurposeAwareCache` removed in favor of `athena_net::TrackedSourceCache`).

/// Strict RFC 9110 strong-ETag comparison for HTTP `304 Not Modified` revalidation (`SRC-ORCH-001`),
/// delegating to [`athena_net::cache::strong_etag_matches_for_304`].
#[must_use]
pub fn etag_compatible_for_304(cached_etag: &str, response_etag: &str) -> bool {
    athena_net::cache::strong_etag_matches_for_304(Some(cached_etag), Some(response_etag))
}
