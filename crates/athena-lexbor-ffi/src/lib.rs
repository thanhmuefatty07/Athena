#![deny(unsafe_code)]
//! Opt-in Lexbor HTML5 FFI parser adapter for Athena vNext.
//!
//! This crate intentionally overrides the workspace `forbid(unsafe_code)` lint to
//! `deny(unsafe_code)` so tightly audited `#[allow(unsafe_code)]` FFI shims can be
//! isolated here when `parser-lexbor` is linked, while every core crate remains
//! strictly `#![forbid(unsafe_code)]`.

use athena_core::{CoreError, CoreResult, HtmlParserBackend, ParseBudget, ParsedDocument};
use url::Url;

/// Opt-in Lexbor parser backend stub ready for native FFI wiring.
#[derive(Debug, Default, Clone, Copy)]
pub struct LexborParserBackend;

impl LexborParserBackend {
    pub const fn new() -> Self {
        Self
    }

    pub const fn is_compiled_with_lexbor() -> bool {
        cfg!(feature = "parser-lexbor")
    }
}

impl HtmlParserBackend for LexborParserBackend {
    fn name(&self) -> &'static str {
        "lexbor-ffi"
    }

    fn parse_html(
        &self,
        _html: &str,
        _base_url: &Url,
        _budget: &ParseBudget,
    ) -> CoreResult<ParsedDocument> {
        Err(CoreError::BackendUnavailable(
            "athena-lexbor-ffi native C binding is not linked in Stage 0 scaffold".to_owned(),
        ))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn stub_reports_backend_unavailable() {
        let backend = LexborParserBackend::new();
        assert_eq!(backend.name(), "lexbor-ffi");
        let base = Url::parse("https://example.com/").expect("valid URL");
        let err = backend
            .parse_html("<p>hi</p>", &base, &ParseBudget::default())
            .expect_err("stub returns unavailable");
        assert!(matches!(err, CoreError::BackendUnavailable(_)));
    }
}
