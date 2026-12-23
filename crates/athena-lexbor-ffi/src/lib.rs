#![deny(unsafe_code)]
#![deny(unsafe_op_in_unsafe_fn)]
//! Opt-in Lexbor HTML5 FFI parser backend for Athena vNext.
//!
//! Tightly audited `#[allow(unsafe_code)]` FFI shims live exclusively behind the opt-in
//! `parser-lexbor` feature and feed the exact same `athena_core::projection::project_dom`
//! sanitizer, MathML, table, and pipe-Markdown pipeline as the pure-Rust `html5ever` backend.

use athena_core::{
    CoreResult, HtmlParserBackend, ParseBudget, ParsedDocument, ProjectedDocument,
    ProjectionOptions,
};
use url::Url;

/// Attribute distillation profile used by the native Lexbor C shim.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(u8)]
pub enum LexborAttrProfile {
    Minimal = 0,
    StageIr = 1,
}

/// Thread-local Lexbor C heap allocation telemetry counters.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct LexborHeapCounters {
    pub alloc_calls: usize,
    pub live_bytes: usize,
    pub peak_bytes: usize,
}

/// Native Lexbor tree/tokenizer error counts recorded during parsing.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct LexborDiagnostics {
    pub tree_errors: usize,
    pub tokenizer_errors: usize,
}

/// Native Lexbor parse output wrapping an `athena_core::FlatDom` arena.
#[derive(Debug, Clone)]
pub struct LexborTree {
    pub dom: athena_core::FlatDom,
    pub diagnostics: LexborDiagnostics,
}

#[cfg(feature = "parser-lexbor")]
mod native {
    use super::{LexborAttrProfile, LexborDiagnostics, LexborHeapCounters, LexborTree};
    use athena_core::{
        CoreError, CoreResult, DomNodeKind, FlatDom, ParseBudget, ProjectedDocument,
        ProjectionOptions, decode_html_whatwg, parser::check_decoded_html_budget, project_dom,
        unwrap_comments_stateful,
    };
    use std::collections::HashMap;
    use std::ffi::{c_int, c_void};
    use std::panic::{AssertUnwindSafe, catch_unwind};
    use std::{ptr, slice};
    use url::Url;

    /// Callback invoked from C when Lexbor's per-thread heap grows.
    ///
    /// # Panic Safety
    /// Implementations MUST NOT panic: unwinding across `extern "C"` aborts the process.
    pub type LexborGrowthHook = extern "C" fn(usize);

    type NodeCallback = unsafe extern "C" fn(
        *mut c_void,
        *const c_void,
        *const c_void,
        *const c_void,
        u8,
        u8,
        *const u8,
        usize,
        *const u8,
        usize,
    ) -> c_int;

    type DiagnosticCallback =
        unsafe extern "C" fn(*mut c_void, u8, usize, *const u8, usize, usize, usize) -> c_int;

    const EVENT_NODE: u8 = 0;
    const EVENT_ATTRIBUTE: u8 = 1;
    const NODE_ELEMENT: u8 = 1;
    const NODE_TEXT: u8 = 2;

    #[allow(unsafe_code)]
    unsafe extern "C" {
        fn athena_vnext_lexbor_parse_with_profile_bounded(
            html: *const u8,
            html_len: usize,
            attr_profile: u8,
            max_nodes: usize,
            callback: NodeCallback,
            context: *mut c_void,
            diagnostic_callback: Option<DiagnosticCallback>,
            tree_errors: *mut usize,
            tokenizer_errors: *mut usize,
        ) -> c_int;

        fn athena_vnext_lexbor_reset_and_enable_metering(
            alloc_calls_out: *mut usize,
            live_bytes_out: *mut usize,
            peak_bytes_out: *mut usize,
        );

        fn athena_vnext_lexbor_read_heap_counters(
            alloc_calls_out: *mut usize,
            live_bytes_out: *mut usize,
            peak_bytes_out: *mut usize,
        );

        fn athena_vnext_lxb_current_live_bytes() -> usize;

        fn athena_vnext_lxb_set_growth_hook(hook: Option<LexborGrowthHook>);

        fn athena_vnext_lexbor_transcode_whatwg_utf8(
            raw: *const u8,
            raw_len: usize,
            content_type: *const u8,
            content_type_len: usize,
            max_output_bytes: usize,
            utf8_out: *mut *mut u8,
            utf8_len_out: *mut usize,
        ) -> c_int;

        fn athena_vnext_lexbor_free_buffer(buf: *mut u8);
    }

    /// Safe `Send` RAII wrapper over a C buffer allocated by Lexbor's tracked allocator.
    pub struct LexborOwnedBytes {
        ptr: *mut u8,
        len: usize,
    }

    #[allow(unsafe_code)]
    unsafe impl Send for LexborOwnedBytes {}

    impl LexborOwnedBytes {
        pub fn as_bytes(&self) -> &[u8] {
            if self.ptr.is_null() || self.len == 0 {
                &[]
            } else {
                #[allow(unsafe_code)]
                unsafe {
                    slice::from_raw_parts(self.ptr, self.len)
                }
            }
        }
    }

    impl Drop for LexborOwnedBytes {
        fn drop(&mut self) {
            if !self.ptr.is_null() {
                #[allow(unsafe_code)]
                unsafe {
                    athena_vnext_lexbor_free_buffer(self.ptr);
                }
                self.ptr = ptr::null_mut();
                self.len = 0;
            }
        }
    }

    #[allow(unsafe_code)]
    pub fn lexbor_transcode_whatwg_alloc(
        raw: &[u8],
        content_type: Option<&str>,
        max_output_bytes: usize,
    ) -> CoreResult<LexborOwnedBytes> {
        let mut out_ptr: *mut u8 = ptr::null_mut();
        let mut out_len: usize = 0;
        let formatted_ct = content_type.map(|ct| {
            let trimmed = ct.trim();
            if trimmed
                .get(..13)
                .is_some_and(|p| p.eq_ignore_ascii_case("content-type:"))
            {
                format!("{trimmed}\r\n")
            } else {
                format!("Content-Type: {trimmed}\r\n")
            }
        });
        let (ct_ptr, ct_len) = match formatted_ct.as_deref() {
            Some(ct) => (ct.as_ptr(), ct.len()),
            None => (ptr::null(), 0),
        };
        let rc = unsafe {
            athena_vnext_lexbor_transcode_whatwg_utf8(
                if raw.is_empty() {
                    ptr::NonNull::<u8>::dangling().as_ptr()
                } else {
                    raw.as_ptr()
                },
                raw.len(),
                ct_ptr,
                ct_len,
                max_output_bytes,
                ptr::addr_of_mut!(out_ptr),
                ptr::addr_of_mut!(out_len),
            )
        };
        if rc != 0 {
            return Err(CoreError::EncodingError(format!(
                "lexbor transcode error {rc}"
            )));
        }
        Ok(LexborOwnedBytes {
            ptr: out_ptr,
            len: out_len,
        })
    }

    #[allow(unsafe_code)]
    pub fn lexbor_current_live_bytes() -> usize {
        unsafe { athena_vnext_lxb_current_live_bytes() }
    }

    /// Registers an optional growth callback invoked from C (`athena_lxb_record_growth`).
    ///
    /// # Panic Safety
    /// `hook` MUST NOT panic; panicking across the `extern "C"` boundary aborts the process.
    ///
    /// # Thread-Safety Invariant (`SRC-LEXBOR-003`)
    /// Pinned Lexbor is built with `LEXBOR_WITHOUT_THREADS=ON`, which only omits linking
    /// `Threads`/`pthread` and does not disable runtime synchronization. `lexbor_memory_setup`
    /// MUST only be called through `pthread_once` in `lexbor_shim.c`; the only other file-scope
    /// static (`lxb_html_tree_active_formatting_marker_static` in `active_formatting.c`) is
    /// used strictly as an address-only sentinel with zero writes.
    #[allow(unsafe_code)]
    pub fn lexbor_set_growth_hook(hook: Option<LexborGrowthHook>) {
        unsafe {
            athena_vnext_lxb_set_growth_hook(hook);
        }
    }

    #[allow(unsafe_code)]
    pub fn lexbor_shim_reset_and_enable_metering() -> LexborHeapCounters {
        let mut alloc_calls = 0usize;
        let mut live_bytes = 0usize;
        let mut peak_bytes = 0usize;
        unsafe {
            athena_vnext_lexbor_reset_and_enable_metering(
                ptr::addr_of_mut!(alloc_calls),
                ptr::addr_of_mut!(live_bytes),
                ptr::addr_of_mut!(peak_bytes),
            );
        }
        LexborHeapCounters {
            alloc_calls,
            live_bytes,
            peak_bytes,
        }
    }

    #[allow(unsafe_code)]
    pub fn lexbor_shim_heap_counters() -> LexborHeapCounters {
        let mut alloc_calls = 0usize;
        let mut live_bytes = 0usize;
        let mut peak_bytes = 0usize;
        unsafe {
            athena_vnext_lexbor_read_heap_counters(
                ptr::addr_of_mut!(alloc_calls),
                ptr::addr_of_mut!(live_bytes),
                ptr::addr_of_mut!(peak_bytes),
            );
        }
        LexborHeapCounters {
            alloc_calls,
            live_bytes,
            peak_bytes,
        }
    }

    struct Collector {
        document_node: usize,
        max_parser_nodes: usize,
        node_indices: HashMap<usize, u32>,
        dom: FlatDom,
        error: Option<&'static str>,
        exceeded_nodes: bool,
    }

    #[derive(Clone, Copy)]
    struct RawNodeEvent {
        document_node: *const c_void,
        node: *const c_void,
        parent: *const c_void,
        event_kind: u8,
        kind: u8,
        name: *const u8,
        name_len: usize,
        text: *const u8,
        text_len: usize,
    }

    impl Collector {
        fn new(max_parser_nodes: usize, estimated_nodes: usize) -> Self {
            Self {
                document_node: 0,
                max_parser_nodes,
                node_indices: HashMap::with_capacity(estimated_nodes),
                dom: FlatDom::with_capacity(estimated_nodes.saturating_add(1)),
                error: None,
                exceeded_nodes: false,
            }
        }

        #[allow(unsafe_code)]
        unsafe fn copy_utf8(&self, data: *const u8, len: usize) -> Result<String, &'static str> {
            if len == 0 {
                return Ok(String::new());
            }
            if data.is_null() {
                return Err("Lexbor returned null pointer for nonempty data");
            }
            let bytes = unsafe { slice::from_raw_parts(data, len) };
            match std::str::from_utf8(bytes) {
                Ok(value) => {
                    let mut copied = String::new();
                    copied
                        .try_reserve_exact(value.len())
                        .map_err(|_| "Lexbor event memory allocation failed")?;
                    copied.push_str(value);
                    Ok(copied)
                }
                Err(_) => Err("Lexbor returned invalid UTF-8"),
            }
        }

        #[allow(unsafe_code)]
        unsafe fn capture(&mut self, event: RawNodeEvent) -> Result<(), &'static str> {
            if event.event_kind == EVENT_ATTRIBUTE {
                if self.document_node == 0 || event.document_node as usize != self.document_node {
                    return Err("Lexbor changed document root during attribute traversal");
                }
                let node_ptr = event.node as usize;
                let node_id = *self
                    .node_indices
                    .get(&node_ptr)
                    .ok_or("Lexbor attribute owner was not observed")?;
                let name =
                    unsafe { self.copy_utf8(event.name, event.name_len)? }.to_ascii_lowercase();
                if name.is_empty() {
                    return Err("Lexbor returned an attribute without a name");
                }
                let value = unsafe { self.copy_utf8(event.text, event.text_len)? };
                if !self.dom.push_attr(node_id, name, value) {
                    return Err("Lexbor attribute target out of range");
                }
                return Ok(());
            }

            if event.event_kind != EVENT_NODE {
                return Err("Lexbor returned an unknown event kind");
            }

            let document_node = event.document_node as usize;
            if document_node == 0
                || (self.document_node != 0 && self.document_node != document_node)
            {
                return Err("Lexbor changed document root during traversal");
            }
            self.document_node = document_node;

            if self.dom.len() >= self.max_parser_nodes {
                self.exceeded_nodes = true;
                return Err("max DOM nodes exceeded");
            }

            let node_ptr = event.node as usize;
            if node_ptr == 0 || self.node_indices.contains_key(&node_ptr) {
                return Err("Lexbor returned invalid or duplicate node pointer");
            }
            let parent_ptr = event.parent as usize;
            let parent_id = if parent_ptr == document_node {
                0u32
            } else {
                *self
                    .node_indices
                    .get(&parent_ptr)
                    .ok_or("Lexbor preorder parent was not observed")?
            };

            let kind = match event.kind {
                NODE_ELEMENT => DomNodeKind::Element,
                NODE_TEXT => DomNodeKind::Text,
                _ => DomNodeKind::Other,
            };
            let name = if kind == DomNodeKind::Element {
                let s = unsafe { self.copy_utf8(event.name, event.name_len)? }.to_ascii_lowercase();
                if s.is_empty() {
                    return Err("Lexbor returned an element without a name");
                }
                s
            } else {
                String::new()
            };
            let text = if kind == DomNodeKind::Text {
                unsafe { self.copy_utf8(event.text, event.text_len)? }
            } else {
                String::new()
            };

            self.node_indices
                .try_reserve(1)
                .map_err(|_| "Lexbor node index map allocation failed")?;
            let id = self
                .dom
                .push_node(parent_id, kind, name, text)
                .ok_or("Lexbor FlatDom node ID overflow")?;
            self.node_indices.insert(node_ptr, id);
            Ok(())
        }
    }

    #[allow(unsafe_code)]
    unsafe extern "C" fn collect_node(
        context: *mut c_void,
        document_node: *const c_void,
        node: *const c_void,
        parent: *const c_void,
        event_kind: u8,
        kind: u8,
        name: *const u8,
        name_len: usize,
        text: *const u8,
        text_len: usize,
    ) -> c_int {
        if context.is_null() {
            return 0;
        }
        let collector = unsafe { &mut *context.cast::<Collector>() };
        if collector.error.is_some() {
            return 0;
        }
        match catch_unwind(AssertUnwindSafe(|| unsafe {
            collector.capture(RawNodeEvent {
                document_node,
                node,
                parent,
                event_kind,
                kind,
                name,
                name_len,
                text,
                text_len,
            })
        })) {
            Ok(Ok(())) => 1,
            Ok(Err(error)) => {
                collector.error = Some(error);
                0
            }
            Err(_) => {
                collector.error = Some("Lexbor event callback panicked");
                0
            }
        }
    }

    #[allow(unsafe_code)]
    pub fn parse_tree_str_with_profile(
        html: &str,
        budget: &ParseBudget,
        profile: LexborAttrProfile,
    ) -> CoreResult<LexborTree> {
        if budget.max_nodes == 0 || budget.max_parser_nodes == 0 || budget.max_words_per_chunk == 0
        {
            return Err(CoreError::BudgetExceeded {
                resource: "parse_budget",
                limit: 0,
                observed: 1,
            });
        }
        if html.len() > budget.max_html_bytes || html.len() > u32::MAX as usize {
            return Err(CoreError::BudgetExceeded {
                resource: "html_bytes",
                limit: budget.max_html_bytes,
                observed: html.len(),
            });
        }

        let estimated = (html.len() / 24).min(budget.max_parser_nodes).min(65_536);
        let mut collector = Collector::new(budget.max_parser_nodes, estimated);
        let mut tree_errors = 0usize;
        let mut tokenizer_errors = 0usize;

        let status = unsafe {
            athena_vnext_lexbor_parse_with_profile_bounded(
                html.as_ptr(),
                html.len(),
                profile as u8,
                budget.max_parser_nodes,
                collect_node,
                ptr::addr_of_mut!(collector).cast(),
                None,
                ptr::addr_of_mut!(tree_errors),
                ptr::addr_of_mut!(tokenizer_errors),
            )
        };

        if collector.exceeded_nodes || status == -5 {
            return Err(CoreError::BudgetExceeded {
                resource: "parser_nodes",
                limit: budget.max_parser_nodes,
                observed: collector.dom.len().max(budget.max_parser_nodes),
            });
        }
        if let Some(error) = collector.error {
            return Err(CoreError::ParseError(error.to_owned()));
        }
        if status != 0 {
            return Err(CoreError::ParseError(format!(
                "Lexbor parse failed with status {status}"
            )));
        }

        Ok(LexborTree {
            dom: collector.dom,
            diagnostics: LexborDiagnostics {
                tree_errors,
                tokenizer_errors,
            },
        })
    }

    pub fn parse_tree_with_profile(
        raw_bytes: &[u8],
        budget: &ParseBudget,
        profile: LexborAttrProfile,
    ) -> CoreResult<LexborTree> {
        if raw_bytes.len() > budget.max_html_bytes {
            return Err(CoreError::BudgetExceeded {
                resource: "html_bytes",
                limit: budget.max_html_bytes,
                observed: raw_bytes.len(),
            });
        }
        let decoded = decode_html_whatwg(raw_bytes, None, None);
        let mut eff_budget = *budget;
        eff_budget.max_html_bytes =
            check_decoded_html_budget(decoded.text.len(), budget.max_html_bytes)?;
        parse_tree_str_with_profile(&decoded.text, &eff_budget, profile)
    }

    pub fn parse_projected_native(
        html: &str,
        base_url: &Url,
        options: &ProjectionOptions,
    ) -> CoreResult<ProjectedDocument> {
        if html.len() > options.budget.max_html_bytes {
            return Err(CoreError::BudgetExceeded {
                resource: "html_bytes",
                limit: options.budget.max_html_bytes,
                observed: html.len(),
            });
        }
        let html_cow = unwrap_comments_stateful(html, options.comment_unwrap);
        let mut eff_budget = options.budget;
        eff_budget.max_html_bytes =
            check_decoded_html_budget(html_cow.len(), options.budget.max_html_bytes)?;
        let tree = parse_tree_str_with_profile(
            html_cow.as_ref(),
            &eff_budget,
            LexborAttrProfile::StageIr,
        )?;
        let warnings = tree
            .diagnostics
            .tree_errors
            .saturating_add(tree.diagnostics.tokenizer_errors);
        project_dom(&tree.dom, base_url, options, warnings)
    }

    pub fn parse_bytes_projected_native(
        raw: &[u8],
        content_type: Option<&str>,
        declared_charset: Option<&str>,
        base_url: &Url,
        options: &ProjectionOptions,
    ) -> CoreResult<ProjectedDocument> {
        if raw.len() > options.budget.max_html_bytes {
            return Err(CoreError::BudgetExceeded {
                resource: "html_bytes",
                limit: options.budget.max_html_bytes,
                observed: raw.len(),
            });
        }
        let decoded = decode_html_whatwg(raw, content_type, declared_charset);
        let mut eff_opts = options.clone();
        eff_opts.budget.max_html_bytes =
            check_decoded_html_budget(decoded.text.len(), options.budget.max_html_bytes)?;
        let mut doc = parse_projected_native(&decoded.text, base_url, &eff_opts)?;
        doc.detected_charset = Some(decoded.resolved_charset);
        Ok(doc)
    }
}

#[cfg(feature = "parser-lexbor")]
pub use native::{
    LexborGrowthHook, LexborOwnedBytes, lexbor_current_live_bytes, lexbor_set_growth_hook,
    lexbor_shim_heap_counters, lexbor_shim_reset_and_enable_metering,
    lexbor_transcode_whatwg_alloc, parse_tree_str_with_profile, parse_tree_with_profile,
};

/// Opt-in Lexbor HTML5 parser backend wired to `athena-core`'s unified sanitizer & projection core.
#[derive(Debug, Default, Clone, Copy)]
pub struct LexborParserBackend;

impl LexborParserBackend {
    pub const fn new() -> Self {
        Self
    }

    pub const fn is_compiled_with_lexbor() -> bool {
        cfg!(feature = "parser-lexbor")
    }

    /// Parses UTF-8 HTML with native Lexbor and projects directly via `athena_core::project_dom`.
    pub fn parse_projected(
        &self,
        html: &str,
        base_url: &Url,
        options: &ProjectionOptions,
    ) -> CoreResult<ProjectedDocument> {
        #[cfg(feature = "parser-lexbor")]
        {
            native::parse_projected_native(html, base_url, options)
        }
        #[cfg(not(feature = "parser-lexbor"))]
        {
            let _ = (html, base_url, options);
            Err(athena_core::CoreError::BackendUnavailable(
                "athena-lexbor-ffi compiled without feature `parser-lexbor`".to_owned(),
            ))
        }
    }

    /// Decodes raw HTTP bytes via WHATWG `encoding_rs`, parses with Lexbor, and projects.
    pub fn parse_bytes_projected(
        &self,
        bytes: &[u8],
        content_type: Option<&str>,
        declared_charset: Option<&str>,
        base_url: &Url,
        options: &ProjectionOptions,
    ) -> CoreResult<ProjectedDocument> {
        #[cfg(feature = "parser-lexbor")]
        {
            native::parse_bytes_projected_native(
                bytes,
                content_type,
                declared_charset,
                base_url,
                options,
            )
        }
        #[cfg(not(feature = "parser-lexbor"))]
        {
            let _ = (bytes, content_type, declared_charset, base_url, options);
            Err(athena_core::CoreError::BackendUnavailable(
                "athena-lexbor-ffi compiled without feature `parser-lexbor`".to_owned(),
            ))
        }
    }
}

impl HtmlParserBackend for LexborParserBackend {
    fn name(&self) -> &'static str {
        "lexbor-ffi"
    }

    fn parse_html(
        &self,
        html: &str,
        base_url: &Url,
        budget: &ParseBudget,
    ) -> CoreResult<ParsedDocument> {
        let opts = ProjectionOptions {
            budget: *budget,
            max_output_bytes: budget.max_text_bytes,
            ..ProjectionOptions::default()
        };
        let projected = self.parse_projected(html, base_url, &opts)?;
        Ok(projected.into_parsed_document("lexbor-ffi"))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn backend_reports_name_and_feature_state() {
        let backend = LexborParserBackend::new();
        assert_eq!(backend.name(), "lexbor-ffi");
        assert_eq!(
            LexborParserBackend::is_compiled_with_lexbor(),
            cfg!(feature = "parser-lexbor")
        );
        let base = Url::parse("https://example.com/").expect("valid URL");
        let res = backend.parse_html("<p>hi</p>", &base, &ParseBudget::default());
        #[cfg(not(feature = "parser-lexbor"))]
        assert!(matches!(
            res,
            Err(athena_core::CoreError::BackendUnavailable(_))
        ));
        #[cfg(feature = "parser-lexbor")]
        {
            let parsed = res.expect("lexbor parse succeeds");
            assert!(parsed.chunks.iter().any(|c| c.text == "hi"));
        }
    }
}
