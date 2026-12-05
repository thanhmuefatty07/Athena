//! Unified 10-Subsystem Contender Registry for Athena-CloudBench v6.

#![forbid(unsafe_code)]

use crate::alloc_probe::active_allocator_name;
use crate::boilerplate::{
    AdaptiveRouterContender, BoilerplateContender, ReadabilityPortContender, V6BoilerplateMode,
};
use crate::cache_orch::{CachePolicyContender, CachePolicyKind};
use crate::candidate_v6::{CandidateV6Contender, CandidateV6Flags};
use crate::ipc_bridge::{PYTHON_SOTA_CONTENDERS, PySotaContender, PySotaWorkerPool};
use crate::parsers::{
    DomSmoothieContender, FrozenBreakthroughContender, FrozenLegacyContender, Html5GumContender,
    LexborContender, LexborVariant, LolHtmlContender,
};
use crate::rankers::{
    L05LocalRerankerContender, LexicalRankerContender, LexicalRankerKind, TantivyRankerContender,
};
use crate::vnext::AthenaVNextContender;
use crate::wire_aae::{WireSerializerContender, WireSerializerKind};
use crate::{
    ArenaError, Contender, ContenderDescriptor, ContenderInput, ContenderResult, RuntimeKind,
    SubsystemKind,
};
use std::collections::BTreeMap;
use std::sync::Arc;

/// Registry indexing every contender across the 10-subsystem comparison matrix.
pub struct ContenderRegistry {
    contenders: BTreeMap<String, Arc<dyn Contender>>,
}

impl Default for ContenderRegistry {
    fn default() -> Self {
        Self::with_builtin_contenders()
    }
}

impl ContenderRegistry {
    /// Construct a registry pre-populated with all built-in Rust, C-FFI, candidate v6,
    /// ranker, wire, cache, and L05 reranker contenders across the 10-subsystem matrix.
    #[must_use]
    pub fn with_builtin_contenders() -> Self {
        let mut reg = Self {
            contenders: BTreeMap::new(),
        };

        // Subsystem 1: HTML5 Parsing & DOM
        reg.register(Arc::new(FrozenLegacyContender::default()));
        reg.register(Arc::new(FrozenBreakthroughContender::default()));
        reg.register(Arc::new(CandidateV6Contender::full()));
        reg.register(Arc::new(AthenaVNextContender::pure_rust()));
        reg.register(Arc::new(AthenaVNextContender::lexbor()));
        reg.register(Arc::new(LolHtmlContender));
        reg.register(Arc::new(Html5GumContender));
        reg.register(Arc::new(DomSmoothieContender));
        reg.register(Arc::new(LexborContender::new(LexborVariant::Pure)));
        reg.register(Arc::new(LexborContender::new(LexborVariant::Minimal)));
        reg.register(Arc::new(LexborContender::new(LexborVariant::StageIr)));

        // Subsystem 2: Boilerplate & Extraction + Adaptive Router
        reg.register(Arc::new(BoilerplateContender::new(
            "boilerplate_full_dom",
            V6BoilerplateMode::FullDom,
        )));
        reg.register(Arc::new(BoilerplateContender::new(
            "boilerplate_main_content_v1",
            V6BoilerplateMode::MainContentV1,
        )));
        reg.register(Arc::new(BoilerplateContender::new(
            "boilerplate_cetd_single_pass",
            V6BoilerplateMode::CetdSinglePass,
        )));
        reg.register(Arc::new(BoilerplateContender::new(
            "boilerplate_cjk_char_entropy",
            V6BoilerplateMode::CjkCharEntropy,
        )));
        reg.register(Arc::new(ReadabilityPortContender));
        reg.register(Arc::new(AdaptiveRouterContender));

        // Subsystem 3: Structured Content candidate
        reg.register(Arc::new(CandidateV6Contender::with_flags(
            "structured_v6_candidate",
            SubsystemKind::StructuredContent,
            CandidateV6Flags::all_enabled(),
        )));

        // Subsystem 4: Chunk Ranking & Retrieval + Tantivy + L05 Reranker
        for kind in [
            LexicalRankerKind::Bm25,
            LexicalRankerKind::Bm25fSparse,
            LexicalRankerKind::Bm25Plus,
            LexicalRankerKind::Bm25L,
            LexicalRankerKind::QlDirichlet,
            LexicalRankerKind::Rrf,
        ] {
            reg.register(Arc::new(LexicalRankerContender::new(kind)));
        }
        reg.register(Arc::new(TantivyRankerContender::default()));
        reg.register(Arc::new(L05LocalRerankerContender::default()));

        // Subsystem 5: AAE & Wire Formats
        reg.register(Arc::new(WireSerializerContender::new(
            WireSerializerKind::SerdeJsonAae,
        )));
        reg.register(Arc::new(WireSerializerContender::new(
            WireSerializerKind::SonicRsAae,
        )));
        reg.register(Arc::new(WireSerializerContender::new(
            WireSerializerKind::MarkdownWire,
        )));

        // Subsystem 7: Cache & Orchestrator policies
        reg.register(Arc::new(CachePolicyContender::new(
            CachePolicyKind::Lru,
            128,
            16 * 1024 * 1024,
        )));
        reg.register(Arc::new(CachePolicyContender::new(
            CachePolicyKind::S3Fifo,
            128,
            16 * 1024 * 1024,
        )));
        reg.register(Arc::new(CachePolicyContender::new(
            CachePolicyKind::WTinyLfu,
            128,
            16 * 1024 * 1024,
        )));

        // Subsystem 9: Active compile-time allocator profile contender
        let alloc_id = format!("allocator_{}", active_allocator_name());
        reg.register(Arc::new(CandidateV6Contender::with_flags(
            alloc_id,
            SubsystemKind::AllocatorRuntime,
            CandidateV6Flags::all_enabled(),
        )));

        // Subsystem 10: IPI Sanitization security candidate (`SRC-IPI-001`)
        reg.register(Arc::new(CandidateV6Contender::with_flags(
            "ipi_sanitizer_v6",
            SubsystemKind::IpiSanitizationSecurity,
            CandidateV6Flags::all_enabled(),
        )));

        // Leave-one-out ablation matrix contenders
        for (ablation_id, flags) in CandidateV6Flags::leave_one_out_suite() {
            if !reg.contenders.contains_key(ablation_id) {
                reg.register(Arc::new(CandidateV6Contender::with_flags(
                    ablation_id,
                    SubsystemKind::HtmlParsingDom,
                    flags,
                )));
            }
        }

        reg
    }

    /// Attach a warm persistent [`PySotaWorkerPool`] and register all 6 Python SOTA contenders
    /// (`clean_html`, `trafilatura`, `readability-lxml`, `jusText`, `resiliparse`, `selectolax`).
    pub fn attach_python_sota_pool(&mut self, pool: Arc<PySotaWorkerPool>) {
        for &cid in &PYTHON_SOTA_CONTENDERS {
            self.register(Arc::new(PySotaContender::new(cid, Arc::clone(&pool))));
        }
    }

    pub fn register(&mut self, contender: Arc<dyn Contender>) {
        let id = contender.descriptor().id;
        self.contenders.insert(id, contender);
    }

    #[must_use]
    pub fn get(&self, id: &str) -> Option<Arc<dyn Contender>> {
        self.contenders.get(id).cloned()
    }

    #[must_use]
    pub fn descriptors(&self) -> Vec<ContenderDescriptor> {
        self.contenders.values().map(|c| c.descriptor()).collect()
    }

    #[must_use]
    pub fn descriptors_by_subsystem(&self, subsystem: SubsystemKind) -> Vec<ContenderDescriptor> {
        self.contenders
            .values()
            .map(|c| c.descriptor())
            .filter(|d| d.subsystem == subsystem)
            .collect()
    }

    #[must_use]
    pub fn descriptors_by_runtime(&self, runtime: RuntimeKind) -> Vec<ContenderDescriptor> {
        self.contenders
            .values()
            .map(|c| c.descriptor())
            .filter(|d| d.runtime_kind == runtime)
            .collect()
    }

    pub fn run_by_id(
        &self,
        id: &str,
        input: &ContenderInput<'_>,
    ) -> Result<ContenderResult, ArenaError> {
        let contender = self
            .get(id)
            .ok_or_else(|| ArenaError::UnknownContender(id.to_owned()))?;
        contender.run(input)
    }

    /// Execute one contender across a slice of `DocRecord`s in parallel using `rayon`.
    pub fn run_docs_parallel(
        &self,
        id: &str,
        docs: &[athena_schema::DocRecord],
        query: Option<&str>,
    ) -> Result<Vec<Result<ContenderResult, ArenaError>>, ArenaError> {
        use rayon::prelude::*;
        let contender = self
            .get(id)
            .ok_or_else(|| ArenaError::UnknownContender(id.to_owned()))?;
        let results = docs
            .par_iter()
            .map(|doc| {
                let input = ContenderInput {
                    doc_id: &doc.doc_id,
                    url: &doc.url,
                    raw_html: &doc.raw_html_bytes,
                    content_type: None,
                    declared_charset: &doc.declared_charset,
                    query,
                };
                contender.run(&input)
            })
            .collect();
        Ok(results)
    }
}
