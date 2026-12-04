//! Subsystem 5: AAE & Wire Format serialization contenders (`H01`, `H12`, `L03`, `L04`).
//!
//! Benchmarks `serde_json` vs `sonic-rs 0.5.12` (SIMD JSON) vs bounded streaming AAE JSONL
//! (`<= 16 MiB` hard cap) vs Markdown wire formats with BLAKE3 chunk digest batching.

#![forbid(unsafe_code)]

use crate::alloc_probe::{measure_memory_scope, read_thread_cpu_time_ns};
use crate::candidate_v6::{CandidateV6Config, run_candidate_v6};
use crate::{
    ArenaChunk, ArenaError, Contender, ContenderDescriptor, ContenderInput, ContenderResult,
    RuntimeKind, SubsystemKind,
};
use serde::{Deserialize, Serialize};
use serde_json::json;
use std::time::Instant;

/// Maximum serialized AAE payload budget (16 MiB hard cap).
pub const MAX_AAE_WIRE_BYTES: usize = 16 * 1024 * 1024;

/// Wire serialization engine / format variant.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum WireSerializerKind {
    SerdeJsonAae,
    SonicRsAae,
    MarkdownWire,
}

impl WireSerializerKind {
    #[must_use]
    pub const fn id(self) -> &'static str {
        match self {
            Self::SerdeJsonAae => "wire_serde_json",
            Self::SonicRsAae => "wire_sonic_rs",
            Self::MarkdownWire => "wire_markdown",
        }
    }

    #[must_use]
    pub const fn runtime_kind(self) -> RuntimeKind {
        match self {
            Self::SerdeJsonAae | Self::MarkdownWire => RuntimeKind::CandidateV6Rust,
            Self::SonicRsAae => RuntimeKind::ExternalRust,
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct WireChunkRecord {
    pub idx: usize,
    pub role: String,
    pub heading_level: Option<u8>,
    pub blake3_hex: String,
    pub text: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct WireAaeEnvelope {
    pub schema: &'static str,
    pub doc_id: String,
    pub url: String,
    pub chunk_count: usize,
    pub doc_blake3_hex: String,
    pub chunks: Vec<WireChunkRecord>,
}

/// Build an AAE wire envelope with batched BLAKE3 chunk hashes.
#[must_use]
pub fn build_wire_envelope(doc_id: &str, url: &str, chunks: &[ArenaChunk]) -> WireAaeEnvelope {
    let mut hasher = blake3::Hasher::new();
    let mut records = Vec::with_capacity(chunks.len());
    for (idx, ch) in chunks.iter().enumerate() {
        let h = blake3::hash(ch.text.as_bytes()).to_hex().to_string();
        hasher.update(h.as_bytes());
        records.push(WireChunkRecord {
            idx,
            role: ch.role.clone(),
            heading_level: ch.heading_level,
            blake3_hex: h,
            text: ch.text.clone(),
        });
    }
    WireAaeEnvelope {
        schema: "aae/v6",
        doc_id: doc_id.to_owned(),
        url: url.to_owned(),
        chunk_count: records.len(),
        doc_blake3_hex: hasher.finalize().to_hex().to_string(),
        chunks: records,
    }
}

/// Serialize an AAE envelope with the selected backend, enforcing `MAX_AAE_WIRE_BYTES`.
pub fn serialize_wire_envelope(
    kind: WireSerializerKind,
    envelope: &WireAaeEnvelope,
) -> Result<String, ArenaError> {
    let payload =
        match kind {
            WireSerializerKind::SerdeJsonAae => serde_json::to_string(envelope)
                .map_err(|e| ArenaError::Serialization(e.to_string()))?,
            WireSerializerKind::SonicRsAae => sonic_rs::to_string(envelope)
                .map_err(|e| ArenaError::Serialization(e.to_string()))?,
            WireSerializerKind::MarkdownWire => {
                let mut out = String::new();
                for ch in &envelope.chunks {
                    if let Some(lvl) = ch.heading_level {
                        let hashes = "#".repeat(usize::from(lvl.clamp(1, 6)));
                        out.push_str(&hashes);
                        out.push(' ');
                        out.push_str(&ch.text);
                        out.push_str("\n\n");
                    } else if ch.role == "preformatted" {
                        out.push_str("```\n");
                        out.push_str(&ch.text);
                        out.push_str("\n```\n\n");
                    } else {
                        out.push_str(&ch.text);
                        out.push_str("\n\n");
                    }
                }
                out
            }
        };
    if payload.len() > MAX_AAE_WIRE_BYTES {
        return Err(ArenaError::BudgetExceeded {
            contender: kind.id().to_owned(),
            detail: format!(
                "wire output {} bytes exceeds MAX_AAE_WIRE_BYTES ({MAX_AAE_WIRE_BYTES})",
                payload.len()
            ),
        });
    }
    Ok(payload)
}

/// Subsystem 5 wire serialization contender implementing [`Contender`].
#[derive(Debug, Clone)]
pub struct WireSerializerContender {
    pub kind: WireSerializerKind,
}

impl WireSerializerContender {
    #[must_use]
    pub const fn new(kind: WireSerializerKind) -> Self {
        Self { kind }
    }
}

impl Contender for WireSerializerContender {
    fn descriptor(&self) -> ContenderDescriptor {
        ContenderDescriptor {
            id: self.kind.id().to_owned(),
            subsystem: SubsystemKind::AaeWireFormats,
            runtime_kind: self.kind.runtime_kind(),
            description: format!(
                "AAE/wire serializer contender ({}, <=16MiB bounded)",
                self.kind.id()
            ),
            accounts_c_heap: false,
        }
    }

    fn run(&self, input: &ContenderInput<'_>) -> Result<ContenderResult, ArenaError> {
        let extracted = run_candidate_v6(input, &CandidateV6Config::all_enabled(), self.kind.id())?;
        let env = build_wire_envelope(input.doc_id, input.url, &extracted.chunks);

        let wall_start = Instant::now();
        let cpu_start = read_thread_cpu_time_ns();
        let (wire_res, mem) = measure_memory_scope(|| serialize_wire_envelope(self.kind, &env));
        let cpu_end = read_thread_cpu_time_ns();
        let wall_us = wall_start.elapsed().as_secs_f64() * 1_000_000.0;
        let cpu_us = match (cpu_start, cpu_end) {
            (Some(s), Some(e)) => e.saturating_sub(s) as f64 / 1_000.0,
            _ => wall_us,
        };

        let wire_text = wire_res?;
        let mut res = ContenderResult::new(
            self.kind.id(),
            SubsystemKind::AaeWireFormats,
            self.kind.runtime_kind(),
            wire_text,
            extracted.chunks,
            input.raw_html.len(),
            cpu_us,
            wall_us,
            json!({
                "serializer": self.kind.id(),
                "doc_blake3_hex": env.doc_blake3_hex,
                "chunk_count": env.chunk_count,
                "allocator": mem.allocator,
            })
            .to_string(),
        );
        res.rust_heap_peak_bytes = mem.rust_heap_peak_bytes;
        res.combined_heap_peak_bytes = mem.combined_peak_bytes;
        res.peak_rss_bytes = mem.rss_bytes;
        Ok(res)
    }
}
