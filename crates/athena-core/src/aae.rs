use crate::error::{CoreError, CoreResult};
use crate::projection::ProjectedDocument;
use crate::table::CompactGroundedTable;
use crate::types::ChunkRole;
use ahash::AHashSet;
use serde::Serialize;
use std::io::{self, BufWriter, Write};
use url::Url;

/// Default hard byte cap for streaming AAE JSONL envelopes (16 MiB).
pub const DEFAULT_MAX_AAE_BYTES: usize = 16 * 1024 * 1024;
const BUDGET_ERR_MSG: &str = "AAE output byte budget exceeded";

/// Controls how source link frames are emitted in AAE JSONL output.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default)]
pub enum LinkMode {
    #[default]
    All,
    HighlightedOnly,
    None,
}

#[derive(Debug, Serialize)]
#[serde(tag = "type", rename_all = "snake_case")]
enum Frame<'a> {
    Meta {
        version: &'static str,
        source_url: &'a str,
        #[serde(skip_serializing_if = "Option::is_none")]
        title: Option<&'a str>,
        fetched_at_unix_ms: u64,
        content_hash: String,
        total_blocks: usize,
        total_tables: usize,
        parse_warnings: usize,
    },
    Block {
        id: String,
        role: &'a str,
        text: &'a str,
        links: &'a [u32],
        highlight: bool,
        #[serde(skip_serializing_if = "Option::is_none")]
        heading_level: Option<u8>,
        #[serde(skip_serializing_if = "Option::is_none")]
        code_language: Option<&'a str>,
        #[serde(skip_serializing_if = "Option::is_none")]
        table_index: Option<u32>,
    },
    Table {
        table: &'a CompactGroundedTable,
    },
    Link {
        id: u32,
        url: &'a str,
    },
    End {
        block_count: usize,
        table_count: usize,
    },
}

struct BoundedOutput {
    bytes: Vec<u8>,
    limit: usize,
}

impl Write for BoundedOutput {
    fn write(&mut self, bytes: &[u8]) -> io::Result<usize> {
        if bytes.len() > self.limit.saturating_sub(self.bytes.len()) {
            return Err(io::Error::other(BUDGET_ERR_MSG));
        }
        self.bytes.extend_from_slice(bytes);
        Ok(bytes.len())
    }

    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

fn map_serde_err(err: serde_json::Error, limit: usize) -> CoreError {
    if err.is_io() && err.to_string().contains(BUDGET_ERR_MSG) {
        CoreError::BudgetExceeded {
            resource: "aae_output_bytes",
            limit,
            observed: limit.saturating_add(1),
        }
    } else {
        CoreError::SerializationError(err.to_string())
    }
}

fn write_json_line<T: Serialize>(
    value: &T,
    out: &mut impl Write,
    limit_for_err: usize,
) -> CoreResult<()> {
    serde_json::to_writer(&mut *out, value).map_err(|e| map_serde_err(e, limit_for_err))?;
    out.write_all(b"\n")
        .map_err(|e| map_serde_err(serde_json::Error::io(e), limit_for_err))?;
    Ok(())
}

fn compute_streaming_content_hash(doc: &ProjectedDocument) -> CoreResult<String> {
    let mut content = blake3::Hasher::new();
    {
        let mut digest_input = BufWriter::with_capacity(8192, &mut content);
        for (i, chunk) in doc.chunks.iter().enumerate() {
            if i != 0 {
                digest_input
                    .write_all(b"\n")
                    .map_err(|e| CoreError::SerializationError(e.to_string()))?;
            }
            digest_input
                .write_all(chunk.text.as_bytes())
                .map_err(|e| CoreError::SerializationError(e.to_string()))?;
        }
        digest_input
            .flush()
            .map_err(|e| CoreError::SerializationError(e.to_string()))?;
    }
    Ok(content.finalize().to_hex().to_string())
}

fn compute_block_id(idx: usize, role: &str, text: &str) -> String {
    let mut hasher = blake3::Hasher::new();
    hasher.update(role.as_bytes());
    hasher.update(&[0]);
    hasher.update(text.as_bytes());
    hasher.update(&(idx as u64).to_le_bytes());
    hasher.finalize().to_hex().to_string()
}

/// Validates highlight indices strictly against `chunk_count` (`SRC-RANK-002`).
fn validate_highlights(highlights: &[usize], chunk_count: usize) -> CoreResult<()> {
    for &idx in highlights {
        if idx >= chunk_count {
            return Err(CoreError::SerializationError(format!(
                "highlight index {idx} out of bounds for {chunk_count} chunks"
            )));
        }
    }
    Ok(())
}

/// Streams AAE JSONL frames (`meta`, `block`, `table`, `link`, `end`) directly into `writer`
/// using an 8 KiB `BufWriter` without materializing an intermediate escaped String or page copy.
pub fn export_jsonl_to_writer<W: Write>(
    doc: &ProjectedDocument,
    url: &Url,
    observed_at_ms: u64,
    highlights: Option<&[usize]>,
    link_mode: LinkMode,
    writer: W,
) -> CoreResult<W> {
    export_jsonl_to_writer_with_budget_hint(
        doc,
        url,
        observed_at_ms,
        highlights,
        link_mode,
        writer,
        DEFAULT_MAX_AAE_BYTES,
    )
}

fn export_jsonl_to_writer_with_budget_hint<W: Write>(
    doc: &ProjectedDocument,
    url: &Url,
    observed_at_ms: u64,
    highlights: Option<&[usize]>,
    link_mode: LinkMode,
    writer: W,
    limit_hint: usize,
) -> CoreResult<W> {
    if let Some(hl) = highlights {
        validate_highlights(hl, doc.chunks.len())?;
    }

    let mut out = BufWriter::with_capacity(8192, writer);
    let content_hash = compute_streaming_content_hash(doc)?;

    write_json_line(
        &Frame::Meta {
            version: "aae/1",
            source_url: url.as_str(),
            title: doc
                .title
                .as_deref()
                .map(str::trim)
                .filter(|t| !t.is_empty()),
            fetched_at_unix_ms: observed_at_ms,
            content_hash,
            total_blocks: doc.chunks.len(),
            total_tables: doc.tables.len(),
            parse_warnings: doc.parse_warnings,
        },
        &mut out,
        limit_hint,
    )?;

    let mut highlighted_links: Vec<u32> = Vec::new();
    let mut link_remap: Vec<u32> = Vec::new();

    if let Some(hl_raw) = highlights {
        let mut highlighted = vec![false; doc.chunks.len()];
        let mut dedup_hl = Vec::with_capacity(hl_raw.len());
        for &idx in hl_raw {
            if !highlighted[idx] {
                highlighted[idx] = true;
                dedup_hl.push(idx);
            }
        }
        if link_mode == LinkMode::HighlightedOnly && !doc.links.is_empty() {
            link_remap.resize(doc.links.len(), u32::MAX);
            for &i in &dedup_hl {
                for &orig_id in &doc.chunks[i].links {
                    if let Some(slot) = link_remap.get_mut(orig_id as usize)
                        && *slot == u32::MAX
                    {
                        *slot = highlighted_links.len() as u32;
                        highlighted_links.push(orig_id);
                    }
                }
            }
        }
        let ordering = dedup_hl
            .iter()
            .copied()
            .chain((0..doc.chunks.len()).filter(|&i| !highlighted[i]));
        let mut remapped_buf: Vec<u32> = Vec::new();
        let mut seen_remapped: AHashSet<u32> = AHashSet::new();
        for i in ordering {
            let chunk = &doc.chunks[i];
            let role_str = chunk.role.as_str();
            let id = compute_block_id(i, role_str, &chunk.text);
            let block_links: &[u32] = match link_mode {
                LinkMode::All => &chunk.links,
                LinkMode::None => &[],
                LinkMode::HighlightedOnly => {
                    if highlighted[i] && !chunk.links.is_empty() {
                        remapped_buf.clear();
                        if chunk.links.len() >= 16 {
                            seen_remapped.clear();
                            for &orig_id in &chunk.links {
                                if let Some(&new_id) = link_remap.get(orig_id as usize)
                                    && new_id != u32::MAX
                                    && seen_remapped.insert(new_id)
                                {
                                    remapped_buf.push(new_id);
                                }
                            }
                        } else {
                            for &orig_id in &chunk.links {
                                if let Some(&new_id) = link_remap.get(orig_id as usize)
                                    && new_id != u32::MAX
                                    && !remapped_buf.contains(&new_id)
                                {
                                    remapped_buf.push(new_id);
                                }
                            }
                        }
                        &remapped_buf
                    } else {
                        &[]
                    }
                }
            };
            write_json_line(
                &Frame::Block {
                    id,
                    role: role_str,
                    text: &chunk.text,
                    links: block_links,
                    highlight: highlighted[i],
                    heading_level: chunk.heading_level,
                    code_language: chunk.code_language.as_deref(),
                    table_index: chunk.table_index,
                },
                &mut out,
                limit_hint,
            )?;
        }
    } else {
        for (i, chunk) in doc.chunks.iter().enumerate() {
            let role_str = chunk.role.as_str();
            let id = compute_block_id(i, role_str, &chunk.text);
            let block_links: &[u32] = match link_mode {
                LinkMode::All => &chunk.links,
                LinkMode::HighlightedOnly | LinkMode::None => &[],
            };
            write_json_line(
                &Frame::Block {
                    id,
                    role: role_str,
                    text: &chunk.text,
                    links: block_links,
                    highlight: false,
                    heading_level: chunk.heading_level,
                    code_language: chunk.code_language.as_deref(),
                    table_index: chunk.table_index,
                },
                &mut out,
                limit_hint,
            )?;
        }
    }

    for table in &doc.tables {
        write_json_line(&Frame::Table { table }, &mut out, limit_hint)?;
    }

    match link_mode {
        LinkMode::All => {
            for (i, target) in doc.links.iter().enumerate() {
                write_json_line(
                    &Frame::Link {
                        id: i as u32,
                        url: target,
                    },
                    &mut out,
                    limit_hint,
                )?;
            }
        }
        LinkMode::HighlightedOnly => {
            for (new_id, &orig_id) in highlighted_links.iter().enumerate() {
                if let Some(target) = doc.links.get(orig_id as usize) {
                    write_json_line(
                        &Frame::Link {
                            id: new_id as u32,
                            url: target,
                        },
                        &mut out,
                        limit_hint,
                    )?;
                }
            }
        }
        LinkMode::None => {}
    }

    write_json_line(
        &Frame::End {
            block_count: doc.chunks.len(),
            table_count: doc.tables.len(),
        },
        &mut out,
        limit_hint,
    )?;

    out.into_inner()
        .map_err(|e| map_serde_err(serde_json::Error::io(e.into_error()), limit_hint))
}

/// Exports streaming AAE JSONL with optional precomputed highlight indices and strict byte limit.
pub fn export_jsonl_with_highlights(
    doc: &ProjectedDocument,
    url: &Url,
    observed_at_ms: u64,
    highlights: Option<&[usize]>,
    link_mode: LinkMode,
    max_output_bytes: usize,
) -> CoreResult<String> {
    let inner = export_jsonl_to_writer_with_budget_hint(
        doc,
        url,
        observed_at_ms,
        highlights,
        link_mode,
        BoundedOutput {
            bytes: Vec::new(),
            limit: max_output_bytes,
        },
        max_output_bytes,
    )?;
    String::from_utf8(inner.bytes).map_err(|e| CoreError::SerializationError(e.to_string()))
}

/// Exports streaming AAE JSONL bounded strictly by `max_output_bytes`.
pub fn export_jsonl_with_limit(
    doc: &ProjectedDocument,
    url: &Url,
    observed_at_ms: u64,
    max_output_bytes: usize,
) -> CoreResult<String> {
    export_jsonl_with_highlights(
        doc,
        url,
        observed_at_ms,
        None,
        LinkMode::All,
        max_output_bytes,
    )
}

/// Exports streaming AAE JSONL bounded by [`DEFAULT_MAX_AAE_BYTES`] (16 MiB).
pub fn export_jsonl(doc: &ProjectedDocument, url: &Url, observed_at_ms: u64) -> CoreResult<String> {
    export_jsonl_with_limit(doc, url, observed_at_ms, DEFAULT_MAX_AAE_BYTES)
}

/// Immutable pre-filter DOM Merkle provenance tuple (`D24`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct MerkleProvenanceTuple {
    pub url_digest: String,
    pub pre_filter_dom_id: u32,
    pub dom_path_slug: String,
    pub chunk_content_hash: String,
    pub merkle_block_id: String,
    pub merkle_hash_hex: String,
}

/// Hard-negative sample mined via `TopK-PercPos` + `SimANS` + `SimHash-64` non-duplication.
#[derive(Debug, Clone, PartialEq, Serialize)]
pub struct ContrastiveNegativeSample {
    pub block_id: String,
    pub pre_filter_dom_id: u32,
    pub text: String,
    pub score: f64,
    pub score_ratio_to_pos: f64,
    pub simhash_hamming: u32,
    pub sim_ans_weight: f64,
}

/// `aae/2` contrastive training record carrying section lineage and mined hard negatives.
#[derive(Debug, Clone, PartialEq, Serialize)]
pub struct ContrastiveTrainingRecord {
    pub schema: &'static str,
    pub query: String,
    pub source_url: String,
    pub provenance: MerkleProvenanceTuple,
    pub section_path: Vec<String>,
    pub lead_in_context: Option<String>,
    pub positive_block_id: String,
    pub positive_text: String,
    pub positive_grounded_passage: String,
    pub positive_score: f64,
    pub hard_negatives: Vec<ContrastiveNegativeSample>,
}

/// Computes an immutable pre-filter DOM Merkle provenance tuple (`D24`).
pub fn compute_merkle_provenance(
    source_url: &Url,
    pre_filter_dom_id: u32,
    dom_path_slug: &str,
    chunk_text: &str,
) -> MerkleProvenanceTuple {
    let url_digest = blake3::hash(source_url.as_str().as_bytes())
        .to_hex()
        .to_string();
    let chunk_content_hash = blake3::hash(chunk_text.as_bytes()).to_hex().to_string();
    let locator_payload = format!(
        "{}|dom:{}|path:{}",
        source_url.as_str(),
        pre_filter_dom_id,
        dom_path_slug
    );
    let locator_hex = blake3::hash(locator_payload.as_bytes())
        .to_hex()
        .to_string();
    let merkle_payload = format!("{locator_payload}|content:{chunk_content_hash}");
    let merkle_hash_hex = blake3::hash(merkle_payload.as_bytes()).to_hex().to_string();
    let merkle_block_id = format!("b_{}_{}", pre_filter_dom_id, &locator_hex[..16]);
    MerkleProvenanceTuple {
        url_digest,
        pre_filter_dom_id,
        dom_path_slug: dom_path_slug.to_owned(),
        chunk_content_hash,
        merkle_block_id,
        merkle_hash_hex,
    }
}

/// Builds `aae/2` contrastive training records from caller-supplied per-chunk relevance scores.
///
/// Fixes `SRC-RANK-002`: strictly validates `scores.len() == doc.chunks.len()` and selects top-K
/// positive and hard-negative indices BEFORE computing BLAKE3 provenance or cloning strings.
pub fn export_contrastive_training_records_with_scores(
    doc: &ProjectedDocument,
    source_url: &Url,
    query: &str,
    scores: &[f64],
    max_positives: usize,
    max_negatives_per_positive: usize,
) -> CoreResult<Vec<ContrastiveTrainingRecord>> {
    if scores.len() != doc.chunks.len() {
        return Err(CoreError::SerializationError(format!(
            "scores length {} does not match chunk count {}",
            scores.len(),
            doc.chunks.len()
        )));
    }
    if doc.chunks.is_empty() || query.trim().is_empty() || max_positives == 0 {
        return Ok(Vec::new());
    }

    let mut ranked: Vec<(usize, f64)> = scores
        .iter()
        .copied()
        .enumerate()
        .filter(|&(_, s)| s.is_finite() && s > 0.0)
        .collect();
    ranked.sort_by(|a, b| b.1.total_cmp(&a.1).then_with(|| a.0.cmp(&b.0)));

    let mut selected_positives: Vec<(usize, f64)> =
        Vec::with_capacity(max_positives.min(ranked.len()));
    for (idx, sc) in ranked {
        if doc.chunks[idx].role == ChunkRole::Heading && doc.chunks.len() > 1 {
            continue;
        }
        selected_positives.push((idx, sc));
        if selected_positives.len() >= max_positives {
            break;
        }
    }

    let mut records = Vec::with_capacity(selected_positives.len());
    for (pos_idx, pos_score) in selected_positives {
        let pos_rc = &doc.chunks[pos_idx];
        let lower_bound = 0.35 * pos_score;
        let upper_bound = 0.95 * pos_score;
        let target_center = 0.70 * pos_score;

        // Top-K index scoring FIRST — zero BLAKE3 calls or String clones for unselected candidates!
        let mut neg_scored: Vec<(usize, f64, f64, u32)> = Vec::new();
        if max_negatives_per_positive > 0 {
            for (cand_idx, cand_rc) in doc.chunks.iter().enumerate() {
                if cand_idx.abs_diff(pos_idx) <= 1 {
                    continue;
                }
                let cand_score = scores[cand_idx];
                if !cand_score.is_finite() || cand_score > upper_bound {
                    continue;
                }
                let hamming = (pos_rc.simhash64 ^ cand_rc.simhash64).count_ones();
                if hamming < 8 || pos_rc.exact_hash64 == cand_rc.exact_hash64 {
                    continue;
                }
                let in_band = cand_score >= lower_bound && cand_score <= upper_bound;
                let diff = (cand_score - target_center) / pos_score.max(1e-6);
                let in_band_bonus = if in_band { 1.0 } else { 0.25 };
                let sim_ans_weight = in_band_bonus * (-4.5 * diff * diff).exp();
                neg_scored.push((cand_idx, cand_score, sim_ans_weight, hamming));
            }
            neg_scored.sort_by(|a, b| {
                b.2.total_cmp(&a.2)
                    .then_with(|| doc.chunks[a.0].node_id.cmp(&doc.chunks[b.0].node_id))
            });
            neg_scored.truncate(max_negatives_per_positive);
        }

        let provenance = compute_merkle_provenance(
            source_url,
            pos_rc.node_id,
            &pos_rc.dom_path_slug,
            &pos_rc.text,
        );
        let section_path = pos_rc.heading_path_strings();
        let mut grounded_parts = Vec::<String>::new();
        if !section_path.is_empty() {
            grounded_parts.push(format!("[{}]", section_path.join(" > ")));
        }
        if let Some(lead) = &pos_rc.lead_in_text {
            grounded_parts.push(lead.clone());
        }
        grounded_parts.push(pos_rc.text.clone());
        let positive_grounded_passage = grounded_parts.join(" ");

        let mut hard_negatives = Vec::with_capacity(neg_scored.len());
        for (cand_idx, cand_score, sim_ans_weight, hamming) in neg_scored {
            let cand_rc = &doc.chunks[cand_idx];
            let cand_prov = compute_merkle_provenance(
                source_url,
                cand_rc.node_id,
                &cand_rc.dom_path_slug,
                &cand_rc.text,
            );
            hard_negatives.push(ContrastiveNegativeSample {
                block_id: cand_prov.merkle_block_id,
                pre_filter_dom_id: cand_rc.node_id,
                text: cand_rc.text.clone(),
                score: cand_score,
                score_ratio_to_pos: cand_score / pos_score.max(1e-9),
                simhash_hamming: hamming,
                sim_ans_weight,
            });
        }

        records.push(ContrastiveTrainingRecord {
            schema: "aae/2",
            query: query.to_owned(),
            source_url: source_url.as_str().to_owned(),
            positive_block_id: provenance.merkle_block_id.clone(),
            provenance,
            section_path,
            lead_in_context: pos_rc.lead_in_text.clone(),
            positive_text: pos_rc.text.clone(),
            positive_grounded_passage,
            positive_score: pos_score,
            hard_negatives,
        });
    }

    Ok(records)
}

/// Streams `aae/2` contrastive JSONL through an 8 KiB `BufWriter` strictly enforcing `max_output_bytes`.
pub fn export_contrastive_jsonl_with_scores(
    doc: &ProjectedDocument,
    source_url: &Url,
    query: &str,
    scores: &[f64],
    max_positives: usize,
    max_negatives_per_positive: usize,
    max_output_bytes: usize,
) -> CoreResult<String> {
    let records = export_contrastive_training_records_with_scores(
        doc,
        source_url,
        query,
        scores,
        max_positives,
        max_negatives_per_positive,
    )?;
    let mut out = BufWriter::with_capacity(
        8192,
        BoundedOutput {
            bytes: Vec::new(),
            limit: max_output_bytes,
        },
    );
    for rec in &records {
        write_json_line(rec, &mut out, max_output_bytes)?;
    }
    let inner = out
        .into_inner()
        .map_err(|e| map_serde_err(serde_json::Error::io(e.into_error()), max_output_bytes))?;
    String::from_utf8(inner.bytes).map_err(|e| CoreError::SerializationError(e.to_string()))
}
