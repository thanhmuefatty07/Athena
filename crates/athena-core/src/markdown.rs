use crate::config::ProjectionOptions;
use crate::error::{CoreError, CoreResult};
use crate::parser::ParsedDocument;
use crate::projection::ProjectedDocument;
use crate::types::ChunkRole;
use ahash::AHashSet;
use url::Url;

fn longest_backtick_run(text: &str) -> usize {
    let mut best = 0usize;
    let mut cur = 0usize;
    for b in text.bytes() {
        if b == b'`' {
            cur += 1;
            if cur > best {
                best = cur;
            }
        } else {
            cur = 0;
        }
    }
    best
}

fn push_bounded(out: &mut String, piece: &str, max_bytes: usize) -> CoreResult<()> {
    let next = out.len().saturating_add(piece.len());
    if next > max_bytes {
        return Err(CoreError::BudgetExceeded {
            resource: "markdown_bytes",
            limit: max_bytes,
            observed: next,
        });
    }
    out.push_str(piece);
    Ok(())
}

fn push_separator(out: &mut String, max_bytes: usize) -> CoreResult<()> {
    if !out.is_empty() {
        push_bounded(out, "\n\n", max_bytes)?;
    }
    Ok(())
}

fn push_fenced_code(
    out: &mut String,
    lang: Option<&str>,
    code: &str,
    max_bytes: usize,
) -> CoreResult<()> {
    let fence_len = longest_backtick_run(code).max(2) + 1;
    let fence = "`".repeat(fence_len);
    push_bounded(out, &fence, max_bytes)?;
    if let Some(l) = lang
        && !l.is_empty()
    {
        push_bounded(out, l, max_bytes)?;
    }
    push_bounded(out, "\n", max_bytes)?;
    push_bounded(out, code, max_bytes)?;
    push_bounded(out, "\n", max_bytes)?;
    push_bounded(out, &fence, max_bytes)?;
    Ok(())
}

/// Renders a [`ProjectedDocument`] into LLM-ready Markdown (`#..######` headings, GFM pipe
/// tables, ` ```<lang> ` fenced code blocks, `$...$` math, quotes, and lists) with a byte cap.
pub fn render_projected_markdown_with_limit(
    doc: &ProjectedDocument,
    max_bytes: usize,
) -> CoreResult<String> {
    let mut out = String::new();
    let mut emitted_tables = vec![false; doc.tables.len()];

    for chunk in &doc.chunks {
        if let Some(tid) = chunk.table_index
            && matches!(chunk.role, ChunkRole::TableHeader | ChunkRole::TableCell)
        {
            let tid_idx = tid as usize;
            if let Some(slot) = emitted_tables.get_mut(tid_idx)
                && !*slot
                && let Some(tbl) = doc.tables.get(tid_idx)
            {
                *slot = true;
                let rendered = tbl.to_markdown_with_limit(max_bytes.saturating_sub(out.len()))?;
                let trimmed = rendered.trim_end();
                if !trimmed.is_empty() {
                    push_separator(&mut out, max_bytes)?;
                    push_bounded(&mut out, trimmed, max_bytes)?;
                }
            }
            continue;
        }

        match chunk.role {
            ChunkRole::Heading => {
                let lvl = usize::from(chunk.heading_level.unwrap_or(1).clamp(1, 6));
                push_separator(&mut out, max_bytes)?;
                push_bounded(&mut out, &"######"[..lvl], max_bytes)?;
                push_bounded(&mut out, " ", max_bytes)?;
                push_bounded(&mut out, chunk.text.trim(), max_bytes)?;
            }
            ChunkRole::Preformatted => {
                push_separator(&mut out, max_bytes)?;
                push_fenced_code(
                    &mut out,
                    chunk.code_language.as_deref(),
                    &chunk.text,
                    max_bytes,
                )?;
            }
            ChunkRole::ListItem => {
                push_separator(&mut out, max_bytes)?;
                push_bounded(&mut out, "- ", max_bytes)?;
                push_bounded(&mut out, chunk.text.trim(), max_bytes)?;
            }
            ChunkRole::Quote => {
                push_separator(&mut out, max_bytes)?;
                push_bounded(&mut out, "> ", max_bytes)?;
                push_bounded(&mut out, chunk.text.trim(), max_bytes)?;
            }
            ChunkRole::Caption => {
                push_separator(&mut out, max_bytes)?;
                push_bounded(&mut out, "*", max_bytes)?;
                push_bounded(&mut out, chunk.text.trim(), max_bytes)?;
                push_bounded(&mut out, "*", max_bytes)?;
            }
            ChunkRole::MathAnnotation
            | ChunkRole::Paragraph
            | ChunkRole::TableHeader
            | ChunkRole::TableCell
            | ChunkRole::Other => {
                let trimmed = chunk.text.trim();
                if !trimmed.is_empty() {
                    push_separator(&mut out, max_bytes)?;
                    push_bounded(&mut out, trimmed, max_bytes)?;
                }
            }
        }
    }

    Ok(out)
}

/// Renders a [`ProjectedDocument`] into LLM-ready Markdown with a 16 MiB default cap.
pub fn render_projected_markdown(doc: &ProjectedDocument) -> String {
    render_projected_markdown_with_limit(doc, 16 * 1024 * 1024).unwrap_or_default()
}

/// Renders a [`ParsedDocument`] into LLM-ready Markdown using its chunks and compact tables.
pub fn render_parsed_markdown_with_limit(
    doc: &ParsedDocument,
    max_bytes: usize,
) -> CoreResult<String> {
    let mut out = String::new();
    let mut emitted_tables = AHashSet::<u32>::new();

    for chunk in &doc.chunks {
        if let Some(tid) = chunk.table_index
            && matches!(chunk.role, ChunkRole::TableHeader | ChunkRole::TableCell)
        {
            if emitted_tables.insert(tid)
                && let Some(tbl) = doc.tables.get(tid as usize)
            {
                let rendered = tbl.to_markdown_with_limit(max_bytes.saturating_sub(out.len()))?;
                let trimmed = rendered.trim_end();
                if !trimmed.is_empty() {
                    push_separator(&mut out, max_bytes)?;
                    push_bounded(&mut out, trimmed, max_bytes)?;
                }
            }
            continue;
        }

        match chunk.role {
            ChunkRole::Heading => {
                let lvl = chunk.heading_path.len().clamp(1, 6);
                push_separator(&mut out, max_bytes)?;
                push_bounded(&mut out, &"######"[..lvl], max_bytes)?;
                push_bounded(&mut out, " ", max_bytes)?;
                push_bounded(&mut out, chunk.text.trim(), max_bytes)?;
            }
            ChunkRole::Preformatted => {
                push_separator(&mut out, max_bytes)?;
                push_fenced_code(&mut out, None, &chunk.text, max_bytes)?;
            }
            ChunkRole::ListItem => {
                push_separator(&mut out, max_bytes)?;
                push_bounded(&mut out, "- ", max_bytes)?;
                push_bounded(&mut out, chunk.text.trim(), max_bytes)?;
            }
            ChunkRole::Quote => {
                push_separator(&mut out, max_bytes)?;
                push_bounded(&mut out, "> ", max_bytes)?;
                push_bounded(&mut out, chunk.text.trim(), max_bytes)?;
            }
            ChunkRole::Caption => {
                push_separator(&mut out, max_bytes)?;
                push_bounded(&mut out, "*", max_bytes)?;
                push_bounded(&mut out, chunk.text.trim(), max_bytes)?;
                push_bounded(&mut out, "*", max_bytes)?;
            }
            ChunkRole::MathAnnotation
            | ChunkRole::Paragraph
            | ChunkRole::TableHeader
            | ChunkRole::TableCell
            | ChunkRole::Other => {
                let trimmed = chunk.text.trim();
                if !trimmed.is_empty() {
                    push_separator(&mut out, max_bytes)?;
                    push_bounded(&mut out, trimmed, max_bytes)?;
                }
            }
        }
    }

    Ok(out)
}

/// Renders a [`ParsedDocument`] into LLM-ready Markdown with a 16 MiB default cap.
pub fn render_parsed_markdown(doc: &ParsedDocument) -> String {
    render_parsed_markdown_with_limit(doc, 16 * 1024 * 1024).unwrap_or_default()
}

/// Fast single-pass HTML -> [`crate::flat_dom::SlabDom`] -> Markdown extractor.
pub fn extract_markdown_fast(
    html: &str,
    base_url: &Url,
    options: &ProjectionOptions,
) -> CoreResult<String> {
    crate::flat_dom::extract_markdown_fast(html, base_url, options)
}

/// Joins query-reranked passages with `"\n\n"` so multi-block passage spans are never collapsed
/// into a single newline-delimited block (`GAP-NQ-RERANK-ROUTING`).
pub fn join_query_passages_markdown<'a, I>(passages: I, max_passages: usize) -> String
where
    I: IntoIterator<Item = &'a str>,
{
    if max_passages == 0 {
        return String::new();
    }
    let mut out = String::new();
    let mut count = 0usize;
    for raw in passages {
        if count >= max_passages {
            break;
        }
        let trimmed = raw.trim();
        if trimmed.is_empty() {
            continue;
        }
        if !out.is_empty() {
            out.push_str("\n\n");
        }
        out.push_str(trimmed);
        count += 1;
    }
    out
}
