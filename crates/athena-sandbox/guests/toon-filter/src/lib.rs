wit_bindgen::generate!({
    world: "sandbox-filter",
    path: "../../wit",
});

use exports::athena::sandbox::toon_filter::{DocRecord, FilterOptions, Guest};
use std::fmt::Write as _;

struct ToonFilterGuest;

export!(ToonFilterGuest);

impl Guest for ToonFilterGuest {
    fn filter_doc(doc: DocRecord, opts: FilterOptions) -> String {
        format_docs_toon(&[doc], &opts)
    }

    fn filter_batch(docs: Vec<DocRecord>, opts: FilterOptions) -> String {
        format_docs_toon(&docs, &opts)
    }
}

fn format_docs_toon(docs: &[DocRecord], opts: &FilterOptions) -> String {
    let kept: Vec<&DocRecord> = docs
        .iter()
        .filter(|d| d.score.is_finite() && d.score >= opts.min_score)
        .collect();

    let mut out = String::with_capacity(kept.len() * 128 + 48);
    if opts.include_snippet {
        let _ = writeln!(
            out,
            "docs[{}]{{id,title,score,len,snippet}}:",
            kept.len()
        );
    } else {
        let _ = writeln!(out, "docs[{}]{{id,title,score,len}}:", kept.len());
    }

    let max_title = opts.max_title_chars as usize;
    let max_snip = opts.max_snippet_chars as usize;

    for doc in kept {
        let id = sanitize_field(&doc.id, 64);
        let title_src = if doc.title.trim().is_empty() {
            extract_domain_fallback(&doc.url)
        } else {
            doc.title.as_str()
        };
        let title = sanitize_field(title_src, max_title);
        let text_len = doc.text.len().max(doc.raw_bytes as usize);
        let _ = write!(out, "  {},{},{:.2},{}", id, title, doc.score, text_len);
        if opts.include_snippet {
            let snip = sanitize_field(&doc.text, max_snip);
            let _ = write!(out, ",{}", snip);
        }
        out.push('\n');
    }

    while out.ends_with('\n') {
        out.pop();
    }
    out
}

fn extract_domain_fallback(url: &str) -> &str {
    let trimmed = url.trim();
    let after_scheme = trimmed
        .split_once("://")
        .map(|(_, rest)| rest)
        .unwrap_or(trimmed);
    after_scheme.split('/').next().unwrap_or("doc")
}

fn sanitize_field(raw: &str, max_chars: usize) -> String {
    if max_chars == 0 {
        return String::new();
    }
    let mut cleaned = String::with_capacity(raw.len().min(max_chars * 2));
    let mut last_space = true;
    let mut count = 0usize;
    for ch in raw.chars() {
        let mapped = match ch {
            '\n' | '\r' | '\t' => ' ',
            c if c.is_control() => continue,
            c => c,
        };
        if mapped.is_whitespace() {
            if !last_space {
                cleaned.push(' ');
                last_space = true;
                count += 1;
            }
        } else {
            cleaned.push(mapped);
            last_space = false;
            count += 1;
        }
        if count >= max_chars {
            break;
        }
    }
    let trimmed = cleaned.trim();
    if trimmed.contains(',') || trimmed.contains('"') {
        let mut quoted = String::with_capacity(trimmed.len() + 4);
        quoted.push('"');
        for ch in trimmed.chars() {
            if ch == '"' {
                quoted.push('\\');
            }
            quoted.push(ch);
        }
        quoted.push('"');
        quoted
    } else {
        trimmed.to_owned()
    }
}
