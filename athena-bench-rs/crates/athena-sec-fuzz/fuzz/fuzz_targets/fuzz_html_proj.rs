#![no_main]

//! `libFuzzer` target for HTML projection, comment unwrapping, and RAG IPI sanitization
//! (`SRC-IPI-001`, `SRC-PROJ-001`, `SRC-PROJ-002`, `ATH-05`, `ATH-08`, `ATH-38`, `ATH-44`).

use arbitrary::Arbitrary;
use athena_core::{ProjectionOptions, project_bytes, project_html, render_projected_markdown};
use athena_core_v2::projection::{
    BoilerplatePolicy, CommentUnwrapPolicy, ParseLimits, extract_annas_archive_records,
    parse_html_with_limits,
};
use athena_sec_fuzz::claude_bughunter::sanitize_html_for_rag;
use libfuzzer_sys::fuzz_target;
use url::Url;

#[derive(Arbitrary, Debug)]
struct HtmlFuzzInput {
    html_bytes: Vec<u8>,
    unwrap_mode: u8,
    boilerplate_mode: u8,
    include_links: bool,
}

fuzz_target!(|input: HtmlFuzzInput| {
    let bounded_bytes = &input.html_bytes[..input.html_bytes.len().min(65_536)];
    let html_cow = String::from_utf8_lossy(bounded_bytes);
    let html = if html_cow.len() > 16_384 {
        let mut end = 16_384;
        while !html_cow.is_char_boundary(end) {
            end -= 1;
        }
        &html_cow[..end]
    } else {
        html_cow.as_ref()
    };

    let base = Url::parse("https://example.org/fuzz").expect("valid base url");
    let limits = ParseLimits {
        max_html_bytes: 16_384,
        max_text_bytes: 16_384,
        max_nodes: 2_048,
        max_parser_nodes: 4_096,
        max_words_per_chunk: 128,
        max_link_bytes: 4_096,
        max_link_url_bytes: 512,
        include_links: input.include_links,
        comment_unwrap: match input.unwrap_mode % 2 {
            0 => CommentUnwrapPolicy::None,
            _ => CommentUnwrapPolicy::AnnasArchiveScrollCards,
        },
        boilerplate: match input.boilerplate_mode % 3 {
            0 => BoilerplatePolicy::FullDom,
            1 => BoilerplatePolicy::MainContentV1,
            _ => BoilerplatePolicy::CetdEntropyV1,
        },
    };

    if let Ok(proj) = parse_html_with_limits(html, &base, limits) {
        let _records = extract_annas_archive_records(&proj);
    }

    let opts = ProjectionOptions::default();
    if let Ok(proj_bytes) = project_bytes(bounded_bytes, Some("text/html"), None, &base, &opts) {
        let md = render_projected_markdown(&proj_bytes);
        assert!(
            !md.chars()
                .any(|c| (0xE0000..=0xE007F).contains(&u32::from(c))),
            "Unicode Tag code point survived athena-core byte projection"
        );
    }
    if let Ok(proj_html) = project_html(html, &base, &opts) {
        let md = render_projected_markdown(&proj_html);
        assert!(
            !md.chars()
                .any(|c| (0xE0000..=0xE007F).contains(&u32::from(c))),
            "Unicode Tag code point survived athena-core HTML projection"
        );
    }

    let sanitized = sanitize_html_for_rag(html, &base);
    assert!(
        !sanitized
            .visible_text
            .chars()
            .any(|c| (0xE0000..=0xE007F).contains(&u32::from(c))),
        "Unicode Tag code point survived RAG sanitization"
    );
});
