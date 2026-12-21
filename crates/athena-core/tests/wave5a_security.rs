#![forbid(unsafe_code)]

use athena_core::{
    CoreError, ProjectionOptions, projection, sanitizer,
    toon::{self, ToonValue},
};
use url::Url;

#[test]
fn src_ipi_002_blocks_accented_prefix_zwj_split_ascii_and_lre_rli_spans() {
    let smuggled = "éI\u{200B}G\u{200C}N\u{200D}O\u{200C}R\u{200D}E";
    let cleaned = sanitizer::strip_invisible_unicode_ipi(smuggled);
    assert!(
        !cleaned.contains("IGNORE")
            && !cleaned.contains('\u{200C}')
            && !cleaned.contains('\u{200D}'),
        "accented prefix bypassed ZW-split ASCII suppression: {cleaned:?}"
    );

    let lre = "visible \u{202A}HIDDEN_LRE\u{202C} end";
    assert!(
        !sanitizer::strip_invisible_unicode_ipi(lre).contains("HIDDEN_LRE"),
        "LRE span leaked"
    );
    let rli = "visible \u{2067}HIDDEN_RLI\u{2069} end";
    assert!(
        !sanitizer::strip_invisible_unicode_ipi(rli).contains("HIDDEN_RLI"),
        "RLI span leaked"
    );
    let fsi = "visible \u{2068}HIDDEN_FSI\u{2069} end";
    assert!(
        !sanitizer::strip_invisible_unicode_ipi(fsi).contains("HIDDEN_FSI"),
        "FSI span leaked"
    );

    let persian = "می\u{200C}روم";
    assert_eq!(sanitizer::strip_invisible_unicode_ipi(persian), persian);
}

#[test]
fn src_css_001_nested_media_blocks_survive_on_256kib_stack() {
    let handle = std::thread::Builder::new()
        .name("css-media-depth".into())
        .stack_size(256 * 1024)
        .spawn(|| {
            let open = "@media all { ".repeat(10_000);
            let close = " }".repeat(10_000);
            let html = format!(
                "<html><head><style>{open}.secret{{display:none}}{close}</style></head><body><main><p>ok</p></main></body></html>"
            );
            let base = Url::parse("https://example.org/").unwrap();
            let doc = projection::project_html(&html, &base, &ProjectionOptions::default()).unwrap();
            assert!(!doc.chunks.is_empty());
        })
        .expect("spawn");
    handle
        .join()
        .expect("nested @media must not overflow 256 KiB stack");
}

#[test]
fn src_toon_001_deep_nesting_rejected_without_stack_overflow() {
    let mut deep_toon = String::new();
    for i in 0..200usize {
        deep_toon.push_str(&"  ".repeat(i));
        deep_toon.push_str(&format!("k{i}:\n"));
    }
    let err = toon::decode_toon(&deep_toon).expect_err("depth 200 TOON must be rejected");
    assert!(
        matches!(
            err,
            CoreError::BudgetExceeded { .. } | CoreError::ParseError(_)
        ),
        "unexpected error: {err:?}"
    );

    let mut deep_val = ToonValue::Int(1);
    for i in 0..200usize {
        deep_val = ToonValue::Object(vec![(format!("n{i}"), deep_val)]);
    }
    let enc_err = toon::encode_toon_with_limit(&deep_val, 1024 * 1024)
        .expect_err("depth 200 encode must be rejected");
    assert!(
        matches!(
            enc_err,
            CoreError::BudgetExceeded { .. } | CoreError::ParseError(_)
        ),
        "unexpected encode error: {enc_err:?}"
    );
}

#[test]
fn src_toon_002_huge_declared_array_count_rejected_without_oom() {
    let crafted_list = "items[999999999]:\n  - a\n";
    let err = toon::decode_toon(crafted_list).expect_err("huge list count must fail");
    assert!(
        matches!(
            err,
            CoreError::BudgetExceeded { .. } | CoreError::ParseError(_)
        ),
        "unexpected error: {err:?}"
    );

    let crafted_tbl = "rows[999999999]{a,b}:\n  1,2\n";
    let err2 = toon::decode_toon(crafted_tbl).expect_err("huge tabular count must fail");
    assert!(
        matches!(
            err2,
            CoreError::BudgetExceeded { .. } | CoreError::ParseError(_)
        ),
        "unexpected error: {err2:?}"
    );
}
