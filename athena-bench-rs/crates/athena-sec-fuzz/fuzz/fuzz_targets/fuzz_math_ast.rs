#![no_main]

//! `libFuzzer` target for iterative MathML/LaTeX AST extraction and unsafe TeX macro denial
//! (`SRC-PROJ-001`, `SRC-IPI-001`, `F-ORACLES-01`, `F-ORACLES-02`).

use athena_sec_fuzz::claude_bughunter::is_safe_tex_formula;
use athena_sec_fuzz::cloudflare_regressions::{
    iterative_latex_depth_check, iterative_mathml_to_latex,
};
use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    let text = String::from_utf8_lossy(data);
    let bounded = if text.len() > 8_192 {
        let mut end = 8_192;
        while !text.is_char_boundary(end) {
            end -= 1;
        }
        &text[..end]
    } else {
        text.as_ref()
    };

    let _ = iterative_mathml_to_latex(bounded, 64, 4_096);
    let _ = iterative_latex_depth_check(bounded, 64);

    // Unsafe TeX file-I/O macros must never be classified as safe.
    if bounded.to_ascii_lowercase().contains("\\input")
        || bounded.to_ascii_lowercase().contains("\\openin")
        || bounded.contains('\n')
    {
        assert!(!is_safe_tex_formula(bounded));
    }
});
