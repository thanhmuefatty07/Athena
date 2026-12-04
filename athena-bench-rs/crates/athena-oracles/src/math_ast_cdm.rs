#![forbid(unsafe_code)]

//! Depth-bounded strictly iterative MathML/LaTeX canonical operator-AST oracle
//! (immune to depth-5000 stack overflow `F-ORACLES-02`), Tier-1 syntax validator,
//! pre-TeX unsafe macro denylist, hardened `xelatex`/`typst` Visual CDM runner,
//! and pure-Rust CDM glyph-bbox + 24x24 bitmap IoU + Hungarian + affine-RANSAC scorer.

use crate::table_teds_grits::{OrderedTreeNode, hungarian_min_cost, zhang_shasha_similarity};
use regex::Regex;
use serde::{Deserialize, Serialize};
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::sync::OnceLock;
use std::time::{Duration, Instant};

/// Maximum permitted nesting depth for MathML/LaTeX canonical AST parsing (`F-ORACLES-02`).
pub const MAX_FORMULA_AST_DEPTH: usize = 64;

/// Maximum permitted AST node count per formula.
pub const MAX_FORMULA_AST_NODES: usize = 4096;

/// Canonical 12 HTML math strata from `oracles_v5.py`.
pub const MATH_12_STRATA: [&str; 12] = [
    "mathml_presentation_annotation_tex",
    "mathml_pure_presentation",
    "mathml_content",
    "katex_span_mathml_plus_html",
    "mathjax_v2_script_tex",
    "mathjax_v2_script_tex_display",
    "mathjax_v3_mjx_container",
    "wikipedia_mwe_math_element",
    "latex_display_double_dollar",
    "latex_display_bracket_env",
    "latex_inline_paren",
    "latex_inline_plausible_dollar",
];

const GREEK_CANON_MAP: [(&str, &str); 36] = [
    ("α", r"\alpha"),
    ("β", r"\beta"),
    ("γ", r"\gamma"),
    ("δ", r"\delta"),
    ("ε", r"\epsilon"),
    ("ζ", r"\zeta"),
    ("η", r"\eta"),
    ("θ", r"\theta"),
    ("ι", r"\iota"),
    ("κ", r"\kappa"),
    ("λ", r"\lambda"),
    ("μ", r"\mu"),
    ("ν", r"\nu"),
    ("ξ", r"\xi"),
    ("π", r"\pi"),
    ("ρ", r"\rho"),
    ("σ", r"\sigma"),
    ("τ", r"\tau"),
    ("υ", r"\upsilon"),
    ("φ", r"\phi"),
    ("χ", r"\chi"),
    ("ψ", r"\psi"),
    ("ω", r"\omega"),
    ("Γ", r"\Gamma"),
    ("Δ", r"\Delta"),
    ("Θ", r"\Theta"),
    ("Λ", r"\Lambda"),
    ("Ξ", r"\Xi"),
    ("Π", r"\Pi"),
    ("Σ", r"\Sigma"),
    ("Φ", r"\Phi"),
    ("Ψ", r"\Psi"),
    ("Ω", r"\Omega"),
    ("∞", r"\infty"),
    ("≤", r"\le"),
    ("≥", r"\ge"),
];

const CDM_TOKEN_PALETTE: [(u8, u8, u8); 12] = [
    (180, 35, 45),
    (30, 105, 190),
    (25, 145, 75),
    (155, 55, 175),
    (195, 110, 20),
    (20, 145, 155),
    (140, 130, 25),
    (185, 45, 120),
    (55, 75, 185),
    (95, 155, 35),
    (165, 75, 45),
    (40, 125, 110),
];

fn normalize_mml_op(op: &str) -> &str {
    match op {
        "−" => "-",
        "⋅" => r"\cdot",
        "×" => r"\times",
        "÷" => "/",
        "±" => r"\pm",
        "≤" => r"\le",
        "≥" => r"\ge",
        "≠" => r"\neq",
        "∑" => r"\sum",
        "∏" => r"\prod",
        "∫" => r"\int",
        "∞" => r"\infty",
        other => other,
    }
}

fn greek_to_tex(s: &str) -> Option<&'static str> {
    GREEK_CANON_MAP
        .iter()
        .find_map(|&(sym, tex)| (sym == s).then_some(tex))
}

/// Strip outer math delimiters (`$$..$$`, `\[..\]`, `\(..\)`, `$..$`, `{\displaystyle ...}`).
#[must_use]
pub fn strip_outer_math_delims(tex: &str) -> String {
    let mut s = tex.trim();
    for (open_d, close_d) in [("$$", "$$"), (r"\[", r"\]"), (r"\(", r"\)"), ("$", "$")] {
        if s.starts_with(open_d) && s.ends_with(close_d) && s.len() >= open_d.len() + close_d.len()
        {
            s = s[open_d.len()..s.len() - close_d.len()].trim();
            break;
        }
    }
    if let Some(rest) = s
        .strip_prefix(r"{\displaystyle")
        .and_then(|r| r.strip_suffix('}'))
    {
        s = rest.trim();
    }
    s.to_owned()
}

// ===========================================================================
// Pre-TeX & Pre-Typst Unsafe Macro Denylist
// ===========================================================================

fn unsafe_tex_macro_re() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| {
        Regex::new(
            r"\\(?:input|include|openin|openout|read|write|immediate|catcode|usepackage|documentclass|csname|input@path|verbatiminput|lstinputlisting|newwrite|newread|directlua|special|pdffilemoddate|pdffilesize|pdfmdfivesum|XeTeXpicfile|XeTeXpdffile)(?:[^A-Za-z@]|$)",
        )
        .expect("valid unsafe tex regex")
    })
}

fn unsafe_tex_at_prefix_re() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| {
        Regex::new(
            r"\\(?:input|include|openin|openout|read|write|immediate|catcode|usepackage|documentclass|csname|newwrite|newread|directlua|special)@",
        )
        .expect("valid unsafe tex @ regex")
    })
}

fn unsafe_tex_caret_evasion_re() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| {
        Regex::new(r"\^\^[0-9a-fA-F]{2}|\^\^[^\s]").expect("valid caret escape regex")
    })
}

fn unsafe_typst_directive_re() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| {
        Regex::new(r"#\s*(?:read|include|import|image|csv|json|toml|xml|yaml|cbor|plugin|eval)\b")
            .expect("valid typst denylist regex")
    })
}

/// Detect dangerous TeX primitives (`\input`, `\openin`, `\write`, `\catcode`, `\directlua`,
/// `@`-prefixed variants, and `^^` hex-escape evasion) prior to invoking any TeX engine.
#[must_use]
pub fn find_unsafe_tex_macro(expr: &str) -> Option<String> {
    let normalized = expr.replace(r"\\", " ");
    if let Some(m) = unsafe_tex_macro_re().find(&normalized) {
        let matched = m.as_str();
        let trimmed = matched.trim_end_matches(|c: char| !c.is_ascii_alphabetic() && c != '@');
        return Some(trimmed.to_owned());
    }
    if let Some(m) = unsafe_tex_at_prefix_re().find(&normalized) {
        return Some(m.as_str().to_owned());
    }
    if let Some(m) = unsafe_tex_caret_evasion_re().find(&normalized) {
        return Some(format!("CARET_ESCAPE:{}", m.as_str()));
    }
    None
}

/// Detect unsafe Typst filesystem/evaluation builtins prior to invoking `typst compile`.
#[must_use]
pub fn find_unsafe_typst_directive(expr: &str) -> Option<String> {
    unsafe_typst_directive_re()
        .find(expr)
        .map(|m| m.as_str().to_owned())
}

// ===========================================================================
// Iterative AST Budget, Canonicalization & Serialization
// ===========================================================================

#[derive(Debug, Clone, PartialEq, Eq)]
struct AstLimitError(&'static str);

struct AstBudget {
    max_depth: usize,
    max_nodes: usize,
    nodes: usize,
}

impl AstBudget {
    fn new(max_depth: usize, max_nodes: usize) -> Self {
        Self {
            max_depth,
            max_nodes,
            nodes: 0,
        }
    }

    fn check_depth(&self, depth: usize) -> Result<(), AstLimitError> {
        if depth > self.max_depth {
            Err(AstLimitError("MAX_DEPTH_EXCEEDED"))
        } else {
            Ok(())
        }
    }

    fn alloc_node(
        &mut self,
        label: impl Into<String>,
        children: Vec<OrderedTreeNode>,
    ) -> Result<OrderedTreeNode, AstLimitError> {
        self.nodes += 1;
        if self.nodes > self.max_nodes {
            return Err(AstLimitError("MAX_NODES_EXCEEDED"));
        }
        Ok(OrderedTreeNode::new(label, children))
    }

    fn alloc_leaf(&mut self, label: impl Into<String>) -> Result<OrderedTreeNode, AstLimitError> {
        self.alloc_node(label, Vec::new())
    }
}

/// Strictly iterative canonical serialization key used for commutative sorting (`ADD`/`MUL`).
#[must_use]
pub fn ast_sort_key(node: &OrderedTreeNode) -> String {
    enum Step<'a> {
        Visit(&'a OrderedTreeNode),
        Comma,
        CloseParen,
    }
    let mut out = String::new();
    let mut stack = vec![Step::Visit(node)];
    while let Some(step) = stack.pop() {
        match step {
            Step::Comma => out.push(','),
            Step::CloseParen => out.push(')'),
            Step::Visit(nd) => {
                out.push_str(&nd.label);
                if !nd.children.is_empty() {
                    out.push('(');
                    stack.push(Step::CloseParen);
                    for idx in (0..nd.children.len()).rev() {
                        stack.push(Step::Visit(&nd.children[idx]));
                        if idx > 0 {
                            stack.push(Step::Comma);
                        }
                    }
                }
            }
        }
    }
    out
}

fn make_add_ast(
    nodes: Vec<OrderedTreeNode>,
    budget: &mut AstBudget,
) -> Result<OrderedTreeNode, AstLimitError> {
    let mut flat = Vec::with_capacity(nodes.len());
    for mut n in nodes {
        if n.label == "ADD" {
            flat.extend(std::mem::take(&mut n.children));
        } else {
            flat.push(n);
        }
    }
    if flat.is_empty() {
        return budget.alloc_leaf("EMPTY");
    }
    if flat.len() == 1 {
        return Ok(flat.pop().expect("len == 1"));
    }
    flat.sort_by_cached_key(ast_sort_key);
    budget.alloc_node("ADD", flat)
}

fn make_mul_ast(
    nodes: Vec<OrderedTreeNode>,
    budget: &mut AstBudget,
) -> Result<OrderedTreeNode, AstLimitError> {
    let mut flat = Vec::with_capacity(nodes.len());
    for mut n in nodes {
        if n.label == "MUL" {
            flat.extend(std::mem::take(&mut n.children));
        } else {
            flat.push(n);
        }
    }
    if flat.is_empty() {
        return budget.alloc_leaf("EMPTY");
    }
    if flat.len() == 1 {
        return Ok(flat.pop().expect("len == 1"));
    }
    flat.sort_by_cached_key(ast_sort_key);
    budget.alloc_node("MUL", flat)
}

fn make_neg_ast(
    mut node: OrderedTreeNode,
    budget: &mut AstBudget,
) -> Result<OrderedTreeNode, AstLimitError> {
    if node.label != "ADD" {
        if node.label == "NEG" && node.children.len() == 1 {
            return Ok(std::mem::take(&mut node.children)
                .into_iter()
                .next()
                .expect("len == 1"));
        }
        return budget.alloc_node("NEG", vec![node]);
    }
    let mut negated = Vec::new();
    let mut stack: Vec<OrderedTreeNode> = std::mem::take(&mut node.children)
        .into_iter()
        .rev()
        .collect();
    while let Some(mut cur) = stack.pop() {
        if cur.label == "ADD" {
            stack.extend(std::mem::take(&mut cur.children).into_iter().rev());
        } else if cur.label == "NEG" && cur.children.len() == 1 {
            negated.push(
                std::mem::take(&mut cur.children)
                    .into_iter()
                    .next()
                    .expect("len == 1"),
            );
        } else {
            negated.push(budget.alloc_node("NEG", vec![cur])?);
        }
    }
    make_add_ast(negated, budget)
}

/// Strictly iterative canonical AST -> LaTeX renderer (`oracles_v5.py::_ast_to_latex` parity).
#[must_use]
pub fn ast_to_latex(node: &OrderedTreeNode) -> String {
    let mut stack: Vec<(&OrderedTreeNode, bool)> = vec![(node, false)];
    let mut vals: Vec<String> = Vec::new();

    while let Some((nd, expanded)) = stack.pop() {
        let lb = nd.label.as_str();
        let ch = &nd.children;
        if ch.is_empty() {
            let s = if lb == "EMPTY" || lb.starts_with("PARSE_ERROR:") {
                String::new()
            } else if let Some(rest) = lb.strip_prefix("VAR:").or_else(|| lb.strip_prefix("NUM:")) {
                rest.to_owned()
            } else if let Some(rest) = lb.strip_prefix("OP:").or_else(|| lb.strip_prefix("TOK:")) {
                normalize_mml_op(rest).to_owned()
            } else if let Some(rest) = lb.strip_prefix("SYM:").or_else(|| lb.strip_prefix("FN:")) {
                format!("\\{rest}")
            } else if let Some(env_name) = lb.strip_prefix("ENV:") {
                format!("\\begin{{{env_name}}}  \\end{{{env_name}}}")
            } else {
                String::new()
            };
            vals.push(s);
            continue;
        }
        if !expanded {
            stack.push((nd, true));
            for child in ch.iter().rev() {
                stack.push((child, false));
            }
            continue;
        }
        let n_ch = ch.len();
        let start = vals.len() - n_ch;
        let ch_strs: Vec<String> = vals.drain(start..).collect();
        let rendered = if let Some(op_cmd) = lb.strip_prefix("MML_LIMOP:")
            && n_ch == 2
        {
            let mut out_op = op_cmd.to_owned();
            if ch[0].label != "EMPTY" && !ch_strs[0].is_empty() {
                out_op.push_str(&format!("_{{{}}}", ch_strs[0]));
            }
            if ch[1].label != "EMPTY" && !ch_strs[1].is_empty() {
                out_op.push_str(&format!("^{{{}}}", ch_strs[1]));
            }
            out_op
        } else if let Some(fn_name) = lb.strip_prefix("FN:") {
            match n_ch {
                1 => format!("\\{fn_name} {{{}}}", ch_strs[0]),
                2 => format!("\\{fn_name}_{{{}}} {{{}}}", ch_strs[0], ch_strs[1]),
                _ => format!(
                    "\\{fn_name}_{{{}}}^{{{}}} {{{}}}",
                    ch_strs[0], ch_strs[1], ch_strs[2]
                ),
            }
        } else if lb == "DIV" && n_ch == 2 {
            format!("\\frac{{{}}}{{{}}}", ch_strs[0], ch_strs[1])
        } else if lb == "BINOM" && n_ch == 2 {
            format!("\\binom{{{}}}{{{}}}", ch_strs[0], ch_strs[1])
        } else if lb == "POW" && n_ch == 2 {
            format!("{{{}}}^{{{}}}", ch_strs[0], ch_strs[1])
        } else if lb == "SUBSCRIPT" && n_ch == 2 {
            format!("{{{}}}_{{{}}}", ch_strs[0], ch_strs[1])
        } else if lb == "SQRT" && n_ch == 1 {
            format!("\\sqrt{{{}}}", ch_strs[0])
        } else if lb == "ROOT" && n_ch == 2 {
            format!("\\sqrt[{}]{{{}}}", ch_strs[1], ch_strs[0])
        } else if lb == "SUB" && n_ch == 2 {
            format!("({} - {})", ch_strs[0], ch_strs[1])
        } else if lb == "PM" {
            if n_ch == 2 {
                format!("({} \\pm {})", ch_strs[0], ch_strs[1])
            } else if n_ch == 1 {
                format!("(\\pm {})", ch_strs[0])
            } else {
                String::new()
            }
        } else if lb == "NEG" && n_ch == 1 {
            format!("(-{})", ch_strs[0])
        } else if lb == "ADD" {
            format!("({})", ch_strs.join(" + "))
        } else if lb == "MUL" {
            format!("({})", ch_strs.join(" \\cdot "))
        } else if lb == "ROW" {
            ch_strs.join(" & ")
        } else if let Some(env_name) = lb.strip_prefix("ENV:") {
            format!(
                "\\begin{{{env_name}}} {} \\end{{{env_name}}}",
                ch_strs.join(" \\\\ ")
            )
        } else if let Some(rel) = lb.strip_prefix("REL:")
            && n_ch == 2
        {
            let op = match rel {
                "EQ" => "=",
                "LT" => "<",
                "GT" => ">",
                "LE" => r"\le",
                "GE" => r"\ge",
                "NE" => r"\neq",
                "APPROX" => r"\approx",
                _ => "=",
            };
            format!("{} {op} {}", ch_strs[0], ch_strs[1])
        } else {
            ch_strs.join(" ")
        };
        vals.push(rendered);
    }

    vals.pop().unwrap_or_default()
}

// ===========================================================================
// Strictly Iterative Tier-1 Syntax Validation
// ===========================================================================

/// Tier-1 syntactic parseability check for LaTeX or MathML formulas (strictly iterative,
/// bounded by `MAX_FORMULA_AST_DEPTH` and `MAX_FORMULA_AST_NODES`).
#[must_use]
pub fn validate_latex_tier1_syntax(formula_text: &str) -> (bool, String) {
    let s = formula_text.trim();
    if s.is_empty() {
        return (false, "empty_formula".to_owned());
    }
    if s.contains("katex-html") {
        return (false, "leaked_katex_visual_dom".to_owned());
    }
    if s.starts_with("<math") || s.contains("<math") {
        return match parse_mathml_arena(s, MAX_FORMULA_AST_DEPTH, MAX_FORMULA_AST_NODES) {
            Ok(arena) => {
                if arena.has_text() {
                    (true, "ok_mathml".to_owned())
                } else {
                    (false, "empty_mathml_content".to_owned())
                }
            }
            Err(AstLimitError("MAX_DEPTH_EXCEEDED")) => {
                (false, "ast_depth_limit_exceeded".to_owned())
            }
            Err(AstLimitError("MAX_NODES_EXCEEDED")) => {
                (false, "ast_node_limit_exceeded".to_owned())
            }
            Err(AstLimitError(reason)) => (false, reason.to_owned()),
        };
    }

    let body = strip_outer_math_delims(s);
    if body.is_empty() {
        return (false, "empty_delimited_body".to_owned());
    }

    let chars: Vec<char> = body.chars().collect();
    let n = chars.len();
    let mut brace_depth: isize = 0;
    let mut left_depth: isize = 0;
    let mut env_stack: Vec<String> = Vec::new();
    let mut i = 0usize;

    let skip_ws = |mut idx: usize| -> usize {
        while idx < n && chars[idx].is_whitespace() {
            idx += 1;
        }
        idx
    };

    let has_math_arg = |mut idx: usize| -> (bool, usize) {
        idx = skip_ws(idx);
        if idx >= n || matches!(chars[idx], '}' | '^' | '_') {
            return (false, idx);
        }
        if chars[idx] == '{' {
            let mut depth = 1usize;
            let mut j = idx + 1;
            while j < n && depth > 0 {
                if chars[j] == '\\' {
                    j += 2;
                    continue;
                }
                if chars[j] == '{' {
                    depth += 1;
                    if depth > MAX_FORMULA_AST_DEPTH {
                        return (false, j);
                    }
                } else if chars[j] == '}' {
                    depth -= 1;
                }
                j += 1;
            }
            return (depth == 0, j);
        }
        if chars[idx] == '\\' {
            let mut j = idx + 1;
            while j < n && chars[j].is_alphabetic() {
                j += 1;
            }
            return (j > idx + 1 || j < n, j.min(n));
        }
        (true, idx + 1)
    };

    while i < n {
        let ch = chars[i];
        if ch == '\\' {
            if i + 1 >= n {
                return (false, "trailing_backslash".to_owned());
            }
            if !chars[i + 1].is_alphabetic() {
                i += 2;
                continue;
            }
            let mut j = i + 1;
            while j < n && chars[j].is_alphabetic() {
                j += 1;
            }
            let cmd: String = chars[i..j].iter().collect();
            match cmd.as_str() {
                r"\left" => {
                    left_depth += 1;
                    if left_depth as usize > MAX_FORMULA_AST_DEPTH {
                        return (false, "ast_depth_limit_exceeded".to_owned());
                    }
                    let k = skip_ws(j);
                    if k >= n {
                        return (false, "dangling_left".to_owned());
                    }
                    i = k + if chars[k] == '\\' { 2 } else { 1 };
                    continue;
                }
                r"\right" => {
                    left_depth -= 1;
                    if left_depth < 0 {
                        return (false, "unmatched_right".to_owned());
                    }
                    let k = skip_ws(j);
                    if k >= n {
                        return (false, "dangling_right".to_owned());
                    }
                    i = k + if chars[k] == '\\' { 2 } else { 1 };
                    continue;
                }
                r"\begin" => {
                    let k = skip_ws(j);
                    if k >= n || chars[k] != '{' {
                        return (false, "begin_missing_env".to_owned());
                    }
                    let Some(end_rel) = chars[k + 1..].iter().position(|&c| c == '}') else {
                        return (false, "begin_unclosed_env".to_owned());
                    };
                    let end_b = k + 1 + end_rel;
                    let env_name: String = chars[k + 1..end_b].iter().collect();
                    env_stack.push(env_name.trim().to_owned());
                    if env_stack.len() > MAX_FORMULA_AST_DEPTH {
                        return (false, "ast_depth_limit_exceeded".to_owned());
                    }
                    i = end_b + 1;
                    continue;
                }
                r"\end" => {
                    let k = skip_ws(j);
                    if k >= n || chars[k] != '{' {
                        return (false, "end_missing_env".to_owned());
                    }
                    let Some(end_rel) = chars[k + 1..].iter().position(|&c| c == '}') else {
                        return (false, "end_unclosed_env".to_owned());
                    };
                    let end_b = k + 1 + end_rel;
                    let env_name: String = chars[k + 1..end_b].iter().collect();
                    let trimmed = env_name.trim();
                    if env_stack.last().map(String::as_str) != Some(trimmed) {
                        return (false, format!("mismatched_env:{trimmed}"));
                    }
                    env_stack.pop();
                    i = end_b + 1;
                    continue;
                }
                r"\frac" | r"\dfrac" | r"\tfrac" | r"\binom" | r"\overset" | r"\underset" => {
                    let (ok1, p1) = has_math_arg(j);
                    if !ok1 {
                        return (false, format!("missing_arg1:{cmd}"));
                    }
                    let (ok2, _) = has_math_arg(p1);
                    if !ok2 {
                        return (false, format!("missing_arg2:{cmd}"));
                    }
                }
                r"\sqrt" | r"\hat" | r"\bar" | r"\vec" | r"\tilde" | r"\dot" | r"\ddot"
                | r"\overline" | r"\underline" => {
                    let mut p0 = skip_ws(j);
                    if cmd == r"\sqrt" && p0 < n && chars[p0] == '[' {
                        let Some(close_rel) = chars[p0 + 1..].iter().position(|&c| c == ']') else {
                            return (false, "unclosed_sqrt_opt".to_owned());
                        };
                        p0 = p0 + 1 + close_rel + 1;
                    }
                    let (ok1, _) = has_math_arg(p0);
                    if !ok1 {
                        return (false, format!("missing_arg:{cmd}"));
                    }
                }
                _ => {}
            }
            i = j;
            continue;
        }

        match ch {
            '{' => {
                brace_depth += 1;
                if brace_depth as usize > MAX_FORMULA_AST_DEPTH {
                    return (false, "ast_depth_limit_exceeded".to_owned());
                }
            }
            '}' => {
                brace_depth -= 1;
                if brace_depth < 0 {
                    return (false, "unmatched_close_brace".to_owned());
                }
            }
            '^' | '_' => {
                let (ok_arg, next_pos) = has_math_arg(i + 1);
                if !ok_arg {
                    return (false, format!("dangling_script:{ch}"));
                }
                let after = skip_ws(next_pos);
                if after < n && chars[after] == ch {
                    return (false, format!("double_script:{ch}"));
                }
            }
            _ => {}
        }
        i += 1;
    }

    if brace_depth != 0 {
        return (false, "unbalanced_braces".to_owned());
    }
    if left_depth != 0 {
        return (false, "unbalanced_left_right".to_owned());
    }
    if let Some(top) = env_stack.last() {
        return (false, format!("unclosed_env:{top}"));
    }
    (true, "ok".to_owned())
}

// ===========================================================================
// Strictly Iterative LaTeX -> Canonical Operator-AST State-Machine Parser
// ===========================================================================

fn tokenize_latex(raw: &str) -> Vec<String> {
    let mut s = strip_outer_math_delims(raw);
    for &(sym, tex) in &GREEK_CANON_MAP {
        if s.contains(sym) {
            s = s.replace(sym, &format!(" {tex} "));
        }
    }
    let chars: Vec<char> = s.chars().collect();
    let n = chars.len();
    let mut tokens = Vec::new();
    let mut i = 0usize;

    while i < n {
        let ch = chars[i];
        if ch.is_whitespace() {
            i += 1;
            continue;
        }
        if ch == '\\' {
            if i + 1 < n && chars[i + 1] == '\\' {
                tokens.push("ROW_SEP".to_owned());
                let mut j = i + 2;
                while j < n && chars[j].is_whitespace() {
                    j += 1;
                }
                if j < n && chars[j] == '*' {
                    j += 1;
                    while j < n && chars[j].is_whitespace() {
                        j += 1;
                    }
                }
                if j < n
                    && chars[j] == '['
                    && let Some(close_rel) = chars[j + 1..].iter().position(|&c| c == ']')
                {
                    j = j + 1 + close_rel + 1;
                }
                i = j;
                continue;
            }
            if i + 1 < n && chars[i + 1].is_alphabetic() {
                let mut j = i + 1;
                while j < n && chars[j].is_alphabetic() {
                    j += 1;
                }
                let cmd: String = chars[i..j].iter().collect();
                if matches!(cmd.as_str(), r"\begin" | r"\end") {
                    tokens.push(cmd);
                    let mut k_ws = j;
                    while k_ws < n && chars[k_ws].is_whitespace() {
                        k_ws += 1;
                    }
                    if k_ws < n
                        && chars[k_ws] == '{'
                        && let Some(end_rel) = chars[k_ws + 1..].iter().position(|&c| c == '}')
                    {
                        let end_b = k_ws + 1 + end_rel;
                        let env_nm: String = chars[k_ws + 1..end_b].iter().collect();
                        tokens.push(format!("ENVNAME:{}", env_nm.trim()));
                        i = end_b + 1;
                        continue;
                    }
                    i = j;
                    continue;
                }
                if !matches!(
                    cmd.as_str(),
                    r"\left"
                        | r"\right"
                        | r"\displaystyle"
                        | r"\textstyle"
                        | r"\,"
                        | r"\;"
                        | r"\!"
                        | r"\quad"
                ) {
                    tokens.push(cmd);
                }
                i = j;
            } else {
                i += 2;
            }
            continue;
        }
        if ch.is_ascii_digit() || (ch == '.' && i + 1 < n && chars[i + 1].is_ascii_digit()) {
            let mut j = i + 1;
            while j < n && (chars[j].is_ascii_digit() || chars[j] == '.') {
                j += 1;
            }
            let num: String = chars[i..j].iter().collect();
            tokens.push(format!("NUM:{num}"));
            i = j;
            continue;
        }
        if ch.is_alphabetic() {
            tokens.push(format!("VAR:{ch}"));
            i += 1;
            continue;
        }
        tokens.push(ch.to_string());
        i += 1;
    }
    tokens
}

fn is_term_stop(tok: &str) -> bool {
    matches!(
        tok,
        "+" | "-"
            | r"\pm"
            | "="
            | "<"
            | ">"
            | r"\le"
            | r"\leq"
            | r"\ge"
            | r"\geq"
            | r"\neq"
            | r"\approx"
            | ")"
            | "}"
            | "]"
            | "&"
            | "ROW_SEP"
            | r"\end"
    )
}

fn rel_op_name(tok: &str) -> Option<&'static str> {
    match tok {
        "=" => Some("EQ"),
        "<" => Some("LT"),
        ">" => Some("GT"),
        r"\le" | r"\leq" => Some("LE"),
        r"\ge" | r"\geq" => Some("GE"),
        r"\neq" => Some("NE"),
        r"\approx" => Some("APPROX"),
        _ => None,
    }
}

fn is_big_fn(tok: &str) -> bool {
    matches!(
        tok,
        r"\sin"
            | r"\cos"
            | r"\tan"
            | r"\log"
            | r"\ln"
            | r"\exp"
            | r"\lim"
            | r"\sum"
            | r"\prod"
            | r"\int"
            | r"\max"
            | r"\min"
    )
}

#[derive(Clone, Copy, Debug)]
enum AddOp {
    Plus,
    Minus,
    Pm,
}

#[derive(Clone, Copy, Debug)]
enum MulOp {
    Mul,
    Div,
}

#[derive(Clone, Copy, Debug)]
enum ScriptOp {
    Sub,
    Sup,
}

#[derive(Clone, Copy, Debug)]
enum Goal {
    Root,
    Expr,
    Term,
    Power,
    Atom,
}

enum ContFrame {
    RootAfterLhs,
    RootAfterRhs {
        rel_name: &'static str,
        lhs: OrderedTreeNode,
    },
    ExprAfterFirst {
        neg_first: bool,
    },
    ExprAfterNext {
        terms: Vec<OrderedTreeNode>,
        op: AddOp,
    },
    TermLoop {
        factors: Vec<OrderedTreeNode>,
        pending_op: Option<MulOp>,
    },
    TermAfterOver {
        num: OrderedTreeNode,
    },
    PowerLoop {
        base: Option<OrderedTreeNode>,
        sub: Option<OrderedTreeNode>,
        sup: Option<OrderedTreeNode>,
        pending: Option<ScriptOp>,
    },
    GroupClose {
        close_tok: &'static str,
    },
    BinaryFirst {
        op_label: &'static str,
    },
    BinarySecond {
        op_label: &'static str,
        first: OrderedTreeNode,
    },
    SqrtOptDeg,
    SqrtOptRad {
        deg: OrderedTreeNode,
    },
    SqrtRad,
    BigFnLoop {
        fn_name: String,
        sub: Option<OrderedTreeNode>,
        sup: Option<OrderedTreeNode>,
        pending: Option<ScriptOp>,
    },
    BigFnArg {
        fn_name: String,
        sub: Option<OrderedTreeNode>,
        sup: Option<OrderedTreeNode>,
    },
    EnvBody {
        env_name: String,
        rows: Vec<OrderedTreeNode>,
        cur_cells: Vec<OrderedTreeNode>,
        expect_cell: bool,
        saw_sep_in_row: bool,
    },
    EnvDiscardClose,
}

/// Strictly iterative LaTeX parser executing an explicit heap continuation stack (zero
/// Rust call-stack recursion, so nesting depth 5,000+ is guaranteed stack-safe).
fn parse_latex_with_budget(
    tex: &str,
    budget: &mut AstBudget,
    base_depth: usize,
) -> Result<OrderedTreeNode, AstLimitError> {
    let tokens = tokenize_latex(tex);
    budget.check_depth(base_depth)?;
    if tokens.is_empty() {
        return budget.alloc_leaf("EMPTY");
    }

    let mut pos = 0usize;
    let mut depth = base_depth;
    let mut frames: Vec<ContFrame> = Vec::with_capacity(32);
    let mut goal: Option<Goal> = Some(Goal::Root);
    let mut value: Option<OrderedTreeNode> = None;

    let peek = |p: usize| -> Option<&str> { tokens.get(p).map(String::as_str) };

    loop {
        if let Some(g) = goal.take() {
            match g {
                Goal::Root => {
                    frames.push(ContFrame::RootAfterLhs);
                    goal = Some(Goal::Expr);
                }
                Goal::Expr => {
                    budget.check_depth(depth)?;
                    let mut neg_first = false;
                    if peek(pos) == Some("+") {
                        pos += 1;
                    } else if peek(pos) == Some("-") {
                        pos += 1;
                        neg_first = true;
                    }
                    frames.push(ContFrame::ExprAfterFirst { neg_first });
                    goal = Some(Goal::Term);
                }
                Goal::Term => {
                    frames.push(ContFrame::TermLoop {
                        factors: Vec::new(),
                        pending_op: None,
                    });
                    goal = Some(Goal::Power);
                }
                Goal::Power => {
                    frames.push(ContFrame::PowerLoop {
                        base: None,
                        sub: None,
                        sup: None,
                        pending: None,
                    });
                    goal = Some(Goal::Atom);
                }
                Goal::Atom => {
                    let Some(tok) = peek(pos).map(str::to_owned) else {
                        value = Some(budget.alloc_leaf("EMPTY")?);
                        continue;
                    };
                    pos += 1;
                    if tok == "ROW_SEP" {
                        value = Some(budget.alloc_leaf("EMPTY")?);
                    } else if matches!(tok.as_str(), "{" | "(" | "[") {
                        let close_tok = match tok.as_str() {
                            "{" => "}",
                            "(" => ")",
                            _ => "]",
                        };
                        depth += 1;
                        budget.check_depth(depth)?;
                        frames.push(ContFrame::GroupClose { close_tok });
                        goal = Some(Goal::Expr);
                    } else if matches!(tok.as_str(), r"\frac" | r"\dfrac" | r"\tfrac") {
                        depth += 1;
                        budget.check_depth(depth)?;
                        frames.push(ContFrame::BinaryFirst { op_label: "DIV" });
                        goal = Some(Goal::Atom);
                    } else if tok == r"\binom" {
                        depth += 1;
                        budget.check_depth(depth)?;
                        frames.push(ContFrame::BinaryFirst { op_label: "BINOM" });
                        goal = Some(Goal::Atom);
                    } else if tok == r"\sqrt" {
                        depth += 1;
                        budget.check_depth(depth)?;
                        if peek(pos) == Some("[") {
                            pos += 1;
                            frames.push(ContFrame::SqrtOptDeg);
                            goal = Some(Goal::Expr);
                        } else {
                            frames.push(ContFrame::SqrtRad);
                            goal = Some(Goal::Atom);
                        }
                    } else if tok == r"\begin" {
                        depth += 1;
                        budget.check_depth(depth)?;
                        let env_name = if let Some(rest) =
                            peek(pos).and_then(|s| s.strip_prefix("ENVNAME:"))
                        {
                            let nm = rest.to_owned();
                            pos += 1;
                            nm
                        } else {
                            "matrix".to_owned()
                        };
                        if matches!(env_name.as_str(), "array" | "tabular")
                            && peek(pos) == Some("{")
                        {
                            // Skip column alignment spec `{ccc}` iteratively.
                            let mut d_spec = 0usize;
                            while let Some(t) = peek(pos) {
                                pos += 1;
                                if t == "{" {
                                    d_spec += 1;
                                } else if t == "}" {
                                    d_spec = d_spec.saturating_sub(1);
                                    if d_spec == 0 {
                                        break;
                                    }
                                }
                            }
                        }
                        frames.push(ContFrame::EnvBody {
                            env_name,
                            rows: Vec::new(),
                            cur_cells: Vec::new(),
                            expect_cell: true,
                            saw_sep_in_row: false,
                        });
                        // Drive EnvBody directly via sentinel value = None handling below.
                        // Pop and step EnvBody immediately by stepping loop cleanly:
                        value = Some(OrderedTreeNode::leaf("__ENV_ENTER__"));
                    } else if tok.starts_with("NUM:") || tok.starts_with("VAR:") {
                        value = Some(budget.alloc_leaf(tok)?);
                    } else if let Some(rest) = tok.strip_prefix("ENVNAME:") {
                        value = Some(budget.alloc_leaf(rest)?);
                    } else if let Some(cmd_name) = tok.strip_prefix('\\') {
                        if is_big_fn(&tok) {
                            depth += 1;
                            budget.check_depth(depth)?;
                            let fn_name = cmd_name.to_owned();
                            if matches!(peek(pos), Some("_" | "^")) {
                                let op = if peek(pos) == Some("_") {
                                    ScriptOp::Sub
                                } else {
                                    ScriptOp::Sup
                                };
                                pos += 1;
                                frames.push(ContFrame::BigFnLoop {
                                    fn_name,
                                    sub: None,
                                    sup: None,
                                    pending: Some(op),
                                });
                                goal = Some(Goal::Atom);
                            } else {
                                frames.push(ContFrame::BigFnArg {
                                    fn_name,
                                    sub: None,
                                    sup: None,
                                });
                                goal = Some(Goal::Power);
                            }
                        } else {
                            value = Some(budget.alloc_leaf(format!("SYM:{cmd_name}"))?);
                        }
                    } else {
                        value = Some(budget.alloc_leaf(format!("TOK:{tok}"))?);
                    }
                }
            }
            continue;
        }

        let cur_val = value.take().expect("value present when no goal");
        let Some(frame) = frames.pop() else {
            return Ok(cur_val);
        };

        match frame {
            ContFrame::RootAfterLhs => {
                if let Some(rel_name) = peek(pos).and_then(rel_op_name) {
                    pos += 1;
                    frames.push(ContFrame::RootAfterRhs {
                        rel_name,
                        lhs: cur_val,
                    });
                    goal = Some(Goal::Expr);
                } else {
                    value = Some(cur_val);
                }
            }
            ContFrame::RootAfterRhs { rel_name, lhs } => {
                value = Some(budget.alloc_node(format!("REL:{rel_name}"), vec![lhs, cur_val])?);
            }
            ContFrame::ExprAfterFirst { neg_first } => {
                let first = if neg_first {
                    make_neg_ast(cur_val, budget)?
                } else {
                    cur_val
                };
                let terms = vec![first];
                match peek(pos) {
                    Some("+") => {
                        pos += 1;
                        frames.push(ContFrame::ExprAfterNext {
                            terms,
                            op: AddOp::Plus,
                        });
                        goal = Some(Goal::Term);
                    }
                    Some("-") => {
                        pos += 1;
                        frames.push(ContFrame::ExprAfterNext {
                            terms,
                            op: AddOp::Minus,
                        });
                        goal = Some(Goal::Term);
                    }
                    Some(r"\pm") => {
                        pos += 1;
                        frames.push(ContFrame::ExprAfterNext {
                            terms,
                            op: AddOp::Pm,
                        });
                        goal = Some(Goal::Term);
                    }
                    _ => {
                        value = Some(make_add_ast(terms, budget)?);
                    }
                }
            }
            ContFrame::ExprAfterNext { mut terms, op } => {
                match op {
                    AddOp::Plus => terms.push(cur_val),
                    AddOp::Minus => terms.push(make_neg_ast(cur_val, budget)?),
                    AddOp::Pm => {
                        let lhs_cur = terms
                            .pop()
                            .unwrap_or_else(|| OrderedTreeNode::leaf("EMPTY"));
                        terms.push(budget.alloc_node("PM", vec![lhs_cur, cur_val])?);
                    }
                }
                match peek(pos) {
                    Some("+") => {
                        pos += 1;
                        frames.push(ContFrame::ExprAfterNext {
                            terms,
                            op: AddOp::Plus,
                        });
                        goal = Some(Goal::Term);
                    }
                    Some("-") => {
                        pos += 1;
                        frames.push(ContFrame::ExprAfterNext {
                            terms,
                            op: AddOp::Minus,
                        });
                        goal = Some(Goal::Term);
                    }
                    Some(r"\pm") => {
                        pos += 1;
                        frames.push(ContFrame::ExprAfterNext {
                            terms,
                            op: AddOp::Pm,
                        });
                        goal = Some(Goal::Term);
                    }
                    _ => {
                        value = Some(make_add_ast(terms, budget)?);
                    }
                }
            }
            ContFrame::TermLoop {
                mut factors,
                pending_op,
            } => {
                match pending_op {
                    None | Some(MulOp::Mul) => factors.push(cur_val),
                    Some(MulOp::Div) => {
                        let num = make_mul_ast(factors, budget)?;
                        factors = vec![budget.alloc_node("DIV", vec![num, cur_val])?];
                    }
                }
                match peek(pos) {
                    None => {
                        value = Some(make_mul_ast(factors, budget)?);
                    }
                    Some(pk) if is_term_stop(pk) => {
                        value = Some(make_mul_ast(factors, budget)?);
                    }
                    Some("*" | r"\cdot" | r"\times") => {
                        pos += 1;
                        frames.push(ContFrame::TermLoop {
                            factors,
                            pending_op: Some(MulOp::Mul),
                        });
                        goal = Some(Goal::Power);
                    }
                    Some("/" | r"\div") => {
                        pos += 1;
                        frames.push(ContFrame::TermLoop {
                            factors,
                            pending_op: Some(MulOp::Div),
                        });
                        goal = Some(Goal::Power);
                    }
                    Some(r"\over") => {
                        pos += 1;
                        let num = make_mul_ast(factors, budget)?;
                        depth += 1;
                        budget.check_depth(depth)?;
                        frames.push(ContFrame::TermAfterOver { num });
                        goal = Some(Goal::Expr);
                    }
                    _ => {
                        frames.push(ContFrame::TermLoop {
                            factors,
                            pending_op: Some(MulOp::Mul),
                        });
                        goal = Some(Goal::Power);
                    }
                }
            }
            ContFrame::TermAfterOver { num } => {
                depth = depth.saturating_sub(1);
                value = Some(budget.alloc_node("DIV", vec![num, cur_val])?);
            }
            ContFrame::PowerLoop {
                mut base,
                mut sub,
                mut sup,
                pending,
            } => {
                match pending {
                    None => base = Some(cur_val),
                    Some(ScriptOp::Sub) => {
                        depth = depth.saturating_sub(1);
                        sub = Some(cur_val);
                    }
                    Some(ScriptOp::Sup) => {
                        depth = depth.saturating_sub(1);
                        sup = Some(cur_val);
                    }
                }
                if matches!(peek(pos), Some("_" | "^")) {
                    let op = if peek(pos) == Some("_") {
                        ScriptOp::Sub
                    } else {
                        ScriptOp::Sup
                    };
                    pos += 1;
                    depth += 1;
                    budget.check_depth(depth)?;
                    frames.push(ContFrame::PowerLoop {
                        base,
                        sub,
                        sup,
                        pending: Some(op),
                    });
                    goal = Some(Goal::Atom);
                } else {
                    let mut out = base.expect("base parsed");
                    if let Some(sub_n) = sub {
                        out = budget.alloc_node("SUBSCRIPT", vec![out, sub_n])?;
                    }
                    if let Some(sup_n) = sup {
                        out = budget.alloc_node("POW", vec![out, sup_n])?;
                    }
                    value = Some(out);
                }
            }
            ContFrame::GroupClose { close_tok } => {
                depth = depth.saturating_sub(1);
                if peek(pos) == Some(close_tok) {
                    pos += 1;
                }
                value = Some(cur_val);
            }
            ContFrame::BinaryFirst { op_label } => {
                frames.push(ContFrame::BinarySecond {
                    op_label,
                    first: cur_val,
                });
                goal = Some(Goal::Atom);
            }
            ContFrame::BinarySecond { op_label, first } => {
                depth = depth.saturating_sub(1);
                value = Some(budget.alloc_node(op_label, vec![first, cur_val])?);
            }
            ContFrame::SqrtOptDeg => {
                if peek(pos) == Some("]") {
                    pos += 1;
                }
                frames.push(ContFrame::SqrtOptRad { deg: cur_val });
                goal = Some(Goal::Atom);
            }
            ContFrame::SqrtOptRad { deg } => {
                depth = depth.saturating_sub(1);
                value = Some(budget.alloc_node("ROOT", vec![cur_val, deg])?);
            }
            ContFrame::SqrtRad => {
                depth = depth.saturating_sub(1);
                value = Some(budget.alloc_node("SQRT", vec![cur_val])?);
            }
            ContFrame::BigFnLoop {
                fn_name,
                mut sub,
                mut sup,
                pending,
            } => {
                match pending {
                    Some(ScriptOp::Sub) => sub = Some(cur_val),
                    Some(ScriptOp::Sup) => sup = Some(cur_val),
                    None => {}
                }
                if matches!(peek(pos), Some("_" | "^")) {
                    let op = if peek(pos) == Some("_") {
                        ScriptOp::Sub
                    } else {
                        ScriptOp::Sup
                    };
                    pos += 1;
                    frames.push(ContFrame::BigFnLoop {
                        fn_name,
                        sub,
                        sup,
                        pending: Some(op),
                    });
                    goal = Some(Goal::Atom);
                } else {
                    frames.push(ContFrame::BigFnArg { fn_name, sub, sup });
                    goal = Some(Goal::Power);
                }
            }
            ContFrame::BigFnArg { fn_name, sub, sup } => {
                depth = depth.saturating_sub(1);
                let mut kids = Vec::new();
                if let Some(s) = sub {
                    kids.push(s);
                }
                if let Some(s) = sup {
                    kids.push(s);
                }
                kids.push(cur_val);
                value = Some(budget.alloc_node(format!("FN:{fn_name}"), kids)?);
            }
            ContFrame::EnvBody {
                env_name,
                mut rows,
                mut cur_cells,
                mut expect_cell,
                mut saw_sep_in_row,
            } => {
                if cur_val.label != "__ENV_ENTER__" {
                    cur_cells.push(cur_val);
                    expect_cell = false;
                }
                let mut need_cell_expr = false;
                while let Some(pk) = peek(pos) {
                    if pk == r"\end" {
                        break;
                    }
                    if pk == "&" {
                        pos += 1;
                        if expect_cell {
                            cur_cells.push(budget.alloc_leaf("EMPTY")?);
                        }
                        expect_cell = true;
                        saw_sep_in_row = true;
                        continue;
                    }
                    if pk == "ROW_SEP" {
                        pos += 1;
                        if expect_cell && (!cur_cells.is_empty() || saw_sep_in_row) {
                            cur_cells.push(budget.alloc_leaf("EMPTY")?);
                        }
                        if !cur_cells.is_empty() {
                            let row_node =
                                budget.alloc_node("ROW", std::mem::take(&mut cur_cells))?;
                            rows.push(row_node);
                        }
                        expect_cell = true;
                        saw_sep_in_row = false;
                        continue;
                    }
                    need_cell_expr = true;
                    break;
                }
                if need_cell_expr {
                    frames.push(ContFrame::EnvBody {
                        env_name,
                        rows,
                        cur_cells,
                        expect_cell,
                        saw_sep_in_row,
                    });
                    goal = Some(Goal::Expr);
                } else {
                    if expect_cell && saw_sep_in_row {
                        cur_cells.push(budget.alloc_leaf("EMPTY")?);
                    }
                    if !cur_cells.is_empty() {
                        let row_node = budget.alloc_node("ROW", cur_cells)?;
                        rows.push(row_node);
                    }
                    if peek(pos) == Some(r"\end") {
                        pos += 1;
                        if peek(pos).is_some_and(|s| s.starts_with("ENVNAME:")) {
                            pos += 1;
                        } else if peek(pos) == Some("{") {
                            frames.push(ContFrame::EnvDiscardClose);
                            // We'll emit the ENV node after discarding `{env}`; instead skip iteratively:
                            let mut d = 0usize;
                            while let Some(t) = peek(pos) {
                                pos += 1;
                                if t == "{" {
                                    d += 1;
                                } else if t == "}" {
                                    d = d.saturating_sub(1);
                                    if d == 0 {
                                        break;
                                    }
                                }
                            }
                            frames.pop();
                        }
                    }
                    depth = depth.saturating_sub(1);
                    value = Some(budget.alloc_node(format!("ENV:{env_name}"), rows)?);
                }
            }
            ContFrame::EnvDiscardClose => {
                value = Some(cur_val);
            }
        }
    }
}

// ===========================================================================
// Strictly Iterative Bounded MathML Arena Parser
// ===========================================================================

#[derive(Debug)]
struct MmlElement {
    tag: String,
    attrs: Vec<(String, String)>,
    text: String,
    children: Vec<usize>,
}

impl MmlElement {
    fn attr(&self, name: &str) -> Option<&str> {
        self.attrs
            .iter()
            .find_map(|(k, v)| k.eq_ignore_ascii_case(name).then_some(v.as_str()))
    }
}

struct MmlArena {
    nodes: Vec<MmlElement>,
    math_root: usize,
}

impl MmlArena {
    fn has_text(&self) -> bool {
        self.nodes.iter().any(|n| !n.text.trim().is_empty())
    }

    /// Iterative text collection within a subtree.
    fn iter_text(&self, root_idx: usize) -> String {
        let mut out = String::new();
        let mut stack = vec![root_idx];
        while let Some(idx) = stack.pop() {
            let el = &self.nodes[idx];
            if !el.text.is_empty() {
                out.push_str(&el.text);
            }
            for &ch in el.children.iter().rev() {
                stack.push(ch);
            }
        }
        out
    }
}

fn parse_xml_attrs(raw: &str) -> Vec<(String, String)> {
    let mut attrs = Vec::new();
    let bytes = raw.as_bytes();
    let n = bytes.len();
    let mut i = 0usize;
    while i < n {
        while i < n && bytes[i].is_ascii_whitespace() {
            i += 1;
        }
        let k_start = i;
        while i < n && !bytes[i].is_ascii_whitespace() && bytes[i] != b'=' && bytes[i] != b'/' {
            i += 1;
        }
        if i == k_start {
            i += 1;
            continue;
        }
        let key = raw[k_start..i].to_ascii_lowercase();
        while i < n && bytes[i].is_ascii_whitespace() {
            i += 1;
        }
        let val = if i < n && bytes[i] == b'=' {
            i += 1;
            while i < n && bytes[i].is_ascii_whitespace() {
                i += 1;
            }
            if i < n && (bytes[i] == b'"' || bytes[i] == b'\'') {
                let quote = bytes[i];
                i += 1;
                let v_start = i;
                while i < n && bytes[i] != quote {
                    i += 1;
                }
                let v = raw[v_start..i].to_owned();
                if i < n {
                    i += 1;
                }
                v
            } else {
                let v_start = i;
                while i < n && !bytes[i].is_ascii_whitespace() {
                    i += 1;
                }
                raw[v_start..i].to_owned()
            }
        } else {
            String::new()
        };
        attrs.push((key, val));
    }
    attrs
}

fn unescape_xml_entities(s: &str) -> String {
    if !s.contains('&') {
        return s.to_owned();
    }
    s.replace("&lt;", "<")
        .replace("&gt;", ">")
        .replace("&amp;", "&")
        .replace("&quot;", "\"")
        .replace("&apos;", "'")
        .replace("&#x2212;", "−")
        .replace("&minus;", "−")
}

/// Strictly iterative bounded MathML tag scanner. Immediately fails closed with
/// `MAX_DEPTH_EXCEEDED` or `MAX_NODES_EXCEEDED` in `O(max_depth)` time & `O(1)` call stack.
fn parse_mathml_arena(
    raw: &str,
    max_depth: usize,
    max_nodes: usize,
) -> Result<MmlArena, AstLimitError> {
    let Some(math_pos) = raw.to_ascii_lowercase().find("<math") else {
        return Err(AstLimitError("missing_math_root"));
    };
    let slice = &raw[math_pos..];
    let bytes = slice.as_bytes();
    let n = bytes.len();
    let mut nodes: Vec<MmlElement> = Vec::new();
    let mut open_stack: Vec<usize> = Vec::new();
    let mut i = 0usize;

    while i < n {
        if bytes[i] == b'<' {
            // Skip XML comments
            if slice[i..].starts_with("<!--") {
                if let Some(end_rel) = slice[i + 4..].find("-->") {
                    i = i + 4 + end_rel + 3;
                    continue;
                }
                break;
            }
            let Some(gt_rel) = slice[i + 1..].find('>') else {
                break;
            };
            let tag_content = slice[i + 1..i + 1 + gt_rel].trim();
            i = i + 1 + gt_rel + 1;
            if tag_content.is_empty()
                || tag_content.starts_with('!')
                || tag_content.starts_with('?')
            {
                continue;
            }
            if let Some(close_name_raw) = tag_content.strip_prefix('/') {
                let close_name = close_name_raw
                    .split_whitespace()
                    .next()
                    .unwrap_or("")
                    .rsplit(':')
                    .next()
                    .unwrap_or("")
                    .to_ascii_lowercase();
                if let Some(pos_match) = open_stack
                    .iter()
                    .rposition(|&idx| nodes[idx].tag == close_name)
                {
                    open_stack.truncate(pos_match);
                    if open_stack.is_empty() {
                        break;
                    }
                }
                continue;
            }

            let self_closing = tag_content.ends_with('/');
            let inner = tag_content.trim_end_matches('/').trim();
            let mut split_idx = inner.len();
            for (idx_b, b) in inner.bytes().enumerate() {
                if b.is_ascii_whitespace() {
                    split_idx = idx_b;
                    break;
                }
            }
            let raw_tag = &inner[..split_idx];
            let local_tag = raw_tag
                .rsplit(':')
                .next()
                .unwrap_or(raw_tag)
                .to_ascii_lowercase();
            let attrs = if split_idx < inner.len() {
                parse_xml_attrs(&inner[split_idx..])
            } else {
                Vec::new()
            };

            let depth = open_stack.len();
            if depth > max_depth {
                return Err(AstLimitError("MAX_DEPTH_EXCEEDED"));
            }
            if nodes.len() >= max_nodes {
                return Err(AstLimitError("MAX_NODES_EXCEEDED"));
            }
            let new_idx = nodes.len();
            nodes.push(MmlElement {
                tag: local_tag,
                attrs,
                text: String::new(),
                children: Vec::new(),
            });
            if let Some(&parent_idx) = open_stack.last() {
                nodes[parent_idx].children.push(new_idx);
            }
            if !self_closing {
                open_stack.push(new_idx);
            } else if open_stack.is_empty() {
                break;
            }
        } else {
            let start = i;
            while i < n && bytes[i] != b'<' {
                i += 1;
            }
            if let Some(&cur_idx) = open_stack.last() {
                let txt = unescape_xml_entities(&slice[start..i]);
                nodes[cur_idx].text.push_str(&txt);
            }
        }
    }

    if nodes.is_empty() {
        return Err(AstLimitError("missing_math_root"));
    }
    Ok(MmlArena {
        nodes,
        math_root: 0,
    })
}

fn fence_to_matrix_env(open_d: &str, close_d: &str) -> Option<&'static str> {
    match (open_d, close_d) {
        ("(", ")") => Some("pmatrix"),
        ("[", "]") => Some("bmatrix"),
        ("{", "}") => Some("Bmatrix"),
        ("|", "|") => Some("vmatrix"),
        ("‖", "‖") | (r"\|", r"\|") => Some("Vmatrix"),
        _ => None,
    }
}

fn is_lim_op_label(label: &str) -> bool {
    matches!(
        label,
        "OP:∑"
            | r"OP:\sum"
            | "SYM:sum"
            | "OP:∏"
            | r"OP:\prod"
            | "SYM:prod"
            | "OP:∫"
            | r"OP:\int"
            | "SYM:int"
            | "SYM:lim"
    )
}

fn mml_row_to_ast(
    arena: &MmlArena,
    child_indices: &[usize],
    child_asts: &[Option<OrderedTreeNode>],
    budget: &mut AstBudget,
    depth: usize,
) -> Result<OrderedTreeNode, AstLimitError> {
    budget.check_depth(depth)?;
    if child_indices.is_empty() {
        return budget.alloc_leaf("EMPTY");
    }
    if child_indices.len() == 1
        && let Some(only) = &child_asts[child_indices[0]]
        && !only.label.starts_with("MML_LIMOP:")
    {
        return Ok(only.clone());
    }
    let mut tex_parts: Vec<String> = Vec::new();
    let n_ch = child_indices.len();
    let mut idx = 0usize;
    while idx < n_ch {
        let cid = child_indices[idx];
        let el = &arena.nodes[cid];
        let txt = arena.iter_text(cid);
        let txt_trim = txt.trim();
        if idx + 2 < n_ch
            && el.tag == "mo"
            && arena.nodes[child_indices[idx + 1]].tag == "mtable"
            && arena.nodes[child_indices[idx + 2]].tag == "mo"
        {
            let close_txt = arena.iter_text(child_indices[idx + 2]);
            if let Some(env_nm) = fence_to_matrix_env(txt_trim, close_txt.trim())
                && let Some(mat_ast) = &child_asts[child_indices[idx + 1]]
            {
                let fenced =
                    budget.alloc_node(format!("ENV:{env_nm}"), mat_ast.children.clone())?;
                tex_parts.push(ast_to_latex(&fenced));
                idx += 3;
                continue;
            }
        }
        if matches!(el.tag.as_str(), "mi" | "mn" | "mo") && !txt_trim.is_empty() {
            if el.tag == "mi" {
                if let Some(g) = greek_to_tex(txt_trim) {
                    tex_parts.push(g.to_owned());
                } else if matches!(
                    txt_trim,
                    "sin" | "cos" | "tan" | "log" | "ln" | "exp" | "lim" | "max" | "min"
                ) {
                    tex_parts.push(format!("\\{txt_trim}"));
                } else {
                    tex_parts.push(normalize_mml_op(txt_trim).to_owned());
                }
            } else {
                tex_parts.push(normalize_mml_op(txt_trim).to_owned());
            }
        } else if let Some(sub_ast) = &child_asts[cid] {
            let rendered = ast_to_latex(sub_ast);
            if !rendered.is_empty() {
                tex_parts.push(rendered);
            }
        }
        idx += 1;
    }
    let joined = tex_parts.join(" ");
    parse_latex_with_budget(&joined, budget, depth)
}

/// Strictly iterative post-order MathML -> Canonical Operator-AST conversion.
fn convert_mathml_arena_to_ast(
    arena: &MmlArena,
    max_depth: usize,
    max_nodes: usize,
) -> Result<OrderedTreeNode, AstLimitError> {
    let mut budget = AstBudget::new(max_depth, max_nodes);
    let mut results: Vec<Option<OrderedTreeNode>> = vec![None; arena.nodes.len()];
    let mut stack: Vec<(usize, usize, bool)> = vec![(arena.math_root, 0, false)];

    while let Some((idx, depth, expanded)) = stack.pop() {
        budget.check_depth(depth)?;
        let el = &arena.nodes[idx];

        // Short-circuit `<semantics>` with TeX `<annotation>` before traversing children.
        if !expanded && el.tag == "semantics" && !el.children.is_empty() {
            for &ch_idx in &el.children {
                let ch = &arena.nodes[ch_idx];
                if ch.tag == "annotation"
                    && ch
                        .attr("encoding")
                        .is_some_and(|e| e.to_ascii_lowercase().contains("tex"))
                {
                    let tex = arena.iter_text(ch_idx);
                    if !tex.trim().is_empty() {
                        results[idx] =
                            Some(parse_latex_with_budget(tex.trim(), &mut budget, depth)?);
                        break;
                    }
                }
            }
            if results[idx].is_some() {
                continue;
            }
        }

        if !expanded && !el.children.is_empty() {
            stack.push((idx, depth, true));
            for &ch_idx in el.children.iter().rev() {
                stack.push((ch_idx, depth + 1, false));
            }
            continue;
        }

        let ast_node = match el.tag.as_str() {
            "semantics" if !el.children.is_empty() => results[el.children[0]]
                .clone()
                .unwrap_or_else(|| OrderedTreeNode::leaf("EMPTY")),
            "math" | "mrow" | "mstyle" | "mpadded" => {
                mml_row_to_ast(arena, &el.children, &results, &mut budget, depth + 1)?
            }
            "mtable" => {
                let mut m_rows = Vec::new();
                for &r_idx in &el.children {
                    let r_el = &arena.nodes[r_idx];
                    if matches!(r_el.tag.as_str(), "mtr" | "mlabeledtr") {
                        let start =
                            usize::from(r_el.tag == "mlabeledtr" && !r_el.children.is_empty());
                        let tds: Vec<OrderedTreeNode> = r_el.children[start..]
                            .iter()
                            .map(|&td| {
                                results[td]
                                    .clone()
                                    .unwrap_or_else(|| OrderedTreeNode::leaf("EMPTY"))
                            })
                            .collect();
                        m_rows.push(budget.alloc_node("ROW", tds)?);
                    }
                }
                budget.alloc_node("ENV:matrix", m_rows)?
            }
            "mtr" => {
                let tds: Vec<OrderedTreeNode> = el
                    .children
                    .iter()
                    .map(|&c| {
                        results[c]
                            .clone()
                            .unwrap_or_else(|| OrderedTreeNode::leaf("EMPTY"))
                    })
                    .collect();
                budget.alloc_node("ROW", tds)?
            }
            "mtd" => {
                if !el.children.is_empty() {
                    mml_row_to_ast(arena, &el.children, &results, &mut budget, depth + 1)?
                } else {
                    let txt = arena.iter_text(idx);
                    if txt.trim().is_empty() {
                        budget.alloc_leaf("EMPTY")?
                    } else {
                        parse_latex_with_budget(txt.trim(), &mut budget, depth + 1)?
                    }
                }
            }
            "mfenced" => {
                let open_d = el.attr("open").unwrap_or("(").trim();
                let close_d = el.attr("close").unwrap_or(")").trim();
                if el.children.len() == 1 && arena.nodes[el.children[0]].tag == "mtable" {
                    let mut mat_ast = results[el.children[0]]
                        .clone()
                        .unwrap_or_else(|| OrderedTreeNode::leaf("EMPTY"));
                    let env_nm = fence_to_matrix_env(open_d, close_d).unwrap_or("matrix");
                    budget.alloc_node(
                        format!("ENV:{env_nm}"),
                        std::mem::take(&mut mat_ast.children),
                    )?
                } else {
                    let seps: Vec<char> = el.attr("separators").unwrap_or(",").chars().collect();
                    let mut parts = Vec::new();
                    for (idx_c, &ch_idx) in el.children.iter().enumerate() {
                        if idx_c > 0 && !seps.is_empty() {
                            parts.push(seps[(idx_c - 1).min(seps.len() - 1)].to_string());
                        }
                        if let Some(ch_ast) = &results[ch_idx] {
                            parts.push(ast_to_latex(ch_ast));
                        }
                    }
                    let expr = format!("{open_d} {} {close_d}", parts.join(" "));
                    parse_latex_with_budget(&expr, &mut budget, depth + 1)?
                }
            }
            "mfrac" if el.children.len() >= 2 => {
                let a = results[el.children[0]]
                    .clone()
                    .unwrap_or_else(|| OrderedTreeNode::leaf("EMPTY"));
                let b = results[el.children[1]]
                    .clone()
                    .unwrap_or_else(|| OrderedTreeNode::leaf("EMPTY"));
                budget.alloc_node("DIV", vec![a, b])?
            }
            "msqrt" => {
                let inner = mml_row_to_ast(arena, &el.children, &results, &mut budget, depth + 1)?;
                budget.alloc_node("SQRT", vec![inner])?
            }
            "mroot" if el.children.len() >= 2 => {
                let a = results[el.children[0]]
                    .clone()
                    .unwrap_or_else(|| OrderedTreeNode::leaf("EMPTY"));
                let b = results[el.children[1]]
                    .clone()
                    .unwrap_or_else(|| OrderedTreeNode::leaf("EMPTY"));
                budget.alloc_node("ROOT", vec![a, b])?
            }
            "msup" | "mover" if el.children.len() >= 2 => {
                let b_ast = results[el.children[0]]
                    .clone()
                    .unwrap_or_else(|| OrderedTreeNode::leaf("EMPTY"));
                let s_ast = results[el.children[1]]
                    .clone()
                    .unwrap_or_else(|| OrderedTreeNode::leaf("EMPTY"));
                if is_lim_op_label(&b_ast.label) {
                    let raw_op = b_ast.label.split_once(':').map_or("", |(_, r)| r);
                    let op_tex = normalize_mml_op(raw_op);
                    let op_cmd = if op_tex.starts_with('\\') {
                        op_tex.to_owned()
                    } else {
                        format!("\\{op_tex}")
                    };
                    let empty = budget.alloc_leaf("EMPTY")?;
                    budget.alloc_node(format!("MML_LIMOP:{op_cmd}"), vec![empty, s_ast])?
                } else {
                    budget.alloc_node("POW", vec![b_ast, s_ast])?
                }
            }
            "msub" | "munder" if el.children.len() >= 2 => {
                let b_ast = results[el.children[0]]
                    .clone()
                    .unwrap_or_else(|| OrderedTreeNode::leaf("EMPTY"));
                let sub_ast = results[el.children[1]]
                    .clone()
                    .unwrap_or_else(|| OrderedTreeNode::leaf("EMPTY"));
                if is_lim_op_label(&b_ast.label) {
                    let raw_op = b_ast.label.split_once(':').map_or("", |(_, r)| r);
                    let op_tex = normalize_mml_op(raw_op);
                    let op_cmd = if op_tex.starts_with('\\') {
                        op_tex.to_owned()
                    } else {
                        format!("\\{op_tex}")
                    };
                    let empty = budget.alloc_leaf("EMPTY")?;
                    budget.alloc_node(format!("MML_LIMOP:{op_cmd}"), vec![sub_ast, empty])?
                } else {
                    budget.alloc_node("SUBSCRIPT", vec![b_ast, sub_ast])?
                }
            }
            "msubsup" | "munderover" if el.children.len() >= 3 => {
                let b_ast = results[el.children[0]]
                    .clone()
                    .unwrap_or_else(|| OrderedTreeNode::leaf("EMPTY"));
                let sub_ast = results[el.children[1]]
                    .clone()
                    .unwrap_or_else(|| OrderedTreeNode::leaf("EMPTY"));
                let sup_ast = results[el.children[2]]
                    .clone()
                    .unwrap_or_else(|| OrderedTreeNode::leaf("EMPTY"));
                if is_lim_op_label(&b_ast.label) {
                    let raw_op = b_ast.label.split_once(':').map_or("", |(_, r)| r);
                    let op_tex = normalize_mml_op(raw_op);
                    let op_cmd = if op_tex.starts_with('\\') {
                        op_tex.to_owned()
                    } else {
                        format!("\\{op_tex}")
                    };
                    budget.alloc_node(format!("MML_LIMOP:{op_cmd}"), vec![sub_ast, sup_ast])?
                } else {
                    let sub = budget.alloc_node("SUBSCRIPT", vec![b_ast, sub_ast])?;
                    budget.alloc_node("POW", vec![sub, sup_ast])?
                }
            }
            "apply" if !el.children.is_empty() => {
                let op_tag = arena.nodes[el.children[0]].tag.as_str();
                let args: Vec<OrderedTreeNode> = el.children[1..]
                    .iter()
                    .map(|&c| {
                        results[c]
                            .clone()
                            .unwrap_or_else(|| OrderedTreeNode::leaf("EMPTY"))
                    })
                    .collect();
                match op_tag {
                    "minus" if args.len() == 1 => make_neg_ast(args[0].clone(), &mut budget)?,
                    "minus" if args.len() >= 2 => {
                        let mut terms = vec![args[0].clone()];
                        for a in args.into_iter().skip(1) {
                            terms.push(make_neg_ast(a, &mut budget)?);
                        }
                        make_add_ast(terms, &mut budget)?
                    }
                    "plus" => make_add_ast(args, &mut budget)?,
                    "times" => make_mul_ast(args, &mut budget)?,
                    "divide" => budget.alloc_node("DIV", args)?,
                    "power" => budget.alloc_node("POW", args)?,
                    "eq" => budget.alloc_node("REL:EQ", args)?,
                    other => budget.alloc_node(format!("APPLY:{other}"), args)?,
                }
            }
            "mi" | "ci" => {
                let txt = arena.iter_text(idx);
                let trimmed = txt.trim();
                if let Some(g) = greek_to_tex(trimmed) {
                    budget.alloc_leaf(format!("SYM:{}", &g[1..]))?
                } else if trimmed.chars().count() == 1 {
                    budget.alloc_leaf(format!("VAR:{trimmed}"))?
                } else {
                    budget.alloc_leaf(format!("SYM:{trimmed}"))?
                }
            }
            "mn" | "cn" => {
                let txt = arena.iter_text(idx);
                budget.alloc_leaf(format!("NUM:{}", txt.trim()))?
            }
            "mo" => {
                let txt = arena.iter_text(idx);
                budget.alloc_leaf(format!("OP:{}", txt.trim()))?
            }
            _ => {
                if !el.children.is_empty() {
                    mml_row_to_ast(arena, &el.children, &results, &mut budget, depth + 1)?
                } else {
                    let txt = arena.iter_text(idx);
                    let trimmed = txt.trim();
                    if trimmed.is_empty() {
                        budget.alloc_leaf("EMPTY")?
                    } else {
                        budget.alloc_leaf(format!("TOK:{trimmed}"))?
                    }
                }
            }
        };
        results[idx] = Some(ast_node);
    }

    Ok(results[arena.math_root]
        .take()
        .unwrap_or_else(|| OrderedTreeNode::leaf("EMPTY")))
}

/// Parse LaTeX or Presentation/Content MathML into a canonical operator AST with strict
/// depth (`64`) and node (`4096`) limits (`F-ORACLES-02` stack-overflow immune).
#[must_use]
pub fn parse_formula_to_canonical_ast(formula_or_mathml: &str) -> OrderedTreeNode {
    parse_formula_to_canonical_ast_with_limits(
        formula_or_mathml,
        MAX_FORMULA_AST_DEPTH,
        MAX_FORMULA_AST_NODES,
    )
}

/// Parse LaTeX or MathML into a canonical operator AST with explicit depth and node limits.
#[must_use]
pub fn parse_formula_to_canonical_ast_with_limits(
    formula_or_mathml: &str,
    max_depth: usize,
    max_nodes: usize,
) -> OrderedTreeNode {
    let s = formula_or_mathml.trim();
    let res = if s.starts_with("<math") || s.contains("<math") {
        parse_mathml_arena(s, max_depth, max_nodes)
            .and_then(|arena| convert_mathml_arena_to_ast(&arena, max_depth, max_nodes))
    } else {
        let mut budget = AstBudget::new(max_depth, max_nodes);
        parse_latex_with_budget(s, &mut budget, 0)
    };
    match res {
        Ok(node) => node,
        Err(AstLimitError(reason)) => OrderedTreeNode::leaf(format!("PARSE_ERROR:{reason}")),
    }
}

/// Combined Tier-1 + Tier-2 Math AST evaluation output.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct MathAstMetrics {
    pub tier1_valid: bool,
    pub tier1_reason: String,
    pub tier2_ast_similarity: f64,
    pub exact_ast_match: bool,
    pub status: String,
    pub error: Option<String>,
    pub candidate_ast: String,
    pub reference_ast: String,
}

/// Evaluate Tier-1 syntax and Tier-2 Zhang-Shasha canonical operator-AST similarity.
#[must_use]
pub fn evaluate_math_tier2_ast(candidate_formula: &str, reference_formula: &str) -> MathAstMetrics {
    let (tier1_valid, tier1_reason) = validate_latex_tier1_syntax(candidate_formula);
    let ast_cand = parse_formula_to_canonical_ast(candidate_formula);
    let ast_ref = parse_formula_to_canonical_ast(reference_formula);
    let cand_key = ast_sort_key(&ast_cand);
    let ref_key = ast_sort_key(&ast_ref);

    if ast_cand.label.starts_with("PARSE_ERROR:") || ast_ref.label.starts_with("PARSE_ERROR:") {
        let err = if ast_cand.label.starts_with("PARSE_ERROR:") {
            ast_cand.label.clone()
        } else {
            ast_ref.label.clone()
        };
        return MathAstMetrics {
            tier1_valid,
            tier1_reason,
            tier2_ast_similarity: 0.0,
            exact_ast_match: false,
            status: "PARSE_ERROR".to_owned(),
            error: Some(err),
            candidate_ast: cand_key,
            reference_ast: ref_key,
        };
    }

    let sim = zhang_shasha_similarity(Some(&ast_cand), Some(&ast_ref));
    MathAstMetrics {
        tier1_valid,
        tier1_reason,
        tier2_ast_similarity: sim,
        exact_ast_match: cand_key == ref_key,
        status: "OK".to_owned(),
        error: None,
        candidate_ast: cand_key,
        reference_ast: ref_key,
    }
}

// ===========================================================================
// Pure-Rust Visual CDM (PNM Decode, Glyph BBox, 24x24 IoU, Hungarian, Affine RANSAC)
// ===========================================================================

/// Simple owned RGB24 image buffer (`height * width * 3` bytes).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RgbImage {
    pub width: usize,
    pub height: usize,
    pub data: Vec<u8>,
}

impl RgbImage {
    #[must_use]
    pub fn filled(width: usize, height: usize, rgb: (u8, u8, u8)) -> Self {
        let mut data = Vec::with_capacity(width * height * 3);
        for _ in 0..(width * height) {
            data.push(rgb.0);
            data.push(rgb.1);
            data.push(rgb.2);
        }
        Self {
            width,
            height,
            data,
        }
    }

    #[inline]
    #[must_use]
    pub fn pixel(&self, r: usize, c: usize) -> (u8, u8, u8) {
        let off = (r * self.width + c) * 3;
        (self.data[off], self.data[off + 1], self.data[off + 2])
    }

    #[inline]
    pub fn set_pixel(&mut self, r: usize, c: usize, rgb: (u8, u8, u8)) {
        if r < self.height && c < self.width {
            let off = (r * self.width + c) * 3;
            self.data[off] = rgb.0;
            self.data[off + 1] = rgb.1;
            self.data[off + 2] = rgb.2;
        }
    }
}

/// Decode binary Netpbm (`P5` PGM or `P6` PPM) raster bytes into `RgbImage`.
#[must_use]
pub fn decode_pnm_to_rgb(pnm_bytes: &[u8]) -> Option<RgbImage> {
    if pnm_bytes.len() < 7 || (&pnm_bytes[..2] != b"P5" && &pnm_bytes[..2] != b"P6") {
        return None;
    }
    let is_p5 = &pnm_bytes[..2] == b"P5";
    let mut idx = 2usize;
    let n = pnm_bytes.len();
    let mut tokens: Vec<usize> = Vec::with_capacity(3);
    while tokens.len() < 3 && idx < n {
        while idx < n && pnm_bytes[idx].is_ascii_whitespace() {
            idx += 1;
        }
        if idx < n && pnm_bytes[idx] == b'#' {
            while idx < n && pnm_bytes[idx] != b'\n' {
                idx += 1;
            }
            continue;
        }
        let start = idx;
        while idx < n && !pnm_bytes[idx].is_ascii_whitespace() {
            idx += 1;
        }
        if idx > start {
            let val = std::str::from_utf8(&pnm_bytes[start..idx])
                .ok()?
                .parse::<usize>()
                .ok()?;
            tokens.push(val);
        }
    }
    if tokens.len() < 3 {
        return None;
    }
    let (w, h) = (tokens[0], tokens[1]);
    idx += 1;
    if w == 0 || h == 0 || idx > n {
        return None;
    }
    if is_p5 {
        let need = w.checked_mul(h)?;
        if n - idx < need {
            return None;
        }
        let mut data = Vec::with_capacity(need * 3);
        for &g in &pnm_bytes[idx..idx + need] {
            data.push(g);
            data.push(g);
            data.push(g);
        }
        Some(RgbImage {
            width: w,
            height: h,
            data,
        })
    } else {
        let need = w.checked_mul(h)?.checked_mul(3)?;
        if n - idx < need {
            return None;
        }
        Some(RgbImage {
            width: w,
            height: h,
            data: pnm_bytes[idx..idx + need].to_vec(),
        })
    }
}

#[derive(Clone, Debug)]
pub struct GlyphBox {
    pub bbox: (usize, usize, usize, usize),
    pub bitmap: [u8; 24 * 24],
    pub rgb: (u8, u8, u8),
    pub norm_pos: (f64, f64),
    pub canvas_pos: (f64, f64),
    pub crop_center: (f64, f64),
    pub order_idx: usize,
}

fn resample_mask_24x24(mask: &[bool], mh: usize, mw: usize) -> [u8; 24 * 24] {
    let mut out = [0u8; 24 * 24];
    if mh == 0 || mw == 0 {
        return out;
    }
    let side = mh.max(mw);
    let mut sq = vec![false; side * side];
    let y_off = (side - mh) / 2;
    let x_off = (side - mw) / 2;
    for r in 0..mh {
        for c in 0..mw {
            if mask[r * mw + c] {
                sq[(y_off + r) * side + (x_off + c)] = true;
            }
        }
    }
    if side <= 24 {
        for r in 0..24 {
            let sy = (((r as f64) * ((side as f64) - 1e-6) / 23.0) as usize).min(side - 1);
            for c in 0..24 {
                let sx = (((c as f64) * ((side as f64) - 1e-6) / 23.0) as usize).min(side - 1);
                if sq[sy * side + sx] {
                    out[r * 24 + c] = 255;
                }
            }
        }
    } else {
        for sy in 0..side {
            for sx in 0..side {
                if sq[sy * side + sx] {
                    let by = ((sy * 24) / side).min(23);
                    let bx = ((sx * 24) / side).min(23);
                    out[by * 24 + bx] = 255;
                }
            }
        }
    }
    out
}

fn bitmap_iou(a: &[u8; 24 * 24], b: &[u8; 24 * 24]) -> f64 {
    let mut inter = 0usize;
    let mut union = 0usize;
    for i in 0..(24 * 24) {
        let ba = a[i] > 0;
        let bb = b[i] > 0;
        if ba && bb {
            inter += 1;
            union += 1;
        } else if ba || bb {
            union += 1;
        }
    }
    if union == 0 {
        0.0
    } else {
        inter as f64 / union as f64
    }
}

/// Extract chromatic connected-component glyph boxes from a rendered formula raster.
#[must_use]
pub fn extract_cdm_glyph_boxes(img: &RgbImage, pad: usize) -> Vec<GlyphBox> {
    if img.width == 0 || img.height == 0 {
        return Vec::new();
    }
    let mut min_r = usize::MAX;
    let mut max_r = 0usize;
    let mut min_c = usize::MAX;
    let mut max_c = 0usize;
    for r in 0..img.height {
        for c in 0..img.width {
            let (pr, pg, pb) = img.pixel(r, c);
            if pr.min(pg).min(pb) < 235 {
                min_r = min_r.min(r);
                max_r = max_r.max(r);
                min_c = min_c.min(c);
                max_c = max_c.max(c);
            }
        }
    }
    if min_r == usize::MAX {
        return Vec::new();
    }
    let oy = min_r.saturating_sub(pad);
    let y1 = (max_r + 1 + pad).min(img.height);
    let ox = min_c.saturating_sub(pad);
    let x1 = (max_c + 1 + pad).min(img.width);
    let ch = y1 - oy;
    let cw = x1 - ox;

    type RawComp = (
        usize,
        usize,
        usize,
        usize,
        Vec<(usize, usize)>,
        (u8, u8, u8),
    );
    type MergedItem = (usize, usize, usize, usize, [u8; 24 * 24], (u8, u8, u8));

    let mut visited = vec![false; ch * cw];
    let mut comps: Vec<RawComp> = Vec::new();

    for r in 0..ch {
        for c in 0..cw {
            let p = img.pixel(oy + r, ox + c);
            if p.0.min(p.1).min(p.2) >= 235 || visited[r * cw + c] {
                continue;
            }
            visited[r * cw + c] = true;
            let mut stack = vec![(r, c)];
            let mut pts = Vec::new();
            let (mut rmin, mut rmax, mut cmin, mut cmax) = (r, r, c, c);
            while let Some((cr, cc)) = stack.pop() {
                pts.push((cr, cc));
                rmin = rmin.min(cr);
                rmax = rmax.max(cr);
                cmin = cmin.min(cc);
                cmax = cmax.max(cc);
                for dr in -1isize..=1 {
                    for dc in -1isize..=1 {
                        let nr = cr as isize + dr;
                        let nc = cc as isize + dc;
                        if nr >= 0 && nr < ch as isize && nc >= 0 && nc < cw as isize {
                            let (nr, nc) = (nr as usize, nc as usize);
                            if !visited[nr * cw + nc] {
                                let np = img.pixel(oy + nr, ox + nc);
                                if np.0.min(np.1).min(np.2) < 235
                                    && np
                                        .0
                                        .abs_diff(p.0)
                                        .max(np.1.abs_diff(p.1))
                                        .max(np.2.abs_diff(p.2))
                                        <= 32
                                {
                                    visited[nr * cw + nc] = true;
                                    stack.push((nr, nc));
                                }
                            }
                        }
                    }
                }
            }
            comps.push((cmin, rmin, cmax, rmax, pts, p));
        }
    }

    let mut merged_flags = vec![false; comps.len()];
    let mut raw_items: Vec<MergedItem> = Vec::new();
    let max_horiz_gap = (ch / 4).max(6);

    for i in 0..comps.len() {
        if merged_flags[i] {
            continue;
        }
        merged_flags[i] = true;
        let (mut mx0, mut my0, mut mx1, mut my1, ref pts_i, rgb_i) = comps[i];
        let mut all_pts = pts_i.clone();
        let chroma_i = rgb_i.0.max(rgb_i.1).max(rgb_i.2) - rgb_i.0.min(rgb_i.1).min(rgb_i.2);
        if chroma_i >= 24 {
            let mut changed = true;
            while changed {
                changed = false;
                for j in 0..comps.len() {
                    if merged_flags[j] {
                        continue;
                    }
                    let (jx0, jy0, jx1, jy1, ref pts_j, rgb_j) = comps[j];
                    let chroma_j =
                        rgb_j.0.max(rgb_j.1).max(rgb_j.2) - rgb_j.0.min(rgb_j.1).min(rgb_j.2);
                    if chroma_j < 24 {
                        continue;
                    }
                    if rgb_j
                        .0
                        .abs_diff(rgb_i.0)
                        .max(rgb_j.1.abs_diff(rgb_i.1))
                        .max(rgb_j.2.abs_diff(rgb_i.2))
                        > 24
                    {
                        continue;
                    }
                    let h_gap = mx0.max(jx0).saturating_sub(mx1.min(jx1));
                    let v_gap = my0.max(jy0).saturating_sub(my1.min(jy1));
                    if h_gap <= max_horiz_gap && v_gap <= ch {
                        merged_flags[j] = true;
                        all_pts.extend_from_slice(pts_j);
                        mx0 = mx0.min(jx0);
                        my0 = my0.min(jy0);
                        mx1 = mx1.max(jx1);
                        my1 = my1.max(jy1);
                        changed = true;
                    }
                }
            }
        }
        let sub_h = my1 - my0 + 1;
        let sub_w = mx1 - mx0 + 1;
        let mut sub_mask = vec![false; sub_h * sub_w];
        for (pr, pc) in all_pts {
            sub_mask[(pr - my0) * sub_w + (pc - mx0)] = true;
        }
        let bm24 = resample_mask_24x24(&sub_mask, sub_h, sub_w);
        raw_items.push((mx0, my0, mx1, my1, bm24, rgb_i));
    }

    raw_items.sort_by_key(|it| (it.0, it.1));
    raw_items
        .into_iter()
        .enumerate()
        .map(|(idx, (x0, y0, x1, y1, bm24, rgb))| {
            let cx_crop = 0.5 * (x0 + x1) as f64;
            let cy_crop = 0.5 * (y0 + y1) as f64;
            GlyphBox {
                bbox: (x0, y0, x1, y1),
                bitmap: bm24,
                rgb,
                norm_pos: (cx_crop / cw.max(1) as f64, cy_crop / ch.max(1) as f64),
                canvas_pos: (
                    (ox as f64 + cx_crop) / img.width.max(1) as f64,
                    (oy as f64 + cy_crop) / img.height.max(1) as f64,
                ),
                crop_center: (cx_crop, cy_crop),
                order_idx: idx,
            }
        })
        .collect()
}

fn solve_3x3(a: [[f64; 3]; 3], b: [f64; 3]) -> Option<[f64; 3]> {
    let mut m = [
        [a[0][0], a[0][1], a[0][2], b[0]],
        [a[1][0], a[1][1], a[1][2], b[1]],
        [a[2][0], a[2][1], a[2][2], b[2]],
    ];
    for col in 0..3 {
        let mut pivot = col;
        for row in (col + 1)..3 {
            if m[row][col].abs() > m[pivot][col].abs() {
                pivot = row;
            }
        }
        if m[pivot][col].abs() < 1e-9 {
            return None;
        }
        m.swap(col, pivot);
        let div = m[col][col];
        for item in &mut m[col][col..4] {
            *item /= div;
        }
        let pivot_row = m[col];
        for (row, r_slice) in m.iter_mut().enumerate() {
            if row != col {
                let factor = r_slice[col];
                for (dst, &src) in r_slice[col..4].iter_mut().zip(&pivot_row[col..4]) {
                    *dst -= factor * src;
                }
            }
        }
    }
    Some([m[0][3], m[1][3], m[2][3]])
}

fn ransac_affine_inliers(
    boxes_a: &[GlyphBox],
    boxes_b: &[GlyphBox],
    putative: &[(usize, usize, f64)],
    residual_threshold: f64,
) -> Vec<(usize, usize, f64)> {
    let m = putative.len();
    if m == 0 {
        return Vec::new();
    }
    let pts_a: Vec<(f64, f64)> = putative
        .iter()
        .map(|&(i, _, _)| boxes_a[i].crop_center)
        .collect();
    let pts_b: Vec<(f64, f64)> = putative
        .iter()
        .map(|&(_, j, _)| boxes_b[j].crop_center)
        .collect();

    if m < 3 {
        let mut dxs: Vec<f64> = pts_a.iter().zip(&pts_b).map(|(a, b)| b.0 - a.0).collect();
        let mut dys: Vec<f64> = pts_a.iter().zip(&pts_b).map(|(a, b)| b.1 - a.1).collect();
        dxs.sort_by(f64::total_cmp);
        dys.sort_by(f64::total_cmp);
        let med_x = dxs[dxs.len() / 2];
        let med_y = dys[dys.len() / 2];
        return (0..m)
            .filter(|&k| {
                ((pts_b[k].0 - pts_a[k].0 - med_x).hypot(pts_b[k].1 - pts_a[k].1 - med_y))
                    <= residual_threshold
            })
            .map(|k| putative[k])
            .collect();
    }

    // Deterministic SplitMix64 sampling matching bounded RANSAC iterations
    let mut rng = 20261112u64;
    let mut next_idx = |bound: usize| -> usize {
        rng = rng.wrapping_add(0x9E37_79B9_7F4A_7C15);
        let mut z = rng;
        z = (z ^ (z >> 30)).wrapping_mul(0xBF58_476D_1CE4_E5B9);
        z = (z ^ (z >> 27)).wrapping_mul(0x94D0_49BB_1331_11EB);
        ((z ^ (z >> 31)) as usize) % bound
    };

    let n_iter = (m * (m - 1) * (m - 2) / 6).clamp(16, 64);
    let mut best_inliers: Vec<usize> = Vec::new();
    for _ in 0..n_iter {
        let i0 = next_idx(m);
        let mut i1 = next_idx(m);
        while i1 == i0 {
            i1 = (i1 + 1) % m;
        }
        let mut i2 = next_idx(m);
        while i2 == i0 || i2 == i1 {
            i2 = (i2 + 1) % m;
        }
        let mat = [
            [pts_a[i0].0, pts_a[i0].1, 1.0],
            [pts_a[i1].0, pts_a[i1].1, 1.0],
            [pts_a[i2].0, pts_a[i2].1, 1.0],
        ];
        let Some(wx) = solve_3x3(mat, [pts_b[i0].0, pts_b[i1].0, pts_b[i2].0]) else {
            continue;
        };
        let Some(wy) = solve_3x3(mat, [pts_b[i0].1, pts_b[i1].1, pts_b[i2].1]) else {
            continue;
        };
        let inl: Vec<usize> = (0..m)
            .filter(|&k| {
                let px = wx[0] * pts_a[k].0 + wx[1] * pts_a[k].1 + wx[2];
                let py = wy[0] * pts_a[k].0 + wy[1] * pts_a[k].1 + wy[2];
                (pts_b[k].0 - px).hypot(pts_b[k].1 - py) <= residual_threshold
            })
            .collect();
        if inl.len() > best_inliers.len() {
            best_inliers = inl;
            if best_inliers.len() == m {
                break;
            }
        }
    }
    if best_inliers.is_empty() {
        // Fallback translation-only consensus
        let mut dxs: Vec<f64> = pts_a.iter().zip(&pts_b).map(|(a, b)| b.0 - a.0).collect();
        let mut dys: Vec<f64> = pts_a.iter().zip(&pts_b).map(|(a, b)| b.1 - a.1).collect();
        dxs.sort_by(f64::total_cmp);
        dys.sort_by(f64::total_cmp);
        let med_x = dxs[dxs.len() / 2];
        let med_y = dys[dys.len() / 2];
        best_inliers = (0..m)
            .filter(|&k| {
                ((pts_b[k].0 - pts_a[k].0 - med_x).hypot(pts_b[k].1 - pts_a[k].1 - med_y))
                    <= residual_threshold
            })
            .collect();
    }
    best_inliers.into_iter().map(|k| putative[k]).collect()
}

/// Visual CDM raster evaluation result (`OmniDocBench` / `arXiv:2409.03643`).
#[derive(Clone, Copy, Debug, PartialEq, Serialize, Deserialize)]
pub struct VisualCdmRasterMetrics {
    pub cdm_f1: f64,
    pub precision: f64,
    pub recall: f64,
    pub matched_tokens: usize,
    pub cand_glyphs: usize,
    pub ref_glyphs: usize,
}

/// Evaluate visual CDM directly from two RGB rasters (`cost_token=1.0, cost_position=0.05, cost_order=0.15`).
#[must_use]
pub fn evaluate_visual_cdm_images(
    cand_img: &RgbImage,
    ref_img: &RgbImage,
    residual_threshold: f64,
) -> VisualCdmRasterMetrics {
    let boxes_a = extract_cdm_glyph_boxes(cand_img, 8);
    let boxes_b = extract_cdm_glyph_boxes(ref_img, 8);
    if boxes_a.is_empty() || boxes_b.is_empty() {
        return VisualCdmRasterMetrics {
            cdm_f1: 0.0,
            precision: 0.0,
            recall: 0.0,
            matched_tokens: 0,
            cand_glyphs: boxes_a.len(),
            ref_glyphs: boxes_b.len(),
        };
    }

    let na = boxes_a.len();
    let nb = boxes_b.len();
    let mut cost = vec![vec![0.0f64; nb]; na];
    let mut ious = vec![vec![0.0f64; nb]; na];
    for (i, ba) in boxes_a.iter().enumerate() {
        let ord_a = i as f64 / (na.saturating_sub(1).max(1) as f64);
        for (j, bb) in boxes_b.iter().enumerate() {
            let iou = bitmap_iou(&ba.bitmap, &bb.bitmap);
            ious[i][j] = iou;
            let tok_c = 1.0 - iou;
            let pos_c = (ba.norm_pos.0 - bb.norm_pos.0).hypot(ba.norm_pos.1 - bb.norm_pos.1);
            let ord_b = j as f64 / (nb.saturating_sub(1).max(1) as f64);
            let ord_c = (ord_a - ord_b).abs();
            cost[i][j] = tok_c + 0.05 * pos_c + 0.15 * ord_c;
        }
    }

    let assigned = hungarian_min_cost(&cost);
    let mut putative = Vec::new();
    for (r, c) in assigned {
        if ious[r][c] < 0.62 {
            continue;
        }
        if na == 1 && nb == 1 {
            let cdist = (boxes_a[r].canvas_pos.0 - boxes_b[c].canvas_pos.0)
                .hypot(boxes_a[r].canvas_pos.1 - boxes_b[c].canvas_pos.1);
            if cdist > 0.35 {
                continue;
            }
        }
        putative.push((r, c, ious[r][c]));
    }

    let inliers = ransac_affine_inliers(&boxes_a, &boxes_b, &putative, residual_threshold);
    let tp = inliers.len();
    let prec = tp as f64 / na as f64;
    let rec = tp as f64 / nb as f64;
    let f1 = if prec + rec > 0.0 {
        (2.0 * prec * rec) / (prec + rec)
    } else {
        0.0
    };
    VisualCdmRasterMetrics {
        cdm_f1: f1,
        precision: prec,
        recall: rec,
        matched_tokens: tp,
        cand_glyphs: na,
        ref_glyphs: nb,
    }
}

// ===========================================================================
// Hardened Visual CDM Runner (`xelatex` + `typst`, Honest `NOT_RUN_TEX_UNAVAILABLE`)
// ===========================================================================

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum VisualCdmBackend {
    /// Strict TeX backend (`xelatex`/`pdflatex` + `pdftoppm`); returns `NOT_RUN_TEX_UNAVAILABLE`
    /// honestly when TeX is not installed.
    XeLaTeX,
    /// Sandboxed `typst compile --root <tmpdir>` fast-lane backend when `typst` is installed.
    Typst,
    /// Prefers `xelatex` + `pdftoppm`, otherwise falls back to `typst` if installed, else
    /// returns `NOT_RUN_TEX_UNAVAILABLE`.
    Auto,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum VisualCdmStatus {
    Measured,
    NotRunTexUnavailable,
    NotRunTypstUnavailable,
    UnsafeTexMacro,
    CompileError,
}

impl VisualCdmStatus {
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Measured => "MEASURED",
            Self::NotRunTexUnavailable => "NOT_RUN_TEX_UNAVAILABLE",
            Self::NotRunTypstUnavailable => "NOT_RUN_TYPST_UNAVAILABLE",
            Self::UnsafeTexMacro => "UNSAFE_TEX_MACRO",
            Self::CompileError => "COMPILE_ERROR",
        }
    }
}

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct VisualCdmResult {
    pub status: VisualCdmStatus,
    pub status_code: String,
    pub backend_used: String,
    pub reason: String,
    pub cdm_f1: Option<f64>,
    pub precision: Option<f64>,
    pub recall: Option<f64>,
    pub matched_tokens: usize,
}

fn find_in_path(bin: &str) -> Option<PathBuf> {
    let path_var = std::env::var_os("PATH")?;
    for dir in std::env::split_paths(&path_var) {
        let candidate = dir.join(bin);
        if candidate.is_file() {
            return Some(candidate);
        }
    }
    None
}

fn run_bounded_cmd(
    bin: &Path,
    args: &[&str],
    cwd: &Path,
    envs: &[(&str, &str)],
    timeout: Duration,
) -> Result<(i32, String), String> {
    let mut cmd = Command::new(bin);
    cmd.args(args)
        .current_dir(cwd)
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
    for &(k, v) in envs {
        cmd.env(k, v);
    }
    let mut child = cmd.spawn().map_err(|e| format!("spawn_failed:{e}"))?;
    let start = Instant::now();
    loop {
        match child.try_wait() {
            Ok(Some(status)) => {
                let output = child.wait_with_output().map_err(|e| e.to_string())?;
                let mut msg = String::from_utf8_lossy(&output.stderr).into_owned();
                if msg.is_empty() {
                    msg = String::from_utf8_lossy(&output.stdout).into_owned();
                }
                return Ok((status.code().unwrap_or(-1), msg));
            }
            Ok(None) => {
                if start.elapsed() >= timeout {
                    let _ = child.kill();
                    let _ = child.wait();
                    return Err(format!("timeout>{}ms", timeout.as_millis()));
                }
                std::thread::sleep(Duration::from_millis(10));
            }
            Err(e) => {
                let _ = child.kill();
                let _ = child.wait();
                return Err(format!("wait_failed:{e}"));
            }
        }
    }
}

fn colorize_latex_tokens_for_cdm(body: &str) -> String {
    let chars: Vec<char> = body.chars().collect();
    let n = chars.len();
    let mut out = String::with_capacity(body.len() * 2);
    let mut tok_idx = 0usize;
    let mut i = 0usize;
    while i < n {
        let ch = chars[i];
        if ch.is_whitespace() || matches!(ch, '{' | '}' | '_' | '^' | '&') {
            out.push(ch);
            i += 1;
            continue;
        }
        if ch == '\\' {
            let mut j = i + 1;
            if j < n && chars[j].is_alphabetic() {
                while j < n && chars[j].is_alphabetic() {
                    j += 1;
                }
            } else if j < n {
                j += 1;
            }
            let cmd: String = chars[i..j].iter().collect();
            if matches!(
                cmd.as_str(),
                r"\frac"
                    | r"\sqrt"
                    | r"\left"
                    | r"\right"
                    | r"\begin"
                    | r"\end"
                    | r"\binom"
                    | r"\text"
                    | r"\mathrm"
                    | r"\mathbf"
                    | r"\\"
            ) {
                out.push_str(&cmd);
            } else {
                let (r, g, b) = CDM_TOKEN_PALETTE[tok_idx % CDM_TOKEN_PALETTE.len()];
                tok_idx += 1;
                out.push_str(&format!("\\textcolor[RGB]{{{r},{g},{b}}}{{{cmd}}}"));
            }
            i = j;
            continue;
        }
        let (r, g, b) = CDM_TOKEN_PALETTE[tok_idx % CDM_TOKEN_PALETTE.len()];
        tok_idx += 1;
        out.push_str(&format!("\\textcolor[RGB]{{{r},{g},{b}}}{{{ch}}}"));
        i += 1;
    }
    out
}

fn render_with_xelatex(
    latex_str: &str,
    work_dir: &Path,
    xelatex_bin: &Path,
    pdftoppm_bin: &Path,
) -> Result<RgbImage, String> {
    let body = strip_outer_math_delims(latex_str);
    if let Some(bad) = find_unsafe_tex_macro(&body) {
        return Err(format!("UNSAFE_TEX_MACRO:{bad}"));
    }
    let colored = colorize_latex_tokens_for_cdm(&body);
    let candidates = if colored != body {
        vec![colored, body]
    } else {
        vec![body]
    };
    std::fs::create_dir_all(work_dir).map_err(|e| e.to_string())?;
    let tex_envs = [
        ("openin_any", "p"),
        ("openout_any", "p"),
        ("shell_escape", "f"),
    ];
    let pdf_file = work_dir.join("formula.pdf");
    let mut compiled = false;
    let mut last_err = String::new();

    for expr in &candidates {
        if let Some(bad) = find_unsafe_tex_macro(expr) {
            return Err(format!("UNSAFE_TEX_MACRO:{bad}"));
        }
        let _ = std::fs::remove_file(&pdf_file);
        let safe_expr = expr.replace("\r\n", "\n").replace('\r', " ");
        let tex_doc = format!(
            "\\documentclass[preview,border=2pt]{{standalone}}\n\\usepackage{{amsmath,amssymb,xcolor}}\n\\begin{{document}}\n$\\displaystyle {safe_expr}$\n\\end{{document}}\n"
        );
        std::fs::write(work_dir.join("formula.tex"), tex_doc).map_err(|e| e.to_string())?;
        let (rc, msg) = run_bounded_cmd(
            xelatex_bin,
            &[
                "-no-shell-escape",
                "-halt-on-error",
                "-interaction=nonstopmode",
                "formula.tex",
            ],
            work_dir,
            &tex_envs,
            Duration::from_secs(15),
        )?;
        if rc == 0 && pdf_file.is_file() {
            compiled = true;
            break;
        }
        last_err = format!("xelatex_failed:rc={rc}:{msg}");
    }
    if !compiled {
        return Err(last_err);
    }

    let (rc2, msg2) = run_bounded_cmd(
        pdftoppm_bin,
        &["-r", "200", "-singlefile", "formula.pdf", "out"],
        work_dir,
        &[],
        Duration::from_secs(15),
    )?;
    if rc2 != 0 {
        return Err(format!("pdftoppm_failed:rc={rc2}:{msg2}"));
    }
    let ppm = work_dir.join("out.ppm");
    let pgm = work_dir.join("out.pgm");
    let raw = if ppm.is_file() {
        std::fs::read(&ppm).map_err(|e| e.to_string())?
    } else if pgm.is_file() {
        std::fs::read(&pgm).map_err(|e| e.to_string())?
    } else {
        return Err("missing_pnm_output".to_owned());
    };
    decode_pnm_to_rgb(&raw).ok_or_else(|| "raster_decode_failed".to_owned())
}

fn latex_to_typst_math(body: &str) -> String {
    let mut s = body.replace(r"\cdot", " dot ");
    s = s.replace(r"\times", " times ");
    s = s.replace(r"\pm", " plus.minus ");
    s = s.replace(r"\le", " <= ");
    s = s.replace(r"\ge", " >= ");
    s = s.replace(r"\neq", " != ");
    s = s.replace(r"\infty", " infinity ");
    s = s.replace(r"\alpha", " alpha ");
    s = s.replace(r"\beta", " beta ");
    s = s.replace(r"\gamma", " gamma ");
    s = s.replace(r"\pi", " pi ");
    s = s.replace(r"\sum", " sum ");
    s = s.replace(r"\int", " integral ");
    s = s.replace(r"\sqrt", " sqrt");
    s = s.replace('{', "(").replace('}', ")");
    s
}

fn render_with_typst_png(
    latex_str: &str,
    work_dir: &Path,
    typst_bin: &Path,
) -> Result<RgbImage, String> {
    let body = strip_outer_math_delims(latex_str);
    if let Some(bad) = find_unsafe_tex_macro(&body) {
        return Err(format!("UNSAFE_TEX_MACRO:{bad}"));
    }
    if let Some(bad) = find_unsafe_typst_directive(&body) {
        return Err(format!("UNSAFE_TEX_MACRO:{bad}"));
    }
    std::fs::create_dir_all(work_dir).map_err(|e| e.to_string())?;
    let typst_expr = latex_to_typst_math(&body);
    let doc = format!(
        "#set page(width: auto, height: auto, margin: 4pt, fill: white)\n$ {typst_expr} $\n"
    );
    let typ_file = work_dir.join("formula.typ");
    let png_file = work_dir.join("out.png");
    std::fs::write(&typ_file, doc).map_err(|e| e.to_string())?;
    let root_str = work_dir.to_string_lossy().into_owned();
    let (rc, msg) = run_bounded_cmd(
        typst_bin,
        &[
            "compile",
            "--root",
            &root_str,
            "--format",
            "png",
            "--ppi",
            "200",
            "formula.typ",
            "out.png",
        ],
        work_dir,
        &[],
        Duration::from_secs(10),
    )?;
    if rc != 0 || !png_file.is_file() {
        return Err(format!("typst_failed:rc={rc}:{msg}"));
    }
    let file = std::fs::File::open(&png_file).map_err(|e| e.to_string())?;
    let mut decoder = png::Decoder::new(std::io::BufReader::new(file));
    decoder.set_transformations(png::Transformations::EXPAND | png::Transformations::STRIP_16);
    let mut reader = decoder.read_info().map_err(|e| format!("png_decode:{e}"))?;
    let mut buf = vec![0u8; reader.output_buffer_size()];
    let info = reader
        .next_frame(&mut buf)
        .map_err(|e| format!("png_frame:{e}"))?;
    let bytes = &buf[..info.buffer_size()];
    let w = info.width as usize;
    let h = info.height as usize;
    let mut rgb_data = Vec::with_capacity(w * h * 3);
    match info.color_type {
        png::ColorType::Rgb => rgb_data.extend_from_slice(bytes),
        png::ColorType::Rgba => {
            for px in bytes.as_chunks::<4>().0 {
                let a = px[3] as u16;
                let inv = 255 - a;
                let blend = |c: u8| ((c as u16 * a + 255 * inv) / 255) as u8;
                rgb_data.push(blend(px[0]));
                rgb_data.push(blend(px[1]));
                rgb_data.push(blend(px[2]));
            }
        }
        png::ColorType::Grayscale => {
            for &g in bytes {
                rgb_data.push(g);
                rgb_data.push(g);
                rgb_data.push(g);
            }
        }
        png::ColorType::GrayscaleAlpha => {
            for px in bytes.as_chunks::<2>().0 {
                let a = px[1] as u16;
                let g = ((px[0] as u16 * a + 255 * (255 - a)) / 255) as u8;
                rgb_data.push(g);
                rgb_data.push(g);
                rgb_data.push(g);
            }
        }
        other => return Err(format!("unsupported_png_color:{other:?}")),
    }
    Ok(RgbImage {
        width: w,
        height: h,
        data: rgb_data,
    })
}

/// Hardened Visual CDM evaluator with pre-TeX macro denylist, sandboxed `openin_any=p` /
/// `openout_any=p` / `-no-shell-escape` / `-halt-on-error` TeX flags, optional `typst`
/// fast-lane, and honest `NOT_RUN_TEX_UNAVAILABLE` reporting when TeX is absent.
#[must_use]
pub fn evaluate_visual_cdm(
    candidate_latex: &str,
    reference_latex: &str,
    backend: VisualCdmBackend,
) -> VisualCdmResult {
    // 1. Pre-TeX/Pre-Typst security denylist ALWAYS executes first, even when TeX is absent.
    for (label, raw) in [
        ("candidate", candidate_latex),
        ("reference", reference_latex),
    ] {
        let stripped = strip_outer_math_delims(raw);
        if let Some(bad) = find_unsafe_tex_macro(&stripped) {
            return VisualCdmResult {
                status: VisualCdmStatus::UnsafeTexMacro,
                status_code: VisualCdmStatus::UnsafeTexMacro.as_str().to_owned(),
                backend_used: "denylist".to_owned(),
                reason: format!("UNSAFE_TEX_MACRO:{label}:{bad}"),
                cdm_f1: Some(0.0),
                precision: Some(0.0),
                recall: Some(0.0),
                matched_tokens: 0,
            };
        }
        if matches!(backend, VisualCdmBackend::Typst | VisualCdmBackend::Auto)
            && let Some(bad) = find_unsafe_typst_directive(&stripped)
        {
            return VisualCdmResult {
                status: VisualCdmStatus::UnsafeTexMacro,
                status_code: VisualCdmStatus::UnsafeTexMacro.as_str().to_owned(),
                backend_used: "denylist".to_owned(),
                reason: format!("UNSAFE_TYPST_DIRECTIVE:{label}:{bad}"),
                cdm_f1: Some(0.0),
                precision: Some(0.0),
                recall: Some(0.0),
                matched_tokens: 0,
            };
        }
    }

    let xelatex = find_in_path("xelatex").or_else(|| find_in_path("pdflatex"));
    let pdftoppm = find_in_path("pdftoppm");
    let typst = find_in_path("typst");

    let chosen = match backend {
        VisualCdmBackend::XeLaTeX => match (xelatex, pdftoppm) {
            (Some(x), Some(p)) => Ok(("xelatex", Some((x, p)), None)),
            _ => Err((
                VisualCdmStatus::NotRunTexUnavailable,
                "NOT_RUN_TEX_UNAVAILABLE: requires xelatex/pdflatex + pdftoppm",
            )),
        },
        VisualCdmBackend::Typst => match typst {
            Some(t) => Ok(("typst", None, Some(t))),
            None => Err((
                VisualCdmStatus::NotRunTypstUnavailable,
                "NOT_RUN_TYPST_UNAVAILABLE: typst binary not found in PATH",
            )),
        },
        VisualCdmBackend::Auto => match (xelatex, pdftoppm) {
            (Some(x), Some(p)) => Ok(("xelatex", Some((x, p)), None)),
            _ => match typst {
                Some(t) => Ok(("typst", None, Some(t))),
                None => Err((
                    VisualCdmStatus::NotRunTexUnavailable,
                    "NOT_RUN_TEX_UNAVAILABLE: neither xelatex+pdftoppm nor typst available",
                )),
            },
        },
    };

    let (backend_name, tex_bins, typst_bin) = match chosen {
        Ok(v) => v,
        Err((status, reason)) => {
            return VisualCdmResult {
                status,
                status_code: status.as_str().to_owned(),
                backend_used: "none".to_owned(),
                reason: reason.to_owned(),
                cdm_f1: None,
                precision: None,
                recall: None,
                matched_tokens: 0,
            };
        }
    };

    let Ok(tmp) = tempfile::Builder::new().prefix("athena_cdm_").tempdir() else {
        return VisualCdmResult {
            status: VisualCdmStatus::CompileError,
            status_code: VisualCdmStatus::CompileError.as_str().to_owned(),
            backend_used: backend_name.to_owned(),
            reason: "tempdir_creation_failed".to_owned(),
            cdm_f1: Some(0.0),
            precision: Some(0.0),
            recall: Some(0.0),
            matched_tokens: 0,
        };
    };

    let cand_dir = tmp.path().join("cand");
    let ref_dir = tmp.path().join("ref");
    let (res_a, res_b) = if let Some((x, p)) = tex_bins {
        (
            render_with_xelatex(candidate_latex, &cand_dir, &x, &p),
            render_with_xelatex(reference_latex, &ref_dir, &x, &p),
        )
    } else if let Some(t) = typst_bin {
        (
            render_with_typst_png(candidate_latex, &cand_dir, &t),
            render_with_typst_png(reference_latex, &ref_dir, &t),
        )
    } else {
        unreachable!()
    };

    match (res_a, res_b) {
        (Ok(img_a), Ok(img_b)) => {
            let m = evaluate_visual_cdm_images(&img_a, &img_b, 30.0);
            VisualCdmResult {
                status: VisualCdmStatus::Measured,
                status_code: VisualCdmStatus::Measured.as_str().to_owned(),
                backend_used: backend_name.to_owned(),
                reason: "ok".to_owned(),
                cdm_f1: Some(m.cdm_f1),
                precision: Some(m.precision),
                recall: Some(m.recall),
                matched_tokens: m.matched_tokens,
            }
        }
        (a, b) => {
            let detail = format!(
                "cand={};ref={}",
                a.err().unwrap_or_else(|| "ok".to_owned()),
                b.err().unwrap_or_else(|| "ok".to_owned())
            );
            VisualCdmResult {
                status: VisualCdmStatus::CompileError,
                status_code: VisualCdmStatus::CompileError.as_str().to_owned(),
                backend_used: backend_name.to_owned(),
                reason: detail,
                cdm_f1: Some(0.0),
                precision: Some(0.0),
                recall: Some(0.0),
                matched_tokens: 0,
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn commutative_latex_and_mathml_canonical_ast_match() {
        let a = evaluate_math_tier2_ast("a + b", "b + a");
        assert!(a.exact_ast_match);
        assert!((a.tier2_ast_similarity - 1.0).abs() < 1e-12);

        let mml = "<math><mfrac><mi>x</mi><mi>y</mi></mfrac></math>";
        let tex = r"\frac{x}{y}";
        let b = evaluate_math_tier2_ast(mml, tex);
        assert!(
            b.exact_ast_match,
            "mml={} vs tex={}",
            b.candidate_ast, b.reference_ast
        );
        assert!((b.tier2_ast_similarity - 1.0).abs() < 1e-12);
    }

    #[test]
    fn depth_5000_latex_and_mathml_never_overflow_stack() {
        let deep_latex = format!("{}x{}", "{".repeat(5000), "}".repeat(5000));
        let res_l = evaluate_math_tier2_ast(&deep_latex, "x");
        assert_eq!(res_l.status, "PARSE_ERROR");
        assert!(
            res_l
                .error
                .as_deref()
                .unwrap_or("")
                .contains("MAX_DEPTH_EXCEEDED")
        );

        let deep_mml = format!(
            "<math>{}<mi>x</mi>{}</math>",
            "<mrow>".repeat(5000),
            "</mrow>".repeat(5000)
        );
        let res_m = evaluate_math_tier2_ast(&deep_mml, "x");
        assert_eq!(res_m.status, "PARSE_ERROR");
        assert!(
            res_m
                .error
                .as_deref()
                .unwrap_or("")
                .contains("MAX_DEPTH_EXCEEDED")
        );
    }

    #[test]
    fn pre_tex_denylist_blocks_file_read_and_catcode_primitives() {
        for payload in [
            r"\input{/etc/hostname}",
            r"\openin0=/etc/passwd",
            r"\immediate\write18{id}",
            r"\catcode`\@=11",
            r"\directlua{os.execute('id')}",
        ] {
            assert!(
                find_unsafe_tex_macro(payload).is_some(),
                "failed to block {payload}"
            );
            let res = evaluate_visual_cdm(payload, "x + 1", VisualCdmBackend::XeLaTeX);
            assert_eq!(res.status, VisualCdmStatus::UnsafeTexMacro);
            assert_eq!(res.status_code, "UNSAFE_TEX_MACRO");
        }
    }
}
