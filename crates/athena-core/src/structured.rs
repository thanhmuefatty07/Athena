use crate::dom::{DomAdapter, DomNodeKind};
use crate::error::{CoreError, CoreResult};
use crate::sanitizer::{
    CssColor, SanitizerContext, SanitizerOptions, is_canonical_mathml_a11y_wrapper,
    is_valid_math_tex_annotation, is_visual_math_duplicate, strip_invisible_unicode_ipi,
};
use crate::table::{
    Cell, CompactGroundedTable, GridError, Row, TableGroundingStats,
    expand_tolerant_with_slot_limit, ground_grid_cells_compact,
};
use ahash::{AHashMap, AHashSet};
use std::borrow::Cow;
use url::Url;

const MAX_MATH_NODES: usize = 32_768;

/// Maximum consecutive trivial pass-through `<div>`/`<span>` wrappers collapsed per logical depth step.
pub(crate) const MAX_TRIVIAL_WRAPPER_COLLAPSE_PER_STEP: usize = 64;

/// Returns `true` when an element carries security, visibility, or semantic attributes that
/// must prevent trivial wrapper-collapse from eliding the element boundary.
#[inline]
pub(crate) fn is_security_or_semantic_wrapper_attr<D: DomAdapter>(dom: &D, id: D::NodeId) -> bool {
    dom.attr(id, "hidden").is_some()
        || dom.attr(id, "aria-hidden").is_some()
        || dom.attr(id, "inert").is_some()
        || dom.attr(id, "style").is_some()
        || dom.attr(id, "role").is_some()
        || dom.attr(id, "data-latex").is_some()
        || dom.attr(id, "data-tex").is_some()
        || dom.attr(id, "data-mw").is_some()
}

/// Returns `Some(only_element_child)` iff `id` is a single-element pass-through container
/// (exactly one `Element` child and zero non-whitespace `Text` children).
#[inline]
pub(crate) fn single_element_child_if_passthrough<D: DomAdapter>(
    dom: &D,
    id: D::NodeId,
) -> Option<D::NodeId> {
    let mut sole_elem: Option<D::NodeId> = None;
    let mut ch = dom.first_child(id);
    while let Some(child) = ch {
        match dom.kind(child) {
            DomNodeKind::Element => {
                if sole_elem.is_some() {
                    return None;
                }
                sole_elem = Some(child);
            }
            DomNodeKind::Text => {
                if dom
                    .text(child)
                    .is_some_and(|t| t.bytes().any(|b| !b.is_ascii_whitespace()))
                {
                    return None;
                }
            }
            DomNodeKind::Document | DomNodeKind::Other => {}
        }
        ch = dom.next_sibling(child);
    }
    sole_elem
}

/// Block-level and structural container tag classifier shared by projection and inline extraction.
#[inline]
pub fn is_block_tag(name: &str) -> bool {
    matches!(
        name,
        "p" | "li"
            | "h1"
            | "h2"
            | "h3"
            | "h4"
            | "h5"
            | "h6"
            | "pre"
            | "table"
            | "blockquote"
            | "figcaption"
            | "dl"
            | "dt"
            | "dd"
            | "div"
            | "section"
            | "article"
            | "main"
            | "header"
            | "footer"
            | "nav"
            | "aside"
            | "form"
            | "ul"
            | "ol"
            | "body"
            | "figure"
            | "details"
            | "summary"
            | "address"
            | "fieldset"
            | "hgroup"
            | "center"
            | "menu"
    )
}

/// Elements whose subtrees are never projected as prose.
#[inline]
pub fn is_skipped_subtree_tag(name: &str) -> bool {
    matches!(
        name,
        "style"
            | "noscript"
            | "template"
            | "xmp"
            | "textarea"
            | "iframe"
            | "canvas"
            | "svg"
            | "head"
    )
}

/// Link collector enforcing `max_link_url_bytes` and `max_link_bytes` across a document.
pub struct LinkRegistry<'a> {
    pub base_url: &'a Url,
    pub include_links: bool,
    pub max_link_url_bytes: usize,
    pub max_link_bytes: usize,
    pub links: Vec<String>,
    pub index: AHashMap<String, u32>,
    pub total_link_bytes: usize,
    pub bib_hrefs: Vec<(u32, String)>,
}

impl<'a> LinkRegistry<'a> {
    pub fn new(
        base_url: &'a Url,
        include_links: bool,
        max_link_url_bytes: usize,
        max_link_bytes: usize,
    ) -> Self {
        Self {
            base_url,
            include_links,
            max_link_url_bytes,
            max_link_bytes,
            links: Vec::new(),
            index: AHashMap::new(),
            total_link_bytes: 0,
            bib_hrefs: Vec::new(),
        }
    }

    pub fn register_href(
        &mut self,
        href: &str,
        owner_dom_id: u32,
        chunk_links: &mut Vec<u32>,
    ) -> CoreResult<()> {
        self.register_href_dedup(href, owner_dom_id, chunk_links, &mut None)
    }

    pub(crate) fn register_href_dedup(
        &mut self,
        href: &str,
        owner_dom_id: u32,
        chunk_links: &mut Vec<u32>,
        seen_links: &mut Option<AHashSet<u32>>,
    ) -> CoreResult<()> {
        let trimmed = href.trim();
        if trimmed.is_empty() {
            return Ok(());
        }
        let resolved_opt = self.base_url.join(trimmed).ok().filter(|u| {
            matches!(u.scheme(), "https" | "http")
                && u.username().is_empty()
                && u.password().is_none()
        });
        let Some(target) = resolved_opt else {
            return Ok(());
        };
        let url_str = target.as_str();
        if !self.include_links {
            if is_bibliographic_url(url_str) && self.bib_hrefs.len() < 4096 {
                self.bib_hrefs.push((owner_dom_id, url_str.to_owned()));
            }
            return Ok(());
        }
        let id = if let Some(&existing) = self.index.get(url_str) {
            existing
        } else {
            if url_str.len() > self.max_link_url_bytes {
                return Err(CoreError::BudgetExceeded {
                    resource: "link_url_bytes",
                    limit: self.max_link_url_bytes,
                    observed: url_str.len(),
                });
            }
            let next_total = self.total_link_bytes.saturating_add(url_str.len());
            if next_total > self.max_link_bytes {
                return Err(CoreError::BudgetExceeded {
                    resource: "link_bytes",
                    limit: self.max_link_bytes,
                    observed: next_total,
                });
            }
            let id = u32::try_from(self.links.len()).map_err(|_| CoreError::BudgetExceeded {
                resource: "link_count",
                limit: u32::MAX as usize,
                observed: self.links.len(),
            })?;
            let owned = url_str.to_owned();
            self.total_link_bytes = next_total;
            self.links.push(owned.clone());
            self.index.insert(owned, id);
            id
        };
        if let Some(seen) = seen_links.as_mut() {
            if seen.insert(id) {
                chunk_links.push(id);
            }
        } else if chunk_links.len() >= 16 {
            let mut seen: AHashSet<u32> = chunk_links.iter().copied().collect();
            if seen.insert(id) {
                chunk_links.push(id);
            }
            *seen_links = Some(seen);
        } else if !chunk_links.contains(&id) {
            chunk_links.push(id);
        }
        Ok(())
    }
}

pub(crate) fn is_bibliographic_url(url: &str) -> bool {
    let u = url.to_ascii_lowercase();
    u.contains("/md5/")
        || u.contains("/slow_download/")
        || u.contains("/fast_download/")
        || u.contains("/doi/")
        || u.contains("doi.org/")
        || u.contains("/isbn/")
}

/// Iterative plain-text collector skipping rawtext/script/style and bounded by `max_depth`.
pub fn collect_plain_text_iterative<D: DomAdapter>(
    dom: &D,
    root: D::NodeId,
    max_depth: usize,
) -> String {
    let mut out = String::new();
    let mut stack: Vec<(D::NodeId, usize)> = Vec::new();
    let mut c = dom.last_child(root);
    while let Some(child) = c {
        stack.push((child, 0));
        c = dom.prev_sibling(child);
    }
    while let Some((node, depth)) = stack.pop() {
        if depth > max_depth {
            continue;
        }
        match dom.kind(node) {
            DomNodeKind::Text => {
                if let Some(t) = dom.text(node) {
                    let s = t.trim();
                    if !s.is_empty() {
                        if !out.is_empty() && !out.ends_with(' ') {
                            out.push(' ');
                        }
                        out.push_str(s);
                    }
                }
            }
            DomNodeKind::Element => {
                let name = dom.element_name(node).unwrap_or("");
                if name == "script" || is_skipped_subtree_tag(name) {
                    continue;
                }
                if name == "br" {
                    out.push(' ');
                    continue;
                }
                let mut ch = dom.last_child(node);
                while let Some(child) = ch {
                    stack.push((child, depth + 1));
                    ch = dom.prev_sibling(child);
                }
            }
            _ => {}
        }
    }
    out
}

fn map_math_symbol_to_latex(sym: &str) -> Cow<'_, str> {
    let trimmed = sym.trim();
    match trimmed {
        "∑" => Cow::Borrowed("\\sum"),
        "∏" => Cow::Borrowed("\\prod"),
        "∫" => Cow::Borrowed("\\int"),
        "∞" => Cow::Borrowed("\\infty"),
        "≤" | "⩽" => Cow::Borrowed("\\le"),
        "≥" | "⩾" => Cow::Borrowed("\\ge"),
        "≠" => Cow::Borrowed("\\ne"),
        "≈" => Cow::Borrowed("\\approx"),
        "≡" => Cow::Borrowed("\\equiv"),
        "±" => Cow::Borrowed("\\pm"),
        "×" => Cow::Borrowed("\\times"),
        "÷" => Cow::Borrowed("\\div"),
        "⋅" | "·" => Cow::Borrowed("\\cdot"),
        "∇" => Cow::Borrowed("\\nabla"),
        "∂" => Cow::Borrowed("\\partial"),
        "∈" => Cow::Borrowed("\\in"),
        "∉" => Cow::Borrowed("\\notin"),
        "⊂" => Cow::Borrowed("\\subset"),
        "⊆" => Cow::Borrowed("\\subseteq"),
        "∪" => Cow::Borrowed("\\cup"),
        "∩" => Cow::Borrowed("\\cap"),
        "∀" => Cow::Borrowed("\\forall"),
        "∃" => Cow::Borrowed("\\exists"),
        "→" | "⟶" => Cow::Borrowed("\\to"),
        "⇒" | "⟹" => Cow::Borrowed("\\Rightarrow"),
        "⇔" | "⟺" => Cow::Borrowed("\\Leftrightarrow"),
        "α" => Cow::Borrowed("\\alpha"),
        "β" => Cow::Borrowed("\\beta"),
        "γ" => Cow::Borrowed("\\gamma"),
        "δ" => Cow::Borrowed("\\delta"),
        "ε" | "ϵ" => Cow::Borrowed("\\epsilon"),
        "ζ" => Cow::Borrowed("\\zeta"),
        "η" => Cow::Borrowed("\\eta"),
        "θ" => Cow::Borrowed("\\theta"),
        "λ" => Cow::Borrowed("\\lambda"),
        "μ" => Cow::Borrowed("\\mu"),
        "ν" => Cow::Borrowed("\\nu"),
        "ξ" => Cow::Borrowed("\\xi"),
        "π" => Cow::Borrowed("\\pi"),
        "ρ" => Cow::Borrowed("\\rho"),
        "σ" => Cow::Borrowed("\\sigma"),
        "τ" => Cow::Borrowed("\\tau"),
        "φ" | "ϕ" => Cow::Borrowed("\\phi"),
        "χ" => Cow::Borrowed("\\chi"),
        "ψ" => Cow::Borrowed("\\psi"),
        "ω" => Cow::Borrowed("\\omega"),
        "Γ" => Cow::Borrowed("\\Gamma"),
        "Δ" => Cow::Borrowed("\\Delta"),
        "Θ" => Cow::Borrowed("\\Theta"),
        "Λ" => Cow::Borrowed("\\Lambda"),
        "Ξ" => Cow::Borrowed("\\Xi"),
        "Π" => Cow::Borrowed("\\Pi"),
        "Σ" => Cow::Borrowed("\\Sigma"),
        "Φ" => Cow::Borrowed("\\Phi"),
        "Ψ" => Cow::Borrowed("\\Psi"),
        "Ω" => Cow::Borrowed("\\Omega"),
        _ => Cow::Borrowed(trimmed),
    }
}

fn collect_math_leaf_text_iterative<D: DomAdapter>(
    dom: &D,
    root: D::NodeId,
    max_depth: usize,
    strip_cloaked_ipi: bool,
    sanitizer: &SanitizerContext,
    parent_bg: CssColor,
) -> String {
    let mut out = String::new();
    let mut stack: Vec<(D::NodeId, usize, CssColor)> = Vec::new();
    let mut c = dom.last_child(root);
    while let Some(child) = c {
        stack.push((child, 0, parent_bg));
        c = dom.prev_sibling(child);
    }
    while let Some((node, depth, cur_bg)) = stack.pop() {
        if depth > max_depth {
            continue;
        }
        match dom.kind(node) {
            DomNodeKind::Text => {
                if let Some(t) = dom.text(node) {
                    let s = t.trim();
                    if !s.is_empty() {
                        if !out.is_empty() && !out.ends_with(' ') {
                            out.push(' ');
                        }
                        out.push_str(s);
                    }
                }
            }
            DomNodeKind::Element => {
                let name = dom.element_name(node).unwrap_or("");
                if name == "script" || is_skipped_subtree_tag(name) {
                    continue;
                }
                let next_bg = if strip_cloaked_ipi {
                    let san = sanitizer.inspect_element(dom, node, cur_bg);
                    if san.hidden {
                        continue;
                    }
                    san.child_bg
                } else {
                    cur_bg
                };
                if name == "br" {
                    out.push(' ');
                    continue;
                }
                let mut ch = dom.last_child(node);
                while let Some(child) = ch {
                    stack.push((child, depth + 1, next_bg));
                    ch = dom.prev_sibling(child);
                }
            }
            _ => {}
        }
    }
    out
}

/// Iterative depth-bounded Presentation MathML-to-LaTeX converter (`D2` + `SRC-PROJ-001`).
///
/// Prefers validated `<annotation encoding="...tex...">` inside `<semantics>`, rejecting
/// natural-language IPI smuggling and invisible Unicode, and NEVER promotes untrusted `alttext`
/// or `data-latex` attributes when `strip_cloaked_ipi` is active.
pub fn convert_mathml_iterative<D: DomAdapter>(
    dom: &D,
    math_id: D::NodeId,
    max_depth: usize,
    preserve_annotations: bool,
    strip_cloaked_ipi: bool,
) -> String {
    let default_san = SanitizerContext::new(SanitizerOptions::default());
    convert_mathml_iterative_with_sanitizer(
        dom,
        math_id,
        max_depth,
        preserve_annotations,
        strip_cloaked_ipi,
        &default_san,
        CssColor::WHITE,
    )
}

pub fn convert_mathml_iterative_with_sanitizer<D: DomAdapter>(
    dom: &D,
    math_id: D::NodeId,
    max_depth: usize,
    preserve_annotations: bool,
    strip_cloaked_ipi: bool,
    sanitizer: &SanitizerContext,
    parent_bg: CssColor,
) -> String {
    enum Frame<N> {
        Enter(N, usize, CssColor),
        Emit(&'static str),
        EmitOwned(String),
    }

    let mut out = String::new();
    let mut stack: Vec<Frame<D::NodeId>> = vec![Frame::Enter(math_id, 0, parent_bg)];
    let mut visited_nodes = 0usize;

    while let Some(frame) = stack.pop() {
        match frame {
            Frame::Emit(s) => out.push_str(s),
            Frame::EmitOwned(s) => out.push_str(&s),
            Frame::Enter(node, depth, cur_bg) => {
                if depth > max_depth || visited_nodes >= MAX_MATH_NODES {
                    continue;
                }
                visited_nodes += 1;
                let tag = dom.element_name(node).unwrap_or("");

                let next_bg = if strip_cloaked_ipi {
                    if tag == "script" || is_skipped_subtree_tag(tag) {
                        continue;
                    }
                    let res = sanitizer.inspect_element(dom, node, cur_bg);
                    if node != math_id && res.hidden {
                        continue;
                    }
                    res.child_bg
                } else {
                    cur_bg
                };

                if tag == "semantics" && preserve_annotations {
                    let mut tex_ann: Option<String> = None;
                    let mut ch = dom.first_child(node);
                    while let Some(child) = ch {
                        if dom.element_name(child) == Some("annotation") {
                            let enc = dom.attr(child, "encoding").unwrap_or("");
                            let enc_low = enc.to_ascii_lowercase();
                            if enc_low == "application/x-tex"
                                || enc_low.contains("tex")
                                || enc_low.is_empty()
                            {
                                let raw_txt = collect_math_leaf_text_iterative(
                                    dom,
                                    child,
                                    max_depth,
                                    strip_cloaked_ipi,
                                    sanitizer,
                                    next_bg,
                                );
                                let cleaned = if strip_cloaked_ipi {
                                    strip_invisible_unicode_ipi(&raw_txt)
                                } else {
                                    raw_txt
                                };
                                let trimmed = cleaned.trim();
                                if !trimmed.is_empty()
                                    && (!strip_cloaked_ipi || is_valid_math_tex_annotation(trimmed))
                                {
                                    tex_ann = Some(trimmed.to_owned());
                                    break;
                                }
                            }
                        }
                        ch = dom.next_sibling(child);
                    }
                    if let Some(tex) = tex_ann {
                        out.push_str(&tex);
                        continue;
                    }
                }

                let mut elem_children: Vec<D::NodeId> = Vec::new();
                let mut ch = dom.first_child(node);
                while let Some(child) = ch {
                    if dom.kind(child) == DomNodeKind::Element {
                        elem_children.push(child);
                    }
                    ch = dom.next_sibling(child);
                }

                match tag {
                    "mi" | "mn" | "mo" => {
                        let raw = collect_math_leaf_text_iterative(
                            dom,
                            node,
                            max_depth,
                            strip_cloaked_ipi,
                            sanitizer,
                            next_bg,
                        );
                        let cleaned = if strip_cloaked_ipi {
                            strip_invisible_unicode_ipi(&raw)
                        } else {
                            raw
                        };
                        if strip_cloaked_ipi && !is_valid_math_tex_annotation(&cleaned) {
                            continue;
                        }
                        let mapped = map_math_symbol_to_latex(&cleaned);
                        if !mapped.is_empty() {
                            if !out.is_empty()
                                && !out.ends_with(['{', '(', '[', ' ', '^', '_'])
                                && !mapped.starts_with([')', ']', '}', ',', ';'])
                            {
                                out.push(' ');
                            }
                            out.push_str(&mapped);
                        }
                    }
                    "mtext" => {
                        let raw = collect_math_leaf_text_iterative(
                            dom,
                            node,
                            max_depth,
                            strip_cloaked_ipi,
                            sanitizer,
                            next_bg,
                        );
                        let cleaned = if strip_cloaked_ipi {
                            strip_invisible_unicode_ipi(&raw)
                        } else {
                            raw
                        };
                        let trimmed = cleaned.trim();
                        if !trimmed.is_empty()
                            && (!strip_cloaked_ipi || is_valid_math_tex_annotation(trimmed))
                        {
                            if !out.is_empty() && !out.ends_with(['{', '(', ' ']) {
                                out.push(' ');
                            }
                            out.push_str("\\text{");
                            out.push_str(trimmed);
                            out.push('}');
                        }
                    }
                    "mspace" => out.push_str("\\;"),
                    "mfrac" if elem_children.len() >= 2 => {
                        stack.push(Frame::Emit("}"));
                        stack.push(Frame::Enter(elem_children[1], depth + 1, next_bg));
                        stack.push(Frame::Emit("}{"));
                        stack.push(Frame::Enter(elem_children[0], depth + 1, next_bg));
                        stack.push(Frame::Emit("\\frac{"));
                    }
                    "msup" | "mover" if elem_children.len() >= 2 => {
                        stack.push(Frame::Emit("}"));
                        stack.push(Frame::Enter(elem_children[1], depth + 1, next_bg));
                        stack.push(Frame::Emit("^{"));
                        stack.push(Frame::Enter(elem_children[0], depth + 1, next_bg));
                    }
                    "msub" | "munder" if elem_children.len() >= 2 => {
                        stack.push(Frame::Emit("}"));
                        stack.push(Frame::Enter(elem_children[1], depth + 1, next_bg));
                        stack.push(Frame::Emit("_{"));
                        stack.push(Frame::Enter(elem_children[0], depth + 1, next_bg));
                    }
                    "msubsup" | "munderover" if elem_children.len() >= 3 => {
                        stack.push(Frame::Emit("}"));
                        stack.push(Frame::Enter(elem_children[2], depth + 1, next_bg));
                        stack.push(Frame::Emit("}^{"));
                        stack.push(Frame::Enter(elem_children[1], depth + 1, next_bg));
                        stack.push(Frame::Emit("_{"));
                        stack.push(Frame::Enter(elem_children[0], depth + 1, next_bg));
                    }
                    "msqrt" => {
                        stack.push(Frame::Emit("}"));
                        for child in elem_children.into_iter().rev() {
                            stack.push(Frame::Enter(child, depth + 1, next_bg));
                        }
                        stack.push(Frame::Emit("\\sqrt{"));
                    }
                    "mroot" if elem_children.len() >= 2 => {
                        stack.push(Frame::Emit("}"));
                        stack.push(Frame::Enter(elem_children[0], depth + 1, next_bg));
                        stack.push(Frame::Emit("]{"));
                        stack.push(Frame::Enter(elem_children[1], depth + 1, next_bg));
                        stack.push(Frame::Emit("\\sqrt["));
                    }
                    "mtable" => {
                        stack.push(Frame::Emit(" \\end{matrix}"));
                        let n = elem_children.len();
                        for (idx, child) in elem_children.into_iter().enumerate().rev() {
                            stack.push(Frame::Enter(child, depth + 1, next_bg));
                            if idx > 0 {
                                stack.push(Frame::Emit(" \\\\ "));
                            }
                        }
                        if n > 0 {
                            stack.push(Frame::Emit("\\begin{matrix} "));
                        }
                    }
                    "mtr" => {
                        for (idx, child) in elem_children.into_iter().enumerate().rev() {
                            stack.push(Frame::Enter(child, depth + 1, next_bg));
                            if idx > 0 {
                                stack.push(Frame::Emit(" & "));
                            }
                        }
                    }
                    "annotation" | "annotation-xml" => {}
                    _ => {
                        let mut ch = dom.last_child(node);
                        while let Some(child) = ch {
                            match dom.kind(child) {
                                DomNodeKind::Element => {
                                    stack.push(Frame::Enter(child, depth + 1, next_bg));
                                }
                                DomNodeKind::Text => {
                                    if let Some(t) = dom.text(child) {
                                        let cleaned = if strip_cloaked_ipi {
                                            strip_invisible_unicode_ipi(t)
                                        } else {
                                            t.to_owned()
                                        };
                                        let trimmed = cleaned.trim();
                                        if !trimmed.is_empty()
                                            && (!strip_cloaked_ipi
                                                || is_valid_math_tex_annotation(trimmed))
                                        {
                                            stack.push(Frame::EmitOwned(
                                                map_math_symbol_to_latex(trimmed).into_owned(),
                                            ));
                                        }
                                    }
                                }
                                _ => {}
                            }
                            ch = dom.prev_sibling(child);
                        }
                    }
                }
            }
        }
    }

    let trimmed = out.trim();
    if trimmed.is_empty() {
        return String::new();
    }
    if strip_cloaked_ipi && !is_valid_math_tex_annotation(trimmed) {
        return String::new();
    }
    if trimmed.starts_with('$') {
        return trimmed.to_owned();
    }
    if dom.attr(math_id, "display") == Some("block") {
        format!("$${trimmed}$$")
    } else {
        format!("${trimmed}$")
    }
}

/// Rescues ONLY `<math>` descendants inside a canonical MathML accessibility wrapper
/// (`mwe-math-mathml-*`, `katex-mathml`, `MJX_Assistive_MathML`), dropping any non-`<math>` prose.
pub fn extract_math_from_a11y_wrapper<D: DomAdapter>(
    dom: &D,
    wrapper_id: D::NodeId,
    max_depth: usize,
    preserve_annotations: bool,
    strip_cloaked_ipi: bool,
) -> String {
    let default_san = SanitizerContext::new(SanitizerOptions::default());
    extract_math_from_a11y_wrapper_with_sanitizer(
        dom,
        wrapper_id,
        max_depth,
        preserve_annotations,
        strip_cloaked_ipi,
        &default_san,
        CssColor::WHITE,
    )
}

pub fn extract_math_from_a11y_wrapper_with_sanitizer<D: DomAdapter>(
    dom: &D,
    wrapper_id: D::NodeId,
    max_depth: usize,
    preserve_annotations: bool,
    strip_cloaked_ipi: bool,
    sanitizer: &SanitizerContext,
    parent_bg: CssColor,
) -> String {
    let mut out = String::new();
    let mut stack = vec![(wrapper_id, 0usize)];
    let mut visited = 0usize;

    while let Some((cur, depth)) = stack.pop() {
        if depth > max_depth || visited >= 1024 {
            continue;
        }
        visited += 1;
        if cur != wrapper_id && dom.element_name(cur) == Some("math") {
            let rendered = convert_mathml_iterative_with_sanitizer(
                dom,
                cur,
                max_depth.saturating_sub(depth),
                preserve_annotations,
                strip_cloaked_ipi,
                sanitizer,
                parent_bg,
            );
            if !rendered.is_empty() {
                if !out.is_empty() {
                    out.push(' ');
                }
                out.push_str(&rendered);
            }
            continue;
        }
        let mut ch = dom.last_child(cur);
        while let Some(child) = ch {
            if dom.kind(child) == DomNodeKind::Element {
                stack.push((child, depth + 1));
            }
            ch = dom.prev_sibling(child);
        }
    }
    out
}

/// Returns `true` if a `<script>` element holds MathJax/TeX math (`D2`).
pub fn is_math_script_element<D: DomAdapter>(dom: &D, id: D::NodeId) -> bool {
    if dom.element_name(id) != Some("script") {
        return false;
    }
    let Some(ty) = dom.attr(id, "type") else {
        return false;
    };
    let lower = ty.trim().to_ascii_lowercase();
    lower.starts_with("math/tex")
        || lower.starts_with("math/mml")
        || lower.starts_with("math/asciimath")
}

/// Extracts and sanitizes `<script type="math/tex">` payload (`D2`).
pub fn extract_math_script_payload<D: DomAdapter>(
    dom: &D,
    id: D::NodeId,
    strip_cloaked_ipi: bool,
) -> Option<String> {
    if !is_math_script_element(dom, id) {
        return None;
    }
    let mut raw = String::new();
    let mut ch = dom.first_child(id);
    while let Some(child) = ch {
        if let Some(t) = dom.text(child) {
            raw.push_str(t);
        }
        ch = dom.next_sibling(child);
    }
    let cleaned = if strip_cloaked_ipi {
        strip_invisible_unicode_ipi(&raw)
    } else {
        raw
    };
    let trimmed = cleaned.trim();
    if trimmed.is_empty() {
        return None;
    }
    if strip_cloaked_ipi && !is_valid_math_tex_annotation(trimmed) {
        return None;
    }
    let is_display = dom
        .attr(id, "type")
        .is_some_and(|t| t.to_ascii_lowercase().contains("display"));
    if is_display {
        Some(format!("$${trimmed}$$"))
    } else {
        Some(format!("${trimmed}$"))
    }
}

/// Iterative sanitized `<sup>`/`<sub>` disambiguator (`D2`): separates footnote citations
/// (`[^12]`) from mathematical exponents (`^{2}`) and subscripts (`_{2}`).
pub fn render_sup_or_sub_iterative<D: DomAdapter>(
    dom: &D,
    id: D::NodeId,
    prev_char: Option<char>,
    max_depth: usize,
    strip_cloaked_ipi: bool,
) -> String {
    let default_san = SanitizerContext::new(SanitizerOptions::default());
    render_sup_or_sub_iterative_with_sanitizer(
        dom,
        id,
        prev_char,
        max_depth,
        strip_cloaked_ipi,
        &default_san,
        CssColor::WHITE,
    )
}

pub fn render_sup_or_sub_iterative_with_sanitizer<D: DomAdapter>(
    dom: &D,
    id: D::NodeId,
    prev_char: Option<char>,
    max_depth: usize,
    strip_cloaked_ipi: bool,
    sanitizer: &SanitizerContext,
    parent_bg: CssColor,
) -> String {
    let tag_name = dom.element_name(id).unwrap_or("");
    let mut raw = String::new();
    let mut has_citation_link = false;
    let mut stack: Vec<(D::NodeId, usize, CssColor)> = Vec::new();
    let mut ch = dom.last_child(id);
    while let Some(child) = ch {
        stack.push((child, 0, parent_bg));
        ch = dom.prev_sibling(child);
    }
    while let Some((node, depth, cur_bg)) = stack.pop() {
        if depth > max_depth {
            continue;
        }
        match dom.kind(node) {
            DomNodeKind::Text => {
                if let Some(t) = dom.text(node) {
                    let s = if strip_cloaked_ipi {
                        strip_invisible_unicode_ipi(t)
                    } else {
                        t.to_owned()
                    };
                    raw.push_str(&s);
                }
            }
            DomNodeKind::Element => {
                let name = dom.element_name(node).unwrap_or("");
                if name == "script" || is_skipped_subtree_tag(name) {
                    continue;
                }
                let next_bg = if strip_cloaked_ipi {
                    let san = sanitizer.inspect_element(dom, node, cur_bg);
                    if san.hidden {
                        continue;
                    }
                    san.child_bg
                } else {
                    cur_bg
                };
                if name == "a"
                    && dom.attr(node, "href").is_some_and(|h| {
                        h.starts_with('#')
                            || h.contains("cite")
                            || h.contains("bib")
                            || h.contains("ref")
                            || h.contains("fn")
                    })
                {
                    has_citation_link = true;
                }
                let mut child = dom.last_child(node);
                while let Some(c) = child {
                    stack.push((c, depth + 1, next_bg));
                    child = dom.prev_sibling(c);
                }
            }
            _ => {}
        }
    }

    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return String::new();
    }
    if tag_name == "sup" {
        let bracketed_digits = trimmed.starts_with('[')
            && trimmed.ends_with(']')
            && trimmed[1..trimmed.len() - 1]
                .chars()
                .all(|c| c.is_ascii_digit() || c == ',' || c == '-' || c == ' ');
        let preceded_by_space_or_punct =
            prev_char.is_none_or(|c| c.is_whitespace() || matches!(c, '.' | ',' | ';' | ')'));
        let pure_digits = trimmed.chars().all(|c| c.is_ascii_digit());
        if bracketed_digits {
            let inner = trimmed[1..trimmed.len() - 1].trim();
            return format!(" [^{inner}]");
        }
        if has_citation_link || (preceded_by_space_or_punct && pure_digits) {
            return format!(" [^{trimmed}]");
        }
        format!("^{{{trimmed}}}")
    } else {
        format!("_{{{trimmed}}}")
    }
}

/// Options controlling iterative sanitized rich-inline text extraction.
#[derive(Debug, Clone, Copy)]
pub struct InlineExtractOptions {
    pub max_depth: usize,
    pub strip_cloaked_ipi: bool,
    pub preserve_mathml_annotations: bool,
    pub stop_at_blocks: bool,
    pub skip_nested_tables: bool,
}

/// Output of sanitized rich-inline extraction (text, link char count, blocked cloaked elements).
#[derive(Debug, Clone, Default)]
pub struct RichInlineOutput {
    pub text: String,
    pub link_chars: usize,
    pub ipi_blocked: usize,
}

/// Iterative rich-inline extractor used for prose blocks, orphan inline runs, AND table cells
/// (`<td>`/`<th>`/`<caption>`), closing Bypass #1 and rescuing canonical MathML a11y wrappers.
pub fn extract_rich_inline_from_nodes<D: DomAdapter>(
    dom: &D,
    start_nodes: &[D::NodeId],
    initial_in_link: bool,
    opts: InlineExtractOptions,
    owner_dom_id: u32,
    link_reg: Option<(&mut LinkRegistry<'_>, &mut Vec<u32>)>,
) -> CoreResult<RichInlineOutput> {
    let default_san = SanitizerContext::new(SanitizerOptions::default());
    extract_rich_inline_from_nodes_with_sanitizer(
        dom,
        start_nodes,
        initial_in_link,
        opts,
        owner_dom_id,
        link_reg,
        &default_san,
        CssColor::WHITE,
    )
}

#[allow(clippy::too_many_arguments)]
pub fn extract_rich_inline_from_nodes_with_sanitizer<D: DomAdapter>(
    dom: &D,
    start_nodes: &[D::NodeId],
    initial_in_link: bool,
    opts: InlineExtractOptions,
    owner_dom_id: u32,
    mut link_reg: Option<(&mut LinkRegistry<'_>, &mut Vec<u32>)>,
    sanitizer: &SanitizerContext,
    parent_bg: CssColor,
) -> CoreResult<RichInlineOutput> {
    let mut out = String::new();
    let mut link_chars = 0usize;
    let mut ipi_blocked = 0usize;
    let mut seen_chunk_links: Option<AHashSet<u32>> = None;
    let mut stack: Vec<(D::NodeId, usize, bool, CssColor)> =
        Vec::with_capacity(start_nodes.len() * 2);

    for &node in start_nodes.iter().rev() {
        stack.push((node, 0, initial_in_link, parent_bg));
    }

    while let Some((node, depth, in_link, cur_bg)) = stack.pop() {
        if depth > opts.max_depth {
            continue;
        }
        match dom.kind(node) {
            DomNodeKind::Text => {
                if let Some(raw) = dom.text(node) {
                    let cleaned = if opts.strip_cloaked_ipi {
                        strip_invisible_unicode_ipi(raw)
                    } else {
                        raw.to_owned()
                    };
                    let had_leading_ws = cleaned.starts_with(char::is_whitespace);
                    let trimmed = cleaned.trim();
                    if !trimmed.is_empty() {
                        let needs_space = !out.is_empty()
                            && !out.ends_with([' ', '\n', '(', '['])
                            && (had_leading_ws
                                || (out.ends_with('$')
                                    && !trimmed
                                        .starts_with(['.', ',', ';', ':', ')', ']', '!', '?']))
                                || !trimmed.starts_with(['.', ',', ';', ':', ')', ']', '!', '?']));
                        if needs_space && !out.ends_with("^{") && !out.ends_with("_{") {
                            let attached_to_script = out.ends_with('}') && !had_leading_ws;
                            if !attached_to_script {
                                out.push(' ');
                            }
                        }
                        out.push_str(trimmed);
                        if in_link {
                            link_chars = link_chars.saturating_add(trimmed.chars().count());
                        }
                    }
                }
            }
            DomNodeKind::Element => {
                let name = dom.element_name(node).unwrap_or("");

                if is_visual_math_duplicate(dom, node) {
                    continue;
                }

                if is_canonical_mathml_a11y_wrapper(dom, node) {
                    let math_txt = extract_math_from_a11y_wrapper_with_sanitizer(
                        dom,
                        node,
                        opts.max_depth.saturating_sub(depth),
                        opts.preserve_mathml_annotations,
                        opts.strip_cloaked_ipi,
                        sanitizer,
                        cur_bg,
                    );
                    if !math_txt.is_empty() {
                        if !out.is_empty() && !out.ends_with([' ', '\n', '(', '[']) {
                            out.push(' ');
                        }
                        out.push_str(&math_txt);
                    }
                    continue;
                }

                let child_bg = if opts.strip_cloaked_ipi {
                    let san = sanitizer.inspect_element(dom, node, cur_bg);
                    if san.hidden {
                        ipi_blocked += 1;
                        continue;
                    }
                    san.child_bg
                } else {
                    cur_bg
                };

                if name == "script" {
                    if let Some(tex) =
                        extract_math_script_payload(dom, node, opts.strip_cloaked_ipi)
                    {
                        if !out.is_empty() && !out.ends_with([' ', '\n', '(', '[']) {
                            out.push(' ');
                        }
                        out.push_str(&tex);
                    }
                    continue;
                }

                if is_skipped_subtree_tag(name) {
                    if name == "textarea" {
                        ipi_blocked += 1;
                    }
                    continue;
                }

                if opts.skip_nested_tables && name == "table" {
                    continue;
                }

                if opts.stop_at_blocks && is_block_tag(name) {
                    continue;
                }

                if name == "math" {
                    let math_txt = convert_mathml_iterative_with_sanitizer(
                        dom,
                        node,
                        opts.max_depth.saturating_sub(depth),
                        opts.preserve_mathml_annotations,
                        opts.strip_cloaked_ipi,
                        sanitizer,
                        child_bg,
                    );
                    if !math_txt.is_empty() {
                        if !out.is_empty() && !out.ends_with([' ', '\n', '(', '[']) {
                            out.push(' ');
                        }
                        out.push_str(&math_txt);
                    }
                    continue;
                }

                if name == "sup" || name == "sub" {
                    let prev = out.chars().last();
                    let rendered = render_sup_or_sub_iterative_with_sanitizer(
                        dom,
                        node,
                        prev,
                        opts.max_depth.saturating_sub(depth),
                        opts.strip_cloaked_ipi,
                        sanitizer,
                        child_bg,
                    );
                    out.push_str(&rendered);
                    continue;
                }

                if name == "br" {
                    if !out.is_empty() && !out.ends_with([' ', '\n']) {
                        out.push(' ');
                    }
                    continue;
                }

                if name == "img" {
                    continue;
                }

                if name == "a"
                    && let Some(href) = dom.attr(node, "href")
                    && let Some((ref mut reg, ref mut chunk_links)) = link_reg
                {
                    reg.register_href_dedup(
                        href,
                        owner_dom_id,
                        chunk_links,
                        &mut seen_chunk_links,
                    )?;
                }

                if !opts.stop_at_blocks
                    && is_block_tag(name)
                    && !out.is_empty()
                    && !out.ends_with([' ', '\n'])
                {
                    out.push(' ');
                }

                let next_in_link = in_link || name == "a";
                // Strictly iterative trivial pass-through `<span>` (and non-stopping `<div>`)
                // wrapper collapse preserving sanitizer, background color, and hard depth caps.
                let mut target_node = node;
                let mut target_bg = child_bg;
                let mut collapsed_hidden = false;
                let mut collapse_steps = 0usize;
                while collapse_steps < MAX_TRIVIAL_WRAPPER_COLLAPSE_PER_STEP {
                    let tname = dom.element_name(target_node).unwrap_or("");
                    let collapsible_tag =
                        tname == "span" || (!opts.stop_at_blocks && tname == "div");
                    if !collapsible_tag
                        || is_security_or_semantic_wrapper_attr(dom, target_node)
                        || is_visual_math_duplicate(dom, target_node)
                        || is_canonical_mathml_a11y_wrapper(dom, target_node)
                    {
                        break;
                    }
                    let Some(only_child) = single_element_child_if_passthrough(dom, target_node)
                    else {
                        break;
                    };
                    let cname = dom.element_name(only_child).unwrap_or("");
                    let child_collapsible =
                        cname == "span" || (!opts.stop_at_blocks && cname == "div");
                    if !child_collapsible
                        || is_security_or_semantic_wrapper_attr(dom, only_child)
                        || is_visual_math_duplicate(dom, only_child)
                        || is_canonical_mathml_a11y_wrapper(dom, only_child)
                    {
                        break;
                    }
                    if opts.strip_cloaked_ipi {
                        let san = sanitizer.inspect_element(dom, only_child, target_bg);
                        if san.hidden {
                            ipi_blocked += 1;
                            collapsed_hidden = true;
                            break;
                        }
                        if san.child_bg != target_bg {
                            break;
                        }
                        target_bg = san.child_bg;
                    }
                    target_node = only_child;
                    collapse_steps += 1;
                }
                if collapsed_hidden {
                    continue;
                }

                let mut ch = dom.last_child(target_node);
                while let Some(child) = ch {
                    stack.push((child, depth + 1, next_in_link, target_bg));
                    ch = dom.prev_sibling(child);
                }
            }
            _ => {}
        }
    }

    Ok(RichInlineOutput {
        text: normalize_inline_whitespace(&out),
        link_chars,
        ipi_blocked,
    })
}

/// Convenience helper extracting sanitized rich-inline text for all children of `element_id`.
pub fn extract_rich_inline_children<D: DomAdapter>(
    dom: &D,
    element_id: D::NodeId,
    opts: InlineExtractOptions,
    owner_dom_id: u32,
    link_reg: Option<(&mut LinkRegistry<'_>, &mut Vec<u32>)>,
) -> CoreResult<RichInlineOutput> {
    let default_san = SanitizerContext::new(SanitizerOptions::default());
    extract_rich_inline_children_with_sanitizer(
        dom,
        element_id,
        opts,
        owner_dom_id,
        link_reg,
        &default_san,
        CssColor::WHITE,
    )
}

pub fn extract_rich_inline_children_with_sanitizer<D: DomAdapter>(
    dom: &D,
    element_id: D::NodeId,
    opts: InlineExtractOptions,
    owner_dom_id: u32,
    link_reg: Option<(&mut LinkRegistry<'_>, &mut Vec<u32>)>,
    sanitizer: &SanitizerContext,
    parent_bg: CssColor,
) -> CoreResult<RichInlineOutput> {
    let mut children = Vec::new();
    let mut ch = dom.first_child(element_id);
    while let Some(child) = ch {
        children.push(child);
        ch = dom.next_sibling(child);
    }
    let in_link = dom.element_name(element_id) == Some("a");
    extract_rich_inline_from_nodes_with_sanitizer(
        dom,
        &children,
        in_link,
        opts,
        owner_dom_id,
        link_reg,
        sanitizer,
        parent_bg,
    )
}

fn normalize_inline_whitespace(raw: &str) -> String {
    let mut out = String::with_capacity(raw.len());
    let mut prev_space = true;
    for ch in raw.chars() {
        if ch.is_whitespace() {
            if !prev_space {
                out.push(' ');
                prev_space = true;
            }
        } else {
            out.push(ch);
            prev_space = false;
        }
    }
    if out.ends_with(' ') {
        out.pop();
    }
    out
}

/// Structured result emitted by [`extract_compact_table`].
#[derive(Debug, Clone)]
pub struct ExtractedTable {
    pub table: CompactGroundedTable,
    pub stats: TableGroundingStats,
    pub links: Vec<u32>,
    pub ipi_blocked: usize,
}

/// Outcome of table extraction allowing clean plain-text fallback on `TooManySlots`/`TooLarge` (`ATH-44`).
#[derive(Debug, Clone)]
pub enum TableExtractionOutcome {
    Empty,
    Grounded(ExtractedTable),
    DegradedPlainText {
        caption: Option<String>,
        rows: Vec<Vec<String>>,
        links: Vec<u32>,
        ipi_blocked: usize,
        reason: GridError,
    },
}

/// Extracts a bounded `CompactGroundedTable` from a `<table>` element, routing ALL cell and
/// caption text through the sanitized rich-inline extractor (closing Bypass #1).
#[allow(clippy::too_many_arguments)]
pub fn extract_compact_table<D: DomAdapter>(
    dom: &D,
    table_id: u32,
    table_node: D::NodeId,
    max_rows: usize,
    max_cols: usize,
    max_slots: usize,
    max_grounded_bytes: usize,
    max_headers_per_axis: usize,
    inline_opts: InlineExtractOptions,
    link_reg: Option<&mut LinkRegistry<'_>>,
    owner_dom_id: u32,
) -> CoreResult<Option<ExtractedTable>> {
    let default_san = SanitizerContext::new(SanitizerOptions::default());
    match extract_table_or_degrade_with_sanitizer(
        dom,
        table_id,
        table_node,
        max_rows,
        max_cols,
        max_slots,
        max_grounded_bytes,
        max_headers_per_axis,
        inline_opts,
        link_reg,
        owner_dom_id,
        &default_san,
        CssColor::WHITE,
    )? {
        TableExtractionOutcome::Empty => Ok(None),
        TableExtractionOutcome::Grounded(tbl) => Ok(Some(tbl)),
        TableExtractionOutcome::DegradedPlainText { reason, .. } => {
            Err(CoreError::TableGridError(reason.to_string()))
        }
    }
}

/// Extracts a bounded `CompactGroundedTable` or degrades oversized spanned tables (`TooManySlots` /
/// `TooLarge`) into plain-text row lists without aborting document projection (`ATH-44`).
#[allow(clippy::too_many_arguments)]
pub fn extract_table_or_degrade_with_sanitizer<D: DomAdapter>(
    dom: &D,
    table_id: u32,
    table_node: D::NodeId,
    max_rows: usize,
    max_cols: usize,
    max_slots: usize,
    max_grounded_bytes: usize,
    max_headers_per_axis: usize,
    inline_opts: InlineExtractOptions,
    mut link_reg: Option<&mut LinkRegistry<'_>>,
    owner_dom_id: u32,
    sanitizer: &SanitizerContext,
    parent_bg: CssColor,
) -> CoreResult<TableExtractionOutcome> {
    let mut stack = vec![(table_node, 1usize, true, 0usize, parent_bg)];
    let mut tr_nodes: Vec<(D::NodeId, usize, CssColor)> = Vec::new();
    let mut caption_node: Option<(D::NodeId, CssColor)> = None;
    let mut total_ipi_blocked = 0usize;

    while let Some((cur, grp, is_root, depth, cur_bg)) = stack.pop() {
        if depth > inline_opts.max_depth {
            continue;
        }
        let name = dom.element_name(cur).unwrap_or("");
        let next_bg = if !is_root {
            if inline_opts.strip_cloaked_ipi {
                let san = sanitizer.inspect_element(dom, cur, cur_bg);
                if san.hidden {
                    total_ipi_blocked += 1;
                    continue;
                }
                san.child_bg
            } else {
                cur_bg
            }
        } else {
            cur_bg
        };

        if !is_root {
            if name == "table" || name == "script" || is_skipped_subtree_tag(name) {
                continue;
            }
            if name == "caption" {
                if caption_node.is_none() {
                    caption_node = Some((cur, next_bg));
                }
                continue;
            }
            if name == "tr" {
                if tr_nodes.len() < max_rows {
                    tr_nodes.push((cur, grp, next_bg));
                }
                continue;
            }
        }
        let mut ch = dom.last_child(cur);
        while let Some(child) = ch {
            if dom.kind(child) == DomNodeKind::Element {
                let next_grp = match dom.element_name(child).unwrap_or("") {
                    "thead" => 0,
                    "tbody" => 1,
                    "tfoot" => 2,
                    _ => grp,
                };
                stack.push((child, next_grp, false, depth + 1, next_bg));
            }
            ch = dom.prev_sibling(child);
        }
    }

    let cell_inline_opts = InlineExtractOptions {
        stop_at_blocks: false,
        skip_nested_tables: true,
        ..inline_opts
    };

    let mut table_links = Vec::new();
    let caption = if let Some((cap_node, cap_bg)) = caption_node {
        let cap_res = match link_reg.as_deref_mut() {
            Some(reg) => extract_rich_inline_children_with_sanitizer(
                dom,
                cap_node,
                cell_inline_opts,
                owner_dom_id,
                Some((reg, &mut table_links)),
                sanitizer,
                cap_bg,
            )?,
            None => extract_rich_inline_children_with_sanitizer(
                dom,
                cap_node,
                cell_inline_opts,
                owner_dom_id,
                None,
                sanitizer,
                cap_bg,
            )?,
        };
        total_ipi_blocked += cap_res.ipi_blocked;
        let trimmed = cap_res.text.trim();
        (!trimmed.is_empty()).then(|| trimmed.to_owned())
    } else {
        None
    };

    let mut rows = Vec::<Row>::with_capacity(tr_nodes.len());
    for (tr_node, group, tr_bg) in tr_nodes {
        let mut cells = Vec::<Cell>::new();
        let mut ch = dom.first_child(tr_node);
        while let Some(child) = ch {
            if dom.kind(child) == DomNodeKind::Element {
                let cname = dom.element_name(child).unwrap_or("");
                if cname == "th" || cname == "td" {
                    let cell_bg = if inline_opts.strip_cloaked_ipi {
                        let san = sanitizer.inspect_element(dom, child, tr_bg);
                        if san.hidden {
                            total_ipi_blocked += 1;
                            ch = dom.next_sibling(child);
                            continue;
                        }
                        san.child_bg
                    } else {
                        tr_bg
                    };
                    if cells.len() >= max_cols {
                        break;
                    }
                    let rowspan = dom
                        .attr(child, "rowspan")
                        .and_then(|v| v.trim().parse::<usize>().ok())
                        .unwrap_or(1);
                    let colspan = dom
                        .attr(child, "colspan")
                        .and_then(|v| v.trim().parse::<usize>().ok())
                        .unwrap_or(1)
                        .max(1);
                    let extracted = match link_reg.as_deref_mut() {
                        Some(reg) => extract_rich_inline_children_with_sanitizer(
                            dom,
                            child,
                            cell_inline_opts,
                            owner_dom_id,
                            Some((reg, &mut table_links)),
                            sanitizer,
                            cell_bg,
                        )?,
                        None => extract_rich_inline_children_with_sanitizer(
                            dom,
                            child,
                            cell_inline_opts,
                            owner_dom_id,
                            None,
                            sanitizer,
                            cell_bg,
                        )?,
                    };
                    total_ipi_blocked += extracted.ipi_blocked;
                    cells.push(Cell {
                        text: extracted.text,
                        rowspan,
                        colspan,
                        is_header: cname == "th",
                    });
                }
            }
            ch = dom.next_sibling(child);
        }
        if !cells.is_empty() {
            rows.push(Row { group, cells });
        }
    }

    if rows.is_empty() {
        return Ok(TableExtractionOutcome::Empty);
    }

    let eff_slots = max_slots.min(max_rows.saturating_mul(max_cols));
    match expand_tolerant_with_slot_limit(&rows, max_rows, max_cols, eff_slots) {
        Ok(grid) => {
            let (compact, stats) = ground_grid_cells_compact(
                table_id,
                caption,
                &grid,
                max_grounded_bytes,
                max_headers_per_axis,
            );
            Ok(TableExtractionOutcome::Grounded(ExtractedTable {
                table: compact,
                stats,
                links: table_links,
                ipi_blocked: total_ipi_blocked,
            }))
        }
        Err(reason @ (GridError::TooManySlots | GridError::TooLarge)) => {
            let plain_rows = rows
                .into_iter()
                .map(|r| {
                    r.cells
                        .into_iter()
                        .map(|c| c.text.trim().to_owned())
                        .filter(|t| !t.is_empty())
                        .collect::<Vec<String>>()
                })
                .filter(|r| !r.is_empty())
                .collect();
            Ok(TableExtractionOutcome::DegradedPlainText {
                caption,
                rows: plain_rows,
                links: table_links,
                ipi_blocked: total_ipi_blocked,
                reason,
            })
        }
        Err(other) => Err(CoreError::TableGridError(other.to_string())),
    }
}

fn sanitize_code_language(raw: &str) -> Option<String> {
    let cleaned: String = raw
        .trim()
        .to_ascii_lowercase()
        .chars()
        .take(32)
        .take_while(|c| c.is_ascii_alphanumeric() || matches!(*c, '+' | '#' | '-' | '_' | '.'))
        .collect();
    (!cleaned.is_empty()).then_some(cleaned)
}

/// Iterative `<pre>` code block extractor (`D1` prose/TSV/pipe-table guard + `code_language`
/// preservation + cloaked IPI filtering).
pub fn extract_code_block_with_prose_guard<D: DomAdapter>(
    dom: &D,
    pre_node: D::NodeId,
    enable_d1_guard: bool,
    max_depth: usize,
    strip_cloaked_ipi: bool,
) -> (Option<String>, String, usize) {
    let default_san = SanitizerContext::new(SanitizerOptions::default());
    extract_code_block_with_prose_guard_with_sanitizer(
        dom,
        pre_node,
        enable_d1_guard,
        max_depth,
        strip_cloaked_ipi,
        &default_san,
        CssColor::WHITE,
    )
}

pub fn extract_code_block_with_prose_guard_with_sanitizer<D: DomAdapter>(
    dom: &D,
    pre_node: D::NodeId,
    enable_d1_guard: bool,
    max_depth: usize,
    strip_cloaked_ipi: bool,
    sanitizer: &SanitizerContext,
    parent_bg: CssColor,
) -> (Option<String>, String, usize) {
    let mut lang: Option<String> = None;
    let mut has_code_child = false;
    let mut stack = vec![(pre_node, 0usize)];
    while let Some((cur, depth)) = stack.pop() {
        if depth > max_depth {
            continue;
        }
        if dom.element_name(cur) == Some("code") {
            has_code_child = true;
        }
        if lang.is_none() {
            if let Some(dl) = dom
                .attr(cur, "data-lang")
                .or_else(|| dom.attr(cur, "data-language"))
            {
                lang = sanitize_code_language(dl);
            } else if let Some(cls) = dom.attr(cur, "class") {
                for tok in cls.split_whitespace() {
                    let candidate = tok
                        .strip_prefix("language-")
                        .or_else(|| tok.strip_prefix("lang-"))
                        .or_else(|| tok.strip_prefix("highlight-source-"));
                    if let Some(l) = candidate
                        && let Some(clean) = sanitize_code_language(l)
                    {
                        lang = Some(clean);
                        break;
                    }
                }
            }
        }
        let mut ch = dom.last_child(cur);
        while let Some(child) = ch {
            if dom.kind(child) == DomNodeKind::Element {
                stack.push((child, depth + 1));
            }
            ch = dom.prev_sibling(child);
        }
    }

    let mut raw = String::new();
    let mut ipi_blocked = 0usize;
    let mut walk: Vec<(D::NodeId, usize, CssColor)> = Vec::new();
    let mut ch = dom.last_child(pre_node);
    while let Some(child) = ch {
        walk.push((child, 0, parent_bg));
        ch = dom.prev_sibling(child);
    }

    while let Some((node, depth, cur_bg)) = walk.pop() {
        if depth > max_depth {
            continue;
        }
        match dom.kind(node) {
            DomNodeKind::Text => {
                if let Some(t) = dom.text(node) {
                    if strip_cloaked_ipi {
                        raw.push_str(&strip_invisible_unicode_ipi(t));
                    } else {
                        raw.push_str(t);
                    }
                }
            }
            DomNodeKind::Element => {
                let name = dom.element_name(node).unwrap_or("");
                if name == "button" || name == "script" || is_skipped_subtree_tag(name) {
                    continue;
                }
                let next_bg = if strip_cloaked_ipi {
                    let san = sanitizer.inspect_element(dom, node, cur_bg);
                    if san.hidden {
                        ipi_blocked += 1;
                        continue;
                    }
                    san.child_bg
                } else {
                    cur_bg
                };
                let cls = dom.attr(node, "class").unwrap_or("").to_ascii_lowercase();
                if cls.contains("lineno")
                    || cls.contains("hljs-ln-numbers")
                    || cls.contains("hljs-ln-n")
                    || cls.contains("blob-num")
                    || cls.contains("line-number")
                    || cls.contains("copy-button")
                    || cls.contains("clipboard")
                {
                    continue;
                }
                if name == "br" {
                    raw.push('\n');
                    continue;
                }
                let mut child = dom.last_child(node);
                while let Some(c) = child {
                    walk.push((c, depth + 1, next_bg));
                    child = dom.prev_sibling(c);
                }
            }
            _ => {}
        }
    }

    let lines: Vec<&str> = raw.lines().collect();
    if lines.is_empty() {
        return (lang, String::new(), ipi_blocked);
    }

    if !enable_d1_guard {
        let stripped: Vec<&str> = lines.iter().map(|l| strip_single_gutter_naive(l)).collect();
        return (
            lang,
            stripped.join("\n").trim_matches('\n').to_owned(),
            ipi_blocked,
        );
    }

    if let Some(delim) = detect_monotonic_code_gutter(&lines, lang.is_some() || has_code_child) {
        let stripped: Vec<&str> = lines
            .iter()
            .map(|l| strip_gutter_with_delim(l, delim).unwrap_or(l))
            .collect();
        (
            lang,
            stripped.join("\n").trim_matches('\n').to_owned(),
            ipi_blocked,
        )
    } else {
        (lang, raw.trim_matches('\n').to_owned(), ipi_blocked)
    }
}

fn strip_single_gutter_naive(line: &str) -> &str {
    let trimmed = line.trim_start_matches(' ');
    let dlen = trimmed.bytes().take_while(u8::is_ascii_digit).count();
    if dlen > 0 && dlen <= 5 {
        let after = &trimmed[dlen..];
        if let Some(rest) = after
            .strip_prefix(" | ")
            .or_else(|| after.strip_prefix("| "))
            .or_else(|| after.strip_prefix('\t'))
        {
            return rest;
        }
    }
    line
}

fn strip_gutter_with_delim<'a>(line: &'a str, delim: &'static str) -> Option<&'a str> {
    let trimmed = line.trim_start_matches(' ');
    let dlen = trimmed.bytes().take_while(u8::is_ascii_digit).count();
    if dlen == 0 || dlen > 5 {
        return None;
    }
    trimmed[dlen..].strip_prefix(delim)
}

fn parse_leading_num_and_rest<'a>(line: &'a str, delim: &'static str) -> Option<(u32, &'a str)> {
    let trimmed = line.trim_start_matches(' ');
    let dlen = trimmed.bytes().take_while(u8::is_ascii_digit).count();
    if dlen == 0 || dlen > 5 {
        return None;
    }
    let rest = trimmed[dlen..].strip_prefix(delim)?;
    let num = trimmed[..dlen].parse::<u32>().ok()?;
    Some((num, rest))
}

fn detect_monotonic_code_gutter(lines: &[&str], has_code_hint: bool) -> Option<&'static str> {
    let non_empty: Vec<&str> = lines
        .iter()
        .copied()
        .filter(|l| !l.trim().is_empty())
        .collect();
    if non_empty.len() < 2 {
        return None;
    }

    for delim in [" | ", "| ", "\t"] {
        let mut parsed = Vec::with_capacity(non_empty.len());
        for &line in &non_empty {
            if let Some(pair) = parse_leading_num_and_rest(line, delim) {
                parsed.push(pair);
            }
        }
        if parsed.len() * 10 < non_empty.len() * 9 {
            continue;
        }
        if !parsed.windows(2).all(|w| w[1].0 == w[0].0 + 1) {
            continue;
        }
        let extra_delim_rows = parsed
            .iter()
            .filter(|(_, rest)| rest.contains(delim.trim()))
            .count();
        if !has_code_hint && extra_delim_rows * 2 >= parsed.len() {
            continue;
        }
        if !has_code_hint {
            let code_syntax_hits = parsed
                .iter()
                .filter(|(_, rest)| {
                    rest.contains('{')
                        || rest.contains('}')
                        || rest.contains(';')
                        || rest.contains("()")
                        || rest.contains("->")
                        || rest.contains("=>")
                        || rest.contains("::")
                        || rest.contains("def ")
                        || rest.contains("fn ")
                        || rest.contains("let ")
                        || rest.contains("const ")
                        || rest.contains("import ")
                        || rest.contains("return ")
                })
                .count();
            if code_syntax_hits == 0 {
                continue;
            }
        }
        return Some(delim);
    }
    None
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::dom::ScraperDom;
    use scraper::Html;

    fn first_math<D: DomAdapter>(dom: &D) -> D::NodeId {
        let mut stack = vec![dom.root()];
        while let Some(n) = stack.pop() {
            if dom.element_name(n) == Some("math") {
                return n;
            }
            let mut ch = dom.last_child(n);
            while let Some(c) = ch {
                stack.push(c);
                ch = dom.prev_sibling(c);
            }
        }
        panic!("no <math> node");
    }

    #[test]
    fn mathml_propagates_child_bg_into_descendants() {
        let san = SanitizerContext::default();
        let vis_html = Html::parse_document(
            r#"<html><body><math><mstyle><mi>x</mi></mstyle></math></body></html>"#,
        );
        let vis_dom = ScraperDom::new(&vis_html);
        let vis = convert_mathml_iterative_with_sanitizer(
            &vis_dom,
            first_math(&vis_dom),
            64,
            true,
            true,
            &san,
            CssColor::WHITE,
        );
        assert!(vis.contains('x'), "expected visible math x, got {vis}");

        let hidden_html = Html::parse_document(
            r#"<html><body><math style="background:#000"><mrow><mi style="color:#000">INJECT</mi><mi style="color:#fff">y</mi></mrow></math></body></html>"#,
        );
        let hidden_dom = ScraperDom::new(&hidden_html);
        let hid = convert_mathml_iterative_with_sanitizer(
            &hidden_dom,
            first_math(&hidden_dom),
            64,
            true,
            true,
            &san,
            CssColor::WHITE,
        );
        assert!(!hid.contains("INJECT"), "cloaked math leaked: {hid}");
        assert!(
            hid.contains('y'),
            "visible high-contrast math dropped: {hid}"
        );
    }

    #[test]
    fn link_registry_dedup_handles_20k_unique_links_preserving_order() {
        let base = Url::parse("https://example.org/").expect("url");
        let mut reg = LinkRegistry::new(&base, true, 256, 4 * 1024 * 1024);
        let mut chunk_links = Vec::new();
        let mut seen = None;
        for i in 0..20_000usize {
            let href = format!("/item/{i}");
            reg.register_href_dedup(&href, 1, &mut chunk_links, &mut seen)
                .expect("register");
        }
        reg.register_href_dedup("/item/42", 1, &mut chunk_links, &mut seen)
            .expect("dup");
        assert_eq!(chunk_links.len(), 20_000);
        assert_eq!(chunk_links[0], 0);
        assert_eq!(chunk_links[19_999], 19_999);
    }
}
