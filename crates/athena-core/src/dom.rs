use crate::config::CommentUnwrapPolicy;
use crate::error::{CoreError, CoreResult};
use ahash::AHashMap;
use html5ever::{
    Attribute, LocalName, Namespace, QualName,
    driver::{self, ParseOpts},
    tendril::{StrTendril, stream::TendrilSink},
    tree_builder::{ElemName, ElementFlags, NodeOrText, QuirksMode, TreeSink},
};
use scraper::{Html, HtmlTreeSink, Node as ScraperNode};
use std::borrow::Cow;
use std::cell::{Cell, Ref, RefCell};
use std::hash::Hash;

const HTML_PARSER_INPUT_CHUNK_BYTES: usize = 16 * 1024;

/// Semantic node category shared across pure-Rust (`html5ever`) and native (`lexbor-ffi`) DOM views.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DomNodeKind {
    Document,
    Element,
    Text,
    Other,
}

/// Zero-copy read-only DOM traversal interface enabling static dispatch across parser backends.
pub trait DomAdapter {
    type NodeId: Copy + Eq + Hash;

    fn root(&self) -> Self::NodeId;
    fn kind(&self, id: Self::NodeId) -> DomNodeKind;
    fn element_name(&self, id: Self::NodeId) -> Option<&str>;
    fn text(&self, id: Self::NodeId) -> Option<&str>;
    fn attr(&self, id: Self::NodeId, name: &str) -> Option<&str>;
    fn parent(&self, id: Self::NodeId) -> Option<Self::NodeId>;
    fn first_child(&self, id: Self::NodeId) -> Option<Self::NodeId>;
    fn last_child(&self, id: Self::NodeId) -> Option<Self::NodeId>;
    fn next_sibling(&self, id: Self::NodeId) -> Option<Self::NodeId>;
    fn prev_sibling(&self, id: Self::NodeId) -> Option<Self::NodeId>;
    fn node_count_hint(&self) -> usize;

    /// Optional O(1) dense node index (`0..node_count_hint`) for slab-backed adapters.
    #[inline]
    fn dense_node_index(&self, _id: Self::NodeId) -> Option<usize> {
        None
    }
}

/// Opaque node handle for `scraper::Html` without requiring direct `ego_tree` dependency.
pub type ScraperNodeId = <HtmlTreeSink as TreeSink>::Handle;

/// Zero-copy [`DomAdapter`] backed by a parsed `scraper::Html` tree.
pub struct ScraperDom<'a> {
    doc: &'a Html,
}

impl<'a> ScraperDom<'a> {
    pub const fn new(doc: &'a Html) -> Self {
        Self { doc }
    }
}

impl DomAdapter for ScraperDom<'_> {
    type NodeId = ScraperNodeId;

    #[inline]
    fn root(&self) -> Self::NodeId {
        self.doc.tree.root().id()
    }

    #[inline]
    fn kind(&self, id: Self::NodeId) -> DomNodeKind {
        match self.doc.tree.get(id).map(|n| n.value()) {
            Some(ScraperNode::Document) => DomNodeKind::Document,
            Some(ScraperNode::Element(_)) => DomNodeKind::Element,
            Some(ScraperNode::Text(_)) => DomNodeKind::Text,
            _ => DomNodeKind::Other,
        }
    }

    #[inline]
    fn element_name(&self, id: Self::NodeId) -> Option<&str> {
        match self.doc.tree.get(id)?.value() {
            ScraperNode::Element(el) => Some(el.name()),
            _ => None,
        }
    }

    #[inline]
    fn text(&self, id: Self::NodeId) -> Option<&str> {
        match self.doc.tree.get(id)?.value() {
            ScraperNode::Text(t) => Some(t.text.as_ref()),
            _ => None,
        }
    }

    #[inline]
    fn attr(&self, id: Self::NodeId, name: &str) -> Option<&str> {
        match self.doc.tree.get(id)?.value() {
            ScraperNode::Element(el) => el.attr(name),
            _ => None,
        }
    }

    #[inline]
    fn parent(&self, id: Self::NodeId) -> Option<Self::NodeId> {
        self.doc.tree.get(id)?.parent().map(|n| n.id())
    }

    #[inline]
    fn first_child(&self, id: Self::NodeId) -> Option<Self::NodeId> {
        self.doc.tree.get(id)?.first_child().map(|n| n.id())
    }

    #[inline]
    fn last_child(&self, id: Self::NodeId) -> Option<Self::NodeId> {
        self.doc.tree.get(id)?.last_child().map(|n| n.id())
    }

    #[inline]
    fn next_sibling(&self, id: Self::NodeId) -> Option<Self::NodeId> {
        self.doc.tree.get(id)?.next_sibling().map(|n| n.id())
    }

    #[inline]
    fn prev_sibling(&self, id: Self::NodeId) -> Option<Self::NodeId> {
        self.doc.tree.get(id)?.prev_sibling().map(|n| n.id())
    }

    #[inline]
    fn node_count_hint(&self) -> usize {
        self.doc.tree.values().count()
    }
}

/// Sentinel index indicating no parent/child/sibling in [`FlatDom`].
pub const FLAT_NONE: u32 = u32::MAX;

/// Flat arena node used by external parser backends such as `athena-lexbor-ffi`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FlatNode {
    pub kind: DomNodeKind,
    pub parent: u32,
    pub first_child: u32,
    pub last_child: u32,
    pub next_sibling: u32,
    pub prev_sibling: u32,
    pub name: String,
    pub text: String,
    pub attributes: Vec<(String, String)>,
}

impl FlatNode {
    pub fn attr(&self, key: &str) -> Option<&str> {
        self.attributes
            .iter()
            .find(|(k, _)| k == key)
            .map(|(_, v)| v.as_str())
    }
}

/// Contiguous arena DOM tree implementing [`DomAdapter`] with `O(1)` parent/child/sibling links.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FlatDom {
    nodes: Vec<FlatNode>,
}

impl Default for FlatDom {
    fn default() -> Self {
        Self::new()
    }
}

impl FlatDom {
    pub fn new() -> Self {
        Self::with_capacity(64)
    }

    pub fn with_capacity(cap: usize) -> Self {
        let mut nodes = Vec::with_capacity(cap.max(1));
        nodes.push(FlatNode {
            kind: DomNodeKind::Document,
            parent: FLAT_NONE,
            first_child: FLAT_NONE,
            last_child: FLAT_NONE,
            next_sibling: FLAT_NONE,
            prev_sibling: FLAT_NONE,
            name: String::new(),
            text: String::new(),
            attributes: Vec::new(),
        });
        Self { nodes }
    }

    pub fn nodes(&self) -> &[FlatNode] {
        &self.nodes
    }

    pub fn len(&self) -> usize {
        self.nodes.len()
    }

    pub fn is_empty(&self) -> bool {
        self.nodes.len() <= 1
    }

    pub fn push_node(
        &mut self,
        parent: u32,
        kind: DomNodeKind,
        name: String,
        text: String,
    ) -> Option<u32> {
        let parent_idx = parent as usize;
        if parent_idx >= self.nodes.len() {
            return None;
        }
        let id = u32::try_from(self.nodes.len()).ok()?;
        if id == FLAT_NONE {
            return None;
        }
        let prev = self.nodes[parent_idx].last_child;
        self.nodes.push(FlatNode {
            kind,
            parent,
            first_child: FLAT_NONE,
            last_child: FLAT_NONE,
            next_sibling: FLAT_NONE,
            prev_sibling: prev,
            name,
            text,
            attributes: Vec::new(),
        });
        if prev == FLAT_NONE {
            self.nodes[parent_idx].first_child = id;
        } else {
            self.nodes[prev as usize].next_sibling = id;
        }
        self.nodes[parent_idx].last_child = id;
        Some(id)
    }

    pub fn push_attr(&mut self, node_id: u32, name: String, value: String) -> bool {
        let Some(node) = self.nodes.get_mut(node_id as usize) else {
            return false;
        };
        node.attributes.push((name, value));
        true
    }
}

impl DomAdapter for FlatDom {
    type NodeId = u32;

    #[inline]
    fn root(&self) -> Self::NodeId {
        0
    }

    #[inline]
    fn kind(&self, id: Self::NodeId) -> DomNodeKind {
        self.nodes
            .get(id as usize)
            .map_or(DomNodeKind::Other, |n| n.kind)
    }

    #[inline]
    fn element_name(&self, id: Self::NodeId) -> Option<&str> {
        let node = self.nodes.get(id as usize)?;
        (node.kind == DomNodeKind::Element).then_some(node.name.as_str())
    }

    #[inline]
    fn text(&self, id: Self::NodeId) -> Option<&str> {
        let node = self.nodes.get(id as usize)?;
        (node.kind == DomNodeKind::Text).then_some(node.text.as_str())
    }

    #[inline]
    fn attr(&self, id: Self::NodeId, name: &str) -> Option<&str> {
        self.nodes.get(id as usize)?.attr(name)
    }

    #[inline]
    fn parent(&self, id: Self::NodeId) -> Option<Self::NodeId> {
        let p = self.nodes.get(id as usize)?.parent;
        (p != FLAT_NONE).then_some(p)
    }

    #[inline]
    fn first_child(&self, id: Self::NodeId) -> Option<Self::NodeId> {
        let c = self.nodes.get(id as usize)?.first_child;
        (c != FLAT_NONE).then_some(c)
    }

    #[inline]
    fn last_child(&self, id: Self::NodeId) -> Option<Self::NodeId> {
        let c = self.nodes.get(id as usize)?.last_child;
        (c != FLAT_NONE).then_some(c)
    }

    #[inline]
    fn next_sibling(&self, id: Self::NodeId) -> Option<Self::NodeId> {
        let s = self.nodes.get(id as usize)?.next_sibling;
        (s != FLAT_NONE).then_some(s)
    }

    #[inline]
    fn prev_sibling(&self, id: Self::NodeId) -> Option<Self::NodeId> {
        let s = self.nodes.get(id as usize)?.prev_sibling;
        (s != FLAT_NONE).then_some(s)
    }

    #[inline]
    fn node_count_hint(&self) -> usize {
        self.nodes.len()
    }

    #[inline]
    fn dense_node_index(&self, id: Self::NodeId) -> Option<usize> {
        Some(id as usize)
    }
}

#[derive(Clone)]
enum BoundedHandle {
    Tree(ScraperNodeId),
    Discarded(u64),
}

#[derive(Debug)]
struct BoundedElemName<'a>(Ref<'a, QualName>);

impl ElemName for BoundedElemName<'_> {
    fn ns(&self) -> &Namespace {
        &self.0.ns
    }

    fn local_name(&self) -> &LocalName {
        &self.0.local
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct ParserNodeLimitExceeded {
    limit: usize,
    observed: usize,
}

struct BoundedParseOutput {
    document: Html,
    parse_warnings: usize,
    node_limit_error: Option<ParserNodeLimitExceeded>,
}

struct BoundedTreeSink {
    inner: HtmlTreeSink,
    max_nodes: usize,
    allocated_nodes: Cell<usize>,
    node_limit_error: Cell<Option<ParserNodeLimitExceeded>>,
    parse_warnings: Cell<usize>,
    next_discarded_id: Cell<u64>,
    discarded_name: QualName,
    discarded_names: RefCell<AHashMap<u64, QualName>>,
}

impl BoundedTreeSink {
    fn new(max_nodes: usize) -> Self {
        Self {
            inner: HtmlTreeSink::new(Html::new_document()),
            max_nodes,
            allocated_nodes: Cell::new(1),
            node_limit_error: Cell::new(None),
            parse_warnings: Cell::new(0),
            next_discarded_id: Cell::new(0),
            discarded_name: QualName::new(
                None,
                html5ever::ns!(html),
                html5ever::local_name!("div"),
            ),
            discarded_names: RefCell::new(AHashMap::new()),
        }
    }

    fn reserve_nodes(&self, requested: usize) -> bool {
        if self.node_limit_error.get().is_some() {
            return false;
        }
        let allocated = self.allocated_nodes.get();
        if requested > self.max_nodes.saturating_sub(allocated) {
            self.node_limit_error.set(Some(ParserNodeLimitExceeded {
                limit: self.max_nodes,
                observed: allocated.saturating_add(requested),
            }));
            return false;
        }
        self.allocated_nodes.set(allocated + requested);
        true
    }

    fn append_text_allocates(&self, parent: &ScraperNodeId) -> bool {
        let document = self.inner.0.borrow();
        document
            .tree
            .get(*parent)
            .and_then(|node| node.last_child())
            .is_none_or(|node| !node.value().is_text())
    }

    fn append_text_before_allocates(&self, sibling: &ScraperNodeId) -> bool {
        let document = self.inner.0.borrow();
        let Some(sibling) = document.tree.get(*sibling) else {
            return false;
        };
        sibling.parent().is_some()
            && sibling
                .prev_sibling()
                .is_none_or(|node| !node.value().is_text())
    }

    fn has_node_limit_error(&self) -> bool {
        self.node_limit_error.get().is_some()
    }

    fn discarded_handle(&self) -> BoundedHandle {
        self.discarded_named_handle(self.discarded_name.clone())
    }

    fn discarded_named_handle(&self, name: QualName) -> BoundedHandle {
        let id = self.next_discarded_id.get();
        self.next_discarded_id.set(id.saturating_add(1));
        self.discarded_names.borrow_mut().insert(id, name);
        BoundedHandle::Discarded(id)
    }
}

impl TreeSink for BoundedTreeSink {
    type Output = BoundedParseOutput;
    type Handle = BoundedHandle;
    type ElemName<'a>
        = BoundedElemName<'a>
    where
        Self: 'a;

    fn finish(self) -> Self::Output {
        BoundedParseOutput {
            document: self.inner.finish(),
            parse_warnings: self.parse_warnings.get(),
            node_limit_error: self.node_limit_error.get(),
        }
    }

    fn parse_error(&self, _message: Cow<'static, str>) {
        if !self.has_node_limit_error() {
            self.parse_warnings
                .set(self.parse_warnings.get().saturating_add(1));
        }
    }

    fn get_document(&self) -> Self::Handle {
        BoundedHandle::Tree(self.inner.get_document())
    }

    fn elem_name<'a>(&'a self, target: &'a Self::Handle) -> Self::ElemName<'a> {
        match target {
            BoundedHandle::Tree(handle) => BoundedElemName(self.inner.elem_name(handle)),
            BoundedHandle::Discarded(id) => {
                BoundedElemName(Ref::map(self.discarded_names.borrow(), |names| {
                    names.get(id).expect("discarded parser handle exists")
                }))
            }
        }
    }

    fn create_element(
        &self,
        name: QualName,
        attrs: Vec<Attribute>,
        flags: ElementFlags,
    ) -> Self::Handle {
        if self.has_node_limit_error() {
            return self.discarded_named_handle(name);
        }
        let template_nodes = usize::from(flags.template) + 1;
        if !self.reserve_nodes(template_nodes) {
            return self.discarded_named_handle(name);
        }
        BoundedHandle::Tree(self.inner.create_element(name, attrs, flags))
    }

    fn create_comment(&self, text: StrTendril) -> Self::Handle {
        if !self.reserve_nodes(1) {
            return self.discarded_handle();
        }
        BoundedHandle::Tree(self.inner.create_comment(text))
    }

    fn create_pi(&self, target: StrTendril, data: StrTendril) -> Self::Handle {
        if !self.reserve_nodes(1) {
            return self.discarded_handle();
        }
        BoundedHandle::Tree(self.inner.create_pi(target, data))
    }

    fn append(&self, parent: &Self::Handle, child: NodeOrText<Self::Handle>) {
        if self.has_node_limit_error() {
            return;
        }
        let BoundedHandle::Tree(parent) = parent else {
            return;
        };
        match child {
            NodeOrText::AppendNode(BoundedHandle::Tree(child)) => {
                self.inner.append(parent, NodeOrText::AppendNode(child));
            }
            NodeOrText::AppendNode(BoundedHandle::Discarded(_)) => {}
            NodeOrText::AppendText(text) => {
                if self.append_text_allocates(parent) && !self.reserve_nodes(1) {
                    return;
                }
                self.inner.append(parent, NodeOrText::AppendText(text));
            }
        }
    }

    fn append_based_on_parent_node(
        &self,
        element: &Self::Handle,
        previous_element: &Self::Handle,
        child: NodeOrText<Self::Handle>,
    ) {
        if self.has_node_limit_error() {
            return;
        }
        let (BoundedHandle::Tree(element_id), BoundedHandle::Tree(_)) = (element, previous_element)
        else {
            return;
        };
        let has_parent = self
            .inner
            .0
            .borrow()
            .tree
            .get(*element_id)
            .is_some_and(|n| n.parent().is_some());
        if has_parent {
            self.append_before_sibling(element, child);
        } else {
            self.append(previous_element, child);
        }
    }

    fn append_doctype_to_document(
        &self,
        name: StrTendril,
        public_id: StrTendril,
        system_id: StrTendril,
    ) {
        if self.reserve_nodes(1) {
            self.inner
                .append_doctype_to_document(name, public_id, system_id);
        }
    }

    fn get_template_contents(&self, target: &Self::Handle) -> Self::Handle {
        if self.has_node_limit_error() {
            return self.discarded_handle();
        }
        match target {
            BoundedHandle::Tree(handle) => {
                BoundedHandle::Tree(self.inner.get_template_contents(handle))
            }
            BoundedHandle::Discarded(_) => self.discarded_handle(),
        }
    }

    fn same_node(&self, left: &Self::Handle, right: &Self::Handle) -> bool {
        match (left, right) {
            (BoundedHandle::Tree(l), BoundedHandle::Tree(r)) => self.inner.same_node(l, r),
            (BoundedHandle::Discarded(l), BoundedHandle::Discarded(r)) => l == r,
            _ => false,
        }
    }

    fn set_quirks_mode(&self, mode: QuirksMode) {
        if !self.has_node_limit_error() {
            self.inner.set_quirks_mode(mode);
        }
    }

    fn append_before_sibling(&self, sibling: &Self::Handle, new_node: NodeOrText<Self::Handle>) {
        if self.has_node_limit_error() {
            return;
        }
        let BoundedHandle::Tree(sibling) = sibling else {
            return;
        };
        match new_node {
            NodeOrText::AppendNode(BoundedHandle::Tree(node)) => {
                self.inner
                    .append_before_sibling(sibling, NodeOrText::AppendNode(node));
            }
            NodeOrText::AppendNode(BoundedHandle::Discarded(_)) => {}
            NodeOrText::AppendText(text) => {
                if self.append_text_before_allocates(sibling) && !self.reserve_nodes(1) {
                    return;
                }
                self.inner
                    .append_before_sibling(sibling, NodeOrText::AppendText(text));
            }
        }
    }

    fn add_attrs_if_missing(&self, target: &Self::Handle, attrs: Vec<Attribute>) {
        if self.has_node_limit_error() {
            return;
        }
        if let BoundedHandle::Tree(target) = target {
            self.inner.add_attrs_if_missing(target, attrs);
        }
    }

    fn remove_from_parent(&self, target: &Self::Handle) {
        if self.has_node_limit_error() {
            return;
        }
        if let BoundedHandle::Tree(target) = target {
            self.inner.remove_from_parent(target);
        }
    }

    fn reparent_children(&self, node: &Self::Handle, new_parent: &Self::Handle) {
        if self.has_node_limit_error() {
            return;
        }
        if let (BoundedHandle::Tree(node), BoundedHandle::Tree(new_parent)) = (node, new_parent) {
            self.inner.reparent_children(node, new_parent);
        }
    }
}

/// Parses HTML once with a strict parser-node cap enforced incrementally across input chunks.
pub fn parse_html_document_bounded(html: &str, max_nodes: usize) -> CoreResult<(Html, usize)> {
    if max_nodes == 0 {
        return Err(CoreError::BudgetExceeded {
            resource: "parser_nodes",
            limit: 0,
            observed: 1,
        });
    }
    let mut parser = driver::parse_document(BoundedTreeSink::new(max_nodes), ParseOpts::default());
    let mut start = 0usize;
    while start < html.len() {
        let mut end = start
            .saturating_add(HTML_PARSER_INPUT_CHUNK_BYTES)
            .min(html.len());
        while !html.is_char_boundary(end) {
            end -= 1;
        }
        TendrilSink::process(&mut parser, StrTendril::from(&html[start..end]));
        if let Some(error) = parser.tokenizer.sink.sink.node_limit_error.get() {
            return Err(CoreError::BudgetExceeded {
                resource: "parser_nodes",
                limit: error.limit,
                observed: error.observed,
            });
        }
        start = end;
    }
    let output = TendrilSink::finish(parser);
    if let Some(error) = output.node_limit_error {
        return Err(CoreError::BudgetExceeded {
            resource: "parser_nodes",
            limit: error.limit,
            observed: error.observed,
        });
    }
    Ok((output.document, output.parse_warnings))
}

fn is_tag_delim(b: u8) -> bool {
    b.is_ascii_whitespace() || b == b'>' || b == b'/'
}

fn rawtext_close_tag(bytes: &[u8], tag_start: usize) -> Option<&'static [u8]> {
    let rest = &bytes[tag_start..];
    for (open, close) in [
        (&b"textarea"[..], &b"</textarea"[..]),
        (&b"title"[..], &b"</title"[..]),
        (&b"xmp"[..], &b"</xmp"[..]),
        (&b"script"[..], &b"</script"[..]),
        (&b"style"[..], &b"</style"[..]),
        (&b"iframe"[..], &b"</iframe"[..]),
        (&b"noembed"[..], &b"</noembed"[..]),
        (&b"noframes"[..], &b"</noframes"[..]),
    ] {
        if rest.len() >= open.len()
            && rest[..open.len()].eq_ignore_ascii_case(open)
            && (rest.len() == open.len() || is_tag_delim(rest[open.len()]))
        {
            return Some(close);
        }
    }
    None
}

fn is_safe_scroll_card_payload(candidate: &str) -> bool {
    let lower = candidate.to_ascii_lowercase();
    lower.contains("/md5/")
        && !lower.contains("<script")
        && !lower.contains("<style")
        && !lower.contains("<iframe")
        && !lower.contains("<object")
        && !lower.contains("<embed")
        && !lower.contains("<template")
        && !lower.contains("<textarea")
        && !lower.contains("<xmp")
}

/// HTML5-stateful comment unwrapping that skips `<textarea>`, `<title>`, `<xmp>`, `<script>`,
/// `<style>`, and quoted attribute values so rawtext/RCDATA/attribute literals are never mutated.
pub fn unwrap_comments_stateful(html: &str, policy: CommentUnwrapPolicy) -> Cow<'_, str> {
    if policy == CommentUnwrapPolicy::None || !html.contains("<!--") {
        return Cow::Borrowed(html);
    }

    let bytes = html.as_bytes();
    let len = bytes.len();
    let mut out = String::with_capacity(len);
    let mut i = 0usize;
    let mut copy_from = 0usize;
    let mut unwrapped_any = false;

    while i < len {
        if bytes[i] != b'<' {
            i += 1;
            continue;
        }

        if bytes[i..].starts_with(b"<!--") {
            if bytes[i..].starts_with(b"<!-->") {
                i += 5;
                continue;
            }
            if bytes[i..].starts_with(b"<!--->") {
                i += 6;
                continue;
            }
            let inner_start = i + 4;
            let Some(rel_end) = html[inner_start..].find("-->") else {
                break;
            };
            let inner_end = inner_start + rel_end;
            let inner = &html[inner_start..inner_end];
            let rfind_pos = inner.rfind("<!--");
            let candidate = match rfind_pos {
                Some(pos) => &inner[pos + 4..],
                None => inner,
            };
            if is_safe_scroll_card_payload(candidate) {
                out.push_str(&html[copy_from..i]);
                if let Some(pos) = rfind_pos {
                    out.push_str(&html[i..inner_start + pos]);
                    out.push_str("-->");
                }
                out.push_str(candidate);
                unwrapped_any = true;
                i = inner_end + 3;
                copy_from = i;
            } else {
                i = inner_end + 3;
            }
            continue;
        }

        if i + 1 < len && bytes[i + 1].is_ascii_alphabetic() {
            if let Some(close_tag) = rawtext_close_tag(bytes, i + 1) {
                i += close_tag.len() - 1;
                let mut quote = 0u8;
                while i < len {
                    let b = bytes[i];
                    i += 1;
                    if quote != 0 {
                        if b == quote {
                            quote = 0;
                        }
                    } else if b == b'"' || b == b'\'' {
                        quote = b;
                    } else if b == b'>' {
                        break;
                    }
                }
                while i + close_tag.len() <= len {
                    if bytes[i..i + close_tag.len()].eq_ignore_ascii_case(close_tag)
                        && (i + close_tag.len() == len || is_tag_delim(bytes[i + close_tag.len()]))
                    {
                        i += close_tag.len();
                        while i < len && bytes[i] != b'>' {
                            i += 1;
                        }
                        if i < len {
                            i += 1;
                        }
                        break;
                    }
                    i += 1;
                }
                continue;
            }

            i += 2;
            let mut quote = 0u8;
            while i < len {
                let b = bytes[i];
                i += 1;
                if quote != 0 {
                    if b == quote {
                        quote = 0;
                    }
                } else if b == b'"' || b == b'\'' {
                    quote = b;
                } else if b == b'>' {
                    break;
                }
            }
            continue;
        }

        if i + 1 < len && (bytes[i + 1] == b'/' || bytes[i + 1] == b'!' || bytes[i + 1] == b'?') {
            i += 2;
            let mut quote = 0u8;
            while i < len {
                let b = bytes[i];
                i += 1;
                if quote != 0 {
                    if b == quote {
                        quote = 0;
                    }
                } else if b == b'"' || b == b'\'' {
                    quote = b;
                } else if b == b'>' {
                    break;
                }
            }
            continue;
        }

        i += 1;
    }

    if !unwrapped_any {
        return Cow::Borrowed(html);
    }
    out.push_str(&html[copy_from..]);
    Cow::Owned(out)
}
