#![forbid(unsafe_code)]
//! Safe packed-slab DOM arena (`<= 36` bytes per `NodeRecord`) with zero `unsafe`,
//! iterative depth-bounded traversal (`MAX_DOM_DEPTH = 512`), direct `html5ever::TreeSink`
//! construction, and a zero-copy `memchr`-accelerated fast-path HTML scanner with automatic
//! `html5ever` fallback.

use crate::config::ProjectionOptions;
use crate::dom::{DomAdapter, DomNodeKind};
use crate::error::{CoreError, CoreResult};
use crate::markdown::render_projected_markdown_with_limit;
use crate::projection::{ProjectedDocument, project_dom};
use ahash::AHashMap;
use html5ever::{
    Attribute, LocalName, Namespace, QualName,
    driver::{self, ParseOpts},
    local_name, ns,
    tendril::{StrTendril, stream::TendrilSink},
    tree_builder::{ElemName, ElementFlags, NodeOrText, QuirksMode, TreeBuilderOpts, TreeSink},
};
use memchr::{memchr, memchr2};
use std::cell::{Cell, Ref, RefCell};
use url::Url;

/// Sentinel index indicating no parent, child, or sibling link in [`SlabDom`].
pub const SLAB_NONE: u32 = u32::MAX;

/// Default maximum DOM traversal depth before iterative clipping.
pub const MAX_DOM_DEPTH: usize = 512;

const HTML_PARSER_INPUT_CHUNK_BYTES: usize = 16 * 1024;
const DEFAULT_MAX_MARKDOWN_BYTES: usize = 16 * 1024 * 1024;

const KIND_DOCUMENT: u16 = 0;
const KIND_TEXT: u16 = 1;
const KIND_OTHER: u16 = 2;
const KIND_ELEMENT: u16 = 3;
const KIND_MASK: u16 = 0b11;

/// Semantic node flag: HTML/MathML block-level element hint.
pub const FLAG_BLOCK: u16 = 1 << 2;
/// Semantic node flag: `<template>` element or fragment container.
pub const FLAG_TEMPLATE: u16 = 1 << 3;
/// Semantic node flag: skipped subtree (`script`, `style`, `noscript`, `template`).
pub const FLAG_SKIPPED: u16 = 1 << 4;
/// Semantic node flag: `<math>` subtree root.
pub const FLAG_MATH: u16 = 1 << 5;
const FLAG_ATTR_INERT: u16 = 1 << 6;
const FLAG_ATTR_HIDDEN: u16 = 1 << 7;
const FLAG_ATTR_ARIA_HIDDEN: u16 = 1 << 8;
const FLAG_ATTR_ID: u16 = 1 << 9;
const FLAG_ATTR_CLASS: u16 = 1 << 10;
const FLAG_ATTR_STYLE: u16 = 1 << 11;

#[inline]
fn attr_flag_for_name(name: &str) -> u16 {
    match name {
        "inert" => FLAG_ATTR_INERT,
        "hidden" => FLAG_ATTR_HIDDEN,
        "aria-hidden" => FLAG_ATTR_ARIA_HIDDEN,
        "id" => FLAG_ATTR_ID,
        "class" => FLAG_ATTR_CLASS,
        "style" => FLAG_ATTR_STYLE,
        _ => 0,
    }
}

/// Packed 36-byte DOM node stored contiguously inside [`SlabDom`].
#[repr(C)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct NodeRecord {
    pub parent: u32,
    pub first_child: u32,
    pub last_child: u32,
    pub next_sibling: u32,
    pub prev_sibling: u32,
    /// For `Text`/`Other`: byte offset in `arena`. For `Element`: start index in `attrs`.
    pub data_off: u32,
    /// For `Text`/`Other`: byte length in `arena`. For `Element`: attribute count.
    pub data_len: u32,
    /// Interned tag ID for `Element` nodes, or kind sentinel (`0..=2`) for non-elements.
    pub tag_or_kind: u16,
    /// Low 2 bits encode `DomNodeKind`; upper bits carry structural hints.
    pub flags: u16,
    /// Node depth observed during construction (saturated at `u16::MAX`).
    pub depth: u16,
    /// Reserved compact density/score hint for single-pass projection.
    pub score: u16,
}

const _: () = assert!(std::mem::size_of::<NodeRecord>() <= 36);

impl NodeRecord {
    #[inline]
    pub const fn kind(&self) -> DomNodeKind {
        match self.flags & KIND_MASK {
            KIND_DOCUMENT => DomNodeKind::Document,
            KIND_ELEMENT => DomNodeKind::Element,
            KIND_TEXT => DomNodeKind::Text,
            _ => DomNodeKind::Other,
        }
    }
}

/// Compact 16-byte attribute entry referencing slices inside [`SlabDom`]'s single `String` arena.
#[repr(C)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct AttrEntry {
    pub name_off: u32,
    pub name_len: u32,
    pub val_off: u32,
    pub val_len: u32,
}

/// Canonical projection result alias exposed alongside [`SlabDom`].
pub type DomProjection = ProjectedDocument;

/// Alias for consumers referencing `flat_dom::FlatDom`.
pub type FlatDom = SlabDom;

/// Contiguous, zero-`unsafe` packed-slab DOM tree with single-`String` text/attribute arena.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SlabDom {
    nodes: Vec<NodeRecord>,
    attrs: Vec<AttrEntry>,
    tags: Vec<(u32, u32)>,
    arena: String,
    quirks_mode: QuirksMode,
    max_observed_depth: usize,
}

impl Default for SlabDom {
    fn default() -> Self {
        Self::new()
    }
}

impl SlabDom {
    /// Creates an empty [`SlabDom`] containing only the root `Document` node (`id = 0`).
    pub fn new() -> Self {
        Self::with_capacity(64, 512, 32)
    }

    /// Creates a [`SlabDom`] pre-sized for expected node, arena byte, and attribute counts.
    pub fn with_capacity(node_cap: usize, arena_cap: usize, attr_cap: usize) -> Self {
        let mut nodes = Vec::with_capacity(node_cap.max(1));
        nodes.push(NodeRecord {
            parent: SLAB_NONE,
            first_child: SLAB_NONE,
            last_child: SLAB_NONE,
            next_sibling: SLAB_NONE,
            prev_sibling: SLAB_NONE,
            data_off: 0,
            data_len: 0,
            tag_or_kind: KIND_DOCUMENT,
            flags: KIND_DOCUMENT,
            depth: 0,
            score: 0,
        });
        Self {
            nodes,
            attrs: Vec::with_capacity(attr_cap),
            tags: Vec::with_capacity(32),
            arena: String::with_capacity(arena_cap),
            quirks_mode: QuirksMode::NoQuirks,
            max_observed_depth: 0,
        }
    }

    /// Parses HTML into a packed [`SlabDom`] with default `250_000` node cap.
    pub fn from_html(html: &str) -> CoreResult<Self> {
        let (dom, _warnings) = parse_flat_dom(html, 250_000)?;
        Ok(dom)
    }

    /// Parses HTML into a packed [`SlabDom`] enforcing `max_nodes` and recording `max_depth`.
    pub fn from_html_bounded(
        html: &str,
        max_nodes: usize,
        max_depth: usize,
    ) -> CoreResult<(Self, usize)> {
        parse_flat_dom_with_depth(html, max_nodes, max_depth)
    }

    /// Returns the packed [`NodeRecord`] slice.
    #[inline]
    pub fn nodes(&self) -> &[NodeRecord] {
        &self.nodes
    }

    /// Returns the contiguous [`AttrEntry`] slice.
    #[inline]
    pub fn attrs(&self) -> &[AttrEntry] {
        &self.attrs
    }

    /// Returns the backing `String` arena holding text nodes, tag names, and attribute values.
    #[inline]
    pub fn arena(&self) -> &str {
        &self.arena
    }

    /// Returns the total number of allocated nodes (including root document node `0`).
    #[inline]
    pub fn len(&self) -> usize {
        self.nodes.len()
    }

    /// Returns `true` if the DOM contains only the root document node.
    #[inline]
    pub fn is_empty(&self) -> bool {
        self.nodes.len() <= 1
    }

    /// Returns the HTML5 quirks mode observed during parsing.
    #[inline]
    pub const fn quirks_mode(&self) -> QuirksMode {
        self.quirks_mode
    }

    /// Returns the maximum tree depth observed during parsing.
    #[inline]
    pub const fn max_observed_depth(&self) -> usize {
        self.max_observed_depth
    }

    /// Returns the attribute slice belonging to element `id`.
    #[inline]
    pub fn attr_slice(&self, id: u32) -> &[AttrEntry] {
        let Some(rec) = self.nodes.get(id as usize) else {
            return &[];
        };
        if (rec.flags & KIND_MASK) != KIND_ELEMENT || rec.data_len == 0 {
            return &[];
        }
        let start = rec.data_off as usize;
        let end = start.saturating_add(rec.data_len as usize);
        self.attrs.get(start..end).unwrap_or(&[])
    }

    /// Resolves `(name, value)` string slices for an [`AttrEntry`].
    #[inline]
    pub fn attr_name_value(&self, entry: &AttrEntry) -> (&str, &str) {
        let n_start = entry.name_off as usize;
        let n_end = n_start.saturating_add(entry.name_len as usize);
        let v_start = entry.val_off as usize;
        let v_end = v_start.saturating_add(entry.val_len as usize);
        let name = self.arena.get(n_start..n_end).unwrap_or("");
        let val = self.arena.get(v_start..v_end).unwrap_or("");
        (name, val)
    }

    /// Returns the recorded depth for node `id` (clamped to `u16::MAX`).
    #[inline]
    pub fn node_depth(&self, id: u32) -> u16 {
        self.nodes.get(id as usize).map_or(0, |n| n.depth)
    }

    /// Performs a depth-bounded iterative preorder walk (`MAX_DOM_DEPTH = 512` default),
    /// returning the count of clipped nodes beyond `max_depth`. Never recurses on the call stack.
    pub fn walk_depth_bounded<F>(&self, max_depth: usize, mut visitor: F) -> usize
    where
        F: FnMut(u32, usize, &NodeRecord),
    {
        if self.nodes.is_empty() {
            return 0;
        }
        let mut clipped = 0usize;
        let mut stack: Vec<(u32, usize)> = Vec::with_capacity(max_depth.clamp(16, 512));
        stack.push((0, 0));

        while let Some((id, depth)) = stack.pop() {
            if depth > max_depth {
                clipped = clipped.saturating_add(1);
                continue;
            }
            let Some(rec) = self.nodes.get(id as usize) else {
                continue;
            };
            visitor(id, depth, rec);
            let mut ch = rec.last_child;
            while ch != SLAB_NONE {
                stack.push((ch, depth.saturating_add(1)));
                ch = self
                    .nodes
                    .get(ch as usize)
                    .map_or(SLAB_NONE, |child| child.prev_sibling);
            }
        }
        clipped
    }

    /// Projects this [`SlabDom`] using [`project_dom`], preserving all sanitization and structure rules.
    pub fn project(
        &self,
        base_url: &Url,
        options: &ProjectionOptions,
        parse_warnings: usize,
    ) -> CoreResult<ProjectedDocument> {
        project_dom(self, base_url, options, parse_warnings)
    }

    /// Projects and renders this [`SlabDom`] directly to LLM-ready Markdown.
    pub fn to_markdown(
        &self,
        base_url: &Url,
        options: &ProjectionOptions,
        parse_warnings: usize,
    ) -> CoreResult<String> {
        let projected = self.project(base_url, options, parse_warnings)?;
        let cap = options
            .max_output_bytes
            .clamp(1, DEFAULT_MAX_MARKDOWN_BYTES);
        render_projected_markdown_with_limit(&projected, cap)
    }
}

impl DomAdapter for SlabDom {
    type NodeId = u32;

    #[inline]
    fn root(&self) -> Self::NodeId {
        0
    }

    #[inline]
    fn kind(&self, id: Self::NodeId) -> DomNodeKind {
        self.nodes
            .get(id as usize)
            .map_or(DomNodeKind::Other, NodeRecord::kind)
    }

    #[inline]
    fn element_name(&self, id: Self::NodeId) -> Option<&str> {
        let rec = self.nodes.get(id as usize)?;
        if (rec.flags & KIND_MASK) != KIND_ELEMENT {
            return None;
        }
        let &(off, len) = self.tags.get(rec.tag_or_kind as usize)?;
        let start = off as usize;
        let end = start.saturating_add(len as usize);
        self.arena.get(start..end)
    }

    #[inline]
    fn text(&self, id: Self::NodeId) -> Option<&str> {
        let rec = self.nodes.get(id as usize)?;
        if (rec.flags & KIND_MASK) != KIND_TEXT {
            return None;
        }
        let start = rec.data_off as usize;
        let end = start.saturating_add(rec.data_len as usize);
        self.arena.get(start..end)
    }

    #[inline]
    fn attr(&self, id: Self::NodeId, name: &str) -> Option<&str> {
        let rec = self.nodes.get(id as usize)?;
        if (rec.flags & KIND_MASK) != KIND_ELEMENT || rec.data_len == 0 {
            return None;
        }
        let hint = attr_flag_for_name(name);
        if hint != 0 && (rec.flags & hint) == 0 {
            return None;
        }
        let start = rec.data_off as usize;
        let end = start.saturating_add(rec.data_len as usize);
        let slice = self.attrs.get(start..end)?;
        let target_len = u32::try_from(name.len()).ok()?;
        for entry in slice {
            if entry.name_len == target_len {
                let n_start = entry.name_off as usize;
                let n_end = n_start.saturating_add(entry.name_len as usize);
                if self.arena.get(n_start..n_end) == Some(name) {
                    let v_start = entry.val_off as usize;
                    let v_end = v_start.saturating_add(entry.val_len as usize);
                    return self.arena.get(v_start..v_end);
                }
            }
        }
        None
    }

    #[inline]
    fn parent(&self, id: Self::NodeId) -> Option<Self::NodeId> {
        let p = self.nodes.get(id as usize)?.parent;
        (p != SLAB_NONE).then_some(p)
    }

    #[inline]
    fn first_child(&self, id: Self::NodeId) -> Option<Self::NodeId> {
        let c = self.nodes.get(id as usize)?.first_child;
        (c != SLAB_NONE).then_some(c)
    }

    #[inline]
    fn last_child(&self, id: Self::NodeId) -> Option<Self::NodeId> {
        let c = self.nodes.get(id as usize)?.last_child;
        (c != SLAB_NONE).then_some(c)
    }

    #[inline]
    fn next_sibling(&self, id: Self::NodeId) -> Option<Self::NodeId> {
        let s = self.nodes.get(id as usize)?.next_sibling;
        (s != SLAB_NONE).then_some(s)
    }

    #[inline]
    fn prev_sibling(&self, id: Self::NodeId) -> Option<Self::NodeId> {
        let s = self.nodes.get(id as usize)?.prev_sibling;
        (s != SLAB_NONE).then_some(s)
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

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct SlabNodeLimitExceeded {
    limit: usize,
    observed: usize,
}

#[derive(Clone, Copy)]
enum SlabHandle {
    Tree(u32),
    Discarded(u32),
}

#[derive(Debug)]
struct SlabElemName<'a>(Ref<'a, QualName>);

impl ElemName for SlabElemName<'_> {
    fn ns(&self) -> &Namespace {
        &self.0.ns
    }

    fn local_name(&self) -> &LocalName {
        &self.0.local
    }
}

#[inline]
fn hash_bytes_fast(bytes: &[u8]) -> usize {
    let mut h = 2166136261u32;
    for &b in bytes {
        h ^= u32::from(b);
        h = h.wrapping_mul(16777619);
    }
    h as usize
}

struct SlabSinkState {
    dom: SlabDom,
    qual_names: Vec<QualName>,
    tag_cache: [u16; 128],
    tag_map: AHashMap<(Namespace, LocalName), u16>,
    attr_names: Vec<(LocalName, u32, u32)>,
    attr_cache: [u16; 64],
    attr_name_map: AHashMap<LocalName, (u32, u32)>,
    discarded_names: Vec<QualName>,
    discarded_fallback: QualName,
    text_scratch: String,
    max_nodes: usize,
    allocated_nodes: usize,
    node_limit_error: Option<SlabNodeLimitExceeded>,
    parse_warnings: usize,
}

impl SlabSinkState {
    fn new(html_len_hint: usize, max_nodes: usize) -> Self {
        let est_nodes = (html_len_hint / 32).clamp(1, max_nodes.clamp(1, 65_536));
        let est_arena = (html_len_hint / 2).clamp(256, 4 * 1024 * 1024);
        let est_attrs = (html_len_hint / 48).clamp(32, 32_768);
        Self {
            dom: SlabDom::with_capacity(est_nodes, est_arena, est_attrs),
            qual_names: Vec::with_capacity(48),
            tag_cache: [u16::MAX; 128],
            tag_map: AHashMap::with_capacity(48),
            attr_names: Vec::with_capacity(32),
            attr_cache: [u16::MAX; 64],
            attr_name_map: AHashMap::with_capacity(32),
            discarded_names: Vec::new(),
            discarded_fallback: QualName::new(None, ns!(html), local_name!("div")),
            text_scratch: String::new(),
            max_nodes,
            allocated_nodes: 1,
            node_limit_error: None,
            parse_warnings: 0,
        }
    }

    #[inline]
    fn reserve_nodes(&mut self, requested: usize) -> bool {
        if self.node_limit_error.is_some() {
            return false;
        }
        if requested > self.max_nodes.saturating_sub(self.allocated_nodes) {
            self.node_limit_error = Some(SlabNodeLimitExceeded {
                limit: self.max_nodes,
                observed: self.allocated_nodes.saturating_add(requested),
            });
            return false;
        }
        self.allocated_nodes += requested;
        true
    }

    #[inline]
    fn push_str_to_arena(&mut self, s: &str) -> Option<(u32, u32)> {
        if s.is_empty() {
            return Some((0, 0));
        }
        let off = u32::try_from(self.dom.arena.len()).ok()?;
        let len = u32::try_from(s.len()).ok()?;
        off.checked_add(len)?;
        self.dom.arena.push_str(s);
        Some((off, len))
    }

    #[inline]
    fn intern_tag(&mut self, name: QualName) -> Option<u16> {
        let slot = hash_bytes_fast(name.local.as_bytes()) & 127;
        let cached = self.tag_cache[slot];
        if cached != u16::MAX
            && let Some(qn) = self.qual_names.get(cached as usize)
            && qn.local == name.local
            && qn.ns == name.ns
        {
            return Some(cached);
        }

        let key = (name.ns.clone(), name.local.clone());
        if let Some(&id) = self.tag_map.get(&key) {
            self.tag_cache[slot] = id;
            return Some(id);
        }
        let id = u16::try_from(self.qual_names.len()).ok()?;
        if id == u16::MAX {
            return None;
        }
        let (off, len) = self.push_str_to_arena(&name.local)?;
        self.dom.tags.push((off, len));
        self.qual_names.push(name);
        self.tag_map.insert(key, id);
        self.tag_cache[slot] = id;
        Some(id)
    }

    #[inline]
    fn intern_attr_name(&mut self, local: LocalName) -> Option<(u32, u32)> {
        let slot = hash_bytes_fast(local.as_bytes()) & 63;
        let cached = self.attr_cache[slot];
        if cached != u16::MAX
            && let Some((cached_local, off, len)) = self.attr_names.get(cached as usize)
            && *cached_local == local
        {
            return Some((*off, *len));
        }

        if let Some(&pair) = self.attr_name_map.get(&local) {
            return Some(pair);
        }
        let pair = self.push_str_to_arena(&local)?;
        if let Ok(idx) = u16::try_from(self.attr_names.len())
            && idx != u16::MAX
        {
            self.attr_names.push((local.clone(), pair.0, pair.1));
            self.attr_cache[slot] = idx;
        }
        self.attr_name_map.insert(local, pair);
        Some(pair)
    }

    #[inline]
    fn push_attr_entry(&mut self, attr: Attribute) -> Option<AttrEntry> {
        let (name_off, name_len) = self.intern_attr_name(attr.name.local)?;
        let (val_off, val_len) = self.push_str_to_arena(&attr.value)?;
        Some(AttrEntry {
            name_off,
            name_len,
            val_off,
            val_len,
        })
    }

    #[inline]
    fn allocate_node(&mut self, rec: NodeRecord) -> Option<u32> {
        let id = u32::try_from(self.dom.nodes.len()).ok()?;
        if id == SLAB_NONE {
            return None;
        }
        self.dom.nodes.push(rec);
        Some(id)
    }

    #[inline]
    fn detach_node(&mut self, child_id: u32) {
        let Some(&child) = self.dom.nodes.get(child_id as usize) else {
            return;
        };
        let parent_id = child.parent;
        if parent_id == SLAB_NONE {
            return;
        }
        let prev = child.prev_sibling;
        let next = child.next_sibling;

        if prev == SLAB_NONE {
            if let Some(p) = self.dom.nodes.get_mut(parent_id as usize) {
                p.first_child = next;
            }
        } else if let Some(prev_node) = self.dom.nodes.get_mut(prev as usize) {
            prev_node.next_sibling = next;
        }

        if next == SLAB_NONE {
            if let Some(p) = self.dom.nodes.get_mut(parent_id as usize) {
                p.last_child = prev;
            }
        } else if let Some(next_node) = self.dom.nodes.get_mut(next as usize) {
            next_node.prev_sibling = prev;
        }

        if let Some(c) = self.dom.nodes.get_mut(child_id as usize) {
            c.parent = SLAB_NONE;
            c.prev_sibling = SLAB_NONE;
            c.next_sibling = SLAB_NONE;
        }
    }

    #[inline]
    fn append_child_id(&mut self, parent_id: u32, child_id: u32) {
        if parent_id == child_id
            || (parent_id as usize) >= self.dom.nodes.len()
            || (child_id as usize) >= self.dom.nodes.len()
        {
            return;
        }
        if self.dom.nodes[child_id as usize].parent != SLAB_NONE {
            self.detach_node(child_id);
        }
        let parent_depth = self.dom.nodes[parent_id as usize].depth;
        let child_depth_usize = usize::from(parent_depth).saturating_add(1);
        if child_depth_usize > self.dom.max_observed_depth {
            self.dom.max_observed_depth = child_depth_usize;
        }
        let child_depth = child_depth_usize.min(usize::from(u16::MAX)) as u16;
        let last = self.dom.nodes[parent_id as usize].last_child;

        let c = &mut self.dom.nodes[child_id as usize];
        c.parent = parent_id;
        c.prev_sibling = last;
        c.next_sibling = SLAB_NONE;
        c.depth = child_depth;

        if last == SLAB_NONE {
            self.dom.nodes[parent_id as usize].first_child = child_id;
        } else {
            self.dom.nodes[last as usize].next_sibling = child_id;
        }
        self.dom.nodes[parent_id as usize].last_child = child_id;
    }

    #[inline]
    fn insert_before_sibling(&mut self, sibling_id: u32, child_id: u32) {
        if sibling_id == child_id
            || (sibling_id as usize) >= self.dom.nodes.len()
            || (child_id as usize) >= self.dom.nodes.len()
        {
            return;
        }
        let parent_id = self.dom.nodes[sibling_id as usize].parent;
        if parent_id == SLAB_NONE {
            return;
        }
        if self.dom.nodes[child_id as usize].parent != SLAB_NONE {
            self.detach_node(child_id);
        }
        let sibling_depth = self.dom.nodes[sibling_id as usize].depth;
        let prev = self.dom.nodes[sibling_id as usize].prev_sibling;

        let c = &mut self.dom.nodes[child_id as usize];
        c.parent = parent_id;
        c.prev_sibling = prev;
        c.next_sibling = sibling_id;
        c.depth = sibling_depth;

        if prev == SLAB_NONE {
            self.dom.nodes[parent_id as usize].first_child = child_id;
        } else {
            self.dom.nodes[prev as usize].next_sibling = child_id;
        }
        self.dom.nodes[sibling_id as usize].prev_sibling = child_id;
    }

    #[inline]
    fn coalesce_text(&mut self, text_node_id: u32, extra: &str) -> bool {
        if extra.is_empty() {
            return true;
        }
        let Some(rec) = self.dom.nodes.get(text_node_id as usize).copied() else {
            return false;
        };
        if (rec.flags & KIND_MASK) != KIND_TEXT {
            return false;
        }
        let old_start = rec.data_off as usize;
        let old_len = rec.data_len as usize;
        let old_end = old_start.saturating_add(old_len);

        if old_end == self.dom.arena.len() {
            let Some(new_len) = u32::try_from(old_len.saturating_add(extra.len())).ok() else {
                return false;
            };
            if (rec.data_off).checked_add(new_len).is_none() {
                return false;
            }
            self.dom.arena.push_str(extra);
            self.dom.nodes[text_node_id as usize].data_len = new_len;
            return true;
        }

        let Some(new_off) = u32::try_from(self.dom.arena.len()).ok() else {
            return false;
        };
        let Some(new_len) = u32::try_from(old_len.saturating_add(extra.len())).ok() else {
            return false;
        };
        if new_off.checked_add(new_len).is_none() {
            return false;
        }
        self.text_scratch.clear();
        if let Some(existing) = self.dom.arena.get(old_start..old_end) {
            self.text_scratch.push_str(existing);
        }
        self.dom.arena.push_str(&self.text_scratch);
        self.dom.arena.push_str(extra);
        let node = &mut self.dom.nodes[text_node_id as usize];
        node.data_off = new_off;
        node.data_len = new_len;
        true
    }
}

#[inline]
fn element_flags_for_local(local: &str, is_template: bool) -> u16 {
    let mut flags = KIND_ELEMENT;
    if is_template {
        flags |= FLAG_TEMPLATE | FLAG_SKIPPED;
    }
    if matches!(
        local,
        "p" | "div"
            | "section"
            | "article"
            | "main"
            | "header"
            | "footer"
            | "aside"
            | "nav"
            | "h1"
            | "h2"
            | "h3"
            | "h4"
            | "h5"
            | "h6"
            | "ul"
            | "ol"
            | "li"
            | "dl"
            | "dt"
            | "dd"
            | "table"
            | "blockquote"
            | "pre"
            | "figure"
            | "figcaption"
    ) {
        flags |= FLAG_BLOCK;
    }
    if matches!(local, "script" | "style" | "noscript" | "template") {
        flags |= FLAG_SKIPPED;
    }
    if local == "math" {
        flags |= FLAG_MATH;
    }
    flags
}

struct SlabParseOutput {
    dom: SlabDom,
    parse_warnings: usize,
    node_limit_error: Option<SlabNodeLimitExceeded>,
}

struct SlabTreeSink {
    state: RefCell<SlabSinkState>,
    limit_hit: Cell<bool>,
}

impl SlabTreeSink {
    fn new(html_len_hint: usize, max_nodes: usize) -> Self {
        Self {
            state: RefCell::new(SlabSinkState::new(html_len_hint, max_nodes)),
            limit_hit: Cell::new(false),
        }
    }

    #[inline]
    fn discarded_named(st: &mut SlabSinkState, name: QualName) -> SlabHandle {
        let id = u32::try_from(st.discarded_names.len()).unwrap_or(u32::MAX);
        st.discarded_names.push(name);
        SlabHandle::Discarded(id)
    }

    #[inline]
    fn discarded_fallback(st: &mut SlabSinkState) -> SlabHandle {
        let fb = st.discarded_fallback.clone();
        Self::discarded_named(st, fb)
    }
}

impl TreeSink for SlabTreeSink {
    type Output = SlabParseOutput;
    type Handle = SlabHandle;
    type ElemName<'a>
        = SlabElemName<'a>
    where
        Self: 'a;

    fn finish(self) -> Self::Output {
        let st = self.state.into_inner();
        SlabParseOutput {
            dom: st.dom,
            parse_warnings: st.parse_warnings,
            node_limit_error: st.node_limit_error,
        }
    }

    fn parse_error(&self, _message: std::borrow::Cow<'static, str>) {
        if !self.limit_hit.get() {
            let mut st = self.state.borrow_mut();
            st.parse_warnings = st.parse_warnings.saturating_add(1);
        }
    }

    fn get_document(&self) -> Self::Handle {
        SlabHandle::Tree(0)
    }

    fn elem_name<'a>(&'a self, target: &Self::Handle) -> Self::ElemName<'a> {
        let borrow = self.state.borrow();
        match target {
            SlabHandle::Tree(id) => {
                let tag_idx = borrow
                    .dom
                    .nodes
                    .get(*id as usize)
                    .map_or(0, |n| n.tag_or_kind as usize);
                SlabElemName(Ref::map(borrow, |st| {
                    st.qual_names.get(tag_idx).unwrap_or(&st.discarded_fallback)
                }))
            }
            SlabHandle::Discarded(idx) => {
                let idx = *idx as usize;
                SlabElemName(Ref::map(borrow, |st| {
                    st.discarded_names
                        .get(idx)
                        .unwrap_or(&st.discarded_fallback)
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
        let mut st = self.state.borrow_mut();
        let is_template =
            flags.template || (name.ns == ns!(html) && name.local == local_name!("template"));
        let requested = usize::from(is_template) + 1;
        if !st.reserve_nodes(requested) {
            self.limit_hit.set(true);
            return Self::discarded_named(&mut st, name);
        }

        let elem_flags = element_flags_for_local(&name.local, is_template);
        let Some(tag_id) = st.intern_tag(name) else {
            st.node_limit_error = Some(SlabNodeLimitExceeded {
                limit: st.max_nodes,
                observed: st.allocated_nodes,
            });
            self.limit_hit.set(true);
            return Self::discarded_fallback(&mut st);
        };

        let Ok(attr_start) = u32::try_from(st.dom.attrs.len()) else {
            st.node_limit_error = Some(SlabNodeLimitExceeded {
                limit: st.max_nodes,
                observed: st.allocated_nodes,
            });
            self.limit_hit.set(true);
            return Self::discarded_fallback(&mut st);
        };

        let mut attr_len = 0u32;
        let mut attr_flags = 0u16;
        for attr in attrs {
            attr_flags |= attr_flag_for_name(&attr.name.local);
            if let Some(entry) = st.push_attr_entry(attr) {
                st.dom.attrs.push(entry);
                attr_len = attr_len.saturating_add(1);
            }
        }

        let Some(elem_id) = st.allocate_node(NodeRecord {
            parent: SLAB_NONE,
            first_child: SLAB_NONE,
            last_child: SLAB_NONE,
            next_sibling: SLAB_NONE,
            prev_sibling: SLAB_NONE,
            data_off: if attr_len == 0 { 0 } else { attr_start },
            data_len: attr_len,
            tag_or_kind: tag_id,
            flags: elem_flags | attr_flags,
            depth: 0,
            score: 0,
        }) else {
            return Self::discarded_fallback(&mut st);
        };

        if is_template
            && let Some(frag_id) = st.allocate_node(NodeRecord {
                parent: SLAB_NONE,
                first_child: SLAB_NONE,
                last_child: SLAB_NONE,
                next_sibling: SLAB_NONE,
                prev_sibling: SLAB_NONE,
                data_off: 0,
                data_len: 0,
                tag_or_kind: KIND_OTHER,
                flags: KIND_OTHER | FLAG_TEMPLATE,
                depth: 0,
                score: 0,
            })
        {
            st.append_child_id(elem_id, frag_id);
        }

        SlabHandle::Tree(elem_id)
    }

    fn create_comment(&self, _text: StrTendril) -> Self::Handle {
        let mut st = self.state.borrow_mut();
        if !st.reserve_nodes(1) {
            self.limit_hit.set(true);
            return Self::discarded_fallback(&mut st);
        }
        match st.allocate_node(NodeRecord {
            parent: SLAB_NONE,
            first_child: SLAB_NONE,
            last_child: SLAB_NONE,
            next_sibling: SLAB_NONE,
            prev_sibling: SLAB_NONE,
            data_off: 0,
            data_len: 0,
            tag_or_kind: KIND_OTHER,
            flags: KIND_OTHER,
            depth: 0,
            score: 0,
        }) {
            Some(id) => SlabHandle::Tree(id),
            None => Self::discarded_fallback(&mut st),
        }
    }

    fn create_pi(&self, _target: StrTendril, _data: StrTendril) -> Self::Handle {
        let mut st = self.state.borrow_mut();
        if !st.reserve_nodes(1) {
            self.limit_hit.set(true);
            return Self::discarded_fallback(&mut st);
        }
        match st.allocate_node(NodeRecord {
            parent: SLAB_NONE,
            first_child: SLAB_NONE,
            last_child: SLAB_NONE,
            next_sibling: SLAB_NONE,
            prev_sibling: SLAB_NONE,
            data_off: 0,
            data_len: 0,
            tag_or_kind: KIND_OTHER,
            flags: KIND_OTHER,
            depth: 0,
            score: 0,
        }) {
            Some(id) => SlabHandle::Tree(id),
            None => Self::discarded_fallback(&mut st),
        }
    }

    fn append(&self, parent: &Self::Handle, child: NodeOrText<Self::Handle>) {
        if self.limit_hit.get() {
            return;
        }
        let SlabHandle::Tree(parent_id) = *parent else {
            return;
        };
        let mut st = self.state.borrow_mut();
        match child {
            NodeOrText::AppendNode(SlabHandle::Tree(child_id)) => {
                st.append_child_id(parent_id, child_id);
            }
            NodeOrText::AppendNode(SlabHandle::Discarded(_)) => {}
            NodeOrText::AppendText(text) => {
                let last_child = st
                    .dom
                    .nodes
                    .get(parent_id as usize)
                    .map_or(SLAB_NONE, |n| n.last_child);
                if last_child != SLAB_NONE
                    && st
                        .dom
                        .nodes
                        .get(last_child as usize)
                        .is_some_and(|n| (n.flags & KIND_MASK) == KIND_TEXT)
                {
                    st.coalesce_text(last_child, &text);
                    return;
                }
                if !st.reserve_nodes(1) {
                    self.limit_hit.set(true);
                    return;
                }
                if let Some((off, len)) = st.push_str_to_arena(&text)
                    && let Some(text_id) = st.allocate_node(NodeRecord {
                        parent: SLAB_NONE,
                        first_child: SLAB_NONE,
                        last_child: SLAB_NONE,
                        next_sibling: SLAB_NONE,
                        prev_sibling: SLAB_NONE,
                        data_off: off,
                        data_len: len,
                        tag_or_kind: KIND_TEXT,
                        flags: KIND_TEXT,
                        depth: 0,
                        score: 0,
                    })
                {
                    st.append_child_id(parent_id, text_id);
                }
            }
        }
    }

    fn append_based_on_parent_node(
        &self,
        element: &Self::Handle,
        previous_element: &Self::Handle,
        child: NodeOrText<Self::Handle>,
    ) {
        if self.limit_hit.get() {
            return;
        }
        let SlabHandle::Tree(el_id) = *element else {
            return;
        };
        let has_parent = self
            .state
            .borrow()
            .dom
            .nodes
            .get(el_id as usize)
            .is_some_and(|n| n.parent != SLAB_NONE);
        if has_parent {
            self.append_before_sibling(element, child);
        } else {
            self.append(previous_element, child);
        }
    }

    fn append_doctype_to_document(
        &self,
        _name: StrTendril,
        _public_id: StrTendril,
        _system_id: StrTendril,
    ) {
        let mut st = self.state.borrow_mut();
        if !st.reserve_nodes(1) {
            self.limit_hit.set(true);
            return;
        }
        if let Some(id) = st.allocate_node(NodeRecord {
            parent: SLAB_NONE,
            first_child: SLAB_NONE,
            last_child: SLAB_NONE,
            next_sibling: SLAB_NONE,
            prev_sibling: SLAB_NONE,
            data_off: 0,
            data_len: 0,
            tag_or_kind: KIND_OTHER,
            flags: KIND_OTHER,
            depth: 0,
            score: 0,
        }) {
            st.append_child_id(0, id);
        }
    }

    fn get_template_contents(&self, target: &Self::Handle) -> Self::Handle {
        if self.limit_hit.get() {
            let mut st = self.state.borrow_mut();
            return Self::discarded_fallback(&mut st);
        }
        match *target {
            SlabHandle::Tree(id) => {
                let first = self
                    .state
                    .borrow()
                    .dom
                    .nodes
                    .get(id as usize)
                    .map_or(SLAB_NONE, |n| n.first_child);
                if first == SLAB_NONE {
                    let mut st = self.state.borrow_mut();
                    Self::discarded_fallback(&mut st)
                } else {
                    SlabHandle::Tree(first)
                }
            }
            SlabHandle::Discarded(_) => {
                let mut st = self.state.borrow_mut();
                Self::discarded_fallback(&mut st)
            }
        }
    }

    fn same_node(&self, left: &Self::Handle, right: &Self::Handle) -> bool {
        match (left, right) {
            (SlabHandle::Tree(l), SlabHandle::Tree(r)) => l == r,
            (SlabHandle::Discarded(l), SlabHandle::Discarded(r)) => l == r,
            _ => false,
        }
    }

    fn set_quirks_mode(&self, mode: QuirksMode) {
        if !self.limit_hit.get() {
            self.state.borrow_mut().dom.quirks_mode = mode;
        }
    }

    fn append_before_sibling(&self, sibling: &Self::Handle, new_node: NodeOrText<Self::Handle>) {
        if self.limit_hit.get() {
            return;
        }
        let SlabHandle::Tree(sibling_id) = *sibling else {
            return;
        };
        let mut st = self.state.borrow_mut();
        match new_node {
            NodeOrText::AppendNode(SlabHandle::Tree(node_id)) => {
                st.insert_before_sibling(sibling_id, node_id);
            }
            NodeOrText::AppendNode(SlabHandle::Discarded(_)) => {}
            NodeOrText::AppendText(text) => {
                let Some(sib_rec) = st.dom.nodes.get(sibling_id as usize).copied() else {
                    return;
                };
                if sib_rec.parent == SLAB_NONE {
                    return;
                }
                let prev = sib_rec.prev_sibling;
                if prev != SLAB_NONE
                    && st
                        .dom
                        .nodes
                        .get(prev as usize)
                        .is_some_and(|n| (n.flags & KIND_MASK) == KIND_TEXT)
                {
                    st.coalesce_text(prev, &text);
                    return;
                }
                if !st.reserve_nodes(1) {
                    self.limit_hit.set(true);
                    return;
                }
                if let Some((off, len)) = st.push_str_to_arena(&text)
                    && let Some(text_id) = st.allocate_node(NodeRecord {
                        parent: SLAB_NONE,
                        first_child: SLAB_NONE,
                        last_child: SLAB_NONE,
                        next_sibling: SLAB_NONE,
                        prev_sibling: SLAB_NONE,
                        data_off: off,
                        data_len: len,
                        tag_or_kind: KIND_TEXT,
                        flags: KIND_TEXT,
                        depth: 0,
                        score: 0,
                    })
                {
                    st.insert_before_sibling(sibling_id, text_id);
                }
            }
        }
    }

    fn add_attrs_if_missing(&self, target: &Self::Handle, attrs: Vec<Attribute>) {
        if self.limit_hit.get() || attrs.is_empty() {
            return;
        }
        let SlabHandle::Tree(target_id) = *target else {
            return;
        };
        let mut st = self.state.borrow_mut();
        let Some(rec) = st.dom.nodes.get(target_id as usize).copied() else {
            return;
        };
        if (rec.flags & KIND_MASK) != KIND_ELEMENT {
            return;
        }

        let existing_start = rec.data_off as usize;
        let existing_len = rec.data_len as usize;
        let mut to_add = Vec::new();
        for attr in attrs {
            let local: &str = &attr.name.local;
            let mut present = false;
            for i in existing_start..existing_start.saturating_add(existing_len) {
                if let Some(entry) = st.dom.attrs.get(i) {
                    let n_start = entry.name_off as usize;
                    let n_end = n_start.saturating_add(entry.name_len as usize);
                    if st.dom.arena.get(n_start..n_end) == Some(local) {
                        present = true;
                        break;
                    }
                }
            }
            if !present {
                to_add.push(attr);
            }
        }
        if to_add.is_empty() {
            return;
        }

        if existing_len == 0 {
            let new_start = u32::try_from(st.dom.attrs.len()).unwrap_or(u32::MAX);
            let mut added = 0u32;
            let mut aflags = 0u16;
            for attr in to_add {
                aflags |= attr_flag_for_name(&attr.name.local);
                if let Some(entry) = st.push_attr_entry(attr) {
                    st.dom.attrs.push(entry);
                    added = added.saturating_add(1);
                }
            }
            if added > 0
                && let Some(node) = st.dom.nodes.get_mut(target_id as usize)
            {
                node.data_off = new_start;
                node.data_len = added;
                node.flags |= aflags;
            }
        } else if existing_start.saturating_add(existing_len) == st.dom.attrs.len() {
            let mut added = 0u32;
            for attr in to_add {
                if let Some(entry) = st.push_attr_entry(attr) {
                    st.dom.attrs.push(entry);
                    added = added.saturating_add(1);
                }
            }
            if added > 0
                && let Some(node) = st.dom.nodes.get_mut(target_id as usize)
            {
                node.data_len = node.data_len.saturating_add(added);
            }
        } else {
            let new_start = u32::try_from(st.dom.attrs.len()).unwrap_or(u32::MAX);
            for i in existing_start..existing_start.saturating_add(existing_len) {
                if let Some(&copied) = st.dom.attrs.get(i) {
                    st.dom.attrs.push(copied);
                }
            }
            let mut added = 0u32;
            for attr in to_add {
                if let Some(entry) = st.push_attr_entry(attr) {
                    st.dom.attrs.push(entry);
                    added = added.saturating_add(1);
                }
            }
            if let Some(node) = st.dom.nodes.get_mut(target_id as usize) {
                node.data_off = new_start;
                node.data_len = (existing_len as u32).saturating_add(added);
            }
        }
    }

    fn remove_from_parent(&self, target: &Self::Handle) {
        if self.limit_hit.get() {
            return;
        }
        if let SlabHandle::Tree(id) = *target {
            self.state.borrow_mut().detach_node(id);
        }
    }

    fn reparent_children(&self, node: &Self::Handle, new_parent: &Self::Handle) {
        if self.limit_hit.get() {
            return;
        }
        let (SlabHandle::Tree(old_id), SlabHandle::Tree(new_id)) = (*node, *new_parent) else {
            return;
        };
        if old_id == new_id {
            return;
        }
        let mut st = self.state.borrow_mut();
        let (Some(&old_rec), Some(&new_rec)) = (
            st.dom.nodes.get(old_id as usize),
            st.dom.nodes.get(new_id as usize),
        ) else {
            return;
        };
        let first = old_rec.first_child;
        let last = old_rec.last_child;
        if first == SLAB_NONE {
            return;
        }
        let child_depth_usize = usize::from(new_rec.depth).saturating_add(1);
        if child_depth_usize > st.dom.max_observed_depth {
            st.dom.max_observed_depth = child_depth_usize;
        }
        let child_depth = child_depth_usize.min(usize::from(u16::MAX)) as u16;

        let mut cur = first;
        while cur != SLAB_NONE {
            let next = if let Some(c) = st.dom.nodes.get_mut(cur as usize) {
                c.parent = new_id;
                c.depth = child_depth;
                c.next_sibling
            } else {
                SLAB_NONE
            };
            cur = next;
        }

        let old_new_last = new_rec.last_child;
        if old_new_last == SLAB_NONE {
            st.dom.nodes[new_id as usize].first_child = first;
        } else {
            st.dom.nodes[old_new_last as usize].next_sibling = first;
            st.dom.nodes[first as usize].prev_sibling = old_new_last;
        }
        st.dom.nodes[new_id as usize].last_child = last;
        st.dom.nodes[old_id as usize].first_child = SLAB_NONE;
        st.dom.nodes[old_id as usize].last_child = SLAB_NONE;
    }
}

// ---------------------------------------------------------------------------
// Zero-copy memchr-accelerated fast-path HTML5 scanner -> SlabDom
// Falls back cleanly to `html5ever::TreeSink` on any complex tree-builder quirk
// ---------------------------------------------------------------------------

#[inline]
fn is_void_tag(tag: &str) -> bool {
    matches!(
        tag,
        "area"
            | "base"
            | "br"
            | "col"
            | "embed"
            | "hr"
            | "img"
            | "input"
            | "link"
            | "meta"
            | "param"
            | "source"
            | "track"
            | "wbr"
    )
}

#[inline]
fn is_rawtext_or_rcdata_tag(tag: &str) -> Option<bool> {
    match tag {
        "script" | "style" | "iframe" | "noembed" | "noframes" => Some(false), // rawtext
        "title" | "textarea" => Some(true), // RCDATA (decodes entities)
        _ => None,
    }
}

#[inline]
fn closes_open_p(tag: &str) -> bool {
    matches!(
        tag,
        "address"
            | "article"
            | "aside"
            | "blockquote"
            | "details"
            | "dialog"
            | "div"
            | "dl"
            | "fieldset"
            | "figcaption"
            | "figure"
            | "footer"
            | "form"
            | "h1"
            | "h2"
            | "h3"
            | "h4"
            | "h5"
            | "h6"
            | "header"
            | "hgroup"
            | "hr"
            | "main"
            | "menu"
            | "nav"
            | "ol"
            | "p"
            | "pre"
            | "search"
            | "section"
            | "table"
            | "ul"
    )
}

#[inline]
fn is_formatting_tag(tag: &str) -> bool {
    matches!(
        tag,
        "a" | "b"
            | "big"
            | "code"
            | "em"
            | "font"
            | "i"
            | "nobr"
            | "s"
            | "small"
            | "strike"
            | "strong"
            | "tt"
            | "u"
    )
}

#[inline]
fn is_table_context_tag(tag: &str) -> bool {
    matches!(
        tag,
        "table" | "thead" | "tbody" | "tfoot" | "tr" | "colgroup"
    )
}

#[inline]
fn is_valid_in_table_context(parent_tag: &str, child_tag: &str) -> bool {
    match parent_tag {
        "table" => matches!(
            child_tag,
            "caption" | "colgroup" | "thead" | "tbody" | "tfoot" | "tr" | "script" | "style"
        ),
        "thead" | "tbody" | "tfoot" => matches!(child_tag, "tr" | "script" | "style"),
        "tr" => matches!(child_tag, "td" | "th" | "script" | "style"),
        "colgroup" => child_tag == "col",
        _ => true,
    }
}

fn decode_named_entity(name: &str) -> Option<&'static str> {
    Some(match name {
        "amp" => "&",
        "lt" => "<",
        "gt" => ">",
        "quot" => "\"",
        "apos" => "'",
        "nbsp" => "\u{00A0}",
        "ndash" => "\u{2013}",
        "mdash" => "\u{2014}",
        "lsquo" => "\u{2018}",
        "rsquo" => "\u{2019}",
        "ldquo" => "\u{201C}",
        "rdquo" => "\u{201D}",
        "hellip" => "\u{2026}",
        "bull" => "\u{2022}",
        "middot" => "\u{00B7}",
        "copy" => "\u{00A9}",
        "reg" => "\u{00AE}",
        "trade" => "\u{2122}",
        "times" => "\u{00D7}",
        "divide" => "\u{00F7}",
        "plusmn" => "\u{00B1}",
        "deg" => "\u{00B0}",
        "laquo" => "\u{00AB}",
        "raquo" => "\u{00BB}",
        "rarr" => "\u{2192}",
        "larr" => "\u{2190}",
        "uarr" => "\u{2191}",
        "darr" => "\u{2193}",
        "harr" => "\u{2194}",
        "euro" => "\u{20AC}",
        "pound" => "\u{00A3}",
        "yen" => "\u{00A5}",
        "cent" => "\u{00A2}",
        "sect" => "\u{00A7}",
        "para" => "\u{00B6}",
        "shy" => "\u{00AD}",
        "ensp" => "\u{2002}",
        "emsp" => "\u{2003}",
        "thinsp" => "\u{2009}",
        "zwnj" => "\u{200C}",
        "zwj" => "\u{200D}",
        "lrm" => "\u{200E}",
        "rlm" => "\u{200F}",
        _ => return None,
    })
}

/// Pushes text into `arena`, normalizing `\r\n`/`\r` -> `\n` and decoding HTML entities if present.
/// Returns `None` if an unknown `&name;` entity is encountered (triggering `html5ever` fallback).
#[inline]
fn is_legacy_semicolonless_entity(rest: &[u8]) -> bool {
    const LEGACY: &[&[u8]] = &[
        b"nbsp", b"amp", b"lt", b"gt", b"quot", b"copy", b"reg", b"laquo", b"raquo", b"middot",
        b"sect", b"para", b"deg", b"plusmn", b"times", b"divide",
    ];
    for pat in LEGACY {
        if rest.len() >= pat.len() && rest[..pat.len()].eq_ignore_ascii_case(pat) {
            let next = rest.get(pat.len()).copied().unwrap_or(0);
            if next != b'=' && !next.is_ascii_alphanumeric() {
                return true;
            }
        }
    }
    false
}

fn push_decoded_html_slice(
    arena: &mut String,
    raw: &str,
    decode_entities: bool,
    in_attr: bool,
) -> Option<(u32, u32)> {
    if raw.is_empty() {
        return Some((0, 0));
    }
    let bytes = raw.as_bytes();
    let has_cr_or_amp = if decode_entities {
        memchr2(b'&', b'\r', bytes).is_some()
    } else {
        memchr(b'\r', bytes).is_some()
    };
    if !has_cr_or_amp {
        let off = u32::try_from(arena.len()).ok()?;
        let len = u32::try_from(raw.len()).ok()?;
        off.checked_add(len)?;
        arena.push_str(raw);
        return Some((off, len));
    }

    let off = u32::try_from(arena.len()).ok()?;
    let mut i = 0usize;
    while i < bytes.len() {
        let next = if decode_entities {
            memchr2(b'&', b'\r', &bytes[i..])
        } else {
            memchr(b'\r', &bytes[i..])
        };
        let Some(rel) = next else {
            arena.push_str(&raw[i..]);
            break;
        };
        if rel > 0 {
            arena.push_str(&raw[i..i + rel]);
        }
        let pos = i + rel;
        if bytes[pos] == b'\r' {
            arena.push('\n');
            i = if pos + 1 < bytes.len() && bytes[pos + 1] == b'\n' {
                pos + 2
            } else {
                pos + 1
            };
            continue;
        }
        // `&` entity
        let rest = &bytes[pos + 1..];
        if !rest.is_empty() && rest[0] == b'#' {
            let has_semi = rest.iter().take(16).any(|&b| b == b';');
            if !has_semi {
                return None; // HTML5 numeric character ref without ';' -> html5ever
            }
        }
        if let Some(semi_rel) = rest.iter().take(16).position(|&b| b == b';') {
            let ent = &raw[pos + 1..pos + 1 + semi_rel];
            if let Some(hex_or_dec) = ent.strip_prefix('#') {
                let cp = if let Some(hex) = hex_or_dec
                    .strip_prefix('x')
                    .or_else(|| hex_or_dec.strip_prefix('X'))
                {
                    u32::from_str_radix(hex, 16).ok()
                } else {
                    hex_or_dec.parse::<u32>().ok()
                };
                if let Some(code) = cp {
                    // HTML5 replacement rules reject NUL/surrogates/C1 controls -> fallback
                    if code == 0
                        || code > 0x10FFFF
                        || (0x80..=0x9F).contains(&code)
                        || (0xD800..=0xDFFF).contains(&code)
                    {
                        return None;
                    }
                    if let Some(ch) = char::from_u32(code) {
                        arena.push(ch);
                        i = pos + 1 + semi_rel + 1;
                        continue;
                    }
                }
                return None;
            } else if !ent.is_empty() && ent.bytes().all(|b| b.is_ascii_alphanumeric()) {
                if let Some(decoded) = decode_named_entity(ent) {
                    arena.push_str(decoded);
                    i = pos + 1 + semi_rel + 1;
                    continue;
                }
                // Unknown named entity -> let html5ever handle full HTML5 entity table.
                return None;
            }
        }
        if !in_attr && is_legacy_semicolonless_entity(rest) {
            return None;
        }
        arena.push('&');
        i = pos + 1;
    }
    let len = u32::try_from(arena.len() - off as usize).ok()?;
    Some((off, len))
}

fn find_rawtext_close(bytes: &[u8], start: usize, tag_bytes: &[u8]) -> Option<(usize, usize)> {
    let mut i = start;
    while let Some(rel) = memchr(b'<', &bytes[i..]) {
        let lt = i + rel;
        if lt + 2 + tag_bytes.len() <= bytes.len()
            && bytes[lt + 1] == b'/'
            && bytes[lt + 2..lt + 2 + tag_bytes.len()].eq_ignore_ascii_case(tag_bytes)
        {
            let after = lt + 2 + tag_bytes.len();
            if after < bytes.len()
                && (bytes[after].is_ascii_whitespace()
                    || bytes[after] == b'>'
                    || bytes[after] == b'/')
            {
                // Find closing '>'
                let mut end = after;
                while end < bytes.len() && bytes[end] != b'>' {
                    end += 1;
                }
                if end < bytes.len() {
                    return Some((lt, end + 1));
                }
            }
        }
        i = lt + 1;
    }
    None
}

struct FastSlabBuilder<'a> {
    html: &'a str,
    bytes: &'a [u8],
    dom: SlabDom,
    tag_names: Vec<String>,
    tag_cache: [u16; 128],
    tag_map: AHashMap<String, u16>,
    attr_cache: [(u32, u32, u32); 64], // (hash, off, len)
    attr_map: AHashMap<String, (u32, u32)>,
    stack: Vec<(u32, u16)>, // (node_id, tag_id)
    max_nodes: usize,
    allocated_nodes: usize,
    saw_html: bool,
    saw_body: bool,
    body_id: u32,
    in_a: u32,
}

impl<'a> FastSlabBuilder<'a> {
    fn new(html: &'a str, max_nodes: usize) -> Self {
        let est_nodes = (html.len() / 32).clamp(1, max_nodes.clamp(1, 65_536));
        let est_arena = (html.len() / 2).clamp(256, 4 * 1024 * 1024);
        let est_attrs = (html.len() / 48).clamp(32, 32_768);
        Self {
            html,
            bytes: html.as_bytes(),
            dom: SlabDom::with_capacity(est_nodes, est_arena, est_attrs),
            tag_names: Vec::with_capacity(48),
            tag_cache: [u16::MAX; 128],
            tag_map: AHashMap::with_capacity(48),
            attr_cache: [(0, 0, 0); 64],
            attr_map: AHashMap::with_capacity(32),
            stack: Vec::with_capacity(64),
            max_nodes,
            allocated_nodes: 1,
            saw_html: false,
            saw_body: false,
            body_id: SLAB_NONE,
            in_a: 0,
        }
    }

    #[inline]
    fn check_reserve(&mut self, count: usize) -> Result<(), CoreError> {
        if count > self.max_nodes.saturating_sub(self.allocated_nodes) {
            return Err(CoreError::BudgetExceeded {
                resource: "parser_nodes",
                limit: self.max_nodes,
                observed: self.allocated_nodes.saturating_add(count),
            });
        }
        self.allocated_nodes += count;
        Ok(())
    }

    #[inline]
    fn intern_tag_lower(&mut self, raw_tag: &str) -> Option<u16> {
        let is_lower = raw_tag.bytes().all(|b| !b.is_ascii_uppercase());
        let h = hash_bytes_fast(raw_tag.as_bytes());
        if is_lower {
            let slot = h & 127;
            let cached = self.tag_cache[slot];
            if cached != u16::MAX
                && let Some(existing) = self.tag_names.get(cached as usize)
                && existing == raw_tag
            {
                return Some(cached);
            }
            if let Some(&id) = self.tag_map.get(raw_tag) {
                self.tag_cache[slot] = id;
                return Some(id);
            }
            let id = u16::try_from(self.tag_names.len()).ok()?;
            if id == u16::MAX {
                return None;
            }
            let off = u32::try_from(self.dom.arena.len()).ok()?;
            let len = u32::try_from(raw_tag.len()).ok()?;
            self.dom.arena.push_str(raw_tag);
            self.dom.tags.push((off, len));
            self.tag_names.push(raw_tag.to_owned());
            self.tag_map.insert(raw_tag.to_owned(), id);
            self.tag_cache[slot] = id;
            Some(id)
        } else {
            let lower = raw_tag.to_ascii_lowercase();
            if let Some(&id) = self.tag_map.get(&lower) {
                return Some(id);
            }
            let id = u16::try_from(self.tag_names.len()).ok()?;
            if id == u16::MAX {
                return None;
            }
            let off = u32::try_from(self.dom.arena.len()).ok()?;
            let len = u32::try_from(lower.len()).ok()?;
            self.dom.arena.push_str(&lower);
            self.dom.tags.push((off, len));
            let slot = hash_bytes_fast(lower.as_bytes()) & 127;
            self.tag_names.push(lower.clone());
            self.tag_map.insert(lower, id);
            self.tag_cache[slot] = id;
            Some(id)
        }
    }

    #[inline]
    fn intern_attr_lower(&mut self, raw_attr: &str) -> Option<(u32, u32)> {
        let is_lower = raw_attr.bytes().all(|b| !b.is_ascii_uppercase());
        if is_lower {
            let h = hash_bytes_fast(raw_attr.as_bytes()) as u32 | 1;
            let slot = (h as usize) & 63;
            let (ch, coff, clen) = self.attr_cache[slot];
            if ch == h
                && self.dom.arena.get(coff as usize..(coff + clen) as usize) == Some(raw_attr)
            {
                return Some((coff, clen));
            }
            if let Some(&pair) = self.attr_map.get(raw_attr) {
                self.attr_cache[slot] = (h, pair.0, pair.1);
                return Some(pair);
            }
            let off = u32::try_from(self.dom.arena.len()).ok()?;
            let len = u32::try_from(raw_attr.len()).ok()?;
            self.dom.arena.push_str(raw_attr);
            self.attr_map.insert(raw_attr.to_owned(), (off, len));
            self.attr_cache[slot] = (h, off, len);
            Some((off, len))
        } else {
            let lower = raw_attr.to_ascii_lowercase();
            if let Some(&pair) = self.attr_map.get(&lower) {
                return Some(pair);
            }
            let off = u32::try_from(self.dom.arena.len()).ok()?;
            let len = u32::try_from(lower.len()).ok()?;
            self.dom.arena.push_str(&lower);
            self.attr_map.insert(lower, (off, len));
            Some((off, len))
        }
    }

    #[inline]
    fn current_parent(&self) -> u32 {
        self.stack.last().map_or(0, |&(id, _)| id)
    }

    #[inline]
    fn top_tag(&self) -> Option<&str> {
        let (_, tid) = *self.stack.last()?;
        self.tag_names.get(tid as usize).map(String::as_str)
    }

    #[inline]
    fn link_child(&mut self, parent_id: u32, child_id: u32) {
        let parent_depth = self.dom.nodes[parent_id as usize].depth;
        let child_depth_usize = usize::from(parent_depth).saturating_add(1);
        if child_depth_usize > self.dom.max_observed_depth {
            self.dom.max_observed_depth = child_depth_usize;
        }
        let child_depth = child_depth_usize.min(usize::from(u16::MAX)) as u16;
        let last = self.dom.nodes[parent_id as usize].last_child;

        let c = &mut self.dom.nodes[child_id as usize];
        c.parent = parent_id;
        c.prev_sibling = last;
        c.next_sibling = SLAB_NONE;
        c.depth = child_depth;

        if last == SLAB_NONE {
            self.dom.nodes[parent_id as usize].first_child = child_id;
        } else {
            self.dom.nodes[last as usize].next_sibling = child_id;
        }
        self.dom.nodes[parent_id as usize].last_child = child_id;
    }

    fn emit_text(&mut self, raw: &str, decode_entities: bool) -> Option<Result<(), CoreError>> {
        if raw.is_empty() {
            return Some(Ok(()));
        }
        let parent_id = self.current_parent();
        if parent_id == 0 || (self.body_id == SLAB_NONE && self.top_tag() == Some("html")) {
            if raw.bytes().all(|b| b.is_ascii_whitespace()) {
                return Some(Ok(()));
            }
            return None; // Bare text outside <body> -> let html5ever build implicit <body>
        }
        if let Some(ptag) = self.top_tag()
            && is_table_context_tag(ptag)
            && !raw.bytes().all(|b| b.is_ascii_whitespace())
        {
            return None; // Foster parenting inside table -> fallback to html5ever
        }

        let last_child = self.dom.nodes[parent_id as usize].last_child;
        if last_child != SLAB_NONE
            && (self.dom.nodes[last_child as usize].flags & KIND_MASK) == KIND_TEXT
        {
            let rec = self.dom.nodes[last_child as usize];
            if (rec.data_off + rec.data_len) as usize == self.dom.arena.len() {
                let (new_off, added_len) =
                    push_decoded_html_slice(&mut self.dom.arena, raw, decode_entities, false)?;
                let _ = new_off;
                self.dom.nodes[last_child as usize].data_len =
                    rec.data_len.saturating_add(added_len);
                return Some(Ok(()));
            }
            return None;
        }

        if let Err(e) = self.check_reserve(1) {
            return Some(Err(e));
        }
        let (off, len) = push_decoded_html_slice(&mut self.dom.arena, raw, decode_entities, false)?;
        let id = u32::try_from(self.dom.nodes.len()).ok()?;
        self.dom.nodes.push(NodeRecord {
            parent: SLAB_NONE,
            first_child: SLAB_NONE,
            last_child: SLAB_NONE,
            next_sibling: SLAB_NONE,
            prev_sibling: SLAB_NONE,
            data_off: off,
            data_len: len,
            tag_or_kind: KIND_TEXT,
            flags: KIND_TEXT,
            depth: 0,
            score: 0,
        });
        self.link_child(parent_id, id);
        Some(Ok(()))
    }

    fn emit_other(&mut self) -> Option<Result<(), CoreError>> {
        if let Err(e) = self.check_reserve(1) {
            return Some(Err(e));
        }
        let parent_id = self.current_parent();
        let id = u32::try_from(self.dom.nodes.len()).ok()?;
        self.dom.nodes.push(NodeRecord {
            parent: SLAB_NONE,
            first_child: SLAB_NONE,
            last_child: SLAB_NONE,
            next_sibling: SLAB_NONE,
            prev_sibling: SLAB_NONE,
            data_off: 0,
            data_len: 0,
            tag_or_kind: KIND_OTHER,
            flags: KIND_OTHER,
            depth: 0,
            score: 0,
        });
        self.link_child(parent_id, id);
        Some(Ok(()))
    }

    fn run(mut self) -> Option<CoreResult<(SlabDom, usize)>> {
        let len = self.bytes.len();
        let mut i = 0usize;
        let mut text_start = 0usize;

        while i < len {
            let Some(rel) = memchr(b'<', &self.bytes[i..]) else {
                break;
            };
            let lt = i + rel;
            if lt > text_start {
                match self.emit_text(&self.html[text_start..lt], true) {
                    Some(Ok(())) => {}
                    Some(Err(e)) => return Some(Err(e)),
                    None => return None,
                }
            }

            if lt + 1 >= len {
                return None;
            }
            let next = self.bytes[lt + 1];

            // Comment or Doctype
            if next == b'!' {
                if self.bytes[lt..].starts_with(b"<!--") {
                    if self.bytes[lt..].starts_with(b"<!-->") {
                        match self.emit_other() {
                            Some(Ok(())) => {}
                            Some(Err(e)) => return Some(Err(e)),
                            None => return None,
                        }
                        i = lt + 5;
                        text_start = i;
                        continue;
                    }
                    if self.bytes[lt..].starts_with(b"<!--->") {
                        match self.emit_other() {
                            Some(Ok(())) => {}
                            Some(Err(e)) => return Some(Err(e)),
                            None => return None,
                        }
                        i = lt + 6;
                        text_start = i;
                        continue;
                    }
                    let c_start = lt + 4;
                    let rel_end = self.html[c_start..].find("-->")?;
                    match self.emit_other() {
                        Some(Ok(())) => {}
                        Some(Err(e)) => return Some(Err(e)),
                        None => return None,
                    }
                    i = c_start + rel_end + 3;
                    text_start = i;
                    continue;
                }
                if lt + 9 <= len && self.bytes[lt + 2..lt + 9].eq_ignore_ascii_case(b"doctype") {
                    let gt_rel = memchr(b'>', &self.bytes[lt + 9..])?;
                    match self.emit_other() {
                        Some(Ok(())) => {}
                        Some(Err(e)) => return Some(Err(e)),
                        None => return None,
                    }
                    i = lt + 9 + gt_rel + 1;
                    text_start = i;
                    continue;
                }
                return None;
            }

            // Processing instruction / unknown `<?` -> fallback
            if next == b'?' {
                return None;
            }

            // Closing tag `</tag>`
            if next == b'/' {
                let mut p = lt + 2;
                if p >= len || !self.bytes[p].is_ascii_alphabetic() {
                    return None;
                }
                let name_start = p;
                while p < len
                    && (self.bytes[p].is_ascii_alphanumeric()
                        || matches!(self.bytes[p], b'-' | b':'))
                {
                    p += 1;
                }
                let raw_name = &self.html[name_start..p];
                while p < len && self.bytes[p].is_ascii_whitespace() {
                    p += 1;
                }
                if p >= len || self.bytes[p] != b'>' {
                    return None;
                }
                let close_end = p + 1;
                let tag_lower_buf;
                let close_tag = if raw_name.bytes().all(|b| !b.is_ascii_uppercase()) {
                    raw_name
                } else {
                    tag_lower_buf = raw_name.to_ascii_lowercase();
                    tag_lower_buf.as_str()
                };

                if close_tag == "br" {
                    // HTML5 turns `</br>` into `<br>`
                    if let Err(e) = self.check_reserve(1) {
                        return Some(Err(e));
                    }
                    let tag_id = self.intern_tag_lower("br")?;
                    let parent_id = self.current_parent();
                    let id = u32::try_from(self.dom.nodes.len()).ok()?;
                    self.dom.nodes.push(NodeRecord {
                        parent: SLAB_NONE,
                        first_child: SLAB_NONE,
                        last_child: SLAB_NONE,
                        next_sibling: SLAB_NONE,
                        prev_sibling: SLAB_NONE,
                        data_off: 0,
                        data_len: 0,
                        tag_or_kind: tag_id,
                        flags: KIND_ELEMENT,
                        depth: 0,
                        score: 0,
                    });
                    self.link_child(parent_id, id);
                    i = close_end;
                    text_start = i;
                    continue;
                }
                if is_void_tag(close_tag) {
                    i = close_end;
                    text_start = i;
                    continue;
                }

                // Auto-close optional tags when closing outer block
                while let Some(top) = self.top_tag() {
                    if top == close_tag {
                        break;
                    }
                    let can_auto = match top {
                        "p" => close_tag != "p",
                        "li" => matches!(close_tag, "ul" | "ol" | "menu" | "div" | "body" | "html"),
                        "dt" | "dd" => matches!(close_tag, "dl" | "div" | "body" | "html"),
                        "td" | "th" => {
                            matches!(close_tag, "tr" | "tbody" | "thead" | "tfoot" | "table")
                        }
                        "tr" => matches!(close_tag, "tbody" | "thead" | "tfoot" | "table"),
                        "thead" | "tbody" | "tfoot" => close_tag == "table",
                        "option" => matches!(close_tag, "select" | "optgroup" | "datalist"),
                        "optgroup" => close_tag == "select",
                        _ => false,
                    };
                    if can_auto {
                        self.stack.pop();
                    } else {
                        break;
                    }
                }

                if self.top_tag() == Some(close_tag) {
                    if close_tag == "a" {
                        self.in_a = self.in_a.saturating_sub(1);
                    }
                    self.stack.pop();
                } else {
                    // Check if close_tag is even on the stack; if not, html5ever ignores stray </tag>
                    let on_stack = self.stack.iter().rev().position(|&(_, tid)| {
                        self.tag_names.get(tid as usize).map(String::as_str) == Some(close_tag)
                    });
                    if let Some(rev_pos) = on_stack {
                        // Only pop short unclosed inline/non-table spans; complex misnesting falls back
                        let depth_from_top = rev_pos;
                        if depth_from_top > 3
                            || is_formatting_tag(close_tag)
                            || is_table_context_tag(close_tag)
                        {
                            return None;
                        }
                        for &(_, tid) in self.stack[self.stack.len() - rev_pos..].iter() {
                            let t = self
                                .tag_names
                                .get(tid as usize)
                                .map(String::as_str)
                                .unwrap_or("");
                            if is_formatting_tag(t) || is_table_context_tag(t) {
                                return None;
                            }
                        }
                        self.stack.truncate(self.stack.len() - rev_pos - 1);
                    }
                    // else: stray closing tag ignored, exact HTML5 behavior
                }
                i = close_end;
                text_start = i;
                continue;
            }

            // Opening tag `<tag ...>`
            if !next.is_ascii_alphabetic() {
                return None;
            }
            let mut p = lt + 1;
            let name_start = p;
            while p < len
                && (self.bytes[p].is_ascii_alphanumeric() || matches!(self.bytes[p], b'-' | b':'))
            {
                p += 1;
            }
            let raw_name = &self.html[name_start..p];
            let tag_lower_buf;
            let tag = if raw_name.bytes().all(|b| !b.is_ascii_uppercase()) {
                raw_name
            } else {
                tag_lower_buf = raw_name.to_ascii_lowercase();
                tag_lower_buf.as_str()
            };

            // Rare / special-namespace elements fall back cleanly to html5ever
            if matches!(
                tag,
                "math"
                    | "plaintext"
                    | "xmp"
                    | "frameset"
                    | "image"
                    | "keygen"
                    | "menuitem"
                    | "basefont"
                    | "bgsound"
                    | "frame"
            ) {
                return None;
            }
            if tag == "a" && self.in_a > 0 {
                return None;
            }
            if self.top_tag() == Some("head")
                && !matches!(
                    tag,
                    "base" | "link" | "meta" | "noframes" | "script" | "style" | "title"
                )
            {
                self.stack.pop();
                if !self.saw_body && tag != "body" {
                    if let Err(e) = self.check_reserve(1) {
                        return Some(Err(e));
                    }
                    let body_tag_id = self.intern_tag_lower("body")?;
                    let body_id = u32::try_from(self.dom.nodes.len()).ok()?;
                    let parent_id = self.current_parent();
                    self.dom.nodes.push(NodeRecord {
                        parent: SLAB_NONE,
                        first_child: SLAB_NONE,
                        last_child: SLAB_NONE,
                        next_sibling: SLAB_NONE,
                        prev_sibling: SLAB_NONE,
                        data_off: 0,
                        data_len: 0,
                        tag_or_kind: body_tag_id,
                        flags: KIND_ELEMENT,
                        depth: 0,
                        score: 0,
                    });
                    self.link_child(parent_id, body_id);
                    self.saw_body = true;
                    self.body_id = body_id;
                    self.stack.push((body_id, body_tag_id));
                }
            }
            if tag == "html" {
                if self.saw_html {
                    return None;
                }
                self.saw_html = true;
            } else if tag == "body" {
                if self.saw_body {
                    return None;
                }
                self.saw_body = true;
            } else if !self.saw_html {
                return None; // Fragment without <html> -> html5ever builds <html><head><body>
            }

            // Optional end-tag auto-closures BEFORE checking table context
            if (closes_open_p(tag) && self.top_tag() == Some("p"))
                || (tag == "li" && self.top_tag() == Some("li"))
                || (matches!(tag, "dt" | "dd") && matches!(self.top_tag(), Some("dt" | "dd")))
                || (matches!(tag, "td" | "th") && matches!(self.top_tag(), Some("td" | "th")))
            {
                self.stack.pop();
            } else if tag == "tr" {
                while matches!(self.top_tag(), Some("td" | "th" | "tr")) {
                    self.stack.pop();
                }
            } else if matches!(tag, "thead" | "tbody" | "tfoot") {
                while matches!(
                    self.top_tag(),
                    Some("td" | "th" | "tr" | "thead" | "tbody" | "tfoot")
                ) {
                    self.stack.pop();
                }
            } else if tag == "option" && self.top_tag() == Some("option") {
                self.stack.pop();
            }

            if let Some(ptag) = self.top_tag()
                && is_table_context_tag(ptag)
                && !is_valid_in_table_context(ptag, tag)
            {
                return None; // Implicit <tbody> or foster parenting -> html5ever
            }

            if let Err(e) = self.check_reserve(1) {
                return Some(Err(e));
            }
            let tag_id = self.intern_tag_lower(tag)?;
            let attr_start = u32::try_from(self.dom.attrs.len()).ok()?;
            let mut attr_len = 0u32;
            let mut attr_flags = 0u16;

            // Parse attributes up to `>`
            loop {
                while p < len && self.bytes[p].is_ascii_whitespace() {
                    p += 1;
                }
                if p >= len {
                    return None;
                }
                if self.bytes[p] == b'>' {
                    p += 1;
                    break;
                }
                if self.bytes[p] == b'/' {
                    if p + 1 < len && self.bytes[p + 1] == b'>' {
                        p += 2;
                        break;
                    }
                    p += 1;
                    continue;
                }
                let an_start = p;
                while p < len
                    && !self.bytes[p].is_ascii_whitespace()
                    && !matches!(self.bytes[p], b'=' | b'>' | b'/' | b'<' | b'"' | b'\'')
                {
                    p += 1;
                }
                if p == an_start || p >= len {
                    return None;
                }
                let an_raw = &self.html[an_start..p];
                while p < len && self.bytes[p].is_ascii_whitespace() {
                    p += 1;
                }
                let (val_off, val_len) = if p < len && self.bytes[p] == b'=' {
                    p += 1;
                    while p < len && self.bytes[p].is_ascii_whitespace() {
                        p += 1;
                    }
                    if p >= len {
                        return None;
                    }
                    let q = self.bytes[p];
                    if q == b'"' || q == b'\'' {
                        p += 1;
                        let v_start = p;
                        let v_rel = memchr(q, &self.bytes[p..])?;
                        let v_raw = &self.html[v_start..v_start + v_rel];
                        p = v_start + v_rel + 1;
                        push_decoded_html_slice(&mut self.dom.arena, v_raw, true, true)?
                    } else {
                        let v_start = p;
                        while p < len
                            && !self.bytes[p].is_ascii_whitespace()
                            && self.bytes[p] != b'>'
                        {
                            if matches!(self.bytes[p], b'"' | b'\'' | b'<' | b'=' | b'`') {
                                return None;
                            }
                            p += 1;
                        }
                        push_decoded_html_slice(
                            &mut self.dom.arena,
                            &self.html[v_start..p],
                            true,
                            true,
                        )?
                    }
                } else {
                    (0, 0)
                };

                let (name_off, name_len) = self.intern_attr_lower(an_raw)?;
                // HTML5 keeps first occurrence of duplicate attribute names
                let cur_end = attr_start.saturating_add(attr_len);
                let mut duplicate = false;
                for existing in &self.dom.attrs[attr_start as usize..cur_end as usize] {
                    if existing.name_len == name_len
                        && self.dom.arena.get(
                            existing.name_off as usize
                                ..(existing.name_off + existing.name_len) as usize,
                        ) == self
                            .dom
                            .arena
                            .get(name_off as usize..(name_off + name_len) as usize)
                    {
                        duplicate = true;
                        break;
                    }
                }
                if !duplicate {
                    let an_slice = self
                        .dom
                        .arena
                        .get(name_off as usize..(name_off + name_len) as usize)
                        .unwrap_or("");
                    attr_flags |= attr_flag_for_name(an_slice);
                    self.dom.attrs.push(AttrEntry {
                        name_off,
                        name_len,
                        val_off,
                        val_len,
                    });
                    attr_len = attr_len.saturating_add(1);
                }
            }

            let elem_id = u32::try_from(self.dom.nodes.len()).ok()?;
            let parent_id = self.current_parent();
            let is_template = tag == "template";
            let elem_flags = element_flags_for_local(tag, is_template) | attr_flags;
            self.dom.nodes.push(NodeRecord {
                parent: SLAB_NONE,
                first_child: SLAB_NONE,
                last_child: SLAB_NONE,
                next_sibling: SLAB_NONE,
                prev_sibling: SLAB_NONE,
                data_off: if attr_len == 0 { 0 } else { attr_start },
                data_len: attr_len,
                tag_or_kind: tag_id,
                flags: elem_flags,
                depth: 0,
                score: 0,
            });
            self.link_child(parent_id, elem_id);
            if tag == "body" {
                self.body_id = elem_id;
            }
            if is_template {
                if let Err(e) = self.check_reserve(1) {
                    return Some(Err(e));
                }
                let frag_id = u32::try_from(self.dom.nodes.len()).ok()?;
                self.dom.nodes.push(NodeRecord {
                    parent: SLAB_NONE,
                    first_child: SLAB_NONE,
                    last_child: SLAB_NONE,
                    next_sibling: SLAB_NONE,
                    prev_sibling: SLAB_NONE,
                    data_off: 0,
                    data_len: 0,
                    tag_or_kind: KIND_OTHER,
                    flags: KIND_OTHER | FLAG_TEMPLATE,
                    depth: 0,
                    score: 0,
                });
                self.link_child(elem_id, frag_id);
                self.stack.push((frag_id, tag_id));
                i = p;
                text_start = i;
                continue;
            }
            if tag == "svg" {
                let (close_lt, close_end) = find_rawtext_close(self.bytes, p, b"svg")?;
                // Fallback to html5ever if nested <svg> or <foreignObject> appears
                let inner = &self.bytes[p..close_lt];
                if memchr(b'<', inner).is_some()
                    && (inner.windows(4).any(|w| w.eq_ignore_ascii_case(b"<svg"))
                        || inner
                            .windows(14)
                            .any(|w| w.eq_ignore_ascii_case(b"foreignobject")))
                {
                    return None;
                }
                i = close_end;
                text_start = i;
                continue;
            }

            if is_void_tag(tag) {
                i = p;
                text_start = i;
                continue;
            }

            if let Some(decode_rcdata) = is_rawtext_or_rcdata_tag(tag) {
                let (close_lt, close_end) = find_rawtext_close(self.bytes, p, tag.as_bytes())?;
                if close_lt > p {
                    if let Err(e) = self.check_reserve(1) {
                        return Some(Err(e));
                    }
                    let (t_off, t_len) = push_decoded_html_slice(
                        &mut self.dom.arena,
                        &self.html[p..close_lt],
                        decode_rcdata,
                        false,
                    )?;
                    let tid = u32::try_from(self.dom.nodes.len()).ok()?;
                    self.dom.nodes.push(NodeRecord {
                        parent: SLAB_NONE,
                        first_child: SLAB_NONE,
                        last_child: SLAB_NONE,
                        next_sibling: SLAB_NONE,
                        prev_sibling: SLAB_NONE,
                        data_off: t_off,
                        data_len: t_len,
                        tag_or_kind: KIND_TEXT,
                        flags: KIND_TEXT,
                        depth: 0,
                        score: 0,
                    });
                    self.link_child(elem_id, tid);
                }
                i = close_end;
                text_start = i;
                continue;
            }

            if tag == "a" {
                self.in_a = self.in_a.saturating_add(1);
            }
            self.stack.push((elem_id, tag_id));
            i = p;
            text_start = i;
        }

        if text_start < len {
            match self.emit_text(&self.html[text_start..len], true) {
                Some(Ok(())) => {}
                Some(Err(e)) => return Some(Err(e)),
                None => return None,
            }
        }

        Some(Ok((self.dom, 0)))
    }
}

fn try_parse_flat_dom_fast(html: &str, max_nodes: usize) -> Option<CoreResult<(SlabDom, usize)>> {
    if max_nodes == 0 {
        return Some(Err(CoreError::BudgetExceeded {
            resource: "parser_nodes",
            limit: 0,
            observed: 1,
        }));
    }
    if html.is_empty() {
        return Some(Ok((SlabDom::new(), 0)));
    }
    FastSlabBuilder::new(html, max_nodes).run()
}

/// Parses HTML directly into a packed-slab [`SlabDom`] over `html5ever::tree_builder::TreeSink`,
/// enforcing `max_nodes` incrementally across 16 KiB input chunks.
pub fn parse_flat_dom(html: &str, max_nodes: usize) -> CoreResult<(SlabDom, usize)> {
    parse_flat_dom_html5ever(html, max_nodes)
}

/// Parses HTML directly through `html5ever::tree_builder::TreeSink` into a packed [`SlabDom`].
pub fn parse_flat_dom_html5ever(html: &str, max_nodes: usize) -> CoreResult<(SlabDom, usize)> {
    parse_flat_dom_html5ever_with_opts(html, max_nodes, ParseOpts::default())
}

pub(crate) fn parse_flat_dom_html5ever_scripting_disabled(
    html: &str,
    max_nodes: usize,
) -> CoreResult<(SlabDom, usize)> {
    let opts = ParseOpts {
        tree_builder: TreeBuilderOpts {
            scripting_enabled: false,
            ..TreeBuilderOpts::default()
        },
        ..ParseOpts::default()
    };
    parse_flat_dom_html5ever_with_opts(html, max_nodes, opts)
}

fn parse_flat_dom_html5ever_with_opts(
    html: &str,
    max_nodes: usize,
    parse_opts: ParseOpts,
) -> CoreResult<(SlabDom, usize)> {
    if max_nodes == 0 {
        return Err(CoreError::BudgetExceeded {
            resource: "parser_nodes",
            limit: 0,
            observed: 1,
        });
    }
    let mut parser = driver::parse_document(SlabTreeSink::new(html.len(), max_nodes), parse_opts);
    let mut start = 0usize;
    while start < html.len() {
        let mut end = start
            .saturating_add(HTML_PARSER_INPUT_CHUNK_BYTES)
            .min(html.len());
        while !html.is_char_boundary(end) {
            end -= 1;
        }
        TendrilSink::process(&mut parser, StrTendril::from(&html[start..end]));
        if parser.tokenizer.sink.sink.limit_hit.get() {
            let st = parser.tokenizer.sink.sink.state.borrow();
            if let Some(error) = st.node_limit_error {
                return Err(CoreError::BudgetExceeded {
                    resource: "parser_nodes",
                    limit: error.limit,
                    observed: error.observed,
                });
            }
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
    Ok((output.dom, output.parse_warnings))
}

/// Parses HTML into a packed-slab [`SlabDom`] using the `memchr` fast-path scanner with automatic
/// `html5ever::TreeSink` fallback for complex tree reconstruction quirks.
///
/// Both backends are strictly iterative and heap-backed (no recursive call-stack overflow even at
/// extreme nesting depths); `max_nodes` bounds allocation while `_max_depth` is enforced downstream
/// by `project_dom` (preserving trivial-wrapper collapse) and `audit_slab_dom` (`clipped_nodes`).
pub fn parse_flat_dom_with_depth(
    html: &str,
    max_nodes: usize,
    _max_depth: usize,
) -> CoreResult<(SlabDom, usize)> {
    if let Some(res) = try_parse_flat_dom_fast(html, max_nodes) {
        return res;
    }
    parse_flat_dom_html5ever(html, max_nodes)
}

/// Projects a [`SlabDom`] into [`DomProjection`] (`ProjectedDocument`) using `sanitizer`,
/// `structured`, and `table`.
pub fn project_flat_dom(
    dom: &SlabDom,
    base_url: &Url,
    options: &ProjectionOptions,
    parse_warnings: usize,
) -> CoreResult<DomProjection> {
    project_dom(dom, base_url, options, parse_warnings)
}

/// Fast single-pass HTML -> [`SlabDom`] -> [`ProjectedDocument`] -> Markdown extractor.
pub fn extract_markdown_fast(
    html: &str,
    base_url: &Url,
    options: &ProjectionOptions,
) -> CoreResult<String> {
    if html.len() > options.budget.max_html_bytes {
        return Err(CoreError::BudgetExceeded {
            resource: "html_bytes",
            limit: options.budget.max_html_bytes,
            observed: html.len(),
        });
    }
    let html_cow = crate::dom::unwrap_comments_stateful(html, options.comment_unwrap);
    let (dom, parse_warnings) = parse_flat_dom_with_depth(
        html_cow.as_ref(),
        options.budget.max_parser_nodes,
        options.budget.max_dom_depth,
    )?;
    dom.to_markdown(base_url, options, parse_warnings)
}

/// Convenience wrapper for [`extract_markdown_fast`] using default [`ProjectionOptions`].
pub fn extract_markdown_fast_default(html: &str, base_url: &Url) -> CoreResult<String> {
    extract_markdown_fast(html, base_url, &ProjectionOptions::default())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::dom::{ScraperDom, parse_html_document_bounded};
    use proptest::prelude::*;

    fn base() -> Url {
        Url::parse("https://example.com/article").expect("valid base url")
    }

    #[test]
    fn node_record_size_at_most_36_bytes() {
        assert!(std::mem::size_of::<NodeRecord>() <= 36);
        assert_eq!(std::mem::size_of::<NodeRecord>(), 36);
        assert_eq!(std::mem::size_of::<AttrEntry>(), 16);
    }

    #[test]
    fn depth_5000_iterative_walk_never_overflows_or_panics() {
        let handle = std::thread::Builder::new()
            .name("slab-depth-5000".into())
            .stack_size(256 * 1024)
            .spawn(|| {
                let depth = 5_000usize;
                let mut html = String::with_capacity(depth * 12 + 64);
                for _ in 0..depth {
                    html.push_str("<div>");
                }
                html.push_str("<p>Deep leaf 5000</p>");
                for _ in 0..depth {
                    html.push_str("</div>");
                }

                let (dom, warnings) = parse_flat_dom(&html, 20_000).expect("parse depth 5000");
                assert!(dom.len() > 5_000);
                assert!(dom.max_observed_depth() >= 5_000);

                // Default MAX_DOM_DEPTH (512) clips safely without panic or stack overflow.
                let mut visited = 0usize;
                let clipped = dom.walk_depth_bounded(MAX_DOM_DEPTH, |_id, _d, _rec| {
                    visited += 1;
                });
                assert!(visited <= 520);
                assert!(clipped >= 1);

                // Deep projection with raised max_dom_depth succeeds cleanly on 256 KiB stack.
                let opts = ProjectionOptions {
                    budget: crate::config::ParseBudget {
                        max_dom_depth: 6_000,
                        max_nodes: 20_000,
                        max_parser_nodes: 20_000,
                        ..crate::config::ParseBudget::default()
                    },
                    ..ProjectionOptions::default()
                };
                let proj = project_flat_dom(&dom, &base(), &opts, warnings).expect("project 5000");
                assert!(proj.chunks.iter().any(|c| c.text == "Deep leaf 5000"));
            })
            .expect("spawn thread");
        handle.join().expect("depth 5000 thread must not overflow");
    }

    #[test]
    fn slab_dom_enforces_max_parser_nodes_budget() {
        let html = "<div><span>x</span></div>".repeat(100);
        let err = parse_flat_dom(&html, 25).expect_err("must enforce parser_nodes budget");
        assert!(matches!(
            err,
            CoreError::BudgetExceeded {
                resource: "parser_nodes",
                limit: 25,
                ..
            }
        ));
    }

    #[test]
    fn slab_dom_matches_scraper_dom_across_tables_code_math_and_ipi() {
        let html = r#"<!doctype html><html><head><title>Parity Test</title>
        <style>.secret { display: none; }</style></head>
        <body><main>
            <h1>Section One</h1>
            <p>Visible paragraph with <a href="/rel">link</a> and <span class="secret">HIDDEN_IPI</span>.</p>
            <div style="opacity:0">CLOAKED_OPACITY_0</div>
            <table><tr><th>ColA</th><th>ColB</th></tr><tr><td>1</td><td>2</td></tr></table>
            <pre><code class="language-rust">fn hello() { println!("hi"); }</code></pre>
            <p>Inline math: <math xmlns="http://www.w3.org/1998/Math/MathML" alttext="E=mc^2"><mi>E</mi></math></p>
            <template id="B:1"><span>ignored template</span></template>
            <div hidden id="S:1">Streaming flight reveal</div>
        </main></body></html>"#;

        let opts = ProjectionOptions::default();
        let (slab, slab_w) = parse_flat_dom(html, opts.budget.max_parser_nodes).expect("slab");
        let slab_proj = project_flat_dom(&slab, &base(), &opts, slab_w).expect("slab proj");

        let (parsed, scr_w) =
            parse_html_document_bounded(html, opts.budget.max_parser_nodes).expect("scraper");
        let scr = ScraperDom::new(&parsed);
        let scr_proj = project_dom(&scr, &base(), &opts, scr_w).expect("scr proj");

        assert_eq!(slab_proj.title, scr_proj.title);
        assert_eq!(slab_proj.chunks.len(), scr_proj.chunks.len());
        for (a, b) in slab_proj.chunks.iter().zip(scr_proj.chunks.iter()) {
            assert_eq!(a.role, b.role);
            assert_eq!(a.text, b.text);
            assert_eq!(a.heading_level, b.heading_level);
            assert_eq!(a.code_language, b.code_language);
        }
        assert_eq!(slab_proj.tables.len(), scr_proj.tables.len());
        assert_eq!(slab_proj.links, scr_proj.links);
        assert_eq!(
            slab_proj.ipi_elements_blocked,
            scr_proj.ipi_elements_blocked
        );

        let md = extract_markdown_fast(html, &base(), &opts).expect("fast md");
        assert!(md.contains("# Section One"));
        assert!(!md.contains("HIDDEN_IPI"));
        assert!(!md.contains("CLOAKED_OPACITY_0"));
        assert!(!md.contains("ignored template"));
        assert!(md.contains("Streaming flight reveal"));
    }

    #[test]
    fn html5_adoption_agency_and_foster_parenting_parity() {
        let html = r#"<html lang="en"><body><b><p>Bold paragraph</b> after</p>
        <table>Fostered text<tr><td>Cell</td></tr></table></body></html>"#;
        let opts = ProjectionOptions {
            boilerplate: crate::config::BoilerplatePolicy::FullDom,
            ..ProjectionOptions::default()
        };
        let (slab, sw) = parse_flat_dom(html, 10_000).expect("slab");
        let (scr_doc, scw) = parse_html_document_bounded(html, 10_000).expect("scraper");
        let slab_proj = project_dom(&slab, &base(), &opts, sw).expect("slab proj");
        let scr_proj =
            project_dom(&ScraperDom::new(&scr_doc), &base(), &opts, scw).expect("scr proj");
        assert_eq!(
            slab_proj
                .chunks
                .iter()
                .map(|c| (&c.role, &c.text))
                .collect::<Vec<_>>(),
            scr_proj
                .chunks
                .iter()
                .map(|c| (&c.role, &c.text))
                .collect::<Vec<_>>()
        );
    }

    proptest! {
        #[test]
        fn prop_slab_dom_parity_with_scraper(
            items in prop::collection::vec("[a-zA-Z0-9 ]{1,24}", 1..15),
            use_table in any::<bool>(),
            use_hidden in any::<bool>(),
        ) {
            let mut html = String::from("<html><body><main><h1>Title</h1>");
            for item in &items {
                html.push_str("<p>");
                html.push_str(item);
                html.push_str("</p>");
            }
            if use_hidden {
                html.push_str(r#"<div style="display:none">SECRET_IPI</div>"#);
            }
            if use_table {
                html.push_str("<table><tr><th>K</th><th>V</th></tr><tr><td>A</td><td>1</td></tr></table>");
            }
            html.push_str("</main></body></html>");

            let opts = ProjectionOptions::default();
            let (slab, sw) = parse_flat_dom(&html, 50_000).expect("slab");
            let (scr_doc, scw) = parse_html_document_bounded(&html, 50_000).expect("scraper");
            let slab_proj = project_dom(&slab, &base(), &opts, sw).expect("slab proj");
            let scr_proj = project_dom(&ScraperDom::new(&scr_doc), &base(), &opts, scw).expect("scr proj");

            prop_assert_eq!(slab_proj.chunks.len(), scr_proj.chunks.len());
            for (a, b) in slab_proj.chunks.iter().zip(scr_proj.chunks.iter()) {
                prop_assert_eq!(a.role, b.role);
                prop_assert_eq!(&a.text, &b.text);
            }
            prop_assert_eq!(slab_proj.tables.len(), scr_proj.tables.len());
        }
    }
}
