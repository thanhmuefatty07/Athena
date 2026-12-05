#![forbid(unsafe_code)]

//! Zhang-Shasha ordered tree-edit distance (`S-TEDS` / `TEDS`), Smock et al. (CVPR 2023)
//! symmetric 2D-MSS `GriTS_Top` / `GriTS_Cont`, bipartite table matching, accounting numeric
//! normalization, HTML WHATWG table extraction, and pure-Rust `RelTable` Q1..Q6 SQL execution
//! accuracy.
//!
//! All tree traversals are strictly iterative so deeply nested tables or ASTs never overflow
//! the call stack.

use crate::text_lcs::{exact_token_lcs_len, uax29_word_tokens, unicode_nfc_casefold};
use regex::Regex;
use serde::{Deserialize, Serialize};
use std::collections::{HashMap, HashSet};
use std::sync::OnceLock;
use unicode_normalization::UnicodeNormalization;

/// Default hard node cap for bounded Zhang-Shasha TEDS (`teds_grits.rs` parity).
pub const DEFAULT_MAX_TEDS_NODES: usize = 4096;

/// Generic labeled ordered tree node (matches `oracles_v5.py::OrderedTreeNode`).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct OrderedTreeNode {
    pub label: String,
    pub children: Vec<OrderedTreeNode>,
}

impl OrderedTreeNode {
    #[must_use]
    pub fn leaf(label: impl Into<String>) -> Self {
        Self {
            label: label.into(),
            children: Vec::new(),
        }
    }

    #[must_use]
    pub fn new(label: impl Into<String>, children: Vec<OrderedTreeNode>) -> Self {
        Self {
            label: label.into(),
            children,
        }
    }

    /// Iterative node count (stack-safe at arbitrary depth).
    #[must_use]
    pub fn size(&self) -> usize {
        let mut count = 0usize;
        let mut stack = vec![self];
        while let Some(node) = stack.pop() {
            count += 1;
            for ch in &node.children {
                stack.push(ch);
            }
        }
        count
    }
}

impl Drop for OrderedTreeNode {
    fn drop(&mut self) {
        let mut stack = std::mem::take(&mut self.children);
        while let Some(mut node) = stack.pop() {
            stack.append(&mut node.children);
        }
    }
}

struct GenericPostorder<'a> {
    labels: Vec<&'a str>,
    lmost: Vec<usize>,    // 0-based postorder index of leftmost leaf
    keyroots: Vec<usize>, // 0-based postorder indices sorted ascending
}

impl<'a> GenericPostorder<'a> {
    fn build(root: &'a OrderedTreeNode) -> Self {
        let mut labels: Vec<&'a str> = Vec::new();
        let mut lmost: Vec<usize> = Vec::new();
        let mut keyroots_map: HashMap<usize, usize> = HashMap::new();
        let mut stack: Vec<(&'a OrderedTreeNode, bool)> = vec![(root, false)];
        let mut subtree_lmost: Vec<usize> = Vec::new();

        while let Some((node, expanded)) = stack.pop() {
            if node.children.is_empty() {
                let idx = labels.len();
                labels.push(node.label.as_str());
                lmost.push(idx);
                keyroots_map.insert(idx, idx);
                subtree_lmost.push(idx);
            } else if expanded {
                let n_ch = node.children.len();
                let start = subtree_lmost.len() - n_ch;
                let first_lm = subtree_lmost[start];
                subtree_lmost.truncate(start);
                let my_idx = labels.len();
                labels.push(node.label.as_str());
                lmost.push(first_lm);
                keyroots_map.insert(first_lm, my_idx);
                subtree_lmost.push(first_lm);
            } else {
                stack.push((node, true));
                for ch in node.children.iter().rev() {
                    stack.push((ch, false));
                }
            }
        }

        let mut keyroots: Vec<usize> = keyroots_map.into_values().collect();
        keyroots.sort_unstable();
        Self {
            labels,
            lmost,
            keyroots,
        }
    }
}

/// Exact Zhang-Shasha (1989) ordered tree-edit distance over generic `OrderedTreeNode`s
/// with a custom label substitution cost function (`oracles_v5.py::zhang_shasha_distance` parity).
pub fn zhang_shasha_distance_labeled(
    root1: Option<&OrderedTreeNode>,
    root2: Option<&OrderedTreeNode>,
    mut label_cost_fn: impl FnMut(&str, &str) -> f64,
) -> f64 {
    let (r1, r2) = match (root1, root2) {
        (None, None) => return 0.0,
        (None, Some(b)) => return b.size() as f64,
        (Some(a), None) => return a.size() as f64,
        (Some(a), Some(b)) => (a, b),
    };

    let t1 = GenericPostorder::build(r1);
    let t2 = GenericPostorder::build(r2);
    let n1 = t1.labels.len();
    let n2 = t2.labels.len();
    if n1 == 0 {
        return n2 as f64;
    }
    if n2 == 0 {
        return n1 as f64;
    }

    let mut td = vec![0.0f64; n1 * n2];
    let mut fd: Vec<f64> = Vec::new();

    for &x in &t1.keyroots {
        let lx = t1.lmost[x];
        let rows = x - lx + 2;
        for &y in &t2.keyroots {
            let ly = t2.lmost[y];
            let cols = y - ly + 2;
            fd.clear();
            fd.resize(rows * cols, 0.0);
            for di in 1..rows {
                fd[di * cols] = fd[(di - 1) * cols] + 1.0;
            }
            for dj in 1..cols {
                fd[dj] = fd[dj - 1] + 1.0;
            }
            for di in 1..rows {
                let i = lx + di - 1;
                let li = t1.lmost[i];
                for dj in 1..cols {
                    let j = ly + dj - 1;
                    let lj = t2.lmost[j];
                    let del_c = fd[(di - 1) * cols + dj] + 1.0;
                    let ins_c = fd[di * cols + (dj - 1)] + 1.0;
                    let val = if li == lx && lj == ly {
                        let sub_c = fd[(di - 1) * cols + (dj - 1)]
                            + label_cost_fn(t1.labels[i], t2.labels[j]);
                        let best = del_c.min(ins_c).min(sub_c);
                        td[i * n2 + j] = best;
                        best
                    } else {
                        let p_di = li - lx;
                        let p_dj = lj - ly;
                        let sub_t = fd[p_di * cols + p_dj] + td[i * n2 + j];
                        del_c.min(ins_c).min(sub_t)
                    };
                    fd[di * cols + dj] = val;
                }
            }
        }
    }

    td[(n1 - 1) * n2 + (n2 - 1)]
}

/// Normalized Zhang-Shasha similarity in `[0.0, 1.0]` with custom label substitution cost.
pub fn zhang_shasha_similarity_labeled(
    root1: Option<&OrderedTreeNode>,
    root2: Option<&OrderedTreeNode>,
    label_cost_fn: impl FnMut(&str, &str) -> f64,
) -> f64 {
    match (root1, root2) {
        (None, None) => 1.0,
        (None, Some(_)) | (Some(_), None) => 0.0,
        (Some(a), Some(b)) => {
            let denom = a.size().max(b.size()).max(1) as f64;
            let dist = zhang_shasha_distance_labeled(Some(a), Some(b), label_cost_fn);
            (1.0 - dist / denom).clamp(0.0, 1.0)
        }
    }
}

/// Normalized Zhang-Shasha similarity with exact `0.0` / `1.0` label equality cost.
#[must_use]
pub fn zhang_shasha_similarity(
    root1: Option<&OrderedTreeNode>,
    root2: Option<&OrderedTreeNode>,
) -> f64 {
    zhang_shasha_similarity_labeled(root1, root2, |a, b| if a == b { 0.0 } else { 1.0 })
}

/// Exact Kuhn-Munkres (Hungarian) minimum-cost linear sum assignment on any rectangular
/// `n_rows x n_cols` matrix (`scipy.optimize.linear_sum_assignment` exact parity).
///
/// Returns `min(n_rows, n_cols)` pairs `(row_idx, col_idx)` sorted by `row_idx`.
#[must_use]
pub fn hungarian_min_cost(cost: &[Vec<f64>]) -> Vec<(usize, usize)> {
    let n_rows = cost.len();
    if n_rows == 0 {
        return Vec::new();
    }
    let n_cols = cost[0].len();
    if n_cols == 0 {
        return Vec::new();
    }

    // Algorithm requires rows <= cols; transpose if needed.
    let transposed = n_rows > n_cols;
    let (n, m) = if transposed {
        (n_cols, n_rows)
    } else {
        (n_rows, n_cols)
    };

    let get_cost = |r: usize, c: usize| -> f64 { if transposed { cost[c][r] } else { cost[r][c] } };

    let mut u = vec![0.0f64; n + 1];
    let mut v = vec![0.0f64; m + 1];
    let mut p = vec![0usize; m + 1];
    let mut way = vec![0usize; m + 1];

    for i in 1..=n {
        p[0] = i;
        let mut j0 = 0usize;
        let mut minv = vec![f64::INFINITY; m + 1];
        let mut used = vec![false; m + 1];
        loop {
            used[j0] = true;
            let i0 = p[j0];
            let mut delta = f64::INFINITY;
            let mut j1 = 0usize;
            for j in 1..=m {
                if !used[j] {
                    let cur = get_cost(i0 - 1, j - 1) - u[i0] - v[j];
                    if cur < minv[j] {
                        minv[j] = cur;
                        way[j] = j0;
                    }
                    if minv[j] < delta {
                        delta = minv[j];
                        j1 = j;
                    }
                }
            }
            for j in 0..=m {
                if used[j] {
                    u[p[j]] += delta;
                    v[j] -= delta;
                } else {
                    minv[j] -= delta;
                }
            }
            j0 = j1;
            if p[j0] == 0 {
                break;
            }
        }
        loop {
            let j1 = way[j0];
            p[j0] = p[j1];
            j0 = j1;
            if j0 == 0 {
                break;
            }
        }
    }

    let mut pairs = Vec::with_capacity(n);
    for (j, &row_1b) in p.iter().enumerate().skip(1) {
        if row_1b > 0 {
            let r = row_1b - 1;
            let c = j - 1;
            if transposed {
                pairs.push((c, r));
            } else {
                pairs.push((r, c));
            }
        }
    }
    pairs.sort_unstable_by_key(|&(r, c)| (r, c));
    pairs
}

// ===========================================================================
// Port of `cloud_experiments/athena_cloudbench/src/teds_grits.rs` (Iterative + Accelerated)
// ===========================================================================

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct TableTreeNode {
    pub tag: String,
    pub rowspan: u32,
    pub colspan: u32,
    pub text: String,
    pub children: Vec<TableTreeNode>,
}

impl TableTreeNode {
    #[must_use]
    pub fn new(tag: impl Into<String>) -> Self {
        Self {
            tag: tag.into().to_ascii_lowercase(),
            rowspan: 1,
            colspan: 1,
            text: String::new(),
            children: Vec::new(),
        }
    }

    #[must_use]
    pub fn cell(
        tag: impl Into<String>,
        rowspan: u32,
        colspan: u32,
        text: impl Into<String>,
    ) -> Self {
        Self {
            tag: tag.into().to_ascii_lowercase(),
            rowspan: rowspan.max(1),
            colspan: colspan.max(1),
            text: normalize_ws(&text.into()),
            children: Vec::new(),
        }
    }

    #[must_use]
    pub fn with_children(mut self, children: Vec<TableTreeNode>) -> Self {
        self.children = children;
        self
    }

    /// Iterative node count (zero recursion stack risk).
    #[must_use]
    pub fn node_count(&self) -> usize {
        let mut count = 0usize;
        let mut stack = vec![self];
        while let Some(node) = stack.pop() {
            count += 1;
            for ch in &node.children {
                stack.push(ch);
            }
        }
        count
    }
}

impl Drop for TableTreeNode {
    fn drop(&mut self) {
        let mut stack = std::mem::take(&mut self.children);
        while let Some(mut node) = stack.pop() {
            stack.append(&mut node.children);
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Serialize, Deserialize)]
pub struct TedsMetrics {
    pub pred_nodes: usize,
    pub gold_nodes: usize,
    pub node_budget_exceeded: bool,
    pub s_teds: f64,
    pub teds: f64,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct GridCellSpec {
    pub row: usize,
    pub col: usize,
    pub rowspan: usize,
    pub colspan: usize,
    pub is_header: bool,
    pub text: String,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct GridSlot {
    pub occupied: bool,
    pub top_offset: i32,
    pub left_offset: i32,
    pub rowspan: i32,
    pub colspan: i32,
    pub text: String,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct TableSlotGrid {
    pub rows: usize,
    pub cols: usize,
    pub slots: Vec<GridSlot>,
}

impl TableSlotGrid {
    #[must_use]
    pub fn from_cells(rows: usize, cols: usize, cells: &[GridCellSpec]) -> Self {
        let mut slots = vec![
            GridSlot {
                occupied: false,
                top_offset: 0,
                left_offset: 0,
                rowspan: 0,
                colspan: 0,
                text: String::new(),
            };
            rows.saturating_mul(cols)
        ];
        for c in cells {
            let rs = c.rowspan.max(1);
            let cs = c.colspan.max(1);
            let norm_txt = normalize_ws(&c.text);
            for dr in 0..rs {
                let r = c.row + dr;
                if r >= rows {
                    break;
                }
                for dc in 0..cs {
                    let col = c.col + dc;
                    if col >= cols {
                        break;
                    }
                    slots[r * cols + col] = GridSlot {
                        occupied: true,
                        top_offset: -(dr as i32),
                        left_offset: -(dc as i32),
                        rowspan: rs as i32,
                        colspan: cs as i32,
                        text: norm_txt.clone(),
                    };
                }
            }
        }
        Self { rows, cols, slots }
    }

    #[inline]
    #[must_use]
    pub fn slot(&self, r: usize, c: usize) -> &GridSlot {
        &self.slots[r * self.cols + c]
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Serialize, Deserialize)]
pub struct GritsMetrics {
    pub grits_top: f64,
    pub grits_cont: f64,
    pub grits_top_precision: f64,
    pub grits_top_recall: f64,
    pub grits_cont_precision: f64,
    pub grits_cont_recall: f64,
}

fn normalize_ws(s: &str) -> String {
    s.split_whitespace().collect::<Vec<_>>().join(" ")
}

struct PostorderTree {
    tags: Vec<String>,
    rowspans: Vec<u32>,
    colspans: Vec<u32>,
    texts: Vec<Vec<char>>,
    leftmost: Vec<usize>, // 1-based postorder index of leftmost leaf
    keyroots: Vec<usize>, // 1-based postorder indices sorted ascending
}

impl PostorderTree {
    /// Iterative postorder builder (zero stack recursion).
    fn build(root: &TableTreeNode) -> Self {
        let n = root.node_count();
        let mut tree = Self {
            tags: vec![String::new(); n + 1],
            rowspans: vec![1; n + 1],
            colspans: vec![1; n + 1],
            texts: vec![Vec::new(); n + 1],
            leftmost: vec![0; n + 1],
            keyroots: Vec::new(),
        };

        let mut counter = 0usize;
        let mut stack: Vec<(&TableTreeNode, bool)> = vec![(root, false)];
        let mut subtree_lmost: Vec<usize> = Vec::with_capacity(n);

        while let Some((node, expanded)) = stack.pop() {
            if node.children.is_empty() {
                counter += 1;
                let idx = counter;
                tree.tags[idx] = node.tag.clone();
                tree.rowspans[idx] = node.rowspan;
                tree.colspans[idx] = node.colspan;
                tree.texts[idx] = node.text.chars().collect();
                tree.leftmost[idx] = idx;
                subtree_lmost.push(idx);
            } else if expanded {
                let n_ch = node.children.len();
                let start = subtree_lmost.len() - n_ch;
                let first_leaf = subtree_lmost[start];
                subtree_lmost.truncate(start);
                counter += 1;
                let idx = counter;
                tree.tags[idx] = node.tag.clone();
                tree.rowspans[idx] = node.rowspan;
                tree.colspans[idx] = node.colspan;
                tree.texts[idx] = node.text.chars().collect();
                tree.leftmost[idx] = first_leaf;
                subtree_lmost.push(first_leaf);
            } else {
                stack.push((node, true));
                for child in node.children.iter().rev() {
                    stack.push((child, false));
                }
            }
        }

        let mut max_for_left = vec![0usize; n + 1];
        for (i, &l) in tree.leftmost.iter().enumerate().take(n + 1).skip(1) {
            if i > max_for_left[l] {
                max_for_left[l] = i;
            }
        }
        let mut kr: Vec<usize> = max_for_left.into_iter().filter(|&k| k > 0).collect();
        kr.sort_unstable();
        kr.dedup();
        tree.keyroots = kr;
        tree
    }

    #[inline]
    fn len(&self) -> usize {
        self.tags.len() - 1
    }
}

fn normalized_char_distance(a: &[char], b: &[char]) -> f64 {
    if a.is_empty() && b.is_empty() {
        return 0.0;
    }
    let max_len = a.len().max(b.len());
    if a.is_empty() || b.is_empty() {
        return 1.0;
    }
    let (short, long_seq) = if a.len() <= b.len() { (a, b) } else { (b, a) };
    let mut dp: Vec<usize> = (0..=short.len()).collect();
    for (i, &lc) in long_seq.iter().enumerate() {
        let mut prev = dp[0];
        dp[0] = i + 1;
        for (j, &sc) in short.iter().enumerate() {
            let cur = dp[j + 1];
            let sub = prev + usize::from(lc != sc);
            let ins = dp[j] + 1;
            let del = cur + 1;
            dp[j + 1] = sub.min(ins).min(del);
            prev = cur;
        }
    }
    (dp[short.len()] as f64) / (max_len as f64)
}

fn zhang_shasha_table_distance(t1: &PostorderTree, t2: &PostorderTree, include_text: bool) -> f64 {
    let n1 = t1.len();
    let n2 = t2.len();
    if n1 == 0 {
        return n2 as f64;
    }
    if n2 == 0 {
        return n1 as f64;
    }
    let cols = n2 + 1;
    let mut td = vec![0.0f64; (n1 + 1) * cols];
    let mut fd = vec![0.0f64; (n1 + 1) * cols];

    for &x in &t1.keyroots {
        let lx = t1.leftmost[x];
        let rows_f = x - lx + 2;
        for &y in &t2.keyroots {
            let ly = t2.leftmost[y];
            let cols_f = y - ly + 2;
            fd[0] = 0.0;
            for di in 1..rows_f {
                fd[di * cols_f] = fd[(di - 1) * cols_f] + 1.0;
            }
            for dj in 1..cols_f {
                fd[dj] = fd[dj - 1] + 1.0;
            }
            for di in 1..rows_f {
                let i = lx + di - 1;
                for dj in 1..cols_f {
                    let j = ly + dj - 1;
                    let ins = fd[di * cols_f + (dj - 1)] + 1.0;
                    let del = fd[(di - 1) * cols_f + dj] + 1.0;
                    let same_struct = t1.tags[i] == t2.tags[j]
                        && t1.rowspans[i] == t2.rowspans[j]
                        && t1.colspans[i] == t2.colspans[j];
                    let sub_cost = if !same_struct {
                        1.0
                    } else if include_text && matches!(t1.tags[i].as_str(), "td" | "th") {
                        normalized_char_distance(&t1.texts[i], &t2.texts[j])
                    } else {
                        0.0
                    };
                    let val = if t1.leftmost[i] == lx && t2.leftmost[j] == ly {
                        let rep = fd[(di - 1) * cols_f + (dj - 1)] + sub_cost;
                        let best = ins.min(del).min(rep);
                        td[i * cols + j] = best;
                        best
                    } else {
                        let p_di = t1.leftmost[i] - lx;
                        let p_dj = t2.leftmost[j] - ly;
                        let sub_tree = fd[p_di * cols_f + p_dj] + td[i * cols + j];
                        ins.min(del).min(sub_tree)
                    };
                    fd[di * cols_f + dj] = val;
                }
            }
        }
    }
    td[n1 * cols + n2]
}

/// Computes bounded Zhang-Shasha `S-TEDS` (structural tag+span skeleton) and `TEDS`
/// (structure + cell content) with exact parity to `teds_grits.rs`.
#[must_use]
pub fn compute_bounded_teds(
    pred: &TableTreeNode,
    gold: &TableTreeNode,
    max_nodes: usize,
) -> TedsMetrics {
    let pred_nodes = pred.node_count();
    let gold_nodes = gold.node_count();
    let budget = max_nodes.max(1);
    if pred_nodes > budget || gold_nodes > budget {
        return TedsMetrics {
            pred_nodes,
            gold_nodes,
            node_budget_exceeded: true,
            s_teds: 0.0,
            teds: 0.0,
        };
    }
    let denom = pred_nodes.max(gold_nodes).max(1) as f64;
    let pt = PostorderTree::build(pred);
    let gt = PostorderTree::build(gold);
    let s_dist = zhang_shasha_table_distance(&pt, &gt, false);
    let full_dist = zhang_shasha_table_distance(&pt, &gt, true);
    TedsMetrics {
        pred_nodes,
        gold_nodes,
        node_budget_exceeded: false,
        s_teds: (1.0 - s_dist / denom).clamp(0.0, 1.0),
        teds: (1.0 - full_dist / denom).clamp(0.0, 1.0),
    }
}

#[inline]
fn slot_topology_iou(a: &GridSlot, b: &GridSlot) -> f64 {
    if a.occupied != b.occupied {
        return 0.0;
    }
    if !a.occupied && !b.occupied {
        return 1.0;
    }
    let ay0 = a.top_offset;
    let ax0 = a.left_offset;
    let ay1 = ay0 + a.rowspan.max(1);
    let ax1 = ax0 + a.colspan.max(1);

    let by0 = b.top_offset;
    let bx0 = b.left_offset;
    let by1 = by0 + b.rowspan.max(1);
    let bx1 = bx0 + b.colspan.max(1);

    let iy0 = ay0.max(by0);
    let ix0 = ax0.max(bx0);
    let iy1 = ay1.min(by1);
    let ix1 = ax1.min(bx1);
    if iy1 <= iy0 || ix1 <= ix0 {
        return 0.0;
    }
    let inter = ((iy1 - iy0) as f64) * ((ix1 - ix0) as f64);
    let area_a = ((ay1 - ay0) as f64) * ((ax1 - ax0) as f64);
    let area_b = ((by1 - by0) as f64) * ((bx1 - bx0) as f64);
    let union = area_a + area_b - inter;
    if union <= 0.0 { 0.0 } else { inter / union }
}

fn slot_content_lcs_f1_pretok(a: &GridSlot, ta: &[String], b: &GridSlot, tb: &[String]) -> f64 {
    if a.occupied != b.occupied {
        return 0.0;
    }
    if !a.occupied && !b.occupied {
        return 1.0;
    }
    if ta.is_empty() && tb.is_empty() {
        return if a.text == b.text { 1.0 } else { 0.0 };
    }
    if ta.is_empty() || tb.is_empty() {
        return 0.0;
    }
    let lcs = exact_token_lcs_len(ta, tb);
    (2.0 * lcs as f64) / ((ta.len() + tb.len()) as f64)
}

fn weighted_1d_lcs_with_alignment(
    n: usize,
    m: usize,
    mut weight_fn: impl FnMut(usize, usize) -> f64,
) -> (f64, Vec<(usize, usize)>) {
    if n == 0 || m == 0 {
        return (0.0, Vec::new());
    }
    let cols = m + 1;
    let mut dp = vec![0.0f64; (n + 1) * cols];
    let mut step = vec![0u8; (n + 1) * cols];
    for i in 1..=n {
        for j in 1..=m {
            let w = weight_fn(i - 1, j - 1);
            let diag = dp[(i - 1) * cols + (j - 1)] + w;
            let up = dp[(i - 1) * cols + j];
            let left = dp[i * cols + (j - 1)];
            if diag >= up && diag >= left {
                dp[i * cols + j] = diag;
                step[i * cols + j] = 1;
            } else if up >= left {
                dp[i * cols + j] = up;
                step[i * cols + j] = 2;
            } else {
                dp[i * cols + j] = left;
                step[i * cols + j] = 3;
            }
        }
    }
    let mut pairs = Vec::new();
    let (mut i, mut j) = (n, m);
    while i > 0 && j > 0 {
        match step[i * cols + j] {
            1 => {
                pairs.push((i - 1, j - 1));
                i -= 1;
                j -= 1;
            }
            2 => i -= 1,
            _ => j -= 1,
        }
    }
    pairs.reverse();
    (dp[n * cols + m], pairs)
}

fn factored_2d_directional_best(
    r1: usize,
    c1: usize,
    r2: usize,
    c2: usize,
    at: impl Fn(usize, usize, usize, usize) -> f64,
) -> f64 {
    let mut best_sum = 0.0f64;

    let (_, mut matched_cols) = weighted_1d_lcs_with_alignment(c1, c2, |j1, j2| {
        weighted_1d_lcs_with_alignment(r1, r2, |i1, i2| at(i1, j1, i2, j2)).0
    });
    for _ in 0..2 {
        if matched_cols.is_empty() {
            break;
        }
        let (row_sum, matched_rows) = weighted_1d_lcs_with_alignment(r1, r2, |i1, i2| {
            matched_cols
                .iter()
                .map(|&(j1, j2)| at(i1, j1, i2, j2))
                .sum::<f64>()
        });
        best_sum = best_sum.max(row_sum);
        if matched_rows.is_empty() {
            break;
        }
        let (col_sum, next_cols) = weighted_1d_lcs_with_alignment(c1, c2, |j1, j2| {
            matched_rows
                .iter()
                .map(|&(i1, i2)| at(i1, j1, i2, j2))
                .sum::<f64>()
        });
        best_sum = best_sum.max(col_sum);
        matched_cols = next_cols;
    }

    let (_, mut matched_rows) = weighted_1d_lcs_with_alignment(r1, r2, |i1, i2| {
        weighted_1d_lcs_with_alignment(c1, c2, |j1, j2| at(i1, j1, i2, j2)).0
    });
    for _ in 0..2 {
        if matched_rows.is_empty() {
            break;
        }
        let (col_sum, seed2_cols) = weighted_1d_lcs_with_alignment(c1, c2, |j1, j2| {
            matched_rows
                .iter()
                .map(|&(i1, i2)| at(i1, j1, i2, j2))
                .sum::<f64>()
        });
        best_sum = best_sum.max(col_sum);
        if seed2_cols.is_empty() {
            break;
        }
        let (row_sum, next_rows) = weighted_1d_lcs_with_alignment(r1, r2, |i1, i2| {
            seed2_cols
                .iter()
                .map(|&(j1, j2)| at(i1, j1, i2, j2))
                .sum::<f64>()
        });
        best_sum = best_sum.max(row_sum);
        matched_rows = next_rows;
    }

    best_sum
}

fn factored_2d_lcs_sum(r1: usize, c1: usize, r2: usize, c2: usize, sim_matrix: &[f64]) -> f64 {
    if r1 == 0 || c1 == 0 || r2 == 0 || c2 == 0 {
        return 0.0;
    }
    let sum_a_to_b = factored_2d_directional_best(r1, c1, r2, c2, |i1, j1, i2, j2| {
        sim_matrix[(((i1 * c1 + j1) * r2) + i2) * c2 + j2]
    });
    let sum_b_to_a = factored_2d_directional_best(r2, c2, r1, c1, |i2, j2, i1, j1| {
        sim_matrix[(((i1 * c1 + j1) * r2) + i2) * c2 + j2]
    });
    sum_a_to_b.max(sum_b_to_a)
}

/// Computes Smock et al. (CVPR 2023) `GriTS_Top` (2D relative-span IoU) and `GriTS_Cont`
/// (2D UAX #29 Token-LCS) over WHATWG slot grids with pre-tokenized cell acceleration.
#[must_use]
pub fn compute_grits(pred: &TableSlotGrid, gold: &TableSlotGrid) -> GritsMetrics {
    let area_p = pred.rows.saturating_mul(pred.cols);
    let area_g = gold.rows.saturating_mul(gold.cols);
    if area_p == 0 && area_g == 0 {
        return GritsMetrics {
            grits_top: 1.0,
            grits_cont: 1.0,
            grits_top_precision: 1.0,
            grits_top_recall: 1.0,
            grits_cont_precision: 1.0,
            grits_cont_recall: 1.0,
        };
    }
    if area_p == 0 || area_g == 0 {
        return GritsMetrics {
            grits_top: 0.0,
            grits_cont: 0.0,
            grits_top_precision: 0.0,
            grits_top_recall: 0.0,
            grits_cont_precision: 0.0,
            grits_cont_recall: 0.0,
        };
    }

    // Pre-tokenize each slot once (`area_p + area_g` instead of `2 * area_p * area_g`).
    let pred_toks: Vec<Vec<String>> = pred
        .slots
        .iter()
        .map(|s| {
            if s.occupied {
                uax29_word_tokens(&s.text)
            } else {
                Vec::new()
            }
        })
        .collect();
    let gold_toks: Vec<Vec<String>> = gold
        .slots
        .iter()
        .map(|s| {
            if s.occupied {
                uax29_word_tokens(&s.text)
            } else {
                Vec::new()
            }
        })
        .collect();

    let total = area_p * area_g;
    let mut top_sim = vec![0.0f64; total];
    let mut cont_sim = vec![0.0f64; total];
    for i1 in 0..pred.rows {
        for j1 in 0..pred.cols {
            let s1_idx = i1 * pred.cols + j1;
            let sp = &pred.slots[s1_idx];
            let tp = &pred_toks[s1_idx];
            let p_idx = s1_idx * area_g;
            for i2 in 0..gold.rows {
                for j2 in 0..gold.cols {
                    let s2_idx = i2 * gold.cols + j2;
                    let sg = &gold.slots[s2_idx];
                    let flat = p_idx + s2_idx;
                    top_sim[flat] = slot_topology_iou(sp, sg);
                    cont_sim[flat] = slot_content_lcs_f1_pretok(sp, tp, sg, &gold_toks[s2_idx]);
                }
            }
        }
    }

    let top_sum = factored_2d_lcs_sum(pred.rows, pred.cols, gold.rows, gold.cols, &top_sim);
    let cont_sum = factored_2d_lcs_sum(pred.rows, pred.cols, gold.rows, gold.cols, &cont_sim);

    let area_sum = (area_p + area_g) as f64;
    let top_prec = (top_sum / area_p as f64).clamp(0.0, 1.0);
    let top_rec = (top_sum / area_g as f64).clamp(0.0, 1.0);
    let grits_top = if area_sum > 0.0 {
        ((2.0 * top_sum) / area_sum).clamp(0.0, 1.0)
    } else {
        0.0
    };

    let cont_prec = (cont_sum / area_p as f64).clamp(0.0, 1.0);
    let cont_rec = (cont_sum / area_g as f64).clamp(0.0, 1.0);
    let grits_cont = if area_sum > 0.0 {
        ((2.0 * cont_sum) / area_sum).clamp(0.0, 1.0)
    } else {
        0.0
    };

    GritsMetrics {
        grits_top,
        grits_cont,
        grits_top_precision: top_prec,
        grits_top_recall: top_rec,
        grits_cont_precision: cont_prec,
        grits_cont_recall: cont_rec,
    }
}

// ===========================================================================
// `oracles_v5.py` RelTable + Bipartite Matching + Accounting Numeric + Q1..Q6 SQL Parity
// ===========================================================================

/// Structured relational table mirroring `stage_ir_v5.py::Table`.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct RelTable {
    pub headers: Vec<Vec<String>>,
    pub grid_2d: Vec<Vec<String>>,
    pub footer_rows: Vec<Vec<String>>,
    pub section_banners: Vec<(usize, String)>,
    pub units: HashMap<String, String>,
}

/// Convert `RelTable` into the canonical `OrderedTreeNode` used by `oracles_v5.py`.
#[must_use]
pub fn table_to_ordered_tree(tbl: &RelTable, structure_only: bool) -> OrderedTreeNode {
    let mut groups = Vec::new();
    if !tbl.headers.is_empty() {
        let h_trs = tbl
            .headers
            .iter()
            .map(|row| {
                let cells = row
                    .iter()
                    .map(|c| {
                        OrderedTreeNode::leaf(if structure_only {
                            "th".to_owned()
                        } else {
                            format!("th:{c}")
                        })
                    })
                    .collect();
                OrderedTreeNode::new("tr", cells)
            })
            .collect();
        groups.push(OrderedTreeNode::new("thead", h_trs));
    }
    if !tbl.grid_2d.is_empty() {
        let b_trs = tbl
            .grid_2d
            .iter()
            .map(|row| {
                let cells = row
                    .iter()
                    .map(|c| {
                        OrderedTreeNode::leaf(if structure_only {
                            "td".to_owned()
                        } else {
                            format!("td:{c}")
                        })
                    })
                    .collect();
                OrderedTreeNode::new("tr", cells)
            })
            .collect();
        groups.push(OrderedTreeNode::new("tbody", b_trs));
    }
    if !tbl.footer_rows.is_empty() {
        let f_trs = tbl
            .footer_rows
            .iter()
            .map(|row| {
                let cells = row
                    .iter()
                    .map(|c| {
                        OrderedTreeNode::leaf(if structure_only {
                            "tf".to_owned()
                        } else {
                            format!("tf:{c}")
                        })
                    })
                    .collect();
                OrderedTreeNode::new("tr", cells)
            })
            .collect();
        groups.push(OrderedTreeNode::new("tfoot", f_trs));
    }
    OrderedTreeNode::new("table", groups)
}

/// Compute `oracles_v5.py::RelTableSqlOracle` TEDS and S-TEDS (`(teds, s_teds)`) with
/// exact `< 1e-12` parity.
#[must_use]
pub fn compute_v5_table_teds(cand: &RelTable, reference: &RelTable) -> (f64, f64) {
    let t_cand = table_to_ordered_tree(cand, false);
    let t_ref = table_to_ordered_tree(reference, false);
    let teds = zhang_shasha_similarity_labeled(Some(&t_cand), Some(&t_ref), |a, b| {
        if a == b {
            0.0
        } else if a.len() >= 3 && b.len() >= 3 && a.as_bytes()[..3] == b.as_bytes()[..3] {
            0.5
        } else {
            1.0
        }
    });
    let s_cand = table_to_ordered_tree(cand, true);
    let s_ref = table_to_ordered_tree(reference, true);
    let s_teds = zhang_shasha_similarity(Some(&s_cand), Some(&s_ref));
    (teds, s_teds)
}

fn footnote_tail_re() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| Regex::new(r"(?:\[\w+\]|\*+|†|‡)+$").expect("valid footnote regex"))
}

fn accounting_paren_re() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| {
        Regex::new(r"^\(\s*([$€£¥]?\s*\d[\d,]*(?:\.\d+)?%?)\s*\)$").expect("valid acct regex")
    })
}

fn numeric_clean_re() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| Regex::new(r"^[+-]?\d+(?:\.\d+)?$").expect("valid num regex"))
}

/// Normalize accounting numbers `(1,240.5)` -> `-1240.5`, footnotes `12.4[a]`, currency, and units
/// (`oracles_v5.py::parse_accounting_numeric` exact parity).
#[must_use]
pub fn parse_accounting_numeric(raw_cell: &str, unit_multiplier: f64) -> Option<f64> {
    if raw_cell.is_empty() {
        return None;
    }
    let nfkc: String = raw_cell.nfkc().collect();
    let mut s = nfkc.trim().to_owned();
    if s.is_empty()
        || matches!(
            s.as_str(),
            "-" | "—" | "–" | "N/A" | "n/a" | "null" | "None"
        )
    {
        return None;
    }
    s = footnote_tail_re().replace(&s, "").trim().to_owned();
    let mut neg = false;
    if let Some(caps) = accounting_paren_re().captures(&s) {
        neg = true;
        s = caps[1].trim().to_owned();
    } else if let Some(rest) = s.strip_prefix('−').or_else(|| s.strip_prefix('–')) {
        neg = true;
        s = rest.trim().to_owned();
    } else if let Some(rest) = s.strip_prefix('-') {
        neg = true;
        s = rest.trim().to_owned();
    } else if let Some(rest) = s.strip_prefix('+') {
        s = rest.trim().to_owned();
    }

    let cleaned = s
        .trim_start_matches(['$', '€', '£', '¥'])
        .trim_end_matches('%')
        .replace([',', '\u{00A0}', ' '], "");
    if !numeric_clean_re().is_match(&cleaned) {
        return None;
    }
    let mut val = cleaned.parse::<f64>().ok()?;
    if !val.is_finite() {
        return None;
    }
    if neg {
        val = -val;
    }
    Some(val * unit_multiplier)
}

/// Parse scale unit multiplier from header/table unit hint (`billion`, `million`, `thousand`, `bps`).
#[must_use]
pub fn unit_multiplier_from_hint(unit_str: &str) -> f64 {
    static B_RE: OnceLock<Regex> = OnceLock::new();
    static M_RE: OnceLock<Regex> = OnceLock::new();
    static K_RE: OnceLock<Regex> = OnceLock::new();
    let u = unit_str.to_ascii_lowercase();
    if u.contains("billion")
        || B_RE
            .get_or_init(|| Regex::new(r"\b\$?b\b").expect("regex"))
            .is_match(&u)
    {
        return 1e9;
    }
    if u.contains("million")
        || M_RE
            .get_or_init(|| Regex::new(r"\b\$?m\b").expect("regex"))
            .is_match(&u)
    {
        return 1e6;
    }
    if u.contains("thousand")
        || K_RE
            .get_or_init(|| Regex::new(r"\b\$?k\b").expect("regex"))
            .is_match(&u)
    {
        return 1e3;
    }
    if u.contains("bps") {
        return 1e-4;
    }
    1.0
}

fn sanitize_sql_col(raw_name: &str, idx: usize, used: &mut HashSet<String>) -> String {
    static NON_ALNUM: OnceLock<Regex> = OnceLock::new();
    let lowered: String = raw_name.nfkd().collect::<String>().to_ascii_lowercase();
    let mut slug = NON_ALNUM
        .get_or_init(|| Regex::new(r"[^a-z0-9_]+").expect("regex"))
        .replace_all(&lowered, "_")
        .trim_matches('_')
        .to_owned();
    if slug.is_empty() || slug.as_bytes()[0].is_ascii_digit() {
        slug = format!("c_{idx}_{slug}").trim_matches('_').to_owned();
    }
    let base = if slug.is_empty() {
        format!("col_{idx}")
    } else {
        slug.chars().take(48).collect()
    };
    let mut cand = base.clone();
    let mut k = 2usize;
    while used.contains(&cand)
        || matches!(
            cand.as_str(),
            "row_id" | "section_banner" | "is_banner" | "is_footer"
        )
    {
        cand = format!("{base}_{k}");
        k += 1;
    }
    used.insert(cand.clone());
    cand
}

#[derive(Clone, Debug)]
struct MaterializedRow {
    row_id: usize,
    section_banner: String,
    is_banner: bool,
    is_footer: bool,
    text_cols: Vec<String>,
    num_cols: Vec<Option<f64>>,
}

struct MaterializedTable {
    columns: Vec<String>,
    col_index: HashMap<String, usize>,
    rows: Vec<MaterializedRow>,
}

impl MaterializedTable {
    fn from_rel_table(tbl: &RelTable, apply_header_units: bool) -> Self {
        let width = tbl
            .headers
            .iter()
            .chain(tbl.grid_2d.iter())
            .chain(tbl.footer_rows.iter())
            .map(Vec::len)
            .max()
            .unwrap_or(0);
        let mut columns = Vec::with_capacity(width);
        let mut col_index = HashMap::with_capacity(width);
        let mut used = HashSet::new();
        let mut col_multipliers = Vec::with_capacity(width);
        let table_unit_mult = if apply_header_units {
            tbl.units
                .get("__table__")
                .map_or(1.0, |u| unit_multiplier_from_hint(u))
        } else {
            1.0
        };

        for c_idx in 0..width {
            let mut chain: Vec<String> = Vec::new();
            let mut raw_chain: Vec<String> = Vec::new();
            for hrow in &tbl.headers {
                if let Some(raw_lbl) = hrow.get(c_idx)
                    && !raw_lbl.is_empty()
                {
                    if raw_chain.last() != Some(raw_lbl) {
                        raw_chain.push(raw_lbl.clone());
                    }
                    let clean = footnote_tail_re().replace(raw_lbl, "").trim().to_owned();
                    let clean = if clean.is_empty() {
                        raw_lbl.trim().to_owned()
                    } else {
                        clean
                    };
                    if !clean.is_empty() && chain.last() != Some(&clean) {
                        chain.push(clean);
                    }
                }
            }
            let hier = if chain.is_empty() {
                format!("col_{c_idx}")
            } else {
                chain.join(" :: ")
            };
            let raw_hier = if raw_chain.is_empty() {
                hier.clone()
            } else {
                raw_chain.join(" :: ")
            };
            let cname = sanitize_sql_col(&hier, c_idx, &mut used);
            let _ncname = sanitize_sql_col(&format!("{cname}_num"), c_idx, &mut used);
            col_index.insert(cname.clone(), c_idx);
            columns.push(cname);
            let u_hint = tbl
                .units
                .get(&hier)
                .or_else(|| tbl.units.get(&raw_hier))
                .map(String::as_str)
                .unwrap_or("");
            let mult = if apply_header_units && !u_hint.is_empty() {
                unit_multiplier_from_hint(u_hint)
            } else {
                table_unit_mult
            };
            col_multipliers.push(mult);
        }

        let banner_by_row: HashMap<usize, &str> = tbl
            .section_banners
            .iter()
            .map(|(idx, txt)| (*idx, txt.as_str()))
            .collect();
        let mut current_banner = String::new();
        let mut rows = Vec::with_capacity(tbl.grid_2d.len() + tbl.footer_rows.len());
        let mut row_id = 0usize;

        for (r_idx, drow) in tbl.grid_2d.iter().enumerate() {
            let is_banner = banner_by_row.contains_key(&r_idx);
            if let Some(&btxt) = banner_by_row.get(&r_idx) {
                current_banner = btxt.to_owned();
            }
            let mut text_cols = Vec::with_capacity(width);
            let mut num_cols = Vec::with_capacity(width);
            for (c_idx, &mult) in col_multipliers.iter().enumerate() {
                let raw_v = drow.get(c_idx).cloned().unwrap_or_default();
                let num_v = if is_banner {
                    None
                } else {
                    parse_accounting_numeric(&raw_v, mult)
                };
                text_cols.push(raw_v);
                num_cols.push(num_v);
            }
            rows.push(MaterializedRow {
                row_id,
                section_banner: current_banner.clone(),
                is_banner,
                is_footer: false,
                text_cols,
                num_cols,
            });
            row_id += 1;
        }

        for frow in &tbl.footer_rows {
            let mut text_cols = Vec::with_capacity(width);
            let mut num_cols = Vec::with_capacity(width);
            for (c_idx, &mult) in col_multipliers.iter().enumerate() {
                let raw_v = frow.get(c_idx).cloned().unwrap_or_default();
                let num_v = parse_accounting_numeric(&raw_v, mult);
                text_cols.push(raw_v);
                num_cols.push(num_v);
            }
            rows.push(MaterializedRow {
                row_id,
                section_banner: current_banner.clone(),
                is_banner: false,
                is_footer: true,
                text_cols,
                num_cols,
            });
            row_id += 1;
        }

        Self {
            columns,
            col_index,
            rows,
        }
    }
}

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct RelTableQueryDetail {
    pub qid: String,
    pub archetype: String,
    pub passed: bool,
}

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct RelTableSqlResult {
    pub exec_accuracy: f64,
    pub passed: usize,
    pub total: usize,
    pub details: Vec<RelTableQueryDetail>,
}

fn f64_close(a: f64, b: f64, rel_tol: f64) -> bool {
    if a.is_nan() && b.is_nan() {
        return true;
    }
    if !a.is_finite() || !b.is_finite() {
        return a == b;
    }
    (a - b).abs() <= (rel_tol * a.abs().max(b.abs())).max(1e-9)
}

fn round6(x: f64) -> f64 {
    (x * 1e6).round() / 1e6
}

/// Pure-Rust `RelTable` Q1..Q6 SQL execution accuracy oracle matching
/// `oracles_v5.py::RelTableSqlOracle::evaluate_q1_q6_archetypes`.
#[must_use]
pub fn evaluate_reltable_sql_q1_q6(
    candidate_table: &RelTable,
    reference_table: &RelTable,
    apply_header_units: bool,
    rel_tol: f64,
) -> RelTableSqlResult {
    let ref_mat = MaterializedTable::from_rel_table(reference_table, apply_header_units);
    let cand_mat = MaterializedTable::from_rel_table(candidate_table, apply_header_units);
    if ref_mat.columns.is_empty() {
        return RelTableSqlResult {
            exec_accuracy: 1.0,
            passed: 0,
            total: 0,
            details: Vec::new(),
        };
    }

    let key_col = &ref_mat.columns[0];
    let second_col = &ref_mat.columns[1.min(ref_mat.columns.len() - 1)];

    let mut best_num_idx = 0usize;
    let mut best_num_count = 0usize;
    for idx in 0..ref_mat.columns.len() {
        let cnt = ref_mat
            .rows
            .iter()
            .filter(|r| !r.is_footer && !r.is_banner && r.num_cols[idx].is_some())
            .count();
        if cnt > best_num_count || idx == 0 {
            best_num_count = cnt;
            best_num_idx = idx;
        }
    }
    let val_col = &ref_mat.columns[best_num_idx];

    let first_data = ref_mat.rows.iter().find(|r| !r.is_footer && !r.is_banner);
    let k_val = first_data.map_or("", |r| r.text_cols[0].as_str());
    let s_val = first_data.map_or("", |r| r.text_cols[1.min(r.text_cols.len() - 1)].as_str());
    let b_val = first_data.map_or("", |r| r.section_banner.as_str());

    let c_key = cand_mat.col_index.get(key_col).copied();
    let c_sec = cand_mat.col_index.get(second_col).copied();
    let c_val = cand_mat.col_index.get(val_col).copied();

    // Q1: Multi-Level Header Lookup
    let q1_pass = if let (Some(ck), Some(cv)) = (c_key, c_val) {
        let ref_out: Vec<(&str, &str)> = ref_mat
            .rows
            .iter()
            .filter(|r| !r.is_footer && !r.is_banner && r.text_cols[0] == k_val)
            .map(|r| (r.text_cols[0].as_str(), r.text_cols[best_num_idx].as_str()))
            .collect();
        let cand_out: Vec<(&str, &str)> = cand_mat
            .rows
            .iter()
            .filter(|r| !r.is_footer && !r.is_banner && r.text_cols[ck] == k_val)
            .map(|r| (r.text_cols[ck].as_str(), r.text_cols[cv].as_str()))
            .collect();
        ref_out == cand_out
    } else {
        false
    };

    // Q2: Conjunctive Row-Tuple Filter
    let q2_pass = if let (Some(ck), Some(cs), Some(cv)) = (c_key, c_sec, c_val) {
        let r_sec_idx = 1.min(ref_mat.columns.len() - 1);
        let ref_out: Vec<(&str, &str, &str)> = ref_mat
            .rows
            .iter()
            .filter(|r| {
                !r.is_footer
                    && !r.is_banner
                    && r.text_cols[0] == k_val
                    && r.text_cols[r_sec_idx] == s_val
            })
            .map(|r| {
                (
                    r.text_cols[0].as_str(),
                    r.text_cols[r_sec_idx].as_str(),
                    r.text_cols[best_num_idx].as_str(),
                )
            })
            .collect();
        let cand_out: Vec<(&str, &str, &str)> = cand_mat
            .rows
            .iter()
            .filter(|r| {
                !r.is_footer && !r.is_banner && r.text_cols[ck] == k_val && r.text_cols[cs] == s_val
            })
            .map(|r| {
                (
                    r.text_cols[ck].as_str(),
                    r.text_cols[cs].as_str(),
                    r.text_cols[cv].as_str(),
                )
            })
            .collect();
        ref_out == cand_out
    } else {
        false
    };

    // Q3: Mid-Table Banner Reset
    let q3_pass = if let Some(cv) = c_val {
        let eval_q3 = |mat: &MaterializedTable, v_idx: usize| -> Option<(usize, f64)> {
            let mut cnt = 0usize;
            let mut sum = 0.0f64;
            for r in &mat.rows {
                if !r.is_footer && !r.is_banner && r.section_banner == b_val {
                    cnt += 1;
                    if let Some(v) = r.num_cols[v_idx] {
                        sum += v;
                    }
                }
            }
            if cnt == 0 { None } else { Some((cnt, sum)) }
        };
        match (eval_q3(&ref_mat, best_num_idx), eval_q3(&cand_mat, cv)) {
            (None, None) => true,
            (Some((rc, rs)), Some((cc, cs))) => rc == cc && f64_close(rs, cs, rel_tol),
            _ => false,
        }
    } else {
        false
    };

    // Q4: Accounting/Unit Normalization
    let q4_pass = if let (Some(ck), Some(cv)) = (c_key, c_val) {
        let ref_out: Vec<(&str, f64)> = ref_mat
            .rows
            .iter()
            .filter_map(|r| {
                (!r.is_footer && !r.is_banner)
                    .then(|| r.num_cols[best_num_idx].map(|v| (r.text_cols[0].as_str(), round6(v))))
                    .flatten()
            })
            .collect();
        let cand_out: Vec<(&str, f64)> = cand_mat
            .rows
            .iter()
            .filter_map(|r| {
                (!r.is_footer && !r.is_banner)
                    .then(|| r.num_cols[cv].map(|v| (r.text_cols[ck].as_str(), round6(v))))
                    .flatten()
            })
            .collect();
        ref_out.len() == cand_out.len()
            && ref_out
                .iter()
                .zip(cand_out.iter())
                .all(|((rk, rv), (ck_s, cv_v))| rk == ck_s && f64_close(*rv, *cv_v, rel_tol))
    } else {
        false
    };

    // Q5: tfoot-Safe Aggregation
    let q5_pass = if let Some(cv) = c_val {
        let eval_q5 = |mat: &MaterializedTable, v_idx: usize| -> (usize, f64, f64, f64) {
            let vals: Vec<f64> = mat
                .rows
                .iter()
                .filter_map(|r| {
                    (!r.is_footer && !r.is_banner)
                        .then_some(r.num_cols[v_idx])
                        .flatten()
                })
                .collect();
            if vals.is_empty() {
                (0, 0.0, 0.0, 0.0)
            } else {
                let cnt = vals.len();
                let sum: f64 = vals.iter().sum();
                let avg = sum / cnt as f64;
                let max = vals.iter().copied().fold(f64::NEG_INFINITY, f64::max);
                (cnt, sum, avg, max)
            }
        };
        let (rc, rs, ra, rm) = eval_q5(&ref_mat, best_num_idx);
        let (cc, cs, ca, cm) = eval_q5(&cand_mat, cv);
        rc == cc
            && f64_close(rs, cs, rel_tol)
            && f64_close(ra, ca, rel_tol)
            && f64_close(rm, cm, rel_tol)
    } else {
        false
    };

    // Q6: Schema-Stripped Sibling Row Contrast
    let q6_pass = if let (Some(ck), Some(cv)) = (c_key, c_val) {
        let eval_q6 =
            |mat: &MaterializedTable, k_idx: usize, v_idx: usize| -> Vec<(String, String, f64)> {
                let mut out = Vec::new();
                for win in mat.rows.windows(2) {
                    let (a, b) = (&win[0], &win[1]);
                    if b.row_id == a.row_id + 1
                        && !a.is_footer
                        && !a.is_banner
                        && !b.is_footer
                        && !b.is_banner
                        && let (Some(va), Some(vb)) = (a.num_cols[v_idx], b.num_cols[v_idx])
                    {
                        out.push((
                            a.text_cols[k_idx].clone(),
                            b.text_cols[k_idx].clone(),
                            round6(va - vb),
                        ));
                    }
                }
                out
            };
        let r6 = eval_q6(&ref_mat, 0, best_num_idx);
        let c6 = eval_q6(&cand_mat, ck, cv);
        r6.len() == c6.len()
            && r6
                .iter()
                .zip(c6.iter())
                .all(|((ra, rb, rd), (ca, cb, cd))| {
                    ra == ca && rb == cb && f64_close(*rd, *cd, rel_tol)
                })
    } else {
        false
    };

    let details = vec![
        RelTableQueryDetail {
            qid: "Q1".into(),
            archetype: "Multi-Level Header Lookup".into(),
            passed: q1_pass,
        },
        RelTableQueryDetail {
            qid: "Q2".into(),
            archetype: "Conjunctive Row-Tuple Filter".into(),
            passed: q2_pass,
        },
        RelTableQueryDetail {
            qid: "Q3".into(),
            archetype: "Mid-Table Banner Reset".into(),
            passed: q3_pass,
        },
        RelTableQueryDetail {
            qid: "Q4".into(),
            archetype: "Accounting/Unit Normalization".into(),
            passed: q4_pass,
        },
        RelTableQueryDetail {
            qid: "Q5".into(),
            archetype: "tfoot-Safe Aggregation".into(),
            passed: q5_pass,
        },
        RelTableQueryDetail {
            qid: "Q6".into(),
            archetype: "Schema-Stripped Sibling Row Contrast".into(),
            passed: q6_pass,
        },
    ];
    let passed = details.iter().filter(|d| d.passed).count();
    RelTableSqlResult {
        exec_accuracy: passed as f64 / details.len() as f64,
        passed,
        total: details.len(),
        details,
    }
}

/// Pairwise matched table entry from `match_tables_bipartite`.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct MatchedTablePair {
    pub cand_idx: usize,
    pub ref_idx: usize,
    pub anchor_similarity: f64,
    pub teds: f64,
    pub s_teds: f64,
}

/// Aggregate result of content-anchor bipartite table matching (`oracles_v5.py` parity).
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct BipartiteTableMatchResult {
    pub matched_pairs: Vec<MatchedTablePair>,
    pub mean_teds: f64,
    pub mean_s_teds: f64,
    pub table_recall: f64,
    pub table_precision: f64,
}

fn table_anchor_tokens(tbl: &RelTable) -> HashMap<String, usize> {
    let mut bag = HashMap::new();
    for row in tbl
        .headers
        .iter()
        .chain(tbl.grid_2d.iter())
        .chain(tbl.footer_rows.iter())
    {
        for cell in row {
            for tok in uax29_word_tokens(&unicode_nfc_casefold(cell)) {
                *bag.entry(tok).or_insert(0) += 1;
            }
        }
    }
    bag
}

/// Content-anchor maximum-weight bipartite table matching via exact Hungarian assignment.
#[must_use]
pub fn match_tables_bipartite(
    candidate_tables: &[RelTable],
    reference_tables: &[RelTable],
    min_anchor_sim: f64,
) -> BipartiteTableMatchResult {
    let n_cand = candidate_tables.len();
    let n_ref = reference_tables.len();
    if n_ref == 0 {
        let empty_ok = if n_cand == 0 { 1.0 } else { 0.0 };
        return BipartiteTableMatchResult {
            matched_pairs: Vec::new(),
            mean_teds: empty_ok,
            mean_s_teds: empty_ok,
            table_recall: 1.0,
            table_precision: empty_ok,
        };
    }
    if n_cand == 0 {
        return BipartiteTableMatchResult {
            matched_pairs: Vec::new(),
            mean_teds: 0.0,
            mean_s_teds: 0.0,
            table_recall: 0.0,
            table_precision: 0.0,
        };
    }

    let cand_bags: Vec<_> = candidate_tables.iter().map(table_anchor_tokens).collect();
    let ref_bags: Vec<_> = reference_tables.iter().map(table_anchor_tokens).collect();
    let mut neg_sim = vec![vec![0.0f64; n_ref]; n_cand];
    let mut sim_mat = vec![vec![0.0f64; n_ref]; n_cand];

    for i in 0..n_cand {
        let sum_i: usize = cand_bags[i].values().sum();
        let w_cand = candidate_tables[i]
            .grid_2d
            .first()
            .or_else(|| candidate_tables[i].headers.first())
            .map_or(0, Vec::len);
        for j in 0..n_ref {
            let sum_j: usize = ref_bags[j].values().sum();
            let dice = if sum_i + sum_j == 0 {
                1.0
            } else {
                let inter: usize = cand_bags[i]
                    .iter()
                    .filter_map(|(k, &ci)| ref_bags[j].get(k).map(|&cj| ci.min(cj)))
                    .sum();
                (2.0 * inter as f64) / ((sum_i + sum_j) as f64)
            };
            let w_ref = reference_tables[j]
                .grid_2d
                .first()
                .or_else(|| reference_tables[j].headers.first())
                .map_or(0, Vec::len);
            let shape_bonus = if w_cand == w_ref && w_ref > 0 {
                0.05
            } else {
                0.0
            };
            let s = (dice + shape_bonus).min(1.0);
            sim_mat[i][j] = s;
            neg_sim[i][j] = -s;
        }
    }

    let assignment = hungarian_min_cost(&neg_sim);
    let mut matched_pairs = Vec::new();
    let mut teds_sum = 0.0;
    let mut steds_sum = 0.0;
    for (ci, rj) in assignment {
        let anchor_sim = sim_mat[ci][rj];
        if anchor_sim < min_anchor_sim {
            continue;
        }
        let (teds, s_teds) = compute_v5_table_teds(&candidate_tables[ci], &reference_tables[rj]);
        teds_sum += teds;
        steds_sum += s_teds;
        matched_pairs.push(MatchedTablePair {
            cand_idx: ci,
            ref_idx: rj,
            anchor_similarity: anchor_sim,
            teds,
            s_teds,
        });
    }

    BipartiteTableMatchResult {
        mean_teds: teds_sum / n_ref as f64,
        mean_s_teds: steds_sum / n_ref as f64,
        table_recall: matched_pairs.len() as f64 / n_ref as f64,
        table_precision: matched_pairs.len() as f64 / n_cand as f64,
        matched_pairs,
    }
}

/// Extracted HTML table representations for `TableTreeNode` (TEDS), `TableSlotGrid` (GriTS),
/// and `RelTable` (Q1..Q6 SQL).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ExtractedHtmlTable {
    pub tree: TableTreeNode,
    pub grid: TableSlotGrid,
    pub rel_table: RelTable,
}

fn parse_attr_u32(attrs: &str, name: &str, default_val: u32, max_val: u32) -> u32 {
    let lower = attrs.to_ascii_lowercase();
    let pat = format!("{name}=");
    if let Some(pos) = lower.find(&pat) {
        let rest = lower[pos + pat.len()..].trim_start();
        let val_str = if let Some(stripped) = rest.strip_prefix('"') {
            stripped.split('"').next().unwrap_or("")
        } else if let Some(stripped) = rest.strip_prefix('\'') {
            stripped.split('\'').next().unwrap_or("")
        } else {
            rest.split_whitespace().next().unwrap_or("")
        };
        if let Ok(v) = val_str.trim().parse::<u32>() {
            return v.clamp(1, max_val);
        }
    }
    default_val
}

fn strip_html_tags(raw: &str) -> String {
    let mut out = String::with_capacity(raw.len());
    let mut in_tag = false;
    for ch in raw.chars() {
        match ch {
            '<' => in_tag = true,
            '>' => {
                in_tag = false;
                out.push(' ');
            }
            _ if !in_tag => out.push(ch),
            _ => {}
        }
    }
    normalize_ws(
        &out.replace("&amp;", "&")
            .replace("&lt;", "<")
            .replace("&gt;", ">")
            .replace("&nbsp;", " ")
            .replace("&quot;", "\""),
    )
}

/// Lightweight bounded WHATWG-aligned HTML `<table>` extractor for clean-room CLI scoring.
#[must_use]
pub fn extract_tables_from_html(html: &str) -> Vec<ExtractedHtmlTable> {
    static TABLE_RE: OnceLock<Regex> = OnceLock::new();
    static TR_RE: OnceLock<Regex> = OnceLock::new();
    static CELL_RE: OnceLock<Regex> = OnceLock::new();

    let table_re = TABLE_RE.get_or_init(|| {
        Regex::new(r"(?is)<table\b[^>]*>(.*?)</table>").expect("valid table regex")
    });
    let tr_re =
        TR_RE.get_or_init(|| Regex::new(r"(?is)<tr\b[^>]*>(.*?)</tr>").expect("valid tr regex"));
    let cell_re = CELL_RE.get_or_init(|| {
        Regex::new(r"(?is)<(t[hd])\b([^>]*)>(.*?)</t[hd]>").expect("valid cell regex")
    });

    let mut out = Vec::new();
    for t_cap in table_re.captures_iter(html) {
        let inner = &t_cap[1];
        let mut head_rows: Vec<TableTreeNode> = Vec::new();
        let mut body_rows: Vec<TableTreeNode> = Vec::new();
        let mut rel_headers: Vec<Vec<String>> = Vec::new();
        let mut rel_body: Vec<Vec<String>> = Vec::new();
        let mut grid_cells: Vec<GridCellSpec> = Vec::new();
        let mut occupied: HashSet<(usize, usize)> = HashSet::new();
        let mut max_cols = 0usize;
        let mut row_idx = 0usize;

        for tr_cap in tr_re.captures_iter(inner) {
            if row_idx >= 512 {
                break;
            }
            let tr_inner = &tr_cap[1];
            let mut tr_nodes = Vec::new();
            let mut row_texts = Vec::new();
            let mut all_th = true;
            let mut col_idx = 0usize;

            for c_cap in cell_re.captures_iter(tr_inner) {
                while occupied.contains(&(row_idx, col_idx)) && col_idx < 256 {
                    col_idx += 1;
                }
                if col_idx >= 256 {
                    break;
                }
                let tag = c_cap[1].to_ascii_lowercase();
                let attrs = &c_cap[2];
                let text = strip_html_tags(&c_cap[3]);
                let rs = parse_attr_u32(attrs, "rowspan", 1, 64) as usize;
                let cs = parse_attr_u32(attrs, "colspan", 1, 64) as usize;
                let is_header = tag == "th";
                if !is_header {
                    all_th = false;
                }
                tr_nodes.push(TableTreeNode::cell(tag, rs as u32, cs as u32, text.clone()));
                grid_cells.push(GridCellSpec {
                    row: row_idx,
                    col: col_idx,
                    rowspan: rs,
                    colspan: cs,
                    is_header,
                    text: text.clone(),
                });
                for dr in 0..rs {
                    for dc in 0..cs {
                        occupied.insert((row_idx + dr, col_idx + dc));
                    }
                }
                for _ in 0..cs {
                    row_texts.push(text.clone());
                }
                col_idx += cs;
                max_cols = max_cols.max(col_idx);
            }

            if !tr_nodes.is_empty() {
                let tr_node = TableTreeNode::new("tr").with_children(tr_nodes);
                if all_th && body_rows.is_empty() {
                    head_rows.push(tr_node);
                    rel_headers.push(row_texts);
                } else {
                    body_rows.push(tr_node);
                    rel_body.push(row_texts);
                }
                row_idx += 1;
            }
        }

        if row_idx == 0 || max_cols == 0 {
            continue;
        }
        let mut children = Vec::new();
        if !head_rows.is_empty() {
            children.push(TableTreeNode::new("thead").with_children(head_rows));
        }
        if !body_rows.is_empty() {
            children.push(TableTreeNode::new("tbody").with_children(body_rows));
        }
        let tree = TableTreeNode::new("table").with_children(children);
        let grid = TableSlotGrid::from_cells(row_idx, max_cols, &grid_cells);
        let rel_table = RelTable {
            headers: rel_headers,
            grid_2d: rel_body,
            footer_rows: Vec::new(),
            section_banners: Vec::new(),
            units: HashMap::new(),
        };
        out.push(ExtractedHtmlTable {
            tree,
            grid,
            rel_table,
        });
    }
    out
}

/// Splits a single GFM pipe-Markdown table row into trimmed unescaped cell strings.
fn parse_markdown_pipe_row(line: &str) -> Option<Vec<String>> {
    let trimmed = line.trim();
    if !trimmed.contains('|') {
        return None;
    }
    let stripped = trimmed.strip_prefix('|').unwrap_or(trimmed);
    let stripped = if stripped.ends_with('|') && !stripped.ends_with(r"\|") {
        &stripped[..stripped.len() - 1]
    } else {
        stripped
    };

    let mut cells = Vec::new();
    let mut cur = String::new();
    let mut chars = stripped.chars().peekable();
    while let Some(ch) = chars.next() {
        if ch == '\\' && chars.peek() == Some(&'|') {
            chars.next();
            cur.push('|');
        } else if ch == '|' {
            cells.push(normalize_ws(&cur));
            cur.clear();
        } else {
            cur.push(ch);
        }
    }
    cells.push(normalize_ws(&cur));
    if cells.is_empty() { None } else { Some(cells) }
}

/// Checks whether a parsed pipe row is a valid GFM alignment delimiter row (`| --- | :---: | ---: |`).
fn is_markdown_separator_row(cells: &[String]) -> bool {
    !cells.is_empty()
        && cells.iter().all(|c| {
            let t = c.trim();
            if t.is_empty() {
                return false;
            }
            let inner = t.strip_prefix(':').unwrap_or(t);
            let inner = inner.strip_suffix(':').unwrap_or(inner);
            !inner.is_empty() && inner.bytes().all(|b| b == b'-')
        })
}

/// Native GFM pipe-Markdown table extractor returning [`ExtractedHtmlTable`] structures
/// directly scorable by Zhang-Shasha `TEDS`/`S-TEDS` and Smock et al. `GriTS_Top`/`GriTS_Cont`.
#[must_use]
pub fn extract_tables_from_markdown(text: &str) -> Vec<ExtractedHtmlTable> {
    let lines: Vec<&str> = text.lines().collect();
    let mut out = Vec::new();
    let mut i = 0usize;
    let mut in_fence = false;
    let mut fence_char = b'`';
    let mut fence_len = 0usize;

    while i < lines.len() {
        let trimmed = lines[i].trim_start();
        if trimmed.starts_with("```") || trimmed.starts_with("~~~") {
            let ch = trimmed.as_bytes()[0];
            let run = trimmed.bytes().take_while(|&b| b == ch).count();
            if !in_fence {
                in_fence = true;
                fence_char = ch;
                fence_len = run;
            } else if ch == fence_char && run >= fence_len {
                in_fence = false;
            }
            i += 1;
            continue;
        }
        if in_fence {
            i += 1;
            continue;
        }

        if i + 1 < lines.len()
            && let Some(header_cells) = parse_markdown_pipe_row(lines[i])
            && header_cells.len() >= 2
            && let Some(sep_cells) = parse_markdown_pipe_row(lines[i + 1])
            && is_markdown_separator_row(&sep_cells)
        {
            let mut max_cols = header_cells.len().max(sep_cells.len()).min(256);
            let mut head_cells = header_cells;
            head_cells.truncate(256);
            let mut body_rows_raw: Vec<Vec<String>> = Vec::new();

            let mut j = i + 2;
            while j < lines.len() && body_rows_raw.len() < 511 {
                let row_line = lines[j].trim();
                if row_line.is_empty() || !row_line.contains('|') {
                    break;
                }
                let Some(mut row_cells) = parse_markdown_pipe_row(row_line) else {
                    break;
                };
                if is_markdown_separator_row(&row_cells) {
                    break;
                }
                row_cells.truncate(256);
                max_cols = max_cols.max(row_cells.len());
                body_rows_raw.push(row_cells);
                j += 1;
            }

            let mut grid_cells: Vec<GridCellSpec> = Vec::new();
            let mut rel_headers = Vec::new();
            let mut rel_body = Vec::new();

            let mut h_padded = head_cells;
            h_padded.resize(max_cols, String::new());
            let mut h_tr_nodes = Vec::with_capacity(max_cols);
            for (c_idx, text_val) in h_padded.iter().enumerate() {
                h_tr_nodes.push(TableTreeNode::cell("th", 1, 1, text_val.clone()));
                grid_cells.push(GridCellSpec {
                    row: 0,
                    col: c_idx,
                    rowspan: 1,
                    colspan: 1,
                    is_header: true,
                    text: text_val.clone(),
                });
            }
            rel_headers.push(h_padded);
            let head_rows = vec![TableTreeNode::new("tr").with_children(h_tr_nodes)];

            let mut body_tr_nodes = Vec::with_capacity(body_rows_raw.len());
            for (b_idx, mut row_cells) in body_rows_raw.into_iter().enumerate() {
                row_cells.resize(max_cols, String::new());
                let row_idx = b_idx + 1;
                let mut tr_cells = Vec::with_capacity(max_cols);
                for (c_idx, text_val) in row_cells.iter().enumerate() {
                    tr_cells.push(TableTreeNode::cell("td", 1, 1, text_val.clone()));
                    grid_cells.push(GridCellSpec {
                        row: row_idx,
                        col: c_idx,
                        rowspan: 1,
                        colspan: 1,
                        is_header: false,
                        text: text_val.clone(),
                    });
                }
                body_tr_nodes.push(TableTreeNode::new("tr").with_children(tr_cells));
                rel_body.push(row_cells);
            }

            let total_rows = 1 + body_tr_nodes.len();
            let mut children = vec![TableTreeNode::new("thead").with_children(head_rows)];
            if !body_tr_nodes.is_empty() {
                children.push(TableTreeNode::new("tbody").with_children(body_tr_nodes));
            }
            let tree = TableTreeNode::new("table").with_children(children);
            let grid = TableSlotGrid::from_cells(total_rows, max_cols, &grid_cells);
            let rel_table = RelTable {
                headers: rel_headers,
                grid_2d: rel_body,
                footer_rows: Vec::new(),
                section_banners: Vec::new(),
                units: HashMap::new(),
            };
            out.push(ExtractedHtmlTable {
                tree,
                grid,
                rel_table,
            });
            i = j;
            continue;
        }
        i += 1;
    }

    out
}

/// Extracts tables from either HTML `<table>` markup or GFM pipe-Markdown tables.
#[must_use]
pub fn extract_tables_from_html_or_markdown(text: &str) -> Vec<ExtractedHtmlTable> {
    let html_tables = extract_tables_from_html(text);
    if !html_tables.is_empty() {
        return html_tables;
    }
    extract_tables_from_markdown(text)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn hungarian_matches_exact_minimum_cost() {
        let cost = vec![
            vec![4.0, 1.0, 3.0],
            vec![2.0, 0.0, 5.0],
            vec![3.0, 2.0, 2.0],
        ];
        let assign = hungarian_min_cost(&cost);
        let total: f64 = assign.iter().map(|&(r, c)| cost[r][c]).sum();
        assert!((total - 5.0).abs() < 1e-12);
    }

    #[test]
    fn accounting_numeric_and_q1_q6_work() {
        assert_eq!(parse_accounting_numeric("(1,240.5)[a]", 1.0), Some(-1240.5));
        assert_eq!(parse_accounting_numeric("$12.5%", 1e6), Some(12.5e6));
        assert_eq!(parse_accounting_numeric("N/A", 1.0), None);

        let tbl = RelTable {
            headers: vec![vec!["Region".into(), "Revenue".into()]],
            grid_2d: vec![
                vec!["North".into(), "$120.5".into()],
                vec!["South".into(), "(45.0)".into()],
            ],
            footer_rows: vec![vec!["Total".into(), "$75.5".into()]],
            section_banners: Vec::new(),
            units: HashMap::new(),
        };
        let res = evaluate_reltable_sql_q1_q6(&tbl, &tbl, true, 1e-6);
        assert_eq!(res.passed, 6);
        assert!((res.exec_accuracy - 1.0).abs() < 1e-12);
    }

    #[test]
    fn grits_symmetry_and_teds_budget_bound() {
        let html = "<table><tr><th colspan=\"2\">Revenue</th></tr><tr><td>Q1</td><td>120</td></tr></table>";
        let tables = extract_tables_from_html(html);
        assert_eq!(tables.len(), 1);
        let t = compute_bounded_teds(&tables[0].tree, &tables[0].tree, DEFAULT_MAX_TEDS_NODES);
        assert!((t.s_teds - 1.0).abs() < 1e-12);
        assert!((t.teds - 1.0).abs() < 1e-12);

        let over = compute_bounded_teds(&tables[0].tree, &tables[0].tree, 2);
        assert!(over.node_budget_exceeded);

        let g = compute_grits(&tables[0].grid, &tables[0].grid);
        assert!((g.grits_top - 1.0).abs() < 1e-12);
        assert!((g.grits_cont - 1.0).abs() < 1e-12);
    }

    #[test]
    fn markdown_pipe_tables_score_teds_and_grits_and_skip_code_fences() {
        let gold_html = "<table><tr><th>Quarter</th><th>Revenue</th></tr><tr><td>Q1</td><td>120</td></tr><tr><td>Q2</td><td>145</td></tr></table>";
        let pred_md = "\
# Report

```markdown
| Fake | CodeTable |
| --- | --- |
| 0 | 0 |
```

| Quarter | Revenue |
| --- | ---: |
| Q1 | 120 |
| Q2 | 145 |
";
        let gold = extract_tables_from_html(gold_html);
        let pred = extract_tables_from_html_or_markdown(pred_md);
        assert_eq!(gold.len(), 1);
        assert_eq!(pred.len(), 1);
        let teds = compute_bounded_teds(&pred[0].tree, &gold[0].tree, DEFAULT_MAX_TEDS_NODES);
        let grits = compute_grits(&pred[0].grid, &gold[0].grid);
        assert!((teds.teds - 1.0).abs() < 1e-12, "teds={}", teds.teds);
        assert!((teds.s_teds - 1.0).abs() < 1e-12, "s_teds={}", teds.s_teds);
        assert!(
            (grits.grits_top - 1.0).abs() < 1e-12,
            "grits_top={}",
            grits.grits_top
        );
        assert!(
            (grits.grits_cont - 1.0).abs() < 1e-12,
            "grits_cont={}",
            grits.grits_cont
        );
    }
}
