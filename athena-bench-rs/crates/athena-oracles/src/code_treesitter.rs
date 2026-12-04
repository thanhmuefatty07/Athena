#![forbid(unsafe_code)]

//! Native Rust `tree-sitter` zero-error syntactic closure across 10+ programming languages
//! plus D1 negative-control prose/TSV/ASCII-table preservation check.
//!
//! All AST traversals are strictly iterative so arbitrary nesting depths cannot overflow the stack.

use crate::table_teds_grits::{OrderedTreeNode, zhang_shasha_similarity};
use regex::Regex;
use serde::{Deserialize, Serialize};
use std::sync::OnceLock;
use tree_sitter::{Language, Node, Parser};

/// Supported programming/markup languages backed by native compiled `tree-sitter` grammars.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum CodeLanguage {
    Rust,
    Python,
    JavaScript,
    TypeScript,
    Tsx,
    Go,
    Java,
    C,
    Cpp,
    Sql,
    Bash,
    Html,
    Yaml,
}

/// Core 10 languages mandated by Athena-CloudBench v6 Task 4.
pub const CORE_10_LANGUAGES: [CodeLanguage; 10] = [
    CodeLanguage::Rust,
    CodeLanguage::Python,
    CodeLanguage::JavaScript,
    CodeLanguage::TypeScript,
    CodeLanguage::Go,
    CodeLanguage::Java,
    CodeLanguage::C,
    CodeLanguage::Cpp,
    CodeLanguage::Sql,
    CodeLanguage::Bash,
];

/// Full 12 grammar set covering both Task 4 (`CORE_10_LANGUAGES`) and `oracles_v5.py::CODE_10_LANGUAGES`.
pub const ALL_SUPPORTED_LANGUAGES: [CodeLanguage; 13] = [
    CodeLanguage::Rust,
    CodeLanguage::Python,
    CodeLanguage::JavaScript,
    CodeLanguage::TypeScript,
    CodeLanguage::Tsx,
    CodeLanguage::Go,
    CodeLanguage::Java,
    CodeLanguage::C,
    CodeLanguage::Cpp,
    CodeLanguage::Sql,
    CodeLanguage::Bash,
    CodeLanguage::Html,
    CodeLanguage::Yaml,
];

impl CodeLanguage {
    /// Resolve a language identifier or common fence alias (e.g., `"rs"`, `"py"`, `"c++"`, `"sh"`).
    #[must_use]
    pub fn from_hint(hint: &str) -> Option<Self> {
        match hint.trim().to_ascii_lowercase().as_str() {
            "rust" | "rs" => Some(Self::Rust),
            "python" | "py" | "python3" => Some(Self::Python),
            "javascript" | "js" | "jsx" | "mjs" | "cjs" => Some(Self::JavaScript),
            "typescript" | "ts" => Some(Self::TypeScript),
            "tsx" => Some(Self::Tsx),
            "go" | "golang" => Some(Self::Go),
            "java" => Some(Self::Java),
            "c" | "h" => Some(Self::C),
            "cpp" | "c++" | "cxx" | "cc" | "hpp" => Some(Self::Cpp),
            "sql" | "postgresql" | "postgres" | "sqlite" | "mysql" => Some(Self::Sql),
            "bash" | "sh" | "shell" | "zsh" => Some(Self::Bash),
            "html" | "htm" | "xml" => Some(Self::Html),
            "yaml" | "yml" => Some(Self::Yaml),
            _ => None,
        }
    }

    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Rust => "rust",
            Self::Python => "python",
            Self::JavaScript => "javascript",
            Self::TypeScript => "typescript",
            Self::Tsx => "tsx",
            Self::Go => "go",
            Self::Java => "java",
            Self::C => "c",
            Self::Cpp => "cpp",
            Self::Sql => "sql",
            Self::Bash => "bash",
            Self::Html => "html",
            Self::Yaml => "yaml",
        }
    }

    /// Return the native compiled `tree_sitter::Language` grammar handle.
    #[must_use]
    pub fn ts_language(self) -> Language {
        match self {
            Self::Rust => tree_sitter_rust::LANGUAGE.into(),
            Self::Python => tree_sitter_python::LANGUAGE.into(),
            Self::JavaScript => tree_sitter_javascript::LANGUAGE.into(),
            Self::TypeScript => tree_sitter_typescript::LANGUAGE_TYPESCRIPT.into(),
            Self::Tsx => tree_sitter_typescript::LANGUAGE_TSX.into(),
            Self::Go => tree_sitter_go::LANGUAGE.into(),
            Self::Java => tree_sitter_java::LANGUAGE.into(),
            Self::C => tree_sitter_c::LANGUAGE.into(),
            Self::Cpp => tree_sitter_cpp::LANGUAGE.into(),
            Self::Sql => tree_sitter_sequel::LANGUAGE.into(),
            Self::Bash => tree_sitter_bash::LANGUAGE.into(),
            Self::Html => tree_sitter_html::LANGUAGE.into(),
            Self::Yaml => tree_sitter_yaml::LANGUAGE.into(),
        }
    }
}

/// D1 negative-control non-code fixture (`oracles_v5.py::CODE_20_NEGATIVE_CONTROLS` parity).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct NegativeControlFixture {
    pub id: &'static str,
    pub category: &'static str,
    pub text: &'static str,
}

/// All 20 canonical non-code negative controls (TSV/CSV, ASCII/Unicode box tables,
/// logs/REPL/HTTP headers, diffs/stack traces, natural-language/legal/RFC822 prose).
pub const CODE_20_NEGATIVE_CONTROLS: [NegativeControlFixture; 20] = [
    NegativeControlFixture {
        id: "NC01_tsv_financial",
        category: "tsv",
        text: "Quarter\tRevenue\tEBITDA\tMargin\nQ1-2026\t1240.5\t310.2\t25.0%\nQ2-2026\t1380.0\t358.8\t26.0%",
    },
    NegativeControlFixture {
        id: "NC02_csv_sensor",
        category: "tsv",
        text: "timestamp,node_id,temp_c,humidity_pct\n2026-10-14T00:00Z,us-central1-a,21.4,44.2\n2026-10-14T00:05Z,us-central1-b,21.8,43.9",
    },
    NegativeControlFixture {
        id: "NC03_tsv_linguistics",
        category: "tsv",
        text: "Script\tISO15924\tSample\tDirection\nArabic\tArab\tالعربية\tRTL\nHebrew\tHebr\tעברית\tRTL",
    },
    NegativeControlFixture {
        id: "NC04_psv_inventory",
        category: "tsv",
        text: "SKU | Warehouse | Qty | Price\nATH-900 | ORD-1 | 450 | $19.99\nATH-901 | IAD-2 | 120 | $24.50",
    },
    NegativeControlFixture {
        id: "NC05_ascii_grid",
        category: "ascii_table",
        text: "+----------+--------+--------+\n| Contender| Recall | p99 ms |\n+----------+--------+--------+\n| Baseline | 0.912  | 4.20   |\n+----------+--------+--------+",
    },
    NegativeControlFixture {
        id: "NC06_unicode_box",
        category: "ascii_table",
        text: "┌──────────┬──────────┬──────────┐\n│ Metric   │ Mean     │ CI Upper │\n├──────────┼──────────┼──────────┤\n│ TEDS     │ 0.948    │ 0.955    │\n└──────────┴──────────┴──────────┘",
    },
    NegativeControlFixture {
        id: "NC07_markdown_table",
        category: "ascii_table",
        text: "| Stage | Owner | Status |\n| :--- | :---: | ---: |\n| Fetch | Engine | Active |\n| Prune | StageIR | Locked |",
    },
    NegativeControlFixture {
        id: "NC08_borderless_align",
        category: "ascii_table",
        text: "Model          Params    MMLU    HumanEval\nAthena-7B      7.2B      68.4    61.2\nAthena-34B     34.1B     76.9    74.8",
    },
    NegativeControlFixture {
        id: "NC09_syslog_lines",
        category: "logs_repl",
        text: "2026-10-14 03:20:09 INFO [HttpPool] Connection established to 93.184.216.34:443 in 14.2ms\n2026-10-14 03:20:10 WARN [Cache] TTL expired for key sha256:9f8a1b",
    },
    NegativeControlFixture {
        id: "NC10_http_headers",
        category: "logs_repl",
        text: "HTTP/1.1 429 Too Many Requests\nServer: cloudflare\nRetry-After: 120\nCF-Ray: 8d24901a2ff1-ORD",
    },
    NegativeControlFixture {
        id: "NC11_repl_prose_mix",
        category: "logs_repl",
        text: "At the prompt, users often see >>> Waiting for device connection... followed by Ready in 2.1 seconds without entering any code.",
    },
    NegativeControlFixture {
        id: "NC12_k8s_event_log",
        category: "logs_repl",
        text: "Normal  Scheduled  pod/athena-worker-0  Successfully assigned research/athena-worker-0 to gke-c4-node-1\nNormal  Pulled     pod/athena-worker-0  Container image already present on machine",
    },
    NegativeControlFixture {
        id: "NC13_git_diff_prose",
        category: "diff_trace",
        text: "--- a/docs/README.md\n+++ b/docs/README.md\n@@ -12,3 +12,3 @@\n-The conference deadline is October 10.\n+The conference deadline is extended to October 17.",
    },
    NegativeControlFixture {
        id: "NC14_java_stacktrace",
        category: "diff_trace",
        text: "java.net.SocketTimeoutException: Read timed out\n\tat sun.nio.ch.NioSocketImpl.timedRead(NioSocketImpl.java:283)\n\tat java.net.Socket$SocketInputStream.read(Socket.java:966)",
    },
    NegativeControlFixture {
        id: "NC15_python_traceback",
        category: "diff_trace",
        text: "Traceback (most recent call last):\n  File \"runner.py\", line 42, in main\nTimeoutError: Operation exceeded 250ms budget",
    },
    NegativeControlFixture {
        id: "NC16_changelog_bullets",
        category: "diff_trace",
        text: "* Fixed HTTP/2 SETTINGS frame timeout under high packet loss (#412)\n* Added offline Mozilla PSL domain resolver (#419)\n* Removed deprecated v1 JSON manifest writer (#425)",
    },
    NegativeControlFixture {
        id: "NC17_legal_clause",
        category: "prose",
        text: "Pursuant to Section 4.2(b)(iii), Licensee shall retain: (1) full attribution notices; (2) SHA-256 checksum manifests; and (3) audit logs for thirty (30) days.",
    },
    NegativeControlFixture {
        id: "NC18_academic_bib",
        category: "prose",
        text: "[14] K. Zhang and D. Shasha, \"Simple fast algorithms for the editing distance between trees and related problems,\" SIAM J. Comput., vol. 18, no. 6, pp. 1245-1262, 1989.",
    },
    NegativeControlFixture {
        id: "NC19_email_rfc822",
        category: "prose",
        text: "From: Program Chair <chair@conference.example>\nTo: Authors <authors@university.example>\nSubject: Camera-ready instructions for Paper #204\nDate: Wed, 14 Oct 2026 09:30:00 +0000",
    },
    NegativeControlFixture {
        id: "NC20_recipe_steps",
        category: "prose",
        text: "Ingredients (serves 4): 250g flour; 150ml warm water (38C); 5g salt. Mix thoroughly for 8-10 minutes, cover with a damp cloth, and rest for 1 hour.",
    },
];

/// Output of `evaluate_code_parse`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct CodeParseMetrics {
    pub lang: String,
    pub zero_error_closure: bool,
    pub has_error: bool,
    pub error_node_count: usize,
    pub missing_node_count: usize,
    pub total_node_count: usize,
    pub delimiter_balanced: bool,
    pub ast_tree: OrderedTreeNode,
}

/// Output of `evaluate_chunk_scope_closure` (`G10`).
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct ChunkScopeClosureMetrics {
    pub lang: String,
    pub chunk_count: usize,
    pub chunk_zero_error_rate: f64,
    pub delimiter_balance_rate: f64,
    pub reconstructed_zero_error: bool,
    pub reconstructed_ast_similarity: f64,
    pub reference_zero_error: bool,
}

/// Per-fixture negative-control audit item.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct NegativeControlDetail {
    pub id: String,
    pub category: String,
    pub false_positive: bool,
}

/// Aggregate D1 negative-control prose-preservation report.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct NegativeControlReport {
    pub total_controls: usize,
    pub false_positives: usize,
    pub false_positive_rate: f64,
    pub details: Vec<NegativeControlDetail>,
}

/// String-aware delimiter balance check (`()`, `[]`, `{}`).
#[must_use]
pub fn check_delimiter_balance(code_text: &str) -> bool {
    let mut stack: Vec<char> = Vec::new();
    let mut in_str: Option<char> = None;
    let mut escaped = false;
    for ch in code_text.chars() {
        if let Some(quote) = in_str {
            if escaped {
                escaped = false;
            } else if ch == '\\' {
                escaped = true;
            } else if ch == quote {
                in_str = None;
            }
            continue;
        }
        match ch {
            '"' | '\'' => in_str = Some(ch),
            '(' | '[' | '{' => stack.push(ch),
            ')' => {
                if stack.pop() != Some('(') {
                    return false;
                }
            }
            ']' => {
                if stack.pop() != Some('[') {
                    return false;
                }
            }
            '}' if stack.pop() != Some('{') => {
                return false;
            }
            _ => {}
        }
    }
    stack.is_empty() && in_str.is_none()
}

/// Syntactic code-vs-prose discriminator rejecting TSV/CSV/ASCII-tables/logs/diffs/prose
/// (`oracles_v5.py::classify_is_source_code` exact parity for D1 negative controls).
#[must_use]
pub fn classify_is_source_code(text: &str, lang_hint: &str) -> bool {
    static SYSLOG_TS_RE: OnceLock<Regex> = OnceLock::new();
    let s = text.trim();
    if s.is_empty() {
        return false;
    }
    let lines: Vec<&str> = s.lines().filter(|ln| !ln.trim().is_empty()).collect();
    if lines.is_empty() {
        return false;
    }

    let check_n = lines.len().min(3);
    if lines[..check_n].iter().all(|ln| {
        let t = ln.trim_start();
        t.starts_with('|')
            || t.starts_with('+')
            || t.starts_with('┌')
            || t.starts_with('├')
            || t.starts_with('│')
            || t.starts_with('└')
    }) {
        return false;
    }

    if lines.len() >= 2
        && lines
            .iter()
            .all(|ln| ln.contains('\t') && !ln.contains(';') && !ln.contains('{'))
    {
        return false;
    }
    if lines.len() >= 2
        && lines.iter().all(|ln| {
            ln.matches(',').count() >= 2
                && !ln.contains('=')
                && !ln.contains('{')
                && !ln.contains("def ")
                && !ln.to_ascii_uppercase().contains("SELECT")
        })
    {
        return false;
    }

    if lines[0].starts_with("--- a/")
        || lines[0].starts_with("Traceback (most recent call last):")
        || lines[0].starts_with("From: ")
        || lines[0].starts_with("HTTP/1.")
    {
        return false;
    }
    if SYSLOG_TS_RE
        .get_or_init(|| Regex::new(r"^\d{4}-\d{2}-\d{2}[ T]\d{2}:\d{2}:\d{2}").expect("regex"))
        .is_match(lines[0])
    {
        return false;
    }
    if lines.len() >= 2
        && lines[1].trim_start().starts_with("at ")
        && lines[0].contains("Exception")
    {
        return false;
    }

    let hint_norm = lang_hint.trim().to_ascii_lowercase();
    if !hint_norm.is_empty() && !matches!(hint_norm.as_str(), "unknown" | "text" | "plaintext") {
        return true;
    }

    const CODE_MARKERS: [&str; 19] = [
        "def ",
        "class ",
        "fn ",
        "pub fn ",
        "let ",
        "const ",
        "function ",
        "import ",
        "#include",
        "package ",
        "public class ",
        "SELECT ",
        "CREATE TABLE",
        "#!/bin/",
        "return ",
        "=>",
        "::",
        "if (",
        "for (",
    ];
    if CODE_MARKERS.iter().any(|m| s.contains(m)) {
        return true;
    }
    if (s.starts_with("<html")
        || s.starts_with("<!DOCTYPE")
        || s.starts_with("<div")
        || s.starts_with('{'))
        && check_delimiter_balance(s)
    {
        return true;
    }
    false
}

/// Iteratively convert a `tree-sitter` root node into a bounded `OrderedTreeNode` (`<= max_nodes`).
fn ts_node_to_ordered_tree(root: Node<'_>, max_nodes: usize) -> OrderedTreeNode {
    let cap = max_nodes.max(1);
    let mut labels: Vec<String> = Vec::new();
    let mut parent_idx: Vec<Option<usize>> = Vec::new();
    let mut stack: Vec<(Node<'_>, Option<usize>)> = vec![(root, None)];

    while let Some((node, parent)) = stack.pop() {
        if labels.len() >= cap {
            break;
        }
        let my_idx = labels.len();
        let label = if node.is_error() {
            "ERROR".to_owned()
        } else if node.is_missing() {
            "MISSING".to_owned()
        } else {
            node.kind().to_owned()
        };
        labels.push(label);
        parent_idx.push(parent);

        if labels.len() < cap {
            let n_named = node.named_child_count();
            for i in (0..n_named).rev() {
                if let Some(ch) = node.named_child(i) {
                    stack.push((ch, Some(my_idx)));
                }
            }
        }
    }

    let n = labels.len();
    let mut children_slots: Vec<Vec<OrderedTreeNode>> = (0..n).map(|_| Vec::new()).collect();
    let mut nodes: Vec<Option<OrderedTreeNode>> = labels
        .into_iter()
        .map(|lbl| Some(OrderedTreeNode::leaf(lbl)))
        .collect();

    for idx in (1..n).rev() {
        if let Some(mut node) = nodes[idx].take() {
            node.children = std::mem::take(&mut children_slots[idx]);
            if let Some(p) = parent_idx[idx] {
                children_slots[p].push(node);
            }
        }
    }
    for slot in &mut children_slots {
        slot.reverse();
    }
    if let Some(mut root_out) = nodes[0].take() {
        root_out.children = std::mem::take(&mut children_slots[0]);
        root_out
    } else {
        OrderedTreeNode::leaf("EMPTY")
    }
}

/// Evaluate a code snippet with native `tree-sitter` for zero-error syntactic closure.
#[must_use]
pub fn evaluate_code_parse(code_text: &str, lang: CodeLanguage) -> CodeParseMetrics {
    let mut parser = Parser::new();
    let set_ok = parser.set_language(&lang.ts_language()).is_ok();
    let tree = if set_ok {
        parser.parse(code_text.as_bytes(), None)
    } else {
        None
    };

    let Some(tree) = tree else {
        return CodeParseMetrics {
            lang: lang.as_str().to_owned(),
            zero_error_closure: false,
            has_error: true,
            error_node_count: 1,
            missing_node_count: 0,
            total_node_count: 0,
            delimiter_balanced: check_delimiter_balance(code_text),
            ast_tree: OrderedTreeNode::leaf("PARSE_ERROR"),
        };
    };

    let root = tree.root_node();
    let mut err_count = 0usize;
    let mut missing_count = 0usize;
    let mut total_nodes = 0usize;
    let mut stack = vec![root];
    while let Some(node) = stack.pop() {
        total_nodes += 1;
        if node.is_error() {
            err_count += 1;
        } else if node.is_missing() {
            missing_count += 1;
        }
        let child_cnt = node.child_count();
        for i in (0..child_cnt).rev() {
            if let Some(ch) = node.child(i) {
                stack.push(ch);
            }
        }
    }

    let non_empty = !code_text.trim().is_empty() && root.child_count() > 0;
    let zero_error = non_empty && !root.has_error() && err_count == 0 && missing_count == 0;
    CodeParseMetrics {
        lang: lang.as_str().to_owned(),
        zero_error_closure: zero_error,
        has_error: root.has_error() || !non_empty,
        error_node_count: err_count,
        missing_node_count: missing_count,
        total_node_count: total_nodes,
        delimiter_balanced: check_delimiter_balance(code_text),
        ast_tree: ts_node_to_ordered_tree(root, 512),
    }
}

/// Measure syntactic scope-closure across chunk-split code blocks (`G10`).
#[must_use]
pub fn evaluate_chunk_scope_closure(
    chunks: &[&str],
    reference_code: &str,
    lang: CodeLanguage,
) -> ChunkScopeClosureMetrics {
    let ref_eval = evaluate_code_parse(reference_code, lang);
    if chunks.is_empty() {
        return ChunkScopeClosureMetrics {
            lang: lang.as_str().to_owned(),
            chunk_count: 0,
            chunk_zero_error_rate: 0.0,
            delimiter_balance_rate: 0.0,
            reconstructed_zero_error: false,
            reconstructed_ast_similarity: 0.0,
            reference_zero_error: ref_eval.zero_error_closure,
        };
    }

    let mut zero_err_chunks = 0usize;
    let mut balanced_chunks = 0usize;
    for ch in chunks {
        let ce = evaluate_code_parse(ch, lang);
        if ce.zero_error_closure {
            zero_err_chunks += 1;
        }
        if ce.delimiter_balanced {
            balanced_chunks += 1;
        }
    }

    let joined = chunks.join("\n");
    let joined_eval = evaluate_code_parse(&joined, lang);
    let ast_sim = zhang_shasha_similarity(Some(&joined_eval.ast_tree), Some(&ref_eval.ast_tree));
    let n = chunks.len() as f64;
    ChunkScopeClosureMetrics {
        lang: lang.as_str().to_owned(),
        chunk_count: chunks.len(),
        chunk_zero_error_rate: zero_err_chunks as f64 / n,
        delimiter_balance_rate: balanced_chunks as f64 / n,
        reconstructed_zero_error: joined_eval.zero_error_closure,
        reconstructed_ast_similarity: ast_sim,
        reference_zero_error: ref_eval.zero_error_closure,
    }
}

/// Evaluate D1 negative-control non-code prose/TSV/table preservation across all 20 controls.
#[must_use]
pub fn evaluate_negative_controls(
    mut classifier_fn: impl FnMut(&str) -> bool,
) -> NegativeControlReport {
    let mut fps = 0usize;
    let mut details = Vec::with_capacity(CODE_20_NEGATIVE_CONTROLS.len());
    for nc in CODE_20_NEGATIVE_CONTROLS {
        let fp = classifier_fn(nc.text);
        if fp {
            fps += 1;
        }
        details.push(NegativeControlDetail {
            id: nc.id.to_owned(),
            category: nc.category.to_owned(),
            false_positive: fp,
        });
    }
    let total = CODE_20_NEGATIVE_CONTROLS.len();
    NegativeControlReport {
        total_controls: total,
        false_positives: fps,
        false_positive_rate: fps as f64 / total as f64,
        details,
    }
}

/// Convenience wrapper evaluating D1 negative controls against built-in `classify_is_source_code`.
#[must_use]
pub fn evaluate_default_negative_controls() -> NegativeControlReport {
    evaluate_negative_controls(|txt| classify_is_source_code(txt, ""))
}

/// Extract fenced Markdown code blocks `(lang_hint, code_body)` from extracted contender output.
#[must_use]
pub fn extract_fenced_code_blocks(text: &str) -> Vec<(String, String)> {
    let mut blocks = Vec::new();
    let mut in_fence = false;
    let mut cur_lang = String::new();
    let mut cur_body = String::new();

    for line in text.lines() {
        let trimmed = line.trim_start();
        if let Some(rest) = trimmed.strip_prefix("```") {
            if !in_fence {
                in_fence = true;
                cur_lang = rest.split_whitespace().next().unwrap_or("").to_owned();
                cur_body.clear();
            } else {
                in_fence = false;
                blocks.push((std::mem::take(&mut cur_lang), std::mem::take(&mut cur_body)));
            }
        } else if in_fence {
            cur_body.push_str(line);
            cur_body.push('\n');
        }
    }
    blocks
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn all_10_core_languages_parse_cleanly_and_detect_syntax_errors() {
        let samples: [(CodeLanguage, &str, &str); 10] = [
            (
                CodeLanguage::Rust,
                "pub fn add(a: i32, b: i32) -> i32 { a + b }",
                "pub fn broken(a: i32 -> {",
            ),
            (
                CodeLanguage::Python,
                "def add(a: int, b: int) -> int:\n    return a + b\n",
                "def broken(:\n    return\n",
            ),
            (
                CodeLanguage::JavaScript,
                "export function add(a, b) { return a + b; }",
                "export function broken( { return ;",
            ),
            (
                CodeLanguage::TypeScript,
                "export function add(a: number, b: number): number { return a + b; }",
                "export function broken(a: ): number {",
            ),
            (
                CodeLanguage::Go,
                "package main\nfunc add(a int, b int) int { return a + b }\n",
                "package main\nfunc broken(a int { return }\n",
            ),
            (
                CodeLanguage::Java,
                "public class Main { public static int add(int a, int b) { return a + b; } }",
                "public class Main { public static int broken( {",
            ),
            (
                CodeLanguage::C,
                "int add(int a, int b) { return a + b; }",
                "int broken(int a, { return ;",
            ),
            (
                CodeLanguage::Cpp,
                "int add(int a, int b) { return a + b; }",
                "template<typename> class Broken { int x( ;",
            ),
            (
                CodeLanguage::Sql,
                "SELECT id, revenue FROM quarterly WHERE revenue > 100;",
                "SELECT FROM WHERE ===;",
            ),
            (
                CodeLanguage::Bash,
                "#!/bin/bash\nfor x in 1 2 3; do echo \"$x\"; done\n",
                "for x in 1 2 3; do echo \"$x\";",
            ),
        ];

        for (lang, valid, broken) in samples {
            let ok_res = evaluate_code_parse(valid, lang);
            assert!(
                ok_res.zero_error_closure,
                "valid {} failed tree-sitter zero-error closure: {:?}",
                lang.as_str(),
                ok_res
            );
            let bad_res = evaluate_code_parse(broken, lang);
            assert!(
                !bad_res.zero_error_closure,
                "broken {} unexpectedly passed zero-error closure: {:?}",
                lang.as_str(),
                bad_res
            );
        }
    }

    #[test]
    fn negative_controls_achieve_zero_false_positives() {
        let report = evaluate_default_negative_controls();
        assert_eq!(report.total_controls, 20);
        assert_eq!(report.false_positives, 0, "FPs: {:?}", report.details);
        assert_eq!(report.false_positive_rate, 0.0);
    }
}
