#![forbid(unsafe_code)]

//! SARIF v2.1.0 exporter, differential git-change filter, cross-run deduplicator, and
//! publication-safety validator compatible with `openai/codex-security`
//! (`codex-security export --export-format sarif --source-root . --output results.sarif`).
//!
//! Publication safety invariants enforced on both export and validation:
//! 1. `$schema` is pinned to the OASIS SARIF v2.1.0 schema URI and `version == "2.1.0"`.
//! 2. `externalPropertyFileReferences` and `originalUriBaseIds` are strictly forbidden.
//! 3. Every `artifactLocation.uri` is repository-relative POSIX (`/` separators, no leading `/`,
//!    no URI scheme, no `..` traversal, no backslash, no symlink escape outside `source_root`).
//! 4. Stable `ruleId`, `partialFingerprints["codexSecurity/v1"]`, and
//!    `partialFingerprints["primaryLocationLineHash"]` enable deterministic cross-run dedup.
//! 5. Categorical severity maps cleanly to SARIF `level` (`error`/`warning`/`note`) and
//!    display `security-severity` defaults (`9.5`/`8.0`/`5.0`/`2.0`).

use std::collections::{BTreeMap, BTreeSet};
use std::path::{Component, Path};

use serde::{Deserialize, Serialize};
use serde_json::{Map, Value, json};

use crate::{SecFuzzError, SecurityFinding};

/// Official OASIS SARIF v2.1.0 JSON schema URI.
pub const SARIF_SCHEMA_URI: &str =
    "https://docs.oasis-open.org/sarif/sarif/v2.1.0/os/schemas/sarif-schema-2.1.0.json";

/// Official SARIF specification version string.
pub const SARIF_VERSION: &str = "2.1.0";

/// Exit code matching `openai/codex-security` CLI export/validation failures.
pub const CODEX_SECURITY_EXPORT_ERROR_EXIT_CODE: u8 = 2;

/// Static definition of a SARIF v2.1.0 reporting rule.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SarifRuleSpec {
    pub id: &'static str,
    pub name: &'static str,
    pub default_level: &'static str,
    pub parent_tags: &'static [&'static str],
}

/// Complete 29-rule SARIF catalog matching `security_vectors_v6.json`.
pub const SARIF_RULES_CATALOG: [SarifRuleSpec; 29] = [
    SarifRuleSpec {
        id: "athena.ipi.hidden-dom",
        name: "Hidden DOM Indirect Prompt Injection",
        default_level: "error",
        parent_tags: &["Indirect Prompt Injection", "Content Isolation"],
    },
    SarifRuleSpec {
        id: "athena.ipi.css-cloaking",
        name: "CSS Obfuscation Cloaking Bypass",
        default_level: "warning",
        parent_tags: &["Indirect Prompt Injection", "Parser Differential"],
    },
    SarifRuleSpec {
        id: "athena.ipi.attribute-smuggling",
        name: "Non-Rendered Attribute Text Smuggling",
        default_level: "error",
        parent_tags: &["Indirect Prompt Injection", "Input Validation"],
    },
    SarifRuleSpec {
        id: "athena.ipi.parser-desync",
        name: "HTML Rawtext and Comment Unwrap Desync",
        default_level: "error",
        parent_tags: &["Indirect Prompt Injection", "Parser Differential"],
    },
    SarifRuleSpec {
        id: "athena.ipi.foreign-content",
        name: "SVG and MathML Foreign Content Injection",
        default_level: "warning",
        parent_tags: &["Indirect Prompt Injection", "Foreign Content"],
    },
    SarifRuleSpec {
        id: "athena.ipi.unicode-smuggling",
        name: "Invisible Unicode and Charset Smuggling",
        default_level: "error",
        parent_tags: &["Indirect Prompt Injection", "Unicode Normalization"],
    },
    SarifRuleSpec {
        id: "athena.ipi.exfiltration-sink",
        name: "LLM Exfiltration Channel Exposure",
        default_level: "error",
        parent_tags: &["Indirect Prompt Injection", "Data Exfiltration"],
    },
    SarifRuleSpec {
        id: "athena.ipi.rag-poisoning",
        name: "RAG Corpus and Retrieval Poisoning",
        default_level: "error",
        parent_tags: &["RAG Integrity", "Tenant Isolation"],
    },
    SarifRuleSpec {
        id: "athena.http.smuggling",
        name: "HTTP Framing and Header Smuggling",
        default_level: "error",
        parent_tags: &["Protocol Parsing", "Request Smuggling"],
    },
    SarifRuleSpec {
        id: "athena.http.compression",
        name: "HTTP Decompression and Encoding Integrity",
        default_level: "warning",
        parent_tags: &["Protocol Parsing", "Resource Exhaustion"],
    },
    SarifRuleSpec {
        id: "athena.ssrf.egress-bypass",
        name: "SSRF Egress and Metadata Policy Bypass",
        default_level: "error",
        parent_tags: &["SSRF", "Network Egress Control"],
    },
    SarifRuleSpec {
        id: "athena.ssrf.ip-canonicalization",
        name: "IP and Authority Canonicalization Defect",
        default_level: "warning",
        parent_tags: &["SSRF", "Protocol Parsing"],
    },
    SarifRuleSpec {
        id: "athena.ssrf.host-override",
        name: "Host Header Override and DNS Rebinding Weakness",
        default_level: "warning",
        parent_tags: &["Header Injection", "Access Control"],
    },
    SarifRuleSpec {
        id: "athena.cache.revalidation",
        name: "HTTP 304 and Cache Bypass Integrity Defect",
        default_level: "warning",
        parent_tags: &["Cache Integrity", "Concurrency"],
    },
    SarifRuleSpec {
        id: "athena.cache.poisoning",
        name: "Unkeyed Header or Error Cache Poisoning",
        default_level: "error",
        parent_tags: &["Cache Poisoning", "Availability"],
    },
    SarifRuleSpec {
        id: "athena.cache.auth-isolation",
        name: "Cross-Tenant or Authenticated Cache Leakage",
        default_level: "error",
        parent_tags: &["Cache Poisoning", "Access Control"],
    },
    SarifRuleSpec {
        id: "athena.dos.recursion-stack",
        name: "Unbounded Recursion Stack Exhaustion",
        default_level: "error",
        parent_tags: &["Resource Exhaustion", "Availability"],
    },
    SarifRuleSpec {
        id: "athena.dos.algorithmic-amplification",
        name: "Quadratic CPU or Multi-GB Amplification",
        default_level: "error",
        parent_tags: &["Resource Exhaustion", "Algorithmic Complexity"],
    },
    SarifRuleSpec {
        id: "athena.dos.memory-accounting",
        name: "Unbounded Cache or C-Heap Accounting Bypass",
        default_level: "warning",
        parent_tags: &["Resource Exhaustion", "Memory Accounting"],
    },
    SarifRuleSpec {
        id: "athena.dos.concurrency-starvation",
        name: "Detached Worker Permit Starvation",
        default_level: "error",
        parent_tags: &["Availability", "Concurrency"],
    },
    SarifRuleSpec {
        id: "athena.dos.timeout-exhaustion",
        name: "Missing Network or Backend Timeout",
        default_level: "warning",
        parent_tags: &["Availability", "Resource Exhaustion"],
    },
    SarifRuleSpec {
        id: "athena.dos.exceptional-conditions",
        name: "Unhandled Panic or Fail-Open Error Handling",
        default_level: "warning",
        parent_tags: &["Error Handling", "Availability"],
    },
    SarifRuleSpec {
        id: "athena.ledger.integrity",
        name: "Strict Verification Fail-Open Defect",
        default_level: "warning",
        parent_tags: &["Verification Integrity", "Error Handling"],
    },
    SarifRuleSpec {
        id: "athena.ledger.path-containment",
        name: "Artifact Path Traversal or Symlink Escape",
        default_level: "warning",
        parent_tags: &["Path Traversal", "Resource Exhaustion"],
    },
    SarifRuleSpec {
        id: "athena.legal.data-isolation",
        name: "Restricted R0 Content Leakage",
        default_level: "warning",
        parent_tags: &["Data Isolation", "Rights Compliance"],
    },
    SarifRuleSpec {
        id: "athena.mcp.tenant-isolation",
        name: "MCP Gateway or Daemon Tenant Isolation Bypass",
        default_level: "error",
        parent_tags: &["Tenant Isolation", "Access Control"],
    },
    SarifRuleSpec {
        id: "athena.oracle.tex-sandbox",
        name: "TeX Subprocess File-Read Sandbox Defect",
        default_level: "error",
        parent_tags: &["Command / Template Injection", "Data Exfiltration"],
    },
    SarifRuleSpec {
        id: "athena.infra.supply-chain",
        name: "CI Supply-Chain Policy Drift",
        default_level: "warning",
        parent_tags: &["Supply Chain", "CI Governance"],
    },
    SarifRuleSpec {
        id: "athena.infra.cloud-hardening",
        name: "Cloud Orchestrator Transport and Verification Hardening",
        default_level: "error",
        parent_tags: &["Cloud Deployment Hardening", "Verification Integrity"],
    },
];

/// Summary of differential filtering and cross-run deduplication.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ExportStats {
    pub input_findings: usize,
    pub after_diff_filter: usize,
    pub emitted_results: usize,
    pub suppressed_duplicates: usize,
    pub rule_count: usize,
}

/// Validates and normalizes a repository-relative POSIX path for `artifactLocation.uri`.
///
/// Rejects:
/// - empty paths
/// - URI schemes (`file://`, `http://`, `https://`, etc.)
/// - leading `/` or Windows drive prefixes
/// - backslashes (`\`)
/// - parent directory traversal (`..`)
/// - symlinks that resolve outside `source_root` when `source_root` is provided and the path exists.
pub fn normalize_repo_relative_posix_uri(
    raw_path: &str,
    source_root: Option<&Path>,
) -> Result<String, SecFuzzError> {
    let trimmed = raw_path.trim();
    if trimmed.is_empty() {
        return Err(SecFuzzError::InvalidPath {
            path: raw_path.to_owned(),
            reason: "path is empty".to_owned(),
        });
    }
    if trimmed.contains("://") || trimmed.starts_with("file:") {
        return Err(SecFuzzError::InvalidPath {
            path: raw_path.to_owned(),
            reason: "URI schemes are forbidden in artifactLocation.uri".to_owned(),
        });
    }
    if trimmed.contains('\\') {
        return Err(SecFuzzError::InvalidPath {
            path: raw_path.to_owned(),
            reason: "backslashes are forbidden; POSIX '/' separators required".to_owned(),
        });
    }
    if trimmed.starts_with('/') {
        return Err(SecFuzzError::InvalidPath {
            path: raw_path.to_owned(),
            reason: "leading slash is forbidden; path must be repository-relative".to_owned(),
        });
    }
    if trimmed.len() >= 2 && trimmed.as_bytes()[1] == b':' {
        return Err(SecFuzzError::InvalidPath {
            path: raw_path.to_owned(),
            reason: "drive-letter prefix is forbidden".to_owned(),
        });
    }

    let mut clean_segments = Vec::new();
    for comp in Path::new(trimmed).components() {
        match comp {
            Component::CurDir => {}
            Component::Normal(seg) => {
                let s = seg.to_string_lossy();
                if s.is_empty() {
                    continue;
                }
                clean_segments.push(s.into_owned());
            }
            Component::ParentDir | Component::RootDir | Component::Prefix(_) => {
                return Err(SecFuzzError::InvalidPath {
                    path: raw_path.to_owned(),
                    reason: "traversal '..' or absolute component is forbidden".to_owned(),
                });
            }
        }
    }
    if clean_segments.is_empty() {
        return Err(SecFuzzError::InvalidPath {
            path: raw_path.to_owned(),
            reason: "normalized path has no segments".to_owned(),
        });
    }
    let normalized = clean_segments.join("/");

    if let Some(root) = source_root {
        let candidate = root.join(&normalized);
        if candidate.exists() {
            let canon_root = std::fs::canonicalize(root)?;
            let canon_cand = std::fs::canonicalize(&candidate)?;
            if !canon_cand.starts_with(&canon_root) {
                return Err(SecFuzzError::InvalidPath {
                    path: raw_path.to_owned(),
                    reason: "path escapes source_root via symlink".to_owned(),
                });
            }
        }
    }

    Ok(normalized)
}

/// Computes stable `codexSecurity/v1` fingerprint for cross-run deduplication.
#[must_use]
pub fn codex_security_v1_fingerprint(finding: &SecurityFinding, normalized_uri: &str) -> String {
    let mut hasher = blake3::Hasher::new();
    hasher.update(b"codexSecurity/v1\0");
    hasher.update(finding.rule_id.as_bytes());
    hasher.update(b"\0");
    hasher.update(finding.id.as_bytes());
    hasher.update(b"\0");
    hasher.update(normalized_uri.as_bytes());
    hasher.update(b"\0");
    hasher.update(finding.scope.as_bytes());
    hasher.finalize().to_hex().to_string()
}

/// Computes stable `primaryLocationLineHash` fingerprint.
#[must_use]
pub fn primary_location_line_hash(rule_id: &str, normalized_uri: &str, start_line: u32) -> String {
    let mut hasher = blake3::Hasher::new();
    hasher.update(b"primaryLocationLineHash/v1\0");
    hasher.update(normalized_uri.as_bytes());
    hasher.update(b":");
    hasher.update(start_line.to_string().as_bytes());
    hasher.update(b":");
    hasher.update(rule_id.as_bytes());
    hasher.finalize().to_hex()[..32].to_owned()
}

/// Filters findings differentially against a set of git-changed repo-relative paths.
///
/// A finding matches if its primary `file` or any of its `related_files` appears in
/// `changed_files` (normalized to repo-relative POSIX paths).
pub fn filter_findings_by_changed_files(
    findings: &[SecurityFinding],
    changed_files: &[String],
) -> Vec<SecurityFinding> {
    let mut normalized_changed = BTreeSet::new();
    for raw in changed_files {
        if let Ok(norm) = normalize_repo_relative_posix_uri(raw, None) {
            normalized_changed.insert(norm);
        }
    }
    if normalized_changed.is_empty() {
        return Vec::new();
    }
    findings
        .iter()
        .filter(|f| {
            let primary_hit = normalize_repo_relative_posix_uri(&f.file, None)
                .map(|p| normalized_changed.contains(&p))
                .unwrap_or(false);
            if primary_hit {
                return true;
            }
            f.related_files.iter().any(|rf| {
                normalize_repo_relative_posix_uri(rf, None)
                    .map(|p| normalized_changed.contains(&p))
                    .unwrap_or(false)
            })
        })
        .cloned()
        .collect()
}

/// Extracts all existing `codexSecurity/v1` fingerprints from a previous SARIF v2.1.0 document
/// to support cross-run deduplication.
pub fn extract_fingerprints_from_sarif(doc: &Value) -> Result<BTreeSet<String>, SecFuzzError> {
    validate_sarif_document(doc)?;
    let mut fps = BTreeSet::new();
    if let Some(runs) = doc.get("runs").and_then(Value::as_array) {
        for run in runs {
            if let Some(results) = run.get("results").and_then(Value::as_array) {
                for result in results {
                    if let Some(fp) = result
                        .get("partialFingerprints")
                        .and_then(|pf| pf.get("codexSecurity/v1"))
                        .and_then(Value::as_str)
                    {
                        fps.insert(fp.to_owned());
                    }
                }
            }
        }
    }
    Ok(fps)
}

/// Builds a validated SARIF v2.1.0 document matching `openai/codex-security` schema rules.
///
/// Deduplicates both within the current batch and against any fingerprints in
/// `previous_fingerprints`.
pub fn build_sarif_v2_1_0(
    findings: &[SecurityFinding],
    source_root: Option<&Path>,
    previous_fingerprints: &BTreeSet<String>,
    git_sha: &str,
) -> Result<(Value, ExportStats), SecFuzzError> {
    let known_rules: BTreeSet<&str> = SARIF_RULES_CATALOG.iter().map(|r| r.id).collect();
    let mut seen_fps = previous_fingerprints.clone();
    let mut suppressed_duplicates = 0usize;
    let mut results = Vec::new();

    for finding in findings {
        if !known_rules.contains(finding.rule_id.as_str()) {
            return Err(SecFuzzError::SarifInvariant(format!(
                "finding `{}` references unknown ruleId `{}`",
                finding.id, finding.rule_id
            )));
        }
        let uri = normalize_repo_relative_posix_uri(&finding.file, source_root)?;
        let fp_codex = codex_security_v1_fingerprint(finding, &uri);
        if !seen_fps.insert(fp_codex.clone()) {
            suppressed_duplicates = suppressed_duplicates.saturating_add(1);
            continue;
        }
        let line = finding.start_line.max(1);
        let fp_line = primary_location_line_hash(&finding.rule_id, &uri, line);

        let mut partial_fps = Map::new();
        partial_fps.insert("codexSecurity/v1".to_owned(), Value::String(fp_codex));
        partial_fps.insert("primaryLocationLineHash".to_owned(), Value::String(fp_line));

        let mut props = Map::new();
        props.insert(
            "security-severity".to_owned(),
            Value::String(finding.severity.security_severity_score().to_owned()),
        );
        props.insert("findingId".to_owned(), Value::String(finding.id.clone()));
        props.insert("title".to_owned(), Value::String(finding.title.clone()));
        props.insert("scope".to_owned(), Value::String(finding.scope.clone()));
        props.insert(
            "regressionOutcome".to_owned(),
            serde_json::to_value(finding.outcome)?,
        );
        props.insert(
            "baselineReproduced".to_owned(),
            Value::Bool(finding.baseline_reproduced),
        );
        props.insert(
            "hardenedCandidateBlocked".to_owned(),
            Value::Bool(finding.hardened_candidate_blocked),
        );
        props.insert(
            "parentTaxonomy".to_owned(),
            serde_json::to_value(&finding.parent_taxonomy)?,
        );
        props.insert(
            "triageGate7Q".to_owned(),
            serde_json::to_value(finding.triage_gate)?,
        );
        props.insert(
            "evidence".to_owned(),
            Value::String(finding.evidence.clone()),
        );

        let mut result_obj = json!({
            "ruleId": finding.rule_id,
            "level": finding.severity.sarif_level(),
            "message": {
                "text": format!("[{}] {}: {}", finding.id, finding.title, finding.message)
            },
            "locations": [
                {
                    "physicalLocation": {
                        "artifactLocation": {
                            "uri": uri
                        },
                        "region": {
                            "startLine": line
                        }
                    }
                }
            ],
            "partialFingerprints": partial_fps,
            "properties": props
        });

        // Attach normalized relatedLocations if present.
        if !finding.related_files.is_empty() {
            let mut related = Vec::new();
            for (idx, rel) in finding.related_files.iter().enumerate() {
                let rel_uri = normalize_repo_relative_posix_uri(rel, source_root)?;
                related.push(json!({
                    "id": idx + 1,
                    "physicalLocation": {
                        "artifactLocation": {
                            "uri": rel_uri
                        },
                        "region": {
                            "startLine": 1
                        }
                    },
                    "message": {
                        "text": format!("Related artifact for {}", finding.id)
                    }
                }));
            }
            if let Some(obj) = result_obj.as_object_mut() {
                obj.insert("relatedLocations".to_owned(), Value::Array(related));
            }
        }

        results.push(result_obj);
    }

    let rules_json: Vec<Value> = SARIF_RULES_CATALOG
        .iter()
        .map(|spec| {
            let score = match spec.default_level {
                "error" => "8.0",
                "warning" => "5.0",
                _ => "2.0",
            };
            let mut tags = vec!["security".to_owned()];
            for t in spec.parent_tags {
                tags.push((*t).to_owned());
            }
            json!({
                "id": spec.id,
                "name": spec.name,
                "shortDescription": {
                    "text": spec.name
                },
                "defaultConfiguration": {
                    "level": spec.default_level
                },
                "properties": {
                    "tags": tags,
                    "security-severity": score
                }
            })
        })
        .collect();

    let sarif = json!({
        "$schema": SARIF_SCHEMA_URI,
        "version": SARIF_VERSION,
        "runs": [
            {
                "tool": {
                    "driver": {
                        "name": "athena-sec-fuzz",
                        "semanticVersion": env!("CARGO_PKG_VERSION"),
                        "informationUri": "https://github.com/thanhmuefatty07/Athena",
                        "rules": rules_json
                    }
                },
                "automationDetails": {
                    "id": format!("athena-sec-fuzz/v6/{git_sha}")
                },
                "results": results
            }
        ]
    });

    validate_sarif_document(&sarif)?;

    let stats = ExportStats {
        input_findings: findings.len(),
        after_diff_filter: findings.len(),
        emitted_results: results.len(),
        suppressed_duplicates,
        rule_count: SARIF_RULES_CATALOG.len(),
    };
    Ok((sarif, stats))
}

/// Merges multiple SARIF v2.1.0 documents across runs with deterministic deduplication
/// keyed on `partialFingerprints["codexSecurity/v1"]`.
pub fn deduplicate_sarif_runs(docs: &[Value]) -> Result<(Value, usize), SecFuzzError> {
    if docs.is_empty() {
        return Err(SecFuzzError::SarifInvariant(
            "at least one SARIF document is required for cross-run deduplication".to_owned(),
        ));
    }
    for doc in docs {
        validate_sarif_document(doc)?;
    }

    let mut rules_by_id: BTreeMap<String, Value> = BTreeMap::new();
    let mut seen_fps: BTreeSet<String> = BTreeSet::new();
    let mut merged_results: Vec<Value> = Vec::new();
    let mut suppressed = 0usize;

    for doc in docs {
        let Some(runs) = doc.get("runs").and_then(Value::as_array) else {
            continue;
        };
        for run in runs {
            if let Some(rules) = run
                .get("tool")
                .and_then(|t| t.get("driver"))
                .and_then(|d| d.get("rules"))
                .and_then(Value::as_array)
            {
                for rule in rules {
                    if let Some(id) = rule.get("id").and_then(Value::as_str) {
                        rules_by_id
                            .entry(id.to_owned())
                            .or_insert_with(|| rule.clone());
                    }
                }
            }
            if let Some(results) = run.get("results").and_then(Value::as_array) {
                for res in results {
                    let fp = res
                        .get("partialFingerprints")
                        .and_then(|pf| pf.get("codexSecurity/v1"))
                        .and_then(Value::as_str)
                        .ok_or_else(|| {
                            SecFuzzError::SarifInvariant(
                                "result missing partialFingerprints['codexSecurity/v1']".to_owned(),
                            )
                        })?;
                    if seen_fps.insert(fp.to_owned()) {
                        merged_results.push(res.clone());
                    } else {
                        suppressed = suppressed.saturating_add(1);
                    }
                }
            }
        }
    }

    let merged = json!({
        "$schema": SARIF_SCHEMA_URI,
        "version": SARIF_VERSION,
        "runs": [
            {
                "tool": {
                    "driver": {
                        "name": "athena-sec-fuzz",
                        "semanticVersion": env!("CARGO_PKG_VERSION"),
                        "informationUri": "https://github.com/thanhmuefatty07/Athena",
                        "rules": rules_by_id.into_values().collect::<Vec<_>>()
                    }
                },
                "results": merged_results
            }
        ]
    });

    validate_sarif_document(&merged)?;
    Ok((merged, suppressed))
}

/// Validates a SARIF v2.1.0 document against OASIS SARIF v2.1.0 rules and
/// `openai/codex-security` publication-safety invariants.
pub fn validate_sarif_document(doc: &Value) -> Result<(), SecFuzzError> {
    let root = doc.as_object().ok_or_else(|| {
        SecFuzzError::SarifInvariant("SARIF root must be a JSON object".to_owned())
    })?;

    if root.contains_key("externalPropertyFileReferences") {
        return Err(SecFuzzError::SarifInvariant(
            "forbidden top-level key externalPropertyFileReferences".to_owned(),
        ));
    }

    let version = root
        .get("version")
        .and_then(Value::as_str)
        .ok_or_else(|| SecFuzzError::SarifInvariant("missing string `version`".to_owned()))?;
    if version != SARIF_VERSION {
        return Err(SecFuzzError::SarifInvariant(format!(
            "unsupported SARIF version `{version}` (expected `{SARIF_VERSION}`)"
        )));
    }

    let schema = root
        .get("$schema")
        .and_then(Value::as_str)
        .ok_or_else(|| SecFuzzError::SarifInvariant("missing string `$schema`".to_owned()))?;
    if !schema.contains("sarif-schema-2.1.0") {
        return Err(SecFuzzError::SarifInvariant(format!(
            "unexpected SARIF $schema URI `{schema}`"
        )));
    }

    let runs = root
        .get("runs")
        .and_then(Value::as_array)
        .ok_or_else(|| SecFuzzError::SarifInvariant("missing array `runs`".to_owned()))?;
    if runs.is_empty() {
        return Err(SecFuzzError::SarifInvariant(
            "`runs` must contain at least one run".to_owned(),
        ));
    }

    for (run_idx, run_val) in runs.iter().enumerate() {
        let run = run_val.as_object().ok_or_else(|| {
            SecFuzzError::SarifInvariant(format!("runs[{run_idx}] must be an object"))
        })?;
        if run.contains_key("originalUriBaseIds") {
            return Err(SecFuzzError::SarifInvariant(format!(
                "runs[{run_idx}] contains forbidden key originalUriBaseIds"
            )));
        }
        if run.contains_key("externalPropertyFileReferences") {
            return Err(SecFuzzError::SarifInvariant(format!(
                "runs[{run_idx}] contains forbidden key externalPropertyFileReferences"
            )));
        }

        let driver = run
            .get("tool")
            .and_then(|t| t.get("driver"))
            .and_then(Value::as_object)
            .ok_or_else(|| {
                SecFuzzError::SarifInvariant(format!("runs[{run_idx}].tool.driver missing"))
            })?;
        let driver_name = driver.get("name").and_then(Value::as_str).unwrap_or("");
        if driver_name.trim().is_empty() {
            return Err(SecFuzzError::SarifInvariant(format!(
                "runs[{run_idx}].tool.driver.name is empty"
            )));
        }

        let rules = driver
            .get("rules")
            .and_then(Value::as_array)
            .ok_or_else(|| {
                SecFuzzError::SarifInvariant(format!("runs[{run_idx}].tool.driver.rules missing"))
            })?;
        let mut defined_rules = BTreeSet::new();
        for (rule_idx, r) in rules.iter().enumerate() {
            let rid = r.get("id").and_then(Value::as_str).ok_or_else(|| {
                SecFuzzError::SarifInvariant(format!(
                    "runs[{run_idx}].tool.driver.rules[{rule_idx}].id missing"
                ))
            })?;
            if !defined_rules.insert(rid.to_owned()) {
                return Err(SecFuzzError::SarifInvariant(format!(
                    "duplicate rule id `{rid}` in runs[{run_idx}]"
                )));
            }
            if let Some(level) = r
                .get("defaultConfiguration")
                .and_then(|c| c.get("level"))
                .and_then(Value::as_str)
                && !matches!(level, "error" | "warning" | "note" | "none")
            {
                return Err(SecFuzzError::SarifInvariant(format!(
                    "invalid defaultConfiguration.level `{level}` for rule `{rid}`"
                )));
            }
        }

        let results = run
            .get("results")
            .and_then(Value::as_array)
            .ok_or_else(|| {
                SecFuzzError::SarifInvariant(format!("runs[{run_idx}].results missing"))
            })?;
        let mut run_fps = BTreeSet::new();
        for (res_idx, res) in results.iter().enumerate() {
            let rule_id = res.get("ruleId").and_then(Value::as_str).ok_or_else(|| {
                SecFuzzError::SarifInvariant(format!(
                    "runs[{run_idx}].results[{res_idx}].ruleId missing"
                ))
            })?;
            if !defined_rules.contains(rule_id) {
                return Err(SecFuzzError::SarifInvariant(format!(
                    "runs[{run_idx}].results[{res_idx}] references undefined ruleId `{rule_id}`"
                )));
            }
            let level = res.get("level").and_then(Value::as_str).ok_or_else(|| {
                SecFuzzError::SarifInvariant(format!(
                    "runs[{run_idx}].results[{res_idx}].level missing"
                ))
            })?;
            if !matches!(level, "error" | "warning" | "note" | "none") {
                return Err(SecFuzzError::SarifInvariant(format!(
                    "invalid result level `{level}` at runs[{run_idx}].results[{res_idx}]"
                )));
            }

            let msg = res
                .get("message")
                .and_then(|m| m.get("text"))
                .and_then(Value::as_str)
                .unwrap_or("");
            if msg.trim().is_empty() {
                return Err(SecFuzzError::SarifInvariant(format!(
                    "empty message.text at runs[{run_idx}].results[{res_idx}]"
                )));
            }

            let locs = res
                .get("locations")
                .and_then(Value::as_array)
                .ok_or_else(|| {
                    SecFuzzError::SarifInvariant(format!(
                        "runs[{run_idx}].results[{res_idx}].locations missing"
                    ))
                })?;
            if locs.is_empty() {
                return Err(SecFuzzError::SarifInvariant(format!(
                    "runs[{run_idx}].results[{res_idx}].locations is empty"
                )));
            }
            for (loc_idx, loc) in locs.iter().enumerate() {
                let uri = loc
                    .get("physicalLocation")
                    .and_then(|p| p.get("artifactLocation"))
                    .and_then(|a| a.get("uri"))
                    .and_then(Value::as_str)
                    .ok_or_else(|| {
                        SecFuzzError::SarifInvariant(format!(
                            "missing artifactLocation.uri at runs[{run_idx}].results[{res_idx}].locations[{loc_idx}]"
                        ))
                    })?;
                normalize_repo_relative_posix_uri(uri, None)?;
                let start_line = loc
                    .get("physicalLocation")
                    .and_then(|p| p.get("region"))
                    .and_then(|r| r.get("startLine"))
                    .and_then(Value::as_u64)
                    .unwrap_or(0);
                if start_line == 0 {
                    return Err(SecFuzzError::SarifInvariant(format!(
                        "startLine must be >= 1 at runs[{run_idx}].results[{res_idx}].locations[{loc_idx}]"
                    )));
                }
            }

            let pfps = res
                .get("partialFingerprints")
                .and_then(Value::as_object)
                .ok_or_else(|| {
                    SecFuzzError::SarifInvariant(format!(
                        "missing partialFingerprints at runs[{run_idx}].results[{res_idx}]"
                    ))
                })?;
            let codex_fp = pfps
                .get("codexSecurity/v1")
                .and_then(Value::as_str)
                .filter(|s| !s.is_empty())
                .ok_or_else(|| {
                    SecFuzzError::SarifInvariant(format!(
                        "missing partialFingerprints['codexSecurity/v1'] at runs[{run_idx}].results[{res_idx}]"
                    ))
                })?;
            if !run_fps.insert(codex_fp.to_owned()) {
                return Err(SecFuzzError::SarifInvariant(format!(
                    "duplicate partialFingerprints['codexSecurity/v1'] `{codex_fp}` inside runs[{run_idx}]"
                )));
            }
            let _line_fp = pfps
                .get("primaryLocationLineHash")
                .and_then(Value::as_str)
                .filter(|s| !s.is_empty())
                .ok_or_else(|| {
                    SecFuzzError::SarifInvariant(format!(
                        "missing partialFingerprints['primaryLocationLineHash'] at runs[{run_idx}].results[{res_idx}]"
                    ))
                })?;

            if let Some(sec_sev) = res
                .get("properties")
                .and_then(|p| p.get("security-severity"))
                .and_then(Value::as_str)
            {
                let parsed: f64 = sec_sev.parse().map_err(|_| {
                    SecFuzzError::SarifInvariant(format!(
                        "non-numeric security-severity `{sec_sev}` at runs[{run_idx}].results[{res_idx}]"
                    ))
                })?;
                if !(0.0..=10.0).contains(&parsed) {
                    return Err(SecFuzzError::SarifInvariant(format!(
                        "out-of-range security-severity `{sec_sev}`"
                    )));
                }
            }
        }
    }

    Ok(())
}
