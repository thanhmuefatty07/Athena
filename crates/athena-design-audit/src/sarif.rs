//! Valid SARIF v2.1.0 serializer for [`crate::AuditReport`].

use crate::rules::{Diagnostic, RuleCategory, find_rule_meta};
use ahash::AHashMap;
use serde::{Deserialize, Serialize};
use serde_json::json;

/// SARIF v2.1.0 JSON schema URI.
pub const SARIF_SCHEMA_URI: &str = "https://json.schemastore.org/sarif-2.1.0.json";
/// SARIF specification version string.
pub const SARIF_VERSION: &str = "2.1.0";

/// Complete SARIF v2.1.0 log envelope.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct SarifLog {
    #[serde(rename = "$schema")]
    pub schema: String,
    pub version: String,
    pub runs: Vec<SarifRun>,
}

/// Single analysis run inside a SARIF v2.1.0 log.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct SarifRun {
    pub tool: SarifTool,
    pub invocations: Vec<SarifInvocation>,
    pub results: Vec<SarifResult>,
}

/// SARIF `tool` wrapper.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct SarifTool {
    pub driver: SarifDriver,
}

/// SARIF `tool.driver` metadata and reporting rule descriptors.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct SarifDriver {
    pub name: String,
    pub semantic_version: String,
    pub information_uri: String,
    pub rules: Vec<SarifRuleDescriptor>,
}

/// SARIF `reportingDescriptor` for a rule referenced in `results`.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct SarifRuleDescriptor {
    pub id: String,
    pub name: String,
    pub short_description: SarifMessage,
    pub full_description: SarifMessage,
    pub help: SarifMessage,
    pub default_configuration: SarifRuleConfiguration,
    pub properties: serde_json::Value,
}

/// Default configuration for a SARIF rule descriptor.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SarifRuleConfiguration {
    pub level: String,
}

/// SARIF `invocation` summary.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct SarifInvocation {
    pub execution_successful: bool,
}

/// SARIF `result` entry.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct SarifResult {
    pub rule_id: String,
    pub rule_index: usize,
    pub level: String,
    pub message: SarifMessage,
    pub locations: Vec<SarifLocation>,
}

/// SARIF text message object.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SarifMessage {
    pub text: String,
}

/// SARIF physical + optional logical location wrapper.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct SarifLocation {
    pub physical_location: SarifPhysicalLocation,
    #[serde(skip_serializing_if = "Vec::is_empty", default)]
    pub logical_locations: Vec<SarifLogicalLocation>,
}

/// SARIF `physicalLocation` artifact reference.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct SarifPhysicalLocation {
    pub artifact_location: SarifArtifactLocation,
}

/// SARIF `artifactLocation`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct SarifArtifactLocation {
    pub uri: String,
    pub uri_base_id: String,
}

/// SARIF `logicalLocation` capturing DOM node identity and depth.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct SarifLogicalLocation {
    pub name: String,
    pub kind: String,
    pub fully_qualified_name: String,
}

/// Builds a valid SARIF v2.1.0 [`SarifLog`] from audit diagnostics.
pub fn build_sarif_log(artifact_uri: &str, diagnostics: &[Diagnostic]) -> SarifLog {
    let mut rules: Vec<SarifRuleDescriptor> = Vec::new();
    let mut rule_indices: AHashMap<String, usize> = AHashMap::new();
    let mut results: Vec<SarifResult> = Vec::with_capacity(diagnostics.len());

    for d in diagnostics {
        let rule_index = if let Some(&idx) = rule_indices.get(&d.rule_id) {
            idx
        } else {
            let idx = rules.len();
            rule_indices.insert(d.rule_id.clone(), idx);
            let meta = find_rule_meta(&d.rule_id);
            let name = meta.map_or_else(|| d.slug.clone(), |m| m.name.to_owned());
            let short_desc =
                meta.map_or_else(|| d.message.clone(), |m| m.short_description.to_owned());
            let help_text = meta.map_or_else(|| d.help.clone(), |m| m.help.to_owned());
            let default_level = meta.map_or_else(
                || d.severity.as_sarif_level().to_owned(),
                |m| m.default_severity.as_sarif_level().to_owned(),
            );
            rules.push(SarifRuleDescriptor {
                id: d.rule_id.clone(),
                name,
                short_description: SarifMessage {
                    text: short_desc.clone(),
                },
                full_description: SarifMessage { text: short_desc },
                help: SarifMessage { text: help_text },
                default_configuration: SarifRuleConfiguration {
                    level: default_level,
                },
                properties: json!({
                    "slug": d.slug,
                    "category": category_label(d.category),
                }),
            });
            idx
        };

        let logical_locations = match d.node_id {
            Some(nid) => vec![SarifLogicalLocation {
                name: d.tag.clone(),
                kind: "element".to_owned(),
                fully_qualified_name: format!("{}#node-{}@depth-{}", d.tag, nid, d.depth),
            }],
            None => Vec::new(),
        };

        let msg_text = if d.snippet.is_empty() {
            format!("{}\n{}", d.message, d.help)
        } else {
            format!("{} ({})\n{}", d.message, d.snippet, d.help)
        };

        results.push(SarifResult {
            rule_id: d.rule_id.clone(),
            rule_index,
            level: d.severity.as_sarif_level().to_owned(),
            message: SarifMessage { text: msg_text },
            locations: vec![SarifLocation {
                physical_location: SarifPhysicalLocation {
                    artifact_location: SarifArtifactLocation {
                        uri: artifact_uri.to_owned(),
                        uri_base_id: "%SRCROOT%".to_owned(),
                    },
                },
                logical_locations,
            }],
        });
    }

    SarifLog {
        schema: SARIF_SCHEMA_URI.to_owned(),
        version: SARIF_VERSION.to_owned(),
        runs: vec![SarifRun {
            tool: SarifTool {
                driver: SarifDriver {
                    name: "athena-design-audit".to_owned(),
                    semantic_version: env!("CARGO_PKG_VERSION").to_owned(),
                    information_uri: "https://github.com/athena/athena-design-audit".to_owned(),
                    rules,
                },
            },
            invocations: vec![SarifInvocation {
                execution_successful: true,
            }],
            results,
        }],
    }
}

fn category_label(cat: RuleCategory) -> &'static str {
    match cat {
        RuleCategory::Typography => "typography",
        RuleCategory::ContrastColor => "contrast-color",
        RuleCategory::A11yInteraction => "a11y-interaction",
        RuleCategory::LayoutSpacing => "layout-spacing",
        RuleCategory::PerformanceMotion => "performance-motion",
        RuleCategory::AiSlop => "ai-slop",
    }
}
