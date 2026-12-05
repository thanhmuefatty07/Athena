#![forbid(unsafe_code)]
//! Model Context Protocol (MCP) server surface for Athena vNext.

use serde::{Deserialize, Serialize};

/// Configuration for the Athena MCP server transport.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct McpServerConfig {
    pub bind_addr: String,
    pub max_concurrent_requests: usize,
}

impl Default for McpServerConfig {
    fn default() -> Self {
        Self {
            bind_addr: "127.0.0.1:8080".to_owned(),
            max_concurrent_requests: 64,
        }
    }
}

/// Descriptor for an MCP tool exposed by Athena vNext.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct McpToolDescriptor {
    pub name: &'static str,
    pub description: &'static str,
}

/// Canonical core MCP tools exposed by Athena vNext.
pub fn default_tool_descriptors() -> Vec<McpToolDescriptor> {
    vec![
        McpToolDescriptor {
            name: "athena_fetch",
            description: "Fetch, sanitize, and extract structured content from an authorized URL",
        },
        McpToolDescriptor {
            name: "athena_extract",
            description: "Project raw HTML into grounded chunks, tables, and Markdown/JSON output",
        },
    ]
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn default_descriptors_are_non_empty() {
        let tools = default_tool_descriptors();
        assert_eq!(tools.len(), 2);
        assert_eq!(tools[0].name, "athena_fetch");
    }
}
