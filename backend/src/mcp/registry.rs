// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Salvatore Lombardo (TerraSource)
//! The types every part of the MCP server shares. Changing their shape needs the integrator.

use crate::access_control::Level;
use serde_json::Value;

/// Largest request body `/mcp` reads.
pub const MAX_BODY_BYTES: usize = 64 * 1024;
/// Largest answer a tool may produce; a list that would exceed it must page.
pub const MAX_ANSWER_BYTES: usize = 256 * 1024;
/// Largest `limit` of a paged list.
pub const MAX_PAGE: i64 = 100;

/// The agent behind a call: the token it presented, already authenticated by part A.
#[derive(Debug, Clone)]
pub struct Caller {
    pub token_id: i64,
    /// The token's name, as the Admin wrote it.
    pub name: String,
    /// The level of the token's role (`access_control::role_level`).
    pub level: Level,
    /// The client address.
    pub ip: String,
}

/// One MCP tool. `name` is what the agent calls and what a token's permission list holds.
pub struct ToolDef {
    pub name: &'static str,
    /// Topic for the settings page: `devices`, `threats`, `vulnerabilities`, `network`, `reports`,
    /// `structure`, `automations`, `requests`.
    pub group: &'static str,
    /// The level the same data or action needs through the REST API.
    pub min_level: Level,
    /// An action request (part C): it only writes an entry that waits for a person.
    pub action: bool,
    /// English, one or two sentences, for the agent.
    pub description: &'static str,
    /// The JSON Schema of the arguments (an object with `additionalProperties: false`).
    pub input_schema: fn() -> Value,
}

#[derive(Debug, Clone, PartialEq)]
pub enum ToolError {
    /// The arguments do not fit the schema; the text says which one, without echoing values.
    InvalidArgs(String),
    NotFound,
    /// Omnia refuses the request: a fixed code and a short English sentence.
    Refused { code: &'static str, message: String },
    /// Logged by the tool; the agent only learns that it failed.
    Internal,
}

pub type ToolResult = Result<Value, ToolError>;

/// Every tool: the read tools, then the action requests.
pub fn all() -> Vec<&'static ToolDef> {
    super::read_tools::tools().iter().chain(super::action_tools::tools().iter()).collect()
}

pub fn find(name: &str) -> Option<&'static ToolDef> {
    all().into_iter().find(|tool| tool.name == name)
}

/// The level as the settings routes send it.
pub fn level_name(level: Level) -> &'static str {
    match level {
        Level::Read => "read",
        Level::Operational => "operational",
        Level::Management => "management",
        Level::Admin => "admin",
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn tool_names_are_unique_and_well_formed() {
        let tools = all();
        for tool in &tools {
            assert!(!tool.name.is_empty() && tool.name.len() <= 64, "{}", tool.name);
            assert!(tool.name.bytes().all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'_'), "{}", tool.name);
            assert!(!tool.description.is_empty(), "{} has no description", tool.name);
            let schema = (tool.input_schema)();
            assert_eq!(schema["type"], "object", "{}", tool.name);
            assert_eq!(schema["additionalProperties"], false, "{}", tool.name);
            assert_eq!(tools.iter().filter(|other| other.name == tool.name).count(), 1, "{} is defined twice", tool.name);
        }
    }

    #[test]
    fn levels_have_names() {
        assert_eq!(level_name(Level::Read), "read");
        assert_eq!(level_name(Level::Admin), "admin");
    }
}
