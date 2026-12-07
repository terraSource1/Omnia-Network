// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Salvatore Lombardo (TerraSource)
//! MCP access for external AI agents (session 19c).
//!
//! Contract: `omnia-agent-notes/session19c-spec.md`. Omnia answers the Model Context Protocol on
//! `POST /mcp` so the company's own external AI agents can read Omnia's data and ask for actions.
//! Reading is free within a token's permissions; an action tool only writes a request that a
//! person confirms or rejects in Omnia (`automation_log`), never the action itself. Parts:
//! - A: the protocol endpoint, tokens, limits, the call log, the settings routes
//!   (`protocol`, `tokens`, `routes`, `db`)
//! - B: the read tools and the sanitiser every answer passes (`read_tools`, `sanitize`)
//! - C: the action requests that wait for a person (`action_tools`)
//! - D: the settings page "External AI agents", the hub, texts in 5 languages, `docs/MCP.md`
//!
//! Shared (skeleton, owned by the integrator): `registry` (the types every part uses).
//! `/mcp` is outside `/api/`, so the session check does not apply: the handler authenticates the
//! bearer token itself and loopback gets no exception.

pub mod action_tools;
pub mod db;
pub mod protocol;
pub mod read_tools;
pub mod registry;
pub mod routes;
pub mod sanitize;
pub mod tokens;

/// The settings routes under `/api/mcp/` (Admin only); `/mcp` itself is routed in `app::router`.
pub fn routes() -> axum::Router<crate::context::AppContext> {
    routes::routes()
}
