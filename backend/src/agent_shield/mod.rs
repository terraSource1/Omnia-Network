// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Salvatore Lombardo (TerraSource)
//! Agent Shield (session 14): protection for a company's own AI agents.
//!
//! Contract: `omnia-agent-notes/session14-spec.md`. Parts:
//! - A: vault (encrypted, signed versions), inventory, audit chain, integrity job (`vault`, `inventory`, `routes_inventory`)
//! - B: Linux sandbox and supervisor: start, stop, kill switch, limits, logs (`sandbox`, `routes_runs`)
//! - C: loopback egress proxy, secrets broker, tool-call guard, injection rules (`proxy`, `guard`, `routes_guard`)
//! - D: the `agent-shield` view, texts in 5 languages, docs
//!
//! Shared by everyone (skeleton, owned by the integrator): `db` (schema), `audit_chain` (append-only
//! hash-chained log), `tokens` (per-run tokens). Every route lives under `/api/agent-shield/` and is
//! Admin only (`access_control`).

pub mod audit_chain;
pub mod db;
pub mod guard;
pub mod injection;
pub mod integrity;
pub mod inventory;
pub mod proxy;
pub mod routes_guard;
pub mod routes_inventory;
pub mod routes_runs;
pub mod sandbox;
pub mod tokens;
pub mod vault;

use crate::context::AppContext;
use axum::Router;

/// Every Agent Shield route; merged once in `app::router`.
pub fn routes() -> Router<AppContext> {
    Router::new().merge(routes_inventory::routes()).merge(routes_runs::routes()).merge(routes_guard::routes())
}
