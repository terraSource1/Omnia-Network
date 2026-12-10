// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Salvatore Lombardo (TerraSource)
//! Part A: the settings routes under `/api/mcp/` (Admin only, reads included:
//! `access_control::ANY_METHOD`). Refusals answer `{detail, code}`.
//!
//! - `GET /api/mcp/settings` → `{enabled, endpoint, https, protocol_versions, limits}`;
//!   `PUT /api/mcp/settings` `{enabled}`
//! - `GET /api/mcp/tools` → `{tools: [{name, group, min_level, action, description}]}`
//! - `GET /api/mcp/tokens` → `{tokens: [row]}`; `POST /api/mcp/tokens` → `{status, token_info,
//!   token}` (the only answer that carries the token); `PUT /api/mcp/tokens/:id`;
//!   `POST /api/mcp/tokens/:id/revoke`
//! - `GET /api/mcp/calls?token_id=&before_id=&limit=` → `{calls, next_before_id}`
//!
//! Every write goes to the security audit log and to the Agent Shield audit chain.

use super::registry::{self, MAX_ANSWER_BYTES, MAX_BODY_BYTES};
use super::{db, protocol, tokens};
use crate::agent_shield::{audit_chain, inventory};
use crate::context::AppContext;
use axum::body::Bytes;
use axum::extract::{ConnectInfo, Path, Query, State};
use axum::http::{HeaderMap, StatusCode};
use axum::response::{IntoResponse, Response};
use axum::routing::{get, post, put};
use axum::{Json, Router};
use serde_json::{json, Value};
use std::collections::HashMap;
use std::net::SocketAddr;

pub fn routes() -> Router<AppContext> {
    Router::new()
        .route("/api/mcp/settings", get(get_settings).put(put_settings))
        .route("/api/mcp/tools", get(list_tools))
        .route("/api/mcp/tokens", get(list_tokens).post(create_token))
        .route("/api/mcp/tokens/:id", put(update_token))
        .route("/api/mcp/tokens/:id/revoke", post(revoke_token))
        .route("/api/mcp/calls", get(list_calls))
}

fn refused(status: StatusCode, detail: &str, code: &str) -> Response {
    (status, Json(json!({"detail": detail, "code": code}))).into_response()
}

fn storage_error(e: impl std::fmt::Display) -> Response {
    tracing::warn!("MCP storage error: {e}");
    refused(StatusCode::INTERNAL_SERVER_ERROR, "Storage error", "storage")
}

fn not_found() -> Response {
    refused(StatusCode::NOT_FOUND, "No such token", "not_found")
}

fn write_error(e: tokens::WriteError) -> Response {
    match e {
        tokens::WriteError::Refused(r) => {
            let status = match r.code {
                "duplicate_name" | "too_many" | "already_revoked" => StatusCode::CONFLICT,
                _ => StatusCode::BAD_REQUEST,
            };
            refused(status, &r.detail, r.code)
        }
        tokens::WriteError::NotFound => not_found(),
        tokens::WriteError::Storage(e) => storage_error(e),
    }
}

/// The security audit line (with the user) and the Agent Shield chain entry of one change.
async fn audit(ctx: &AppContext, peer: SocketAddr, headers: &HeaderMap, path: &str, action: &str, text: &str, detail: Value) -> String {
    let user = crate::security_routes::current_user(ctx, peer, headers, path).await;
    let ip = crate::firewall::client_ip(peer.ip(), headers);
    ctx.audit.record(action, &format!("{text} (by '{user}')"), &ip);
    if let Err(e) = audit_chain::record(&ctx.pool, None, &action.to_ascii_lowercase(), &user, &detail).await {
        tracing::warn!("MCP change not written to the Agent Shield audit chain: {e}");
    }
    user
}

/// Omnia's own TLS (session 4n B), or a trusted reverse proxy answering HTTPS.
fn served_over_https(peer: SocketAddr, headers: &HeaderMap) -> bool {
    crate::https::request_is_direct_tls()
        || crate::firewall::is_trusted_proxy(peer.ip())
        && headers.get("x-forwarded-proto").and_then(|v| v.to_str().ok()).is_some_and(|v| v.trim().eq_ignore_ascii_case("https"))
}

/// `GET /api/mcp/settings`
pub async fn get_settings(State(ctx): State<AppContext>, ConnectInfo(peer): ConnectInfo<SocketAddr>, headers: HeaderMap) -> Response {
    Json(json!({
        "enabled": db::enabled(&ctx.pool).await,
        "endpoint": "/mcp",
        "https": served_over_https(peer, &headers),
        // the UI warns when the listener can be reached from other machines
        "listener_loopback": crate::config::listen_addr().is_ok_and(|a| a.ip().is_loopback()),
        "default_expiry_days": tokens::DEFAULT_EXPIRY_DAYS,
        "protocol_versions": protocol::PROTOCOL_VERSIONS,
        "limits": {
            "tokens_max": tokens::MAX_LIVE_TOKENS,
            "rate_default": tokens::RATE_DEFAULT,
            "rate_min": tokens::RATE_MIN,
            "rate_max": tokens::RATE_MAX,
            "body_max": MAX_BODY_BYTES,
            "answer_max": MAX_ANSWER_BYTES,
        },
    }))
    .into_response()
}

/// `PUT /api/mcp/settings` `{enabled}`
pub async fn put_settings(State(ctx): State<AppContext>, ConnectInfo(peer): ConnectInfo<SocketAddr>, headers: HeaderMap, body: Bytes) -> Response {
    let Some(on) = serde_json::from_slice::<Value>(&body).ok().and_then(|b| b.get("enabled").and_then(Value::as_bool)) else {
        return refused(StatusCode::BAD_REQUEST, "enabled must be true or false", "invalid_input");
    };
    if let Err(e) = db::set_enabled(&ctx.pool, on).await {
        return storage_error(e);
    }
    let (action, text) = if on { ("MCP_ENABLED", "MCP access for external AI agents switched on") } else { ("MCP_DISABLED", "MCP access for external AI agents switched off") };
    audit(&ctx, peer, &headers, "/api/mcp/settings", action, text, json!({"enabled": on})).await;
    Json(json!({"status": "success", "enabled": on})).into_response()
}

/// `GET /api/mcp/tools`
pub async fn list_tools() -> Response {
    let tools: Vec<Value> = registry::all()
        .into_iter()
        .map(|t| json!({"name": t.name, "group": t.group, "min_level": registry::level_name(t.min_level), "action": t.action, "description": t.description}))
        .collect();
    Json(json!({"tools": tools})).into_response()
}

/// `GET /api/mcp/tokens`
pub async fn list_tokens(State(ctx): State<AppContext>) -> Response {
    let (rows, counts) = match (tokens::list(&ctx.pool).await, db::calls_last_day(&ctx.pool).await) {
        (Ok(rows), Ok(counts)) => (rows, counts),
        (Err(e), _) | (_, Err(e)) => return storage_error(e),
    };
    let list: Vec<Value> = rows.iter().map(|r| r.to_json(counts.get(&r.id).copied().unwrap_or(0))).collect();
    Json(json!({"tokens": list})).into_response()
}

fn known_tool(name: &str) -> bool {
    registry::find(name).is_some()
}

fn parse_body(body: &Bytes, creating: bool) -> Result<tokens::TokenInput, Response> {
    let value: Value = serde_json::from_slice(body).map_err(|_| refused(StatusCode::BAD_REQUEST, "the body must be a JSON object", "invalid_input"))?;
    tokens::parse_input(&value, creating, &known_tool).map_err(|r| refused(StatusCode::BAD_REQUEST, &r.detail, r.code))
}

fn summary(row: &tokens::TokenRow) -> Value {
    json!({"id": row.id, "name": row.name, "role": row.role, "tools": row.tools, "allowed_ips": row.allowed_ips,
           "rate_per_minute": row.rate_per_minute, "expires_at": row.expires_at})
}

/// The new token also appears in the Agent Shield inventory as an external agent (once per name;
/// an agent of that name already there is left as it is).
async fn record_in_inventory(ctx: &AppContext, row: &tokens::TokenRow) {
    let name: String = format!("MCP: {}", row.name).chars().take(inventory::MAX_NAME_CHARS).collect();
    let recorded = async {
        inventory::ensure_schema(&ctx.pool).await?;
        sqlx::query(
            "INSERT OR IGNORE INTO shield_agents (name, kind, owner, vendor, description, runs_where, data_access, permissions, created_at, created_by, updated_at) \
             VALUES (?, 'external', ?, '', 'External AI agent with an Omnia MCP token', 'external', 'internal', 'read', ?, ?, ?)",
        )
        .bind(&name)
        .bind(&row.created_by)
        .bind(&row.created_at)
        .bind(&row.created_by)
        .bind(&row.created_at)
        .execute(&ctx.pool)
        .await
    };
    if let Err(e) = recorded.await {
        tracing::warn!("MCP token {} not recorded in the Agent Shield inventory: {e}", row.id);
    }
}

/// `POST /api/mcp/tokens`
pub async fn create_token(State(ctx): State<AppContext>, ConnectInfo(peer): ConnectInfo<SocketAddr>, headers: HeaderMap, body: Bytes) -> Response {
    let input = match parse_body(&body, true) {
        Ok(input) => input,
        Err(r) => return r,
    };
    const PATH: &str = "/api/mcp/tokens";
    let user = crate::security_routes::current_user(&ctx, peer, &headers, PATH).await;
    let (row, token) = match tokens::create(&ctx.pool, &input, &user).await {
        Ok(created) => created,
        Err(e) => return write_error(e),
    };
    let text = format!("MCP token {} '{}' created, role {}, {} tools", row.id, row.name, row.role, row.tools.len());
    audit(&ctx, peer, &headers, PATH, "MCP_TOKEN_CREATED", &text, summary(&row)).await;
    crate::audit_chain::chain_here(&ctx.pool, "token_created", &text).await;
    record_in_inventory(&ctx, &row).await;
    Json(json!({"status": "success", "token_info": row.to_json(0), "token": token})).into_response()
}

fn token_id(raw: &str) -> Option<i64> {
    raw.parse::<i64>().ok().filter(|id| *id > 0)
}

/// `PUT /api/mcp/tokens/:id`
pub async fn update_token(State(ctx): State<AppContext>, ConnectInfo(peer): ConnectInfo<SocketAddr>, headers: HeaderMap, Path(id): Path<String>, body: Bytes) -> Response {
    let Some(id) = token_id(&id) else { return not_found() };
    let input = match parse_body(&body, false) {
        Ok(input) => input,
        Err(r) => return r,
    };
    let row = match tokens::update(&ctx.pool, id, &input).await {
        Ok(row) => row,
        Err(e) => return write_error(e),
    };
    let text = format!("MCP token {} '{}' changed, role {}, {} tools", row.id, row.name, row.role, row.tools.len());
    audit(&ctx, peer, &headers, "/api/mcp/tokens", "MCP_TOKEN_UPDATED", &text, summary(&row)).await;
    let calls = db::calls_last_day(&ctx.pool).await.ok().and_then(|c| c.get(&id).copied()).unwrap_or(0);
    Json(json!({"status": "success", "token_info": row.to_json(calls)})).into_response()
}

/// `POST /api/mcp/tokens/:id/revoke`
pub async fn revoke_token(State(ctx): State<AppContext>, ConnectInfo(peer): ConnectInfo<SocketAddr>, headers: HeaderMap, Path(id): Path<String>) -> Response {
    let Some(id) = token_id(&id) else { return not_found() };
    const PATH: &str = "/api/mcp/tokens";
    let user = crate::security_routes::current_user(&ctx, peer, &headers, PATH).await;
    let row = match tokens::revoke(&ctx.pool, id, &user).await {
        Ok(row) => row,
        Err(e) => return write_error(e),
    };
    let text = format!("MCP token {} '{}' revoked", row.id, row.name);
    audit(&ctx, peer, &headers, PATH, "MCP_TOKEN_REVOKED", &text, json!({"id": row.id, "name": row.name})).await;
    crate::audit_chain::chain_here(&ctx.pool, "token_revoked", &text).await;
    let calls = db::calls_last_day(&ctx.pool).await.ok().and_then(|c| c.get(&id).copied()).unwrap_or(0);
    Json(json!({"status": "success", "token_info": row.to_json(calls)})).into_response()
}

fn optional_id(query: &HashMap<String, String>, key: &str) -> Result<Option<i64>, Response> {
    match query.get(key).map(|v| v.trim()).filter(|v| !v.is_empty()) {
        None => Ok(None),
        Some(v) => v.parse::<i64>().map(Some).map_err(|_| refused(StatusCode::BAD_REQUEST, &format!("{key} must be a number"), "invalid_input")),
    }
}

/// `GET /api/mcp/calls?token_id=&before_id=&limit=`
pub async fn list_calls(State(ctx): State<AppContext>, Query(query): Query<HashMap<String, String>>) -> Response {
    let parsed = (optional_id(&query, "token_id"), optional_id(&query, "before_id"), optional_id(&query, "limit"));
    let (token_id, before_id, limit) = match parsed {
        (Ok(t), Ok(b), Ok(l)) => (t, b, l),
        (Err(r), _, _) | (_, Err(r), _) | (_, _, Err(r)) => return r,
    };
    if limit.is_some_and(|l| !(1..=db::CALLS_PAGE_MAX).contains(&l)) {
        return refused(StatusCode::BAD_REQUEST, &format!("limit must be from 1 to {}", db::CALLS_PAGE_MAX), "invalid_input");
    }
    match db::list_calls(&ctx.pool, token_id, before_id, limit.unwrap_or(db::CALLS_PAGE_DEFAULT)).await {
        Ok((calls, next)) => Json(json!({"calls": calls, "next_before_id": next})).into_response(),
        Err(e) => storage_error(e),
    }
}
