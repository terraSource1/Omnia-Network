// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Salvatore Lombardo (TerraSource)
//! Per-server tokens of the Python server agent (threat model 2026-12-10, T-013). The shared
//! `AGENT_TOKEN` let any holder write any node; now an Admin creates one token per server in the
//! Server area, naming the `server_id` it writes when creating it (a token bound by the first push
//! could be taken by whoever pushed first, for any server).
//!
//! - A per-server token writes only the server it was created for (403 for any other). A token
//!   without a server (made by an earlier build of 0.3.0, which bound on first push) writes
//!   nothing: the Admin revokes it and creates a new one.
//! - A server bound to a per-server token refuses the shared token (403).
//! - The shared token keeps working, during the transition, for servers Omnia already knows
//!   (`server_nodes`); each logs one warning and the UI shows "legacy token". A server Omnia has
//!   never seen needs a per-server token.
//! - A revoked token no longer writes, and its server keeps refusing the shared token until a
//!   new per-server token is bound to it.
//!
//! Only the SHA-256 of a token is stored (32 random bytes: no slow hash needed); the token is
//! shown once, when it is created.

use crate::auth_routes::detail;
use crate::context::AppContext;
use axum::extract::{Path, State};
use axum::http::{HeaderMap, StatusCode};
use axum::response::{IntoResponse, Response};
use axum::Json;
use rand::RngCore;
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use sqlx::SqlitePool;
use std::collections::HashSet;
use std::sync::Mutex;

const TABLE: &str = "CREATE TABLE IF NOT EXISTS server_agent_tokens (id INTEGER PRIMARY KEY AUTOINCREMENT, \
     token_hash TEXT NOT NULL UNIQUE, label TEXT NOT NULL DEFAULT '', server_id TEXT UNIQUE, created_at REAL NOT NULL, \
     created_by TEXT NOT NULL DEFAULT '', last_used REAL, revoked_at REAL)";
/// Every per-server token starts with this, so a push names which kind it carries.
pub const TOKEN_PREFIX: &str = "omnia-srv-";
/// Live tokens kept at most: as many as the servers Omnia keeps.
pub const MAX_LIVE_TOKENS: i64 = crate::server_nodes::MAX_NODES;
pub const MAX_LABEL: usize = 80;
/// The servers already warned about for the shared token, once per server and process.
static LEGACY_WARNED: Mutex<Option<HashSet<String>>> = Mutex::new(None);

/// How a push authenticated itself.
#[derive(Debug, Clone, PartialEq)]
pub enum Credential {
    /// The shared `AGENT_TOKEN` of the server settings.
    Shared,
    /// A live per-server token: its row id and the server it is bound to (None: an old token that
    /// never named one, refused).
    Server { id: i64, server_id: Option<String> },
}

fn digest(token: &str) -> String {
    hex::encode(Sha256::digest(token.as_bytes()))
}

fn new_token() -> String {
    let mut bytes = [0u8; 32];
    rand::rngs::OsRng.fill_bytes(&mut bytes);
    format!("{TOKEN_PREFIX}{}", hex::encode(bytes))
}

pub async fn ensure_table(pool: &SqlitePool) -> Result<(), sqlx::Error> {
    sqlx::query(TABLE).execute(pool).await.map(|_| ())
}

/// The live per-server token `supplied` names (none: not one, revoked, or no table yet).
pub async fn find(pool: &SqlitePool, supplied: &str) -> Option<Credential> {
    if !supplied.starts_with(TOKEN_PREFIX) {
        return None;
    }
    let row: Option<(i64, Option<String>)> =
        sqlx::query_as("SELECT id, server_id FROM server_agent_tokens WHERE token_hash = ? AND revoked_at IS NULL")
            .bind(digest(supplied))
            .fetch_optional(pool)
            .await
            .ok()
            .flatten();
    row.map(|(id, server_id)| Credential::Server { id, server_id })
}

/// Whether any token, live or revoked, is bound to `server_id`.
async fn bound(pool: &SqlitePool, server_id: &str) -> Result<bool, sqlx::Error> {
    ensure_table(pool).await?;
    let hit: Option<i64> = sqlx::query_scalar("SELECT 1 FROM server_agent_tokens WHERE server_id = ?").bind(server_id).fetch_optional(pool).await?;
    Ok(hit.is_some())
}

async fn known_server(pool: &SqlitePool, server_id: &str) -> bool {
    sqlx::query_scalar::<_, i64>("SELECT 1 FROM server_nodes WHERE id = ?").bind(server_id).fetch_optional(pool).await.ok().flatten().is_some()
}

/// Whether the push of `server_id` with `credential` may write: `Err` is the refusal code (403).
pub async fn admit(pool: &SqlitePool, credential: &Credential, server_id: &str, now: f64) -> Result<(), &'static str> {
    let storage = |e: sqlx::Error| {
        tracing::error!("server agent token check failed: {e}");
        "server_token_check_failed"
    };
    match credential {
        Credential::Server { id, server_id: Some(bound_to) } if bound_to == server_id => {
            let _ = sqlx::query("UPDATE server_agent_tokens SET last_used = ? WHERE id = ?").bind(now).bind(id).execute(pool).await;
            Ok(())
        }
        Credential::Server { server_id: Some(_), .. } => Err("server_token_other_server"),
        Credential::Server { server_id: None, .. } => Err("server_token_unbound"),
        Credential::Shared => {
            if bound(pool, server_id).await.map_err(storage)? {
                return Err("server_token_required");
            }
            if !known_server(pool, server_id).await {
                return Err("server_token_required");
            }
            let first = LEGACY_WARNED.lock().unwrap_or_else(|e| e.into_inner()).get_or_insert_with(HashSet::new).insert(server_id.to_string());
            if first {
                let shown = crate::endpoint_agents::clean_text(server_id, crate::server_nodes::MAX_ID);
                tracing::warn!("server '{shown}' still reports with the shared AGENT_TOKEN: give it a token of its own (Server area)");
            }
            Ok(())
        }
    }
}

/// The `server_id` an Admin names for a new token, as the server agent sends it: the same limits
/// as a stored server node, and never this machine.
fn clean_server_id(value: Option<&Value>) -> Option<String> {
    let id = value.and_then(Value::as_str)?.trim();
    let ok = !id.is_empty() && id.chars().count() <= crate::server_nodes::MAX_ID && !id.chars().any(char::is_control) && id != "local";
    ok.then(|| id.to_string())
}

/// Stores a new token for `server_id`, unless a live token already holds that server; revoked
/// tokens of the server give way. `Ok(Err(code))` is a refusal.
async fn insert_bound(pool: &SqlitePool, token: &str, label: &str, server_id: &str, by: &str) -> Result<Result<i64, &'static str>, sqlx::Error> {
    let mut tx = pool.begin().await?;
    let live: Option<i64> = sqlx::query_scalar("SELECT id FROM server_agent_tokens WHERE server_id = ? AND revoked_at IS NULL")
        .bind(server_id)
        .fetch_optional(&mut *tx)
        .await?;
    if live.is_some() {
        return Ok(Err("server_bound_to_other_token"));
    }
    sqlx::query("DELETE FROM server_agent_tokens WHERE server_id = ? AND revoked_at IS NOT NULL").bind(server_id).execute(&mut *tx).await?;
    let done = sqlx::query("INSERT INTO server_agent_tokens (token_hash, label, server_id, created_at, created_by) VALUES (?, ?, ?, ?, ?)")
        .bind(digest(token))
        .bind(label)
        .bind(server_id)
        .bind(crate::util_time::now_secs())
        .bind(by)
        .execute(&mut *tx)
        .await?;
    tx.commit().await?;
    Ok(Ok(done.last_insert_rowid()))
}

fn refuse(status: StatusCode, code: &str) -> Response {
    (status, Json(json!({ "detail": code, "code": code }))).into_response()
}

fn server_error(e: sqlx::Error) -> Response {
    tracing::error!("server agent tokens: {e}");
    detail(StatusCode::INTERNAL_SERVER_ERROR, "Internal Server Error")
}

/// One listed token: id, label, server bound to, created at, created by, last used.
type TokenRow = (i64, String, Option<String>, f64, String, Option<f64>);

/// `GET /api/server/agent-tokens` (Admin): the live tokens (never their value) and the known
/// servers that still report with the shared token ("legacy token").
pub async fn list(State(ctx): State<AppContext>) -> Response {
    if let Err(e) = ensure_table(&ctx.pool).await {
        return server_error(e);
    }
    let rows: Vec<TokenRow> = match sqlx::query_as(
        "SELECT id, label, server_id, created_at, created_by, last_used FROM server_agent_tokens WHERE revoked_at IS NULL ORDER BY id",
    )
    .fetch_all(&ctx.pool)
    .await
    {
        Ok(rows) => rows,
        Err(e) => return server_error(e),
    };
    let tokens: Vec<Value> = rows
        .into_iter()
        .map(|(id, label, server_id, created_at, created_by, last_used)| {
            json!({ "id": id, "label": label, "server_id": server_id, "created_at": created_at, "created_by": created_by, "last_used": last_used })
        })
        .collect();
    // known servers without any token bound: the shared token is still their only credential
    let legacy: Vec<String> = sqlx::query_scalar(
        "SELECT id FROM server_nodes WHERE id NOT IN (SELECT server_id FROM server_agent_tokens WHERE server_id IS NOT NULL) ORDER BY id",
    )
    .fetch_all(&ctx.pool)
    .await
    .unwrap_or_default();
    Json(json!({ "tokens": tokens, "legacy_servers": legacy, "shared_token_configured": !ctx.settings.agent_token.is_empty() })).into_response()
}

/// `POST /api/server/agent-tokens` (Admin) `{label, server_id}`: a new token for that server only,
/// shown this once.
pub async fn create(State(ctx): State<AppContext>, headers: HeaderMap, body: axum::body::Bytes) -> Response {
    let body: Value = match crate::validation::json_input(&body) {
        Ok(body) => body,
        Err(response) => return response,
    };
    let label = crate::endpoint_agents::clean_text(body.get("label").and_then(Value::as_str).unwrap_or(""), MAX_LABEL);
    let Some(server_id) = clean_server_id(body.get("server_id")) else {
        return refuse(StatusCode::UNPROCESSABLE_ENTITY, "server_id_required");
    };
    if let Err(e) = ensure_table(&ctx.pool).await {
        return server_error(e);
    }
    let live: i64 = match sqlx::query_scalar("SELECT COUNT(*) FROM server_agent_tokens WHERE revoked_at IS NULL").fetch_one(&ctx.pool).await {
        Ok(n) => n,
        Err(e) => return server_error(e),
    };
    if live >= MAX_LIVE_TOKENS {
        return refuse(StatusCode::TOO_MANY_REQUESTS, "too_many_tokens");
    }
    let by = crate::reauth::session_user(&ctx, &headers).await.unwrap_or_default();
    let token = new_token();
    match insert_bound(&ctx.pool, &token, &label, &server_id, &by).await {
        Ok(Ok(id)) => {
            let shown = crate::endpoint_agents::clean_text(&server_id, crate::server_nodes::MAX_ID);
            crate::audit_chain::record_here(&ctx.pool, "server_token_created", &format!("Server agent token {id} created for server '{shown}'")).await;
            Json(json!({ "id": id, "label": label, "server_id": server_id, "token": token })).into_response()
        }
        Ok(Err(code)) => refuse(StatusCode::CONFLICT, code),
        Err(e) => server_error(e),
    }
}

/// `DELETE /api/server/agent-tokens/:id` (Admin): the token stops working at once; its server
/// still refuses the shared token.
pub async fn revoke(State(ctx): State<AppContext>, Path(id): Path<i64>) -> Response {
    if let Err(e) = ensure_table(&ctx.pool).await {
        return server_error(e);
    }
    let done = sqlx::query("UPDATE server_agent_tokens SET revoked_at = ? WHERE id = ? AND revoked_at IS NULL")
        .bind(crate::util_time::now_secs())
        .bind(id)
        .execute(&ctx.pool)
        .await;
    match done {
        Ok(done) if done.rows_affected() == 1 => {
            crate::audit_chain::record_here(&ctx.pool, "server_token_revoked", &format!("Server agent token {id} revoked")).await;
            Json(json!({ "status": "success", "id": id })).into_response()
        }
        Ok(_) => refuse(StatusCode::NOT_FOUND, "token_not_found"),
        Err(e) => server_error(e),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn tokens_are_random_prefixed_and_only_their_hash_is_kept() {
        let (a, b) = (new_token(), new_token());
        assert!(a.starts_with(TOKEN_PREFIX) && a.len() == TOKEN_PREFIX.len() + 64 && a != b);
        assert_eq!(digest(&a).len(), 64);
        assert_ne!(digest(&a), digest(&b));
    }

    #[test]
    fn a_token_names_one_real_server_id() {
        assert_eq!(clean_server_id(Some(&json!(" web-1 "))).as_deref(), Some("web-1"));
        for bad in [json!(""), json!("   "), json!("local"), json!("a\u{1b}b"), json!("x".repeat(crate::server_nodes::MAX_ID + 1)), json!(7), Value::Null] {
            assert_eq!(clean_server_id(Some(&bad)), None, "{bad}");
        }
        assert_eq!(clean_server_id(None), None);
    }
}
