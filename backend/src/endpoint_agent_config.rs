// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Salvatore Lombardo (TerraSource)
//! Central configuration of the Omnia agents, token renewal and uninstall at next contact
//! (session 20b-conn B).
//!
//! - What each agent collects: a global profile (agent id 0) plus per-agent overrides, both in
//!   `endpoint_agent_settings`. Modules on/off (inventory, posture, network, fim, logs,
//!   server_checks, yara_scan) and four intervals within fixed bounds ([`INTERVALS`]). Admin
//!   edits are checked strictly (unknown key or value out of range: 400) and audited.
//! - `GET /api/endpoint/config` (agent token): the agent's effective configuration, signed with
//!   Omnia's Ed25519 key (`endpoint_signing.rs`) like the rule bundle. The signed document names
//!   the SHA-256 of the token that fetched it, so it is useless to any other agent, and carries a
//!   serial that only grows ([`next_serial`]): the agent refuses an older one (a replay).
//! - Token renewal: the Admin asks for it, a new token is stored sealed (`secret_box`) with its
//!   hash and handed to the agent inside its next signed document. The old token stays the
//!   agent's token until the new one is used for the first time; from then on the old one works
//!   for [`TOKEN_GRACE_SECS`] more (messages already on their way) and the new hash replaces it in
//!   `endpoint_agents` ([`row_for_renewed_token`], called by `endpoint_agents::authenticate`).
//! - Uninstall at next contact: the Admin asks, the signed document says `uninstall: true`, the
//!   agent confirms (`POST /api/endpoint/config/uninstalled`), which revokes it, then removes its
//!   service and files. The exact manual commands per OS are in the frontend.

use crate::auth_routes::detail;
use crate::context::AppContext;
use crate::endpoint_agents::{self, hash_token, rate_allows, AgentIdentity, TOKEN_HEADER};
use crate::py_compat::internal_server_error;
use crate::util_time::now_secs;
use axum::body::Bytes;
use axum::extract::{ConnectInfo, Path, State};
use axum::http::{HeaderMap, StatusCode};
use axum::response::{IntoResponse, Response};
use axum::Json;
use base64::Engine;
use serde_json::{json, Map, Value};
use sqlx::sqlite::SqliteRow;
use sqlx::{Row, SqlitePool};
use std::net::SocketAddr;

/// The agent fetches its signed configuration here (token).
pub const CONFIG_PATH: &str = "/api/endpoint/config";
/// The agent confirms an uninstall here (token) before removing itself.
pub const UNINSTALLED_PATH: &str = "/api/endpoint/config/uninstalled";
/// The old token keeps working this long after the agent first used the new one.
pub const TOKEN_GRACE_SECS: f64 = 15.0 * 60.0;
/// `system_settings` key of the configuration serial (grows with every Admin change).
pub const SERIAL_KEY: &str = "endpoint_agent_config_serial";
/// The global profile's row.
pub const GLOBAL_ID: i64 = 0;
const CONFIG_FETCHES_PER_MINUTE: u32 = 6;
const BODY_MAX_BYTES: usize = 8 * 1024;
/// `revoked_by` of an agent that confirmed its uninstall.
pub const UNINSTALLED_BY: &str = "uninstalled";

/// `{"updates": {"require_release_signature": true}}` (threat T-014): the agents then install only
/// release-signed binaries. One-way on the agent: once it has received `true` in a signed document
/// it keeps requiring them (`agent/omnia-agent/src/release.rs`); `false` here never undoes that.
/// Off by default in 0.3.0; 0.4.0 makes it the default.
pub const UPDATE_FLAGS: [&str; 1] = ["require_release_signature"];

/// The modules an Admin switches on or off (all on by default).
pub const MODULES: [&str; 7] = ["inventory", "posture", "network", "fim", "logs", "server_checks", "yara_scan"];
/// (name, min, max, default): the same bounds as the agent's (`agent/omnia-agent/src/config.rs`).
pub const INTERVALS: [(&str, u64, u64, u64); 4] = [
    ("heartbeat_seconds", 30, 600, 60),
    ("scan_interval_minutes", 60, 10_080, 360),
    ("fim_interval_minutes", 5, 1440, 15),
    ("software_interval_hours", 1, 168, 24),
];

const TABLES: &str = "
    CREATE TABLE IF NOT EXISTS endpoint_agent_settings (
        agent_id INTEGER PRIMARY KEY,
        settings_json TEXT NOT NULL,
        updated_at REAL NOT NULL,
        updated_by TEXT NOT NULL DEFAULT '');
    CREATE TABLE IF NOT EXISTS endpoint_agent_actions (
        agent_id INTEGER PRIMARY KEY,
        new_token_sealed TEXT,
        new_token_hash TEXT,
        renew_requested_at REAL,
        renew_requested_by TEXT,
        old_token_hash TEXT,
        old_valid_until REAL,
        renewed_at REAL,
        uninstall_requested_at REAL,
        uninstall_requested_by TEXT,
        uninstall_confirmed_at REAL,
        delivered_serial REAL,
        delivered_at REAL);
";

pub async fn ensure_tables(pool: &SqlitePool) -> Result<(), sqlx::Error> {
    sqlx::raw_sql(TABLES).execute(pool).await.map(|_| ())
}

/// Agent id -> when an uninstall at next contact was asked, for the requests not confirmed yet.
pub async fn pending_uninstalls(pool: &SqlitePool) -> Result<std::collections::HashMap<i64, f64>, sqlx::Error> {
    ensure_tables(pool).await?;
    let rows: Vec<(i64, f64)> = sqlx::query_as(
        "SELECT agent_id, uninstall_requested_at FROM endpoint_agent_actions WHERE uninstall_requested_at IS NOT NULL AND uninstall_confirmed_at IS NULL",
    )
    .fetch_all(pool)
    .await?;
    Ok(rows.into_iter().collect())
}

/// Every module on, every interval at its default.
pub fn defaults() -> Value {
    let modules: Map<String, Value> = MODULES.iter().map(|m| (m.to_string(), json!(true))).collect();
    let intervals: Map<String, Value> = INTERVALS.iter().map(|(name, _, _, default)| (name.to_string(), json!(default))).collect();
    json!({ "modules": modules, "intervals": intervals })
}

/// Checks an Admin's settings: `{"modules": {name: bool}, "intervals": {name: integer}}`, both
/// optional, every key known, every interval within its bounds. `null` for a key removes it (an
/// override that inherits again). Returns the settings with the nulls dropped.
pub fn clean_settings(input: &Value) -> Result<Value, String> {
    let Value::Object(map) = input else { return Err("settings must be a JSON object".into()) };
    let mut out = Map::new();
    for (section, value) in map {
        let Value::Object(entries) = value else {
            if value.is_null() {
                continue;
            }
            return Err(format!("{section} must be an object"));
        };
        let mut kept = Map::new();
        for (key, v) in entries {
            if v.is_null() {
                continue;
            }
            match section.as_str() {
                "modules" if MODULES.contains(&key.as_str()) => {
                    kept.insert(key.clone(), json!(v.as_bool().ok_or_else(|| format!("modules.{key} must be true or false"))?));
                }
                "intervals" => {
                    let Some((_, min, max, _)) = INTERVALS.iter().find(|(name, ..)| name == key) else {
                        return Err(format!("unknown interval {key}"));
                    };
                    let n = v.as_u64().filter(|n| (*min..=*max).contains(n)).ok_or_else(|| format!("intervals.{key} must be a whole number from {min} to {max}"))?;
                    kept.insert(key.clone(), json!(n));
                }
                "updates" if UPDATE_FLAGS.contains(&key.as_str()) => {
                    kept.insert(key.clone(), json!(v.as_bool().ok_or_else(|| format!("updates.{key} must be true or false"))?));
                }
                "modules" => return Err(format!("unknown module {key}")),
                "updates" => return Err(format!("unknown update setting {key}")),
                _ => return Err(format!("unknown section {section}")),
            }
        }
        if !kept.is_empty() {
            out.insert(section.clone(), Value::Object(kept));
        }
    }
    Ok(Value::Object(out))
}

/// Defaults, then the global profile, then the agent's override (stored values are checked again).
pub fn effective(global: &Value, agent: &Value) -> Value {
    let mut out = defaults();
    for layer in [global, agent] {
        let Ok(layer) = clean_settings(layer) else { continue };
        if let (Some(Value::Object(source)), Some(map)) = (layer.get("updates"), out.as_object_mut()) {
            // only present once an Admin set it: the defaults stay as they were
            if let Value::Object(target) = map.entry("updates").or_insert_with(|| json!({})) {
                target.extend(source.clone());
            }
        }
        for section in ["modules", "intervals"] {
            if let (Some(Value::Object(target)), Some(Value::Object(source))) = (out.get_mut(section), layer.get(section)) {
                for (k, v) in source {
                    target.insert(k.clone(), v.clone());
                }
            }
        }
    }
    out
}

/// The serial after a change: `max(previous + 1, now)` in whole seconds, so it only grows, also
/// after a clock change or a database restore.
pub fn next_serial(previous: f64, now: f64) -> f64 {
    (previous + 1.0).max(now.floor())
}

async fn current_serial(pool: &SqlitePool) -> Result<f64, sqlx::Error> {
    let raw: Option<String> = sqlx::query_scalar("SELECT value FROM system_settings WHERE key = ?").bind(SERIAL_KEY).fetch_optional(pool).await?;
    Ok(raw.and_then(|r| r.trim().parse::<f64>().ok()).filter(|s| s.is_finite() && *s >= 0.0).unwrap_or(0.0))
}

static SERIAL_LOCK: tokio::sync::Mutex<()> = tokio::sync::Mutex::const_new(());

/// Moves the serial on: the agents fetch a new document within their refresh interval.
pub async fn bump_serial(pool: &SqlitePool) -> Result<f64, sqlx::Error> {
    let _guard = SERIAL_LOCK.lock().await;
    let serial = next_serial(current_serial(pool).await?, now_secs());
    sqlx::query("INSERT INTO system_settings (key, value) VALUES (?, ?) ON CONFLICT(key) DO UPDATE SET value = excluded.value")
        .bind(SERIAL_KEY)
        .bind(serial.to_string())
        .execute(pool)
        .await?;
    Ok(serial)
}

/// The signed document's bytes. `kind` keeps it apart from a rule bundle signed by the same key.
/// `response` is the agent's active response section (`endpoint_response::document_response`): an
/// empty list of blocks means "remove all of Omnia's blocks", and an agent without the key keeps them.
pub fn document_bytes(serial: f64, token_sha256: &str, settings: &Value, response: &Value, uninstall: bool, new_token: Option<&str>, now: f64) -> Vec<u8> {
    let doc = json!({
        "format": 1,
        "kind": "agent_config",
        "serial": serial,
        "issued_at": now.floor(),
        "token_sha256": token_sha256,
        "settings": settings,
        "response": response,
        "uninstall": uninstall,
        "new_token": new_token,
    });
    serde_json::to_vec(&doc).unwrap_or_default()
}

/// `{"config": base64, "signature": base64, "key_id"}`.
pub fn signed_document(root: &std::path::Path, bytes: &[u8]) -> Result<Value, String> {
    let key = crate::endpoint_signing::load_or_create(root)?;
    let b64 = base64::engine::general_purpose::STANDARD;
    Ok(json!({
        "config": b64.encode(bytes),
        "signature": b64.encode(crate::endpoint_signing::sign(&key, bytes)),
        "key_id": crate::endpoint_signing::key_id(&key.verifying_key().to_bytes()),
    }))
}

async fn stored_settings(pool: &SqlitePool, agent_id: i64) -> Result<Value, sqlx::Error> {
    let raw: Option<String> = sqlx::query_scalar("SELECT settings_json FROM endpoint_agent_settings WHERE agent_id = ?").bind(agent_id).fetch_optional(pool).await?;
    Ok(raw.and_then(|r| serde_json::from_str(&r).ok()).unwrap_or_else(|| json!({})))
}

async fn store_settings(pool: &SqlitePool, agent_id: i64, settings: &Value, user: &str) -> Result<(), sqlx::Error> {
    if settings.as_object().is_none_or(Map::is_empty) {
        sqlx::query("DELETE FROM endpoint_agent_settings WHERE agent_id = ?").bind(agent_id).execute(pool).await?;
        return Ok(());
    }
    sqlx::query(
        "INSERT INTO endpoint_agent_settings (agent_id, settings_json, updated_at, updated_by) VALUES (?, ?, ?, ?) \
         ON CONFLICT(agent_id) DO UPDATE SET settings_json = excluded.settings_json, updated_at = excluded.updated_at, updated_by = excluded.updated_by",
    )
    .bind(agent_id)
    .bind(settings.to_string())
    .bind(now_secs())
    .bind(user)
    .execute(pool)
    .await
    .map(|_| ())
}

async fn actions_row(pool: &SqlitePool, agent_id: i64) -> Result<Option<SqliteRow>, sqlx::Error> {
    sqlx::query("SELECT * FROM endpoint_agent_actions WHERE agent_id = ?").bind(agent_id).fetch_optional(pool).await
}

/// The `endpoint_agents` row (id, hostname, os, revoked) of an agent that presented a renewed
/// token: the pending new token (promoted now: it becomes the agent's token, the old one starts
/// its grace window) or an old token still within its grace window. `None` for any other token.
pub async fn row_for_renewed_token(pool: &SqlitePool, token_hash: &str) -> Result<Option<SqliteRow>, sqlx::Error> {
    ensure_tables(pool).await?;
    let now = now_secs();
    let mut agent_id: Option<i64> = sqlx::query_scalar("SELECT agent_id FROM endpoint_agent_actions WHERE old_token_hash = ? AND old_valid_until > ?")
        .bind(token_hash)
        .bind(now)
        .fetch_optional(pool)
        .await?;
    if agent_id.is_none() {
        agent_id = promote(pool, token_hash, now).await?;
    }
    let Some(id) = agent_id else { return Ok(None) };
    sqlx::query("SELECT id, hostname, os, revoked FROM endpoint_agents WHERE id = ?").bind(id).fetch_optional(pool).await
}

/// The first use of a pending new token: it replaces the agent's token, the old one is kept for
/// the grace window, the sealed copy is dropped.
async fn promote(pool: &SqlitePool, token_hash: &str, now: f64) -> Result<Option<i64>, sqlx::Error> {
    let mut tx = pool.begin().await?;
    let found = sqlx::query("SELECT a.agent_id, e.token_hash FROM endpoint_agent_actions a JOIN endpoint_agents e ON e.id = a.agent_id WHERE a.new_token_hash = ?")
        .bind(token_hash)
        .fetch_optional(&mut *tx)
        .await?;
    let Some(row) = found else { return Ok(None) };
    let (agent_id, old_hash): (i64, String) = (row.get("agent_id"), row.get("token_hash"));
    sqlx::query("UPDATE endpoint_agents SET token_hash = ? WHERE id = ?").bind(token_hash).bind(agent_id).execute(&mut *tx).await?;
    sqlx::query(
        "UPDATE endpoint_agent_actions SET new_token_sealed = NULL, new_token_hash = NULL, old_token_hash = ?, old_valid_until = ?, renewed_at = ? WHERE agent_id = ?",
    )
    .bind(&old_hash)
    .bind(now + TOKEN_GRACE_SECS)
    .bind(now)
    .bind(agent_id)
    .execute(&mut *tx)
    .await?;
    tx.commit().await?;
    tracing::info!("endpoint agent {agent_id} switched to its renewed token");
    Ok(Some(agent_id))
}

/// Drops an agent's override and pending actions (its row in `endpoint_agents` is being deleted).
pub async fn delete_for_agent(pool: &SqlitePool, agent_id: i64) -> Result<(), sqlx::Error> {
    if agent_id == GLOBAL_ID {
        return Ok(());
    }
    ensure_tables(pool).await?;
    sqlx::query("DELETE FROM endpoint_agent_settings WHERE agent_id = ?").bind(agent_id).execute(pool).await?;
    sqlx::query("DELETE FROM endpoint_agent_actions WHERE agent_id = ?").bind(agent_id).execute(pool).await?;
    Ok(())
}

fn token_of(headers: &HeaderMap) -> String {
    headers.get(TOKEN_HEADER).and_then(|v| v.to_str().ok()).map(str::trim).unwrap_or("").to_string()
}

fn storage_error(what: &str, e: sqlx::Error) -> Response {
    tracing::error!("{what}: {e}");
    internal_server_error()
}

/// `GET /api/endpoint/config` (agent token): the signed effective configuration.
pub async fn agent_config(State(ctx): State<AppContext>, headers: HeaderMap, agent: AgentIdentity) -> Response {
    if !rate_allows(agent.agent_id, "config", CONFIG_FETCHES_PER_MINUTE, ctx.settings.lite) {
        return detail(StatusCode::TOO_MANY_REQUESTS, "rate_limited");
    }
    let token_hash = hash_token(&token_of(&headers));
    let built = async {
        ensure_tables(&ctx.pool).await?;
        let settings = effective(&stored_settings(&ctx.pool, GLOBAL_ID).await?, &stored_settings(&ctx.pool, agent.agent_id).await?);
        let serial = current_serial(&ctx.pool).await?;
        let row = actions_row(&ctx.pool, agent.agent_id).await?;
        let uninstall = row.as_ref().is_some_and(|r| {
            r.get::<Option<f64>, _>("uninstall_requested_at").is_some() && r.get::<Option<f64>, _>("uninstall_confirmed_at").is_none()
        });
        let new_token = row.as_ref().and_then(|r| r.get::<Option<String>, _>("new_token_sealed")).and_then(|s| crate::secret_box::open(&s).ok());
        let response = crate::endpoint_response::document_response(&ctx.pool, agent.agent_id, now_secs()).await?;
        // what the agent fetched, shown on its panel
        upsert_action(&ctx.pool, agent.agent_id, "delivered_serial = ?, delivered_at = ?", Vec::new(), vec![Some(serial), Some(now_secs())]).await?;
        Ok::<_, sqlx::Error>(document_bytes(serial, &token_hash, &settings, &response, uninstall, new_token.as_deref(), now_secs()))
    }
    .await;
    let bytes = match built {
        Ok(bytes) => bytes,
        Err(e) => return storage_error("agent configuration not readable", e),
    };
    let root = ctx.settings.project_root.clone();
    match tokio::task::spawn_blocking(move || signed_document(&root, &bytes)).await {
        Ok(Ok(signed)) => Json(signed).into_response(),
        Ok(Err(e)) => {
            tracing::error!("agent configuration not signed: {e}");
            internal_server_error()
        }
        Err(e) => {
            tracing::error!("agent configuration task failed: {e}");
            internal_server_error()
        }
    }
}

/// `POST /api/endpoint/config/uninstalled` (agent token): the agent is removing itself. Accepted
/// only after an Admin asked for it; the agent is revoked at once.
pub async fn agent_uninstalled(State(ctx): State<AppContext>, ConnectInfo(peer): ConnectInfo<SocketAddr>, headers: HeaderMap, agent: AgentIdentity) -> Response {
    let now = now_secs();
    let result = async {
        ensure_tables(&ctx.pool).await?;
        let mut tx = ctx.pool.begin().await?;
        let marked = sqlx::query(
            "UPDATE endpoint_agent_actions SET uninstall_confirmed_at = ? WHERE agent_id = ? AND uninstall_requested_at IS NOT NULL AND uninstall_confirmed_at IS NULL",
        )
        .bind(now)
        .bind(agent.agent_id)
        .execute(&mut *tx)
        .await?;
        if marked.rows_affected() != 1 {
            return Ok(false);
        }
        sqlx::query("UPDATE endpoint_agents SET revoked = 1, revoked_at = ?, revoked_by = ? WHERE id = ? AND revoked = 0")
            .bind(now)
            .bind(UNINSTALLED_BY)
            .bind(agent.agent_id)
            .execute(&mut *tx)
            .await?;
        tx.commit().await?;
        Ok::<_, sqlx::Error>(true)
    }
    .await;
    match result {
        Ok(true) => {
            crate::server_history::agent_retired(&ctx.pool, agent.agent_id).await;
            let ip = endpoint_agents::agent_client_ip(peer.ip(), &headers).to_string();
            let details = format!("endpoint agent {} ({}) confirmed its uninstall and was revoked", agent.agent_id, agent.hostname);
            crate::audit_chain::record(&ctx.pool, &format!("agent {}", agent.agent_id), &ip, "endpoint_agent_uninstalled", &details).await;
            Json(json!({ "status": "success", "agent_id": agent.agent_id })).into_response()
        }
        Ok(false) => detail(StatusCode::CONFLICT, "uninstall_not_requested"),
        Err(e) => storage_error("agent uninstall not recorded", e),
    }
}

fn bounds() -> Value {
    json!({
        "modules": MODULES,
        "intervals": INTERVALS.iter().map(|(name, min, max, default)| json!({ "name": name, "min": min, "max": max, "default": default })).collect::<Vec<_>>(),
    })
}

/// `GET /api/endpoint/agents/config` (Admin): the global profile, its bounds and defaults.
pub async fn get_global(State(ctx): State<AppContext>) -> Response {
    let result = async {
        ensure_tables(&ctx.pool).await?;
        Ok::<_, sqlx::Error>((stored_settings(&ctx.pool, GLOBAL_ID).await?, current_serial(&ctx.pool).await?))
    }
    .await;
    match result {
        Ok((global, serial)) => Json(json!({
            "status": "success",
            "global": global,
            "effective": effective(&global, &json!({})),
            "defaults": defaults(),
            "bounds": bounds(),
            "serial": serial,
            "token_grace_secs": TOKEN_GRACE_SECS,
        }))
        .into_response(),
        Err(e) => storage_error("agent configuration not readable", e),
    }
}

fn parse_body(body: &Bytes) -> Result<Value, Response> {
    if body.len() > BODY_MAX_BYTES {
        return Err(detail(StatusCode::PAYLOAD_TOO_LARGE, "body_too_large"));
    }
    let value = serde_json::from_slice::<Value>(body).map_err(|_| detail(StatusCode::BAD_REQUEST, "body must be a JSON object"))?;
    clean_settings(&value).map_err(|e| detail(StatusCode::BAD_REQUEST, &e))
}

/// `PUT /api/endpoint/agents/config` (Admin): replaces the global profile.
pub async fn put_global(State(ctx): State<AppContext>, body: Bytes) -> Response {
    let settings = match parse_body(&body) {
        Ok(s) => s,
        Err(response) => return response,
    };
    let user = crate::audit_chain::current_actor();
    let result = async {
        ensure_tables(&ctx.pool).await?;
        store_settings(&ctx.pool, GLOBAL_ID, &settings, &user).await?;
        bump_serial(&ctx.pool).await
    }
    .await;
    if let Err(e) = result {
        return storage_error("agent configuration not saved", e);
    }
    crate::audit_chain::record_here(&ctx.pool, "endpoint_agent_config_global", &format!("global agent configuration set to {settings}")).await;
    get_global(State(ctx)).await
}

/// (hostname, revoked, os) of an agent.
async fn existing_agent(pool: &SqlitePool, id: i64) -> Result<Option<(String, bool, String)>, sqlx::Error> {
    endpoint_agents::ensure_tables(pool).await?;
    let row = sqlx::query("SELECT hostname, revoked, os FROM endpoint_agents WHERE id = ?").bind(id).fetch_optional(pool).await?;
    Ok(row.map(|r| (r.get::<String, _>("hostname"), r.get::<i64, _>("revoked") != 0, r.get::<String, _>("os"))))
}

fn agent_id(raw: String) -> Result<i64, Response> {
    crate::util_parse::int_path("agent_id", raw)
}

/// `GET /api/endpoint/agents/:id/config` (Admin): override, effective configuration and the
/// state of a token renewal or an uninstall (never a token).
pub async fn get_agent(State(ctx): State<AppContext>, Path(id): Path<String>) -> Response {
    let id = match agent_id(id) {
        Ok(id) => id,
        Err(response) => return response,
    };
    let result = async {
        ensure_tables(&ctx.pool).await?;
        let Some((hostname, revoked, os)) = existing_agent(&ctx.pool, id).await? else { return Ok(None) };
        let global = stored_settings(&ctx.pool, GLOBAL_ID).await?;
        let own = stored_settings(&ctx.pool, id).await?;
        let row = actions_row(&ctx.pool, id).await?;
        let get = |name: &str| row.as_ref().and_then(|r| r.try_get::<Option<f64>, _>(name).ok().flatten());
        let pending = row.as_ref().is_some_and(|r| r.get::<Option<String>, _>("new_token_hash").is_some());
        Ok::<_, sqlx::Error>(Some(json!({
            "status": "success",
            "agent_id": id,
            "hostname": hostname,
            "os": os,
            "revoked": revoked,
            "override": own,
            "effective": effective(&global, &own),
            "serial": current_serial(&ctx.pool).await?,
            "delivered_serial": get("delivered_serial"),
            "delivered_at": get("delivered_at"),
            "renewal": { "pending": pending, "requested_at": get("renew_requested_at"), "renewed_at": get("renewed_at"), "old_valid_until": get("old_valid_until") },
            "uninstall": { "requested_at": get("uninstall_requested_at"), "confirmed_at": get("uninstall_confirmed_at") },
        })))
    }
    .await;
    match result {
        Ok(Some(answer)) => Json(answer).into_response(),
        Ok(None) => detail(StatusCode::NOT_FOUND, "agent_not_found"),
        Err(e) => storage_error("agent configuration not readable", e),
    }
}

/// `PUT /api/endpoint/agents/:id/config` (Admin): replaces the agent's override (`{}` inherits all).
pub async fn put_agent(State(ctx): State<AppContext>, Path(id): Path<String>, body: Bytes) -> Response {
    let id = match agent_id(id) {
        Ok(id) => id,
        Err(response) => return response,
    };
    let settings = match parse_body(&body) {
        Ok(s) => s,
        Err(response) => return response,
    };
    let user = crate::audit_chain::current_actor();
    let result = async {
        ensure_tables(&ctx.pool).await?;
        let Some((hostname, ..)) = existing_agent(&ctx.pool, id).await? else { return Ok(None) };
        store_settings(&ctx.pool, id, &settings, &user).await?;
        bump_serial(&ctx.pool).await?;
        Ok::<_, sqlx::Error>(Some(hostname))
    }
    .await;
    match result {
        Ok(Some(hostname)) => {
            crate::audit_chain::record_here(&ctx.pool, "endpoint_agent_config_agent", &format!("configuration of endpoint agent {id} ({hostname}) set to {settings}")).await;
            get_agent(State(ctx), Path(id.to_string())).await
        }
        Ok(None) => detail(StatusCode::NOT_FOUND, "agent_not_found"),
        Err(e) => storage_error("agent configuration not saved", e),
    }
}

async fn upsert_action(pool: &SqlitePool, id: i64, set: &str, binds: Vec<Option<String>>, numbers: Vec<Option<f64>>) -> Result<(), sqlx::Error> {
    sqlx::query("INSERT INTO endpoint_agent_actions (agent_id) VALUES (?) ON CONFLICT(agent_id) DO NOTHING").bind(id).execute(pool).await?;
    let sql = format!("UPDATE endpoint_agent_actions SET {set} WHERE agent_id = ?");
    let mut query = sqlx::query(&sql);
    for b in binds {
        query = query.bind(b);
    }
    for n in numbers {
        query = query.bind(n);
    }
    query.bind(id).execute(pool).await.map(|_| ())
}

/// `POST /api/endpoint/agents/:id/renew-token` (Admin): a new token for the agent's next contact.
pub async fn renew_token(State(ctx): State<AppContext>, Path(id): Path<String>) -> Response {
    let id = match agent_id(id) {
        Ok(id) => id,
        Err(response) => return response,
    };
    let user = crate::audit_chain::current_actor();
    let token = endpoint_agents::new_token();
    let result = async {
        ensure_tables(&ctx.pool).await?;
        match existing_agent(&ctx.pool, id).await? {
            None => return Ok(Err(detail(StatusCode::NOT_FOUND, "agent_not_found"))),
            Some((_, true, _)) => return Ok(Err(detail(StatusCode::CONFLICT, "agent_revoked"))),
            Some((hostname, false, _)) => {
                let set = "new_token_sealed = ?, new_token_hash = ?, renew_requested_by = ?, renew_requested_at = ?";
                upsert_action(&ctx.pool, id, set, vec![Some(crate::secret_box::seal(&token)), Some(hash_token(&token)), Some(user.clone())], vec![Some(now_secs())]).await?;
                Ok::<_, sqlx::Error>(Ok(hostname))
            }
        }
    }
    .await;
    match result {
        Ok(Ok(hostname)) => {
            crate::audit_chain::record_here(&ctx.pool, "endpoint_agent_token_renewal", &format!("token renewal of endpoint agent {id} ({hostname}) requested")).await;
            Json(json!({ "status": "success", "agent_id": id, "pending": true })).into_response()
        }
        Ok(Err(response)) => response,
        Err(e) => storage_error("token renewal not stored", e),
    }
}

/// `POST /api/endpoint/agents/:id/uninstall` (Admin): `{"cancel": false}` asks the agent to remove
/// itself at its next contact, `{"cancel": true}` withdraws a request not yet confirmed.
pub async fn request_uninstall(State(ctx): State<AppContext>, Path(id): Path<String>, body: Bytes) -> Response {
    let id = match agent_id(id) {
        Ok(id) => id,
        Err(response) => return response,
    };
    let cancel = serde_json::from_slice::<Value>(&body).ok().and_then(|v| v.get("cancel").and_then(Value::as_bool)).unwrap_or(false);
    let user = crate::audit_chain::current_actor();
    let result = async {
        ensure_tables(&ctx.pool).await?;
        let hostname = match existing_agent(&ctx.pool, id).await? {
            None => return Ok(Err(detail(StatusCode::NOT_FOUND, "agent_not_found"))),
            Some((_, true, _)) if !cancel => return Ok(Err(detail(StatusCode::CONFLICT, "agent_revoked"))),
            Some((hostname, ..)) => hostname,
        };
        if cancel {
            sqlx::query("UPDATE endpoint_agent_actions SET uninstall_requested_at = NULL, uninstall_requested_by = NULL WHERE agent_id = ? AND uninstall_confirmed_at IS NULL")
                .bind(id)
                .execute(&ctx.pool)
                .await?;
        } else {
            let set = "uninstall_requested_by = ?, uninstall_requested_at = ?, uninstall_confirmed_at = ?";
            upsert_action(&ctx.pool, id, set, vec![Some(user.clone())], vec![Some(now_secs()), None]).await?;
        }
        bump_serial(&ctx.pool).await?;
        Ok::<_, sqlx::Error>(Ok(hostname))
    }
    .await;
    match result {
        Ok(Ok(hostname)) => {
            let (event, what) = if cancel { ("endpoint_agent_uninstall_cancelled", "withdrawn") } else { ("endpoint_agent_uninstall_requested", "requested") };
            crate::audit_chain::record_here(&ctx.pool, event, &format!("uninstall of endpoint agent {id} ({hostname}) at its next contact {what}")).await;
            Json(json!({ "status": "success", "agent_id": id, "uninstall": !cancel })).into_response()
        }
        Ok(Err(response)) => response,
        Err(e) => storage_error("uninstall request not stored", e),
    }
}

/// The heartbeat interval agent `agent_id` runs with, in seconds: its effective setting, or the
/// longest one allowed while a change has not reached it yet (it may still run the old one).
/// Tables missing: the default.
pub async fn heartbeat_secs(pool: &SqlitePool, agent_id: i64) -> u64 {
    let (name, _, max, default) = INTERVALS[0];
    if config_pending(pool, agent_id).await {
        return max;
    }
    let global = stored_settings(pool, GLOBAL_ID).await.unwrap_or_else(|_| json!({}));
    let own = stored_settings(pool, agent_id).await.unwrap_or_else(|_| json!({}));
    effective(&global, &own)["intervals"][name].as_u64().unwrap_or(default)
}

// heartbeat hint (session 20m)
/// Times (server clock) of what may wait for an agent, against its last configuration fetch.
#[derive(Debug, Clone, Copy, Default, PartialEq)]
pub struct Waiting {
    pub delivered_at: Option<f64>,
    /// Latest change of the global profile or of the agent's override.
    pub settings_at: Option<f64>,
    pub uninstall_requested_at: Option<f64>,
    pub uninstall_confirmed_at: Option<f64>,
    /// A renewed token not yet used by the agent, and when it was asked for.
    pub renewal: bool,
    pub renew_requested_at: Option<f64>,
}

/// true when the agent's next configuration fetch would bring something new: a settings change,
/// an uninstall or a token renewal made at or after its last fetch (never fetched: anything).
pub fn is_config_pending(w: &Waiting) -> bool {
    let after_delivery = |at: Option<f64>| at.is_some_and(|at| w.delivered_at.is_none_or(|d| at >= d));
    after_delivery(w.settings_at)
        || (w.uninstall_confirmed_at.is_none() && after_delivery(w.uninstall_requested_at))
        || (w.renewal && after_delivery(w.renew_requested_at))
}

/// The `config_pending` hint of the heartbeat answer. Errors (tables not created yet) mean false:
/// the agent's own schedule still fetches.
pub async fn config_pending(pool: &SqlitePool, agent_id: i64) -> bool {
    let row = sqlx::query(
        "SELECT (SELECT MAX(updated_at) FROM endpoint_agent_settings WHERE agent_id IN (?, ?)) AS settings_at, \
         a.delivered_at, a.uninstall_requested_at, a.uninstall_confirmed_at, a.new_token_sealed IS NOT NULL AS renewal, a.renew_requested_at \
         FROM (SELECT 1) LEFT JOIN endpoint_agent_actions a ON a.agent_id = ?",
    )
    .bind(GLOBAL_ID)
    .bind(agent_id)
    .bind(agent_id)
    .fetch_one(pool)
    .await;
    let Ok(row) = row else { return false };
    is_config_pending(&Waiting {
        delivered_at: row.try_get("delivered_at").unwrap_or(None),
        settings_at: row.try_get("settings_at").unwrap_or(None),
        uninstall_requested_at: row.try_get("uninstall_requested_at").unwrap_or(None),
        uninstall_confirmed_at: row.try_get("uninstall_confirmed_at").unwrap_or(None),
        renewal: row.try_get::<Option<bool>, _>("renewal").ok().flatten().unwrap_or(false),
        renew_requested_at: row.try_get("renew_requested_at").unwrap_or(None),
    })
}
// end heartbeat hint

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn admin_settings_are_checked_strictly() {
        let ok = clean_settings(&json!({ "modules": { "fim": false, "logs": null }, "intervals": { "heartbeat_seconds": 120 } })).unwrap();
        assert_eq!(ok, json!({ "modules": { "fim": false }, "intervals": { "heartbeat_seconds": 120 } }));
        assert_eq!(clean_settings(&json!({})).unwrap(), json!({}));
        assert_eq!(clean_settings(&json!({ "modules": {} })).unwrap(), json!({}), "an empty section inherits");
        for bad in [
            json!({ "modules": { "keylogger": true } }),
            json!({ "modules": { "fim": "off" } }),
            json!({ "intervals": { "heartbeat_seconds": 5 } }),
            json!({ "intervals": { "heartbeat_seconds": 601 } }),
            json!({ "intervals": { "heartbeat_seconds": 60.5 } }),
            json!({ "intervals": { "scan_interval_minutes": -1 } }),
            json!({ "intervals": { "sleep": 1 } }),
            json!({ "commands": { "run": "rm -rf /" } }),
            json!({ "modules": true }),
            json!([1]),
        ] {
            assert!(clean_settings(&bad).is_err(), "{bad}");
        }
    }

    #[test]
    fn the_effective_configuration_layers_defaults_global_and_agent() {
        let global = json!({ "modules": { "yara_scan": false }, "intervals": { "fim_interval_minutes": 60 } });
        let agent = json!({ "modules": { "yara_scan": true, "logs": false } });
        let e = effective(&global, &agent);
        assert_eq!(e["modules"]["yara_scan"], json!(true), "the agent's override wins");
        assert_eq!(e["modules"]["logs"], json!(false));
        assert_eq!(e["modules"]["inventory"], json!(true), "defaults fill the rest");
        assert_eq!(e["intervals"]["fim_interval_minutes"], json!(60));
        assert_eq!(e["intervals"]["heartbeat_seconds"], json!(60));
        // a damaged stored layer is ignored, never half applied
        assert_eq!(effective(&json!({ "intervals": { "heartbeat_seconds": 1 } }), &json!({})), defaults());
        assert_eq!(defaults()["modules"].as_object().unwrap().len(), MODULES.len());
    }

    #[test]
    fn the_release_signature_requirement_is_a_checked_update_setting() {
        let on = json!({ "updates": { "require_release_signature": true } });
        assert_eq!(clean_settings(&on).unwrap(), on);
        for bad in [json!({ "updates": { "require_release_signature": "yes" } }), json!({ "updates": { "allow_downgrade": true } }), json!({ "updates": true })] {
            assert!(clean_settings(&bad).is_err(), "{bad}");
        }
        assert_eq!(effective(&json!({}), &json!({})), defaults(), "absent until an Admin sets it");
        assert_eq!(effective(&on, &json!({}))["updates"]["require_release_signature"], json!(true));
        let off = json!({ "updates": { "require_release_signature": false } });
        assert_eq!(effective(&on, &off)["updates"]["require_release_signature"], json!(false), "the agent's override wins (the agent keeps its ratchet)");
        assert_eq!(effective(&on, &off)["modules"], defaults()["modules"]);
    }

    #[test]
    fn the_serial_only_grows() {
        assert_eq!(next_serial(0.0, 1_800_000_000.7), 1_800_000_000.0);
        assert_eq!(next_serial(1_800_000_000.0, 1_800_000_000.2), 1_800_000_001.0, "two changes in one second");
        assert_eq!(next_serial(1_900_000_000.0, 1_800_000_000.0), 1_900_000_001.0, "a clock set back");
    }

    #[test]
    fn the_document_is_bound_to_the_token_and_marked_as_configuration() {
        let bytes = document_bytes(5.0, "ab", &defaults(), &json!({ "blocks": [{ "ip": "203.0.113.9", "until": 1797000000 }] }), true, Some("oat_new"), 10.5);
        let doc: Value = serde_json::from_slice(&bytes).unwrap();
        assert_eq!(doc["kind"], json!("agent_config"));
        assert_eq!(doc["response"], json!({ "blocks": [{ "ip": "203.0.113.9", "until": 1797000000 }] }));
        assert_eq!(doc["token_sha256"], json!("ab"));
        assert_eq!(doc["serial"], json!(5.0));
        assert_eq!(doc["uninstall"], json!(true));
        assert_eq!(doc["new_token"], json!("oat_new"));
        assert!(doc.get("version").is_none(), "never readable as a rule bundle");
        let root = std::env::temp_dir().join(format!("omnia-agent-config-sign-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&root);
        std::fs::create_dir_all(&root).unwrap();
        let signed = signed_document(&root, &bytes).unwrap();
        let key = crate::endpoint_signing::load_or_create(&root).unwrap();
        let b64 = base64::engine::general_purpose::STANDARD;
        let decoded = b64.decode(signed["config"].as_str().unwrap()).unwrap();
        let signature = b64.decode(signed["signature"].as_str().unwrap()).unwrap();
        assert!(crate::endpoint_signing::verify(&crate::endpoint_signing::public_key_hex(&key), &decoded, &signature));
        let _ = std::fs::remove_dir_all(&root);
    }
    #[test]
    fn the_heartbeat_hint_follows_what_was_fetched() {
        let fetched = Waiting { delivered_at: Some(100.0), settings_at: Some(50.0), ..Waiting::default() };
        assert!(!is_config_pending(&fetched), "nothing newer than the last fetch");
        assert!(!is_config_pending(&Waiting::default()), "nothing at all");
        assert!(is_config_pending(&Waiting { settings_at: Some(120.0), ..fetched }), "settings changed later");
        assert!(is_config_pending(&Waiting { delivered_at: None, ..fetched }), "never fetched");
        assert!(is_config_pending(&Waiting { uninstall_requested_at: Some(130.0), ..fetched }));
        assert!(!is_config_pending(&Waiting { uninstall_requested_at: Some(90.0), ..fetched }), "already delivered");
        assert!(!is_config_pending(&Waiting { uninstall_requested_at: Some(130.0), uninstall_confirmed_at: Some(140.0), ..fetched }), "done");
        assert!(is_config_pending(&Waiting { renewal: true, renew_requested_at: Some(130.0), ..fetched }));
        assert!(!is_config_pending(&Waiting { renewal: true, renew_requested_at: Some(90.0), ..fetched }), "new token already handed out");
        assert!(!is_config_pending(&Waiting { renewal: false, renew_requested_at: Some(130.0), ..fetched }), "renewal finished");
    }
}
