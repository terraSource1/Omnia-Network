// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Salvatore Lombardo (TerraSource)
//! Routes under `/api/host-inventory/`, all Admin, reads included (`access_control` prefix
//! `/api/host-inventory/`: what Omnia reads from the servers maps their weak points). Part A:
//! `ssh-hosts`, `ssh-key` and `ssh-settings`. Part C: `hosts` and `hosts/:kind/:id` (read). Only literal route paths here: the route-level and area tests read this file.
//!
//! Passwords are never returned (`"password_set": true`) and never logged. Errors of a host are
//! fixed codes (`ssh_inventory.error.<code>` in the UI); a refused request answers `{"detail": code}`.

use super::collect;
use super::onboarding;
use super::perf_job;
use super::ssh::{self, SshError};
use super::ssh_hosts::{self, max_hosts, HostKeys, KeyState, AUTH_PASSWORD};
use super::{db, snapshot, SSH};
use crate::auth_routes::detail;
use crate::context::AppContext;
use crate::db_json::row_to_object;
use crate::py_compat::internal_server_error;
use crate::security_routes::current_user;
use crate::util_time::now_iso;
use axum::body::Bytes;
use axum::extract::{ConnectInfo, Path, Query, State};
use axum::http::{HeaderMap, StatusCode};
use axum::response::{IntoResponse, Response};
use axum::routing::{get, post, put};
use axum::{Json, Router};
use serde_json::{json, Map, Value};
use std::collections::HashMap;
use std::net::SocketAddr;

pub fn routes() -> Router<AppContext> {
    Router::new()
        // part C: the read API (`super::read`)
        .route("/api/host-inventory/hosts", get(super::read::list_hosts))
        .route("/api/host-inventory/hosts/:kind/:id", get(super::read::host_detail))
        // part A: SSH hosts, Omnia's key, the schedule
        .route("/api/host-inventory/ssh-settings", get(get_settings).put(put_settings))
        .route("/api/host-inventory/ssh-key", get(get_key))
        .route("/api/host-inventory/ssh-hosts", get(list_hosts).post(create_host))
        .route("/api/host-inventory/ssh-hosts/:id", put(update_host).delete(delete_host))
        .route("/api/host-inventory/ssh-hosts/:id/test", post(test_host))
        .route("/api/host-inventory/ssh-hosts/:id/accept-key", post(accept_key))
        .route("/api/host-inventory/ssh-hosts/:id/collect", post(collect_now))
        // session 20b-srv D: certificates, port changes and log links of the server page
        .route("/api/host-inventory/hosts/:kind/:id/extras", get(super::extras::host_extras))
        // session 20b-conn D: the services found on the server and the checks proposed for them
        .route("/api/host-inventory/hosts/:kind/:id/services", get(crate::service_discovery::host_services))
}

fn body_map(body: &Bytes) -> Option<Map<String, Value>> {
    match serde_json::from_slice::<Value>(body) {
        Ok(Value::Object(map)) => Some(map),
        _ => None,
    }
}

/// A refused request: the fixed code as `code` and `error` (what the pages read) and as `detail`.
fn refuse(status: StatusCode, code: &str) -> Response {
    (status, Json(json!({ "detail": code, "code": code, "error": code }))).into_response()
}

fn host_id(raw: String) -> Result<i64, Response> {
    crate::util_parse::int_path("host_id", raw)
}

fn storage_error(what: &str, e: sqlx::Error) -> Response {
    tracing::error!("ssh inventory: {what}: {e}");
    internal_server_error()
}

/// Test and "Collect now" connect: refused while the inventory is switched off.
fn switched_off() -> Option<Response> {
    (!ssh::env_enabled()).then(|| refuse(StatusCode::SERVICE_UNAVAILABLE, "ssh_inventory_disabled"))
}

async fn settings_json(ctx: &AppContext) -> Value {
    json!({
        "enabled": collect::schedule_enabled(&ctx.pool).await,
        "interval_minutes": collect::interval_minutes(&ctx.pool).await,
        "default_interval_minutes": collect::DEFAULT_INTERVAL_MINUTES,
        "min_interval_minutes": collect::MIN_INTERVAL_MINUTES,
        "max_interval_minutes": collect::MAX_INTERVAL_MINUTES,
        "max_hosts": max_hosts(ctx.settings.lite),
        "env_enabled": ssh::env_enabled(),
        "job_active": collect::job_enabled(),
        // the address servers see Omnia from (authorized_keys `from=`), null: the detected one
        "from": onboarding::default_from(&ctx.pool).await,
        // session 20b-srv: the light performance reading (`perf_job`)
        "perf_enabled": perf_job::enabled(&ctx.pool).await,
        "perf_interval_minutes": perf_job::interval_minutes(&ctx.pool).await,
        "perf_min_interval_minutes": perf_job::MIN_INTERVAL_MINUTES,
        "perf_max_interval_minutes": perf_job::MAX_INTERVAL_MINUTES,
    })
}

/// `GET /api/host-inventory/ssh-settings`
pub async fn get_settings(State(ctx): State<AppContext>) -> Response {
    Json(settings_json(&ctx).await).into_response()
}

/// `PUT /api/host-inventory/ssh-settings`: `{"enabled": bool, "interval_minutes": 15..1440,
/// "from": "addresses"}`, each optional (the schedule; "Collect now" works either way). `from`:
/// the default `from=` list, empty or null goes back to the detected address.
pub async fn put_settings(State(ctx): State<AppContext>, ConnectInfo(peer): ConnectInfo<SocketAddr>, headers: HeaderMap, body: Bytes) -> Response {
    let Some(map) = body_map(&body) else { return detail(StatusCode::BAD_REQUEST, "body must be a JSON object") };
    let mut writes = Vec::new();
    match map.get("enabled") {
        None => {}
        Some(Value::Bool(b)) => writes.push((collect::ENABLED_KEY, b.to_string())),
        Some(_) => return refuse(StatusCode::BAD_REQUEST, "invalid_enabled"),
    }
    if let Some(v) = map.get("interval_minutes") {
        let Some(minutes) = v.as_i64().filter(|m| (collect::MIN_INTERVAL_MINUTES..=collect::MAX_INTERVAL_MINUTES).contains(m)) else {
            return refuse(StatusCode::BAD_REQUEST, "invalid_interval");
        };
        writes.push((collect::INTERVAL_KEY, minutes.to_string()));
    }
    match map.get("perf_enabled") {
        None => {}
        Some(Value::Bool(b)) => writes.push((perf_job::ENABLED_KEY, b.to_string())),
        Some(_) => return refuse(StatusCode::BAD_REQUEST, "invalid_enabled"),
    }
    if let Some(v) = map.get("perf_interval_minutes") {
        let Some(minutes) = v.as_i64().filter(|m| (perf_job::MIN_INTERVAL_MINUTES..=perf_job::MAX_INTERVAL_MINUTES).contains(m)) else {
            return refuse(StatusCode::BAD_REQUEST, "invalid_interval");
        };
        writes.push((perf_job::INTERVAL_KEY, minutes.to_string()));
    }
    match map.get("from") {
        None => {}
        Some(Value::Null) => writes.push((onboarding::FROM_KEY, String::new())),
        Some(Value::String(s)) if s.trim().is_empty() => writes.push((onboarding::FROM_KEY, String::new())),
        Some(Value::String(s)) => match onboarding::parse_from(s) {
            Ok(from) => writes.push((onboarding::FROM_KEY, from)),
            Err(code) => return refuse(StatusCode::BAD_REQUEST, code),
        },
        Some(_) => return refuse(StatusCode::BAD_REQUEST, "invalid_from"),
    }
    for (key, value) in &writes {
        if let Err(e) = crate::winrm::store_setting(&ctx.pool, key, value).await {
            return storage_error("setting not saved", e);
        }
    }
    let user = current_user(&ctx, peer, &headers, "/api/host-inventory/ssh-settings").await;
    tracing::info!("ssh inventory settings changed by {user}: {writes:?}");
    Json(settings_json(&ctx).await).into_response()
}

/// `GET /api/host-inventory/ssh-key?from=`: Omnia's public key (created on first use), its
/// fingerprint as `ssh-keygen -lf` prints it, the `authorized_keys` line to paste and the
/// preparation block per family, all for `from` (the address list the server sees Omnia from;
/// without it the installation's default, else the detected address). A `from` that is not a
/// list of addresses or networks is refused (`invalid_from`). The private key never leaves the server.
pub async fn get_key(State(ctx): State<AppContext>, Query(query): Query<HashMap<String, String>>) -> Response {
    let key = match ssh::own_key(&ctx.settings.project_root).await {
        Ok(key) => key,
        Err(e) => return refuse(StatusCode::SERVICE_UNAVAILABLE, e.code()),
    };
    let detected = crate::net_probe::local_ip_and_subnet().0;
    let default_from = onboarding::default_from(&ctx.pool).await;
    let from = match query.get("from") {
        Some(raw) => match onboarding::parse_from(raw) {
            Ok(from) => from,
            Err(code) => return refuse(StatusCode::BAD_REQUEST, code),
        },
        None => default_from.clone().or_else(|| detected.as_deref().and_then(|ip| onboarding::parse_from(ip).ok())).unwrap_or_default(),
    };
    let (line, prepare) = if from.is_empty() {
        (Value::Null, Value::Null)
    } else {
        let line = key.authorized_keys_line(&from);
        let mut blocks = Map::new();
        for family in onboarding::Family::ALL {
            match onboarding::prepare_block(family, &line) {
                Ok(block) => blocks.insert(family.code().to_string(), json!(block)),
                Err(code) => return refuse(StatusCode::BAD_REQUEST, code),
            };
        }
        (json!(line), Value::Object(blocks))
    };
    Json(json!({
        "public_key": key.public_line(),
        "fingerprint": key.public.sha256,
        "omnia_ip": detected,
        "default_from": default_from,
        "from": from,
        "account": onboarding::ACCOUNT,
        "authorized_keys_line": line,
        "prepare": prepare,
    }))
    .into_response()
}

const HOST_COLUMNS: &str = "h.id, h.name, h.address, h.port, h.username, h.auth, h.password_sealed IS NOT NULL AS password_stored, h.enabled, \
    h.host_key, h.host_key_sha256, h.pending_host_key, h.pending_host_key_sha256, h.created_at, h.created_by, h.last_collected_at, h.last_error, \
    h.from_address, m.collected_at AS snapshot_at, m.os_name";

fn host_json(row: &sqlx::sqlite::SqliteRow) -> Value {
    let mut v = Value::Object(row_to_object(row));
    let keys = {
        let key = |column: &str| v[column].as_str().and_then(ssh::HostKey::from_line);
        HostKeys { pinned: key("host_key"), pending: key("pending_host_key") }
    };
    let id = v["id"].as_i64().unwrap_or_default();
    v["host_key_state"] = json!(keys.state().code());
    v["key_state"] = json!(page_key_state(&keys));
    v["host_key_type"] = json!(keys.pinned.as_ref().map(|k| k.key_type.clone()));
    v["pending_host_key_type"] = json!(keys.pending.as_ref().map(|k| k.key_type.clone()));
    v["enabled"] = json!(v["enabled"].as_i64().unwrap_or(0) != 0);
    v["password_set"] = json!(v["auth"] == AUTH_PASSWORD && v["password_stored"].as_i64().unwrap_or(0) != 0);
    v["collecting"] = json!(collect::is_collecting(id));
    if let Some(obj) = v.as_object_mut() {
        for column in ["host_key", "pending_host_key", "password_stored"] {
            obj.remove(column);
        }
    }
    v
}

/// `GET /api/host-inventory/ssh-hosts`: every host with its key state and last collection.
pub async fn list_hosts(State(ctx): State<AppContext>) -> Response {
    let result = async {
        db::ensure_schema(&ctx.pool).await?;
        sqlx::query(&format!(
            "SELECT {HOST_COLUMNS} FROM ssh_hosts h LEFT JOIN host_inventory_meta m ON m.source_kind = '{SSH}' AND m.source_id = h.id \
             ORDER BY h.name COLLATE NOCASE, h.id"
        ))
        .fetch_all(&ctx.pool)
        .await
    }
    .await;
    match result {
        Ok(rows) => {
            let hosts: Vec<Value> = rows.iter().map(host_json).collect();
            Json(json!({ "status": "success", "settings": settings_json(&ctx).await, "count": hosts.len(), "hosts": hosts })).into_response()
        }
        Err(e) => storage_error("hosts not readable", e),
    }
}

fn unique_violation(e: &sqlx::Error) -> bool {
    matches!(e, sqlx::Error::Database(d) if d.is_unique_violation())
}

/// `POST /api/host-inventory/ssh-hosts`
pub async fn create_host(State(ctx): State<AppContext>, ConnectInfo(peer): ConnectInfo<SocketAddr>, headers: HeaderMap, body: Bytes) -> Response {
    let Some(map) = body_map(&body) else { return detail(StatusCode::BAD_REQUEST, "body must be a JSON object") };
    let input = match ssh_hosts::parse_host(&map, None) {
        Ok(input) => input,
        Err(code) => return refuse(StatusCode::BAD_REQUEST, code),
    };
    let user = current_user(&ctx, peer, &headers, "/api/host-inventory/ssh-hosts").await;
    let result = async {
        db::ensure_schema(&ctx.pool).await?;
        let count: i64 = sqlx::query_scalar("SELECT COUNT(*) FROM ssh_hosts").fetch_one(&ctx.pool).await?;
        if count >= max_hosts(ctx.settings.lite) {
            return Ok(None);
        }
        let id = sqlx::query(
            "INSERT INTO ssh_hosts (name, address, port, username, auth, password_sealed, enabled, created_at, created_by, from_address) \
             VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
        )
        .bind(&input.name)
        .bind(&input.address)
        .bind(i64::from(input.port))
        .bind(&input.username)
        .bind(input.auth)
        .bind(input.password.as_deref().map(crate::secret_box::seal))
        .bind(input.enabled)
        .bind(now_iso())
        .bind(&user)
        .bind(input.from.clone().flatten())
        .execute(&ctx.pool)
        .await?
        .last_insert_rowid();
        Ok::<_, sqlx::Error>(Some(id))
    }
    .await;
    match result {
        Ok(Some(id)) => {
            tracing::info!("ssh inventory host {id} added by {user}");
            Json(json!({ "status": "success", "id": id })).into_response()
        }
        Ok(None) => refuse(StatusCode::CONFLICT, "too_many_hosts"),
        Err(e) if unique_violation(&e) => refuse(StatusCode::CONFLICT, "duplicate_host"),
        Err(e) => storage_error("host not added", e),
    }
}

/// What an update did, or why not.
enum Updated {
    Done { moved: bool },
    NotFound,
    Refused(&'static str),
}

/// `PUT /api/host-inventory/ssh-hosts/:id`: an empty password keeps the stored one, a missing
/// `from` the stored one. A new address or port is another machine: its pinned key and its
/// snapshot are dropped.
pub async fn update_host(State(ctx): State<AppContext>, ConnectInfo(peer): ConnectInfo<SocketAddr>, headers: HeaderMap, Path(id): Path<String>, body: Bytes) -> Response {
    let id = match host_id(id) {
        Ok(id) => id,
        Err(r) => return r,
    };
    let Some(map) = body_map(&body) else { return detail(StatusCode::BAD_REQUEST, "body must be a JSON object") };
    let user = current_user(&ctx, peer, &headers, "/api/host-inventory/ssh-hosts").await;
    let result = async {
        db::ensure_schema(&ctx.pool).await?;
        let mut tx = ctx.pool.begin().await?;
        let stored: Option<(String, i64, bool)> =
            sqlx::query_as("SELECT address, port, password_sealed IS NOT NULL FROM ssh_hosts WHERE id = ?").bind(id).fetch_optional(&mut *tx).await?;
        let Some((address, port, password_stored)) = stored else { return Ok(Updated::NotFound) };
        let input = match ssh_hosts::parse_host(&map, Some(password_stored)) {
            Ok(input) => input,
            Err(code) => return Ok(Updated::Refused(code)),
        };
        let moved = input.address != address || i64::from(input.port) != port;
        sqlx::query(
            "UPDATE ssh_hosts SET name = ?, address = ?, port = ?, username = ?, auth = ?, enabled = ?, \
             password_sealed = CASE WHEN ? = 'key' THEN NULL ELSE COALESCE(?, password_sealed) END, \
             from_address = CASE WHEN ? THEN ? ELSE from_address END WHERE id = ?",
        )
        .bind(&input.name)
        .bind(&input.address)
        .bind(i64::from(input.port))
        .bind(&input.username)
        .bind(input.auth)
        .bind(input.enabled)
        .bind(input.auth)
        .bind(input.password.as_deref().map(crate::secret_box::seal))
        .bind(input.from.is_some())
        .bind(input.from.clone().flatten())
        .bind(id)
        .execute(&mut *tx)
        .await?;
        if moved {
            sqlx::query(
                "UPDATE ssh_hosts SET host_key = NULL, host_key_sha256 = NULL, pending_host_key = NULL, pending_host_key_sha256 = NULL, \
                 last_error = NULL, last_collected_at = NULL WHERE id = ?",
            )
            .bind(id)
            .execute(&mut *tx)
            .await?;
            snapshot::delete_rows(&mut tx, SSH, id).await?;
            super::port_watch::forget(&mut tx, SSH, id).await?;
        }
        tx.commit().await?;
        Ok::<_, sqlx::Error>(Updated::Done { moved })
    }
    .await;
    match result {
        Ok(Updated::Done { moved }) => {
            if moved {
                if let Err(e) = ssh_hosts::write_known_hosts(&ctx.pool, &ctx.settings.project_root).await {
                    return storage_error("known_hosts not rewritten", e);
                }
            }
            tracing::info!("ssh inventory host {id} changed by {user} (new address: {moved})");
            Json(json!({ "status": "success", "id": id, "host_key_reset": moved })).into_response()
        }
        Ok(Updated::NotFound) => refuse(StatusCode::NOT_FOUND, "host_not_found"),
        Ok(Updated::Refused(code)) => refuse(StatusCode::BAD_REQUEST, code),
        Err(e) if unique_violation(&e) => refuse(StatusCode::CONFLICT, "duplicate_host"),
        Err(e) => storage_error("host not changed", e),
    }
}

/// `DELETE /api/host-inventory/ssh-hosts/:id`: the host, its snapshot and its accepted key.
pub async fn delete_host(State(ctx): State<AppContext>, ConnectInfo(peer): ConnectInfo<SocketAddr>, headers: HeaderMap, Path(id): Path<String>) -> Response {
    let id = match host_id(id) {
        Ok(id) => id,
        Err(r) => return r,
    };
    let user = current_user(&ctx, peer, &headers, "/api/host-inventory/ssh-hosts").await;
    let result = async {
        db::ensure_schema(&ctx.pool).await?;
        let mut tx = ctx.pool.begin().await?;
        snapshot::delete_rows(&mut tx, SSH, id).await?;
        super::port_watch::forget(&mut tx, SSH, id).await?;
        let removed = sqlx::query("DELETE FROM ssh_hosts WHERE id = ?").bind(id).execute(&mut *tx).await?.rows_affected();
        tx.commit().await?;
        if removed == 1 {
            crate::vuln::host_check::forget_ssh_host(&ctx.pool, id).await?;
            crate::server_history::delete_server(&ctx.pool, crate::server_history::ServerSource::Ssh, &id.to_string()).await?;
            // a file that cannot be rewritten keeps a key nothing uses any more (logged)
            let _ = ssh_hosts::write_known_hosts(&ctx.pool, &ctx.settings.project_root).await?;
        }
        Ok::<_, sqlx::Error>(removed)
    }
    .await;
    match result {
        Ok(1) => {
            tracing::info!("ssh inventory host {id} removed by {user}");
            Json(json!({ "status": "success", "id": id })).into_response()
        }
        Ok(_) => refuse(StatusCode::NOT_FOUND, "host_not_found"),
        Err(e) => storage_error("host not removed", e),
    }
}

/// The three states the pages show: a key read but not yet accepted is still `unknown`.
fn page_key_state(keys: &HostKeys) -> &'static str {
    match keys.state() {
        KeyState::Pinned => "pinned",
        KeyState::Changed => "changed",
        KeyState::Unknown | KeyState::AwaitingAcceptance => "unknown",
    }
}

fn keys_json(keys: &HostKeys) -> Value {
    json!({
        "key_state": page_key_state(keys),
        "host_key_state": keys.state().code(),
        "host_key_sha256": keys.pinned.as_ref().map(|k| k.sha256.clone()),
        "pending_host_key_sha256": keys.pending.as_ref().map(|k| k.sha256.clone()),
        "pending_host_key_type": keys.pending.as_ref().map(|k| k.key_type.clone()),
    })
}

/// The login of "Test connection" with an accepted key: the fixed `cat /etc/os-release`.
async fn test_login(ctx: &AppContext, host: &ssh_hosts::Host, keys: &HostKeys) -> Result<Result<(), SshError>, sqlx::Error> {
    if let Err(e) = keys.may_collect() {
        return Ok(Err(e));
    }
    let target = match collect::target_of(&ctx.settings.project_root, host).await {
        Ok(target) => target,
        Err(e) => return Ok(Err(e)),
    };
    let known_hosts = match ssh_hosts::write_known_hosts(&ctx.pool, &ctx.settings.project_root).await? {
        Ok(path) => path,
        Err(e) => return Ok(Err(e)),
    };
    Ok(ssh::run(&target, &known_hosts, ssh::Command::OsRelease).await.map(|_| ()))
}

/// `POST /api/host-inventory/ssh-hosts/:id/test`: reads the server's host key (`ssh-keyscan`) and
/// shows its fingerprint. A key that differs from the accepted one waits for an Admin; with the
/// accepted key, one login runs the fixed `cat /etc/os-release`. The stored collection state is
/// not touched. A failed test answers 200 with `ok: false` and the error code, finer than a
/// collection's (`onboarding::explain`: `port_closed`, `no_ssh_banner`, `auth_refused`).
/// Connection tests running at once (keyscan + login, up to ~50 s each): more are refused.
const MAX_PARALLEL_TESTS: usize = 4;
static TEST_SLOTS: tokio::sync::Semaphore = tokio::sync::Semaphore::const_new(MAX_PARALLEL_TESTS);

pub async fn test_host(State(ctx): State<AppContext>, ConnectInfo(peer): ConnectInfo<SocketAddr>, headers: HeaderMap, Path(id): Path<String>) -> Response {
    let id = match host_id(id) {
        Ok(id) => id,
        Err(r) => return r,
    };
    if let Some(off) = switched_off() {
        return off;
    }
    let Ok(_slot) = TEST_SLOTS.try_acquire() else {
        return refuse(StatusCode::TOO_MANY_REQUESTS, "too_many_collections");
    };
    let user = current_user(&ctx, peer, &headers, "/api/host-inventory/ssh-hosts").await;
    tracing::info!("ssh inventory host {id}: connection test started by {user}");
    let result = async {
        db::ensure_schema(&ctx.pool).await?;
        let Some(host) = ssh_hosts::load(&ctx.pool, id).await? else { return Ok(None) };
        let seen = match ssh::keyscan(&host.address, host.port).await {
            Ok(seen) => seen,
            Err(e) => {
                let mut answer = keys_json(&host.keys);
                answer["ok"] = json!(false);
                answer["error"] = json!(onboarding::explain(e, &host).await);
                return Ok(Some(answer));
            }
        };
        let keys = host.keys.observe(&seen);
        if keys != host.keys && !ssh_hosts::store_keys(&ctx.pool, &host, &keys).await? {
            // accepted or edited meanwhile: answer with what is stored now
            return Ok(ssh_hosts::load(&ctx.pool, id).await?.map(|now| {
                let mut answer = keys_json(&now.keys);
                answer["ok"] = json!(false);
                answer["error"] = json!("fingerprint_mismatch");
                answer
            }));
        }
        let login = test_login(&ctx, &host, &keys).await?;
        let mut answer = keys_json(&keys);
        answer["fingerprint"] = json!(seen[0].sha256);
        answer["key_type"] = json!(seen[0].key_type);
        answer["ok"] = json!(login.is_ok());
        answer["error"] = match login {
            Ok(()) => Value::Null,
            Err(e) => json!(onboarding::explain(e, &host).await),
        };
        Ok::<_, sqlx::Error>(Some(answer))
    }
    .await;
    match result {
        Ok(Some(answer)) => Json(answer).into_response(),
        Ok(None) => refuse(StatusCode::NOT_FOUND, "host_not_found"),
        Err(e) => storage_error("test not stored", e),
    }
}

/// `POST /api/host-inventory/ssh-hosts/:id/accept-key`: `{"fingerprint": "SHA256:..."}` (also
/// read as `sha256`), the fingerprint the Admin was shown. Only the key waiting with that
/// fingerprint is accepted.
pub async fn accept_key(State(ctx): State<AppContext>, ConnectInfo(peer): ConnectInfo<SocketAddr>, headers: HeaderMap, Path(id): Path<String>, body: Bytes) -> Response {
    let id = match host_id(id) {
        Ok(id) => id,
        Err(r) => return r,
    };
    let given = body_map(&body).and_then(|m| ["fingerprint", "sha256"].iter().find_map(|k| m.get(*k).and_then(Value::as_str).map(str::to_string)));
    let Some(sha256) = given else {
        return refuse(StatusCode::BAD_REQUEST, "fingerprint_required");
    };
    let user = current_user(&ctx, peer, &headers, "/api/host-inventory/ssh-hosts").await;
    let result = async {
        db::ensure_schema(&ctx.pool).await?;
        let Some(host) = ssh_hosts::load(&ctx.pool, id).await? else { return Ok(Err("host_not_found")) };
        let keys = match host.keys.accept(&sha256) {
            Ok(keys) => keys,
            Err(code) => return Ok(Err(code)),
        };
        if !ssh_hosts::store_keys(&ctx.pool, &host, &keys).await? {
            // the key or the address changed since it was read: the Admin tests again
            return Ok(Err("fingerprint_mismatch"));
        }
        sqlx::query("UPDATE ssh_hosts SET last_error = NULL WHERE id = ? AND last_error IN ('host_key_unknown', 'host_key_changed')").bind(id).execute(&ctx.pool).await?;
        if let Err(e) = ssh_hosts::write_known_hosts(&ctx.pool, &ctx.settings.project_root).await? {
            // stored as accepted; the next collection rewrites the file before connecting
            tracing::warn!("ssh inventory host {id}: known_hosts not written now: {}", e.code());
        }
        Ok::<_, sqlx::Error>(Ok(keys))
    }
    .await;
    match result {
        Ok(Ok(keys)) => {
            let fingerprint = keys.pinned.as_ref().map(|k| k.sha256.clone()).unwrap_or_default();
            tracing::info!("ssh inventory host {id}: host key {fingerprint} accepted by {user}");
            let mut answer = keys_json(&keys);
            answer["status"] = json!("success");
            Json(answer).into_response()
        }
        Ok(Err("host_not_found")) => refuse(StatusCode::NOT_FOUND, "host_not_found"),
        Ok(Err(code)) => refuse(StatusCode::CONFLICT, code),
        Err(e) => storage_error("host key not stored", e),
    }
}

/// `POST /api/host-inventory/ssh-hosts/:id/collect`: starts a collection in the background
/// (202); the host list shows `collecting` and then the result.
pub async fn collect_now(State(ctx): State<AppContext>, ConnectInfo(peer): ConnectInfo<SocketAddr>, headers: HeaderMap, Path(id): Path<String>) -> Response {
    let id = match host_id(id) {
        Ok(id) => id,
        Err(r) => return r,
    };
    if let Some(off) = switched_off() {
        return off;
    }
    let exists = async {
        db::ensure_schema(&ctx.pool).await?;
        sqlx::query_scalar::<_, i64>("SELECT id FROM ssh_hosts WHERE id = ?").bind(id).fetch_optional(&ctx.pool).await
    }
    .await;
    match exists {
        Ok(Some(_)) => {}
        Ok(None) => return refuse(StatusCode::NOT_FOUND, "host_not_found"),
        Err(e) => return storage_error("host not readable", e),
    }
    match collect::start(&ctx, id) {
        Ok(()) => {
            let user = current_user(&ctx, peer, &headers, "/api/host-inventory/ssh-hosts").await;
            tracing::info!("ssh inventory host {id}: collection started by {user}");
            (StatusCode::ACCEPTED, Json(json!({ "status": "started", "id": id }))).into_response()
        }
        Err("already_collecting") => refuse(StatusCode::CONFLICT, "already_collecting"),
        Err(code) => refuse(StatusCode::TOO_MANY_REQUESTS, code),
    }
}
