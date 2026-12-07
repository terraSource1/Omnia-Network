// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Salvatore Lombardo (TerraSource)
//! Part A routes under `/api/agent-shield/` (Admin only). Contract: spec §API.
//!
//! Errors are `{"detail": "<code>"}` with snake_case codes (translated by the view as
//! `agent_shield.error.<code>`). Lists: `GET agents` and `GET agents/:id/versions` return JSON
//! arrays; `GET audit` returns `{rows, has_more}` (newest first, page with `before_id`).

use super::{audit_chain, integrity, inventory, tokens, vault};
use crate::context::AppContext;
use crate::scope::Scope;
use axum::body::Bytes;
use axum::extract::multipart::{Field, MultipartRejection};
use axum::extract::{DefaultBodyLimit, Multipart, Path, Query, State};
use axum::http::StatusCode;
use axum::response::{IntoResponse, Response};
use axum::routing::{get, post};
use axum::{Json, Router};
use serde_json::{json, Value};
use std::collections::HashMap;
use std::io::Write;

/// Body cap of the upload route: the archive plus room for the multipart framing.
pub const UPLOAD_BODY_LIMIT: usize = (vault::archive::LIMITS.max_compressed + crate::http_limits::MULTIPART_OVERHEAD) as usize;
pub const AUDIT_PAGE_DEFAULT: i64 = 100;
pub const AUDIT_PAGE_MAX: i64 = 200;
const ALERT_TYPES: [&str; 5] = ["AGENT_TAMPERED", "AGENT_SANDBOX_VIOLATION", "AGENT_INJECTION_SUSPECTED", "AGENT_EGRESS_BLOCKED", "AGENT_LIMIT_EXCEEDED"];

pub fn routes() -> Router<AppContext> {
    Router::new()
        .route("/api/agent-shield/agents", get(list_agents).post(create_agent))
        .route("/api/agent-shield/agents/:id", get(get_agent).put(update_agent).delete(delete_agent))
        .route("/api/agent-shield/agents/:id/versions", get(list_versions).post(upload_version).layer(DefaultBodyLimit::max(UPLOAD_BODY_LIMIT)))
        .route("/api/agent-shield/agents/:id/versions/:vid/activate", post(activate_version))
        .route("/api/agent-shield/agents/:id/verify", post(verify_agent))
        .route("/api/agent-shield/audit", get(list_audit))
        .route("/api/agent-shield/audit/verify", get(verify_audit))
        .route("/api/agent-shield/summary", get(summary))
}

fn fail(status: StatusCode, code: &str) -> Response {
    (status, Json(json!({ "detail": code }))).into_response()
}

fn db_error(e: impl std::fmt::Display) -> Response {
    tracing::error!("Agent Shield: database error: {e}");
    fail(StatusCode::INTERNAL_SERVER_ERROR, "database_error")
}

/// Who acts: the session's user, or `console` for the local console.
fn actor(scope: &Scope) -> String {
    if scope.username.is_empty() { "console".into() } else { scope.username.clone() }
}

fn now() -> String {
    chrono::Utc::now().to_rfc3339_opts(chrono::SecondsFormat::Secs, true)
}

async fn audit(ctx: &AppContext, agent_id: Option<i64>, kind: &str, actor: &str, detail: Value) {
    if let Err(e) = audit_chain::record(&ctx.pool, agent_id, kind, actor, &detail).await {
        tracing::error!("Agent Shield audit not written: {e}");
    }
}

fn parse_id(raw: &str) -> Option<i64> {
    raw.parse::<i64>().ok().filter(|id| *id > 0)
}

/// The agent row of a path id, or the 404 answer.
async fn agent_of(ctx: &AppContext, raw: &str) -> Result<inventory::AgentRow, Response> {
    let Some(id) = parse_id(raw) else { return Err(fail(StatusCode::NOT_FOUND, "agent_not_found")) };
    match inventory::load(&ctx.pool, id).await {
        Ok(Some(row)) => Ok(row),
        Ok(None) => Err(fail(StatusCode::NOT_FOUND, "agent_not_found")),
        Err(e) => Err(db_error(e)),
    }
}

fn json_body(body: &Bytes) -> Result<Value, Response> {
    serde_json::from_slice(body).map_err(|_| fail(StatusCode::BAD_REQUEST, "invalid_json"))
}

/// The answer with the agent as it is now (its stored `risk` refreshed on the way).
async fn agent_response(ctx: &AppContext, id: i64, status: StatusCode) -> Response {
    match inventory::get_json(&ctx.pool, id).await {
        Ok(Some(agent)) => {
            if let Some(risk) = agent["risk"].as_str() {
                let _ = sqlx::query("UPDATE shield_agents SET risk = ? WHERE id = ?").bind(risk).bind(id).execute(&ctx.pool).await;
            }
            (status, Json(agent)).into_response()
        }
        Ok(None) => fail(StatusCode::NOT_FOUND, "agent_not_found"),
        Err(e) => db_error(e),
    }
}

async fn name_taken(ctx: &AppContext, name: &str, except: i64) -> Result<bool, sqlx::Error> {
    let row: Option<(i64,)> =
        sqlx::query_as("SELECT id FROM shield_agents WHERE name = ? COLLATE NOCASE AND id != ?").bind(name).bind(except).fetch_optional(&ctx.pool).await?;
    Ok(row.is_some())
}

pub async fn list_agents(State(ctx): State<AppContext>) -> Response {
    match inventory::list(&ctx.pool).await {
        Ok(agents) => Json(Value::Array(agents)).into_response(),
        Err(e) => db_error(e),
    }
}

pub async fn get_agent(State(ctx): State<AppContext>, Path(id): Path<String>) -> Response {
    match agent_of(&ctx, &id).await {
        Ok(row) => agent_response(&ctx, row.id, StatusCode::OK).await,
        Err(response) => response,
    }
}

pub async fn create_agent(State(ctx): State<AppContext>, scope: Scope, body: Bytes) -> Response {
    let body = match json_body(&body) {
        Ok(body) => body,
        Err(response) => return response,
    };
    let input = match inventory::parse_input(&body, true) {
        Ok(input) => input,
        Err(code) => return fail(StatusCode::BAD_REQUEST, code),
    };
    if let Err(e) = inventory::ensure_schema(&ctx.pool).await {
        return db_error(e);
    }
    let name = input.name.clone().unwrap_or_default();
    match name_taken(&ctx, &name, 0).await {
        Ok(true) => return fail(StatusCode::CONFLICT, "name_taken"),
        Ok(false) => {}
        Err(e) => return db_error(e),
    }
    let kind = input.kind.clone().unwrap_or_default();
    let command = if kind == "managed" { input.entry_command.clone().unwrap_or_default() } else { Vec::new() };
    let (who, at) = (actor(&scope), now());
    let inserted = sqlx::query(
        "INSERT INTO shield_agents (name, kind, owner, vendor, description, runs_where, data_access, permissions, review_due, entry_command, \
         mem_limit_mb, nproc_limit, max_runtime_min, created_at, created_by, updated_at) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
    )
    .bind(&name)
    .bind(&kind)
    .bind(input.owner.unwrap_or_default())
    .bind(input.vendor.unwrap_or_default())
    .bind(input.description.unwrap_or_default())
    .bind(input.runs_where.unwrap_or_default())
    .bind(input.data_access.unwrap_or_default().join(","))
    .bind(input.permissions.unwrap_or_default().join(","))
    .bind(input.review_due.flatten())
    .bind(serde_json::to_string(&command).unwrap_or_else(|_| "[]".into()))
    .bind(input.mem_limit_mb.unwrap_or(512))
    .bind(input.nproc_limit.unwrap_or(64))
    .bind(input.max_runtime_min.unwrap_or(0))
    .bind(&at)
    .bind(&who)
    .bind(&at)
    .execute(&ctx.pool)
    .await;
    let id = match inserted {
        Ok(done) => done.last_insert_rowid(),
        Err(e) if e.to_string().contains("UNIQUE") => return fail(StatusCode::CONFLICT, "name_taken"),
        Err(e) => return db_error(e),
    };
    audit(&ctx, Some(id), "agent_created", &who, json!({"name": name, "kind": kind})).await;
    agent_response(&ctx, id, StatusCode::CREATED).await
}

pub async fn update_agent(State(ctx): State<AppContext>, scope: Scope, Path(id): Path<String>, body: Bytes) -> Response {
    let row = match agent_of(&ctx, &id).await {
        Ok(row) => row,
        Err(response) => return response,
    };
    let body = match json_body(&body) {
        Ok(body) => body,
        Err(response) => return response,
    };
    let input = match inventory::parse_input(&body, false) {
        Ok(input) => input,
        Err(code) => return fail(StatusCode::BAD_REQUEST, code),
    };
    if input.kind.as_ref().is_some_and(|k| *k != row.kind) {
        return fail(StatusCode::CONFLICT, "kind_locked");
    }
    if let Some(name) = &input.name {
        match name_taken(&ctx, name, row.id).await {
            Ok(true) => return fail(StatusCode::CONFLICT, "name_taken"),
            Ok(false) => {}
            Err(e) => return db_error(e),
        }
    }
    let command = if row.kind == "managed" { input.entry_command.as_ref().map(|c| serde_json::to_string(c).unwrap_or_else(|_| "[]".into())) } else { None };
    let fields: Vec<&str> = body.as_object().map(|o| o.keys().map(String::as_str).filter(|k| *k != "kind").collect()).unwrap_or_default();
    let updated = sqlx::query(
        "UPDATE shield_agents SET name = COALESCE(?, name), owner = COALESCE(?, owner), vendor = COALESCE(?, vendor), \
         description = COALESCE(?, description), runs_where = COALESCE(?, runs_where), data_access = COALESCE(?, data_access), \
         permissions = COALESCE(?, permissions), review_due = CASE WHEN ? THEN ? ELSE review_due END, entry_command = COALESCE(?, entry_command), \
         mem_limit_mb = COALESCE(?, mem_limit_mb), nproc_limit = COALESCE(?, nproc_limit), max_runtime_min = COALESCE(?, max_runtime_min), \
         updated_at = ? WHERE id = ?",
    )
    .bind(&input.name)
    .bind(&input.owner)
    .bind(&input.vendor)
    .bind(&input.description)
    .bind(&input.runs_where)
    .bind(input.data_access.as_ref().map(|d| d.join(",")))
    .bind(input.permissions.as_ref().map(|p| p.join(",")))
    .bind(input.review_due.is_some())
    .bind(input.review_due.clone().flatten())
    .bind(command)
    .bind(input.mem_limit_mb)
    .bind(input.nproc_limit)
    .bind(input.max_runtime_min)
    .bind(now())
    .bind(row.id)
    .execute(&ctx.pool)
    .await;
    match updated {
        Ok(_) => {}
        Err(e) if e.to_string().contains("UNIQUE") => return fail(StatusCode::CONFLICT, "name_taken"),
        Err(e) => return db_error(e),
    }
    audit(&ctx, Some(row.id), "agent_updated", &actor(&scope), json!({"fields": fields})).await;
    agent_response(&ctx, row.id, StatusCode::OK).await
}

pub async fn delete_agent(State(ctx): State<AppContext>, scope: Scope, Path(id): Path<String>) -> Response {
    let row = match agent_of(&ctx, &id).await {
        Ok(row) => row,
        Err(response) => return response,
    };
    match integrity::active_run(&ctx, row.id).await {
        Ok(Some(_)) => return fail(StatusCode::CONFLICT, "agent_running"),
        Ok(None) if ["running", "starting"].contains(&row.status.as_str()) => return fail(StatusCode::CONFLICT, "agent_running"),
        Ok(None) => {}
        Err(e) => return db_error(e),
    }
    let deleted = async {
        let mut tx = ctx.pool.begin().await?;
        for table in ["shield_versions", "shield_egress", "shield_upstreams", "shield_tool_rules", "shield_guard_requests", "shield_runs"] {
            sqlx::query(&format!("DELETE FROM {table} WHERE agent_id = ?")).bind(row.id).execute(&mut *tx).await?;
        }
        sqlx::query("DELETE FROM shield_agents WHERE id = ?").bind(row.id).execute(&mut *tx).await?;
        tx.commit().await
    }
    .await;
    if let Err(e) = deleted {
        return db_error(e);
    }
    tokens::revoke_agent(row.id);
    let (settings, agent_id) = (ctx.settings.clone(), row.id);
    match tokio::task::spawn_blocking(move || vault::remove_agent_files(&settings, agent_id)).await {
        Ok(Ok(())) => {}
        Ok(Err(e)) => tracing::warn!("Agent Shield: files of deleted agent {agent_id} not removed: {e}"),
        Err(e) => tracing::warn!("Agent Shield: files of deleted agent {agent_id} not removed: {e}"),
    }
    audit(&ctx, Some(row.id), "agent_deleted", &actor(&scope), json!({"name": row.name})).await;
    Json(json!({"ok": true})).into_response()
}

pub async fn list_versions(State(ctx): State<AppContext>, Path(id): Path<String>) -> Response {
    let row = match agent_of(&ctx, &id).await {
        Ok(row) => row,
        Err(response) => return response,
    };
    match vault::list_versions(&ctx.pool, row.id).await {
        Ok(versions) => Json(versions.iter().map(|v| v.to_json(row.current_version_id)).collect::<Vec<_>>()).into_response(),
        Err(e) => db_error(e),
    }
}

/// Removes an upload's temporary file however the request ends.
struct TempFile(std::path::PathBuf);

impl Drop for TempFile {
    fn drop(&mut self) {
        let _ = std::fs::remove_file(&self.0);
    }
}

fn multipart_failure(e: &axum::extract::multipart::MultipartError) -> Response {
    if crate::http_limits::multipart_error_status(e) == StatusCode::PAYLOAD_TOO_LARGE {
        fail(StatusCode::PAYLOAD_TOO_LARGE, "archive_too_large")
    } else {
        fail(StatusCode::BAD_REQUEST, "upload_failed")
    }
}

/// The `note` field: at most `MAX_NOTE_CHARS` characters of text.
async fn read_note(field: &mut Field<'_>) -> Result<String, Response> {
    let mut bytes = Vec::new();
    while let Some(chunk) = field.chunk().await.map_err(|e| multipart_failure(&e))? {
        bytes.extend_from_slice(&chunk);
        if bytes.len() > vault::MAX_NOTE_CHARS * 4 {
            return Err(fail(StatusCode::BAD_REQUEST, "field_too_long"));
        }
    }
    let note = String::from_utf8(bytes).map_err(|_| fail(StatusCode::BAD_REQUEST, "invalid_text"))?;
    let note = note.trim().to_string();
    if note.chars().count() > vault::MAX_NOTE_CHARS {
        return Err(fail(StatusCode::BAD_REQUEST, "field_too_long"));
    }
    if note.chars().any(|c| c.is_control() && c != '\n') {
        return Err(fail(StatusCode::BAD_REQUEST, "invalid_text"));
    }
    Ok(note)
}

/// Streams the `archive` field to an owner-only file in the vault folder, within the cap.
async fn receive_archive(ctx: &AppContext, agent_id: i64, field: &mut Field<'_>) -> Result<TempFile, Response> {
    let (path, mut file) = vault::upload_temp(&ctx.settings, agent_id).map_err(|e| {
        tracing::error!("Agent Shield: upload not stored: {e}");
        fail(StatusCode::INTERNAL_SERVER_ERROR, "vault_write_failed")
    })?;
    let temp = TempFile(path);
    let mut total = 0u64;
    while let Some(chunk) = field.chunk().await.map_err(|e| multipart_failure(&e))? {
        total += chunk.len() as u64;
        if total > vault::archive::LIMITS.max_compressed {
            return Err(fail(StatusCode::PAYLOAD_TOO_LARGE, "archive_too_large"));
        }
        file.write_all(&chunk).map_err(|e| {
            tracing::error!("Agent Shield: upload not stored: {e}");
            fail(StatusCode::INTERNAL_SERVER_ERROR, "vault_write_failed")
        })?;
    }
    file.sync_all().map_err(|_| fail(StatusCode::INTERNAL_SERVER_ERROR, "vault_write_failed"))?;
    Ok(temp)
}

/// Multipart: `archive` (zip, at most 50 MB) and an optional `note`. Only for managed agents.
pub async fn upload_version(State(ctx): State<AppContext>, scope: Scope, Path(id): Path<String>, multipart: Result<Multipart, MultipartRejection>) -> Response {
    let row = match agent_of(&ctx, &id).await {
        Ok(row) => row,
        Err(response) => return response,
    };
    if row.kind != "managed" {
        return fail(StatusCode::CONFLICT, "not_managed");
    }
    let Ok(mut multipart) = multipart else { return fail(StatusCode::BAD_REQUEST, "archive_missing") };
    let (mut archive, mut note) = (None, String::new());
    loop {
        let mut field = match multipart.next_field().await {
            Ok(Some(field)) => field,
            Ok(None) => break,
            Err(e) => return multipart_failure(&e),
        };
        let received = match field.name() {
            Some("archive") if archive.is_some() => Err(fail(StatusCode::BAD_REQUEST, "archive_multiple")),
            Some("archive") => receive_archive(&ctx, row.id, &mut field).await.map(|temp| archive = Some(temp)),
            Some("note") => read_note(&mut field).await.map(|text| note = text),
            // anything else is read and dropped (the body limit bounds it)
            _ => loop {
                match field.chunk().await {
                    Ok(Some(_)) => {}
                    Ok(None) => break Ok(()),
                    Err(e) => break Err(multipart_failure(&e)),
                }
            },
        };
        if let Err(response) = received {
            return response;
        }
    }
    let Some(temp) = archive else { return fail(StatusCode::BAD_REQUEST, "archive_missing") };
    match vault::store_upload(&ctx, row.id, &temp.0, &note, &actor(&scope)).await {
        Ok(version) => (StatusCode::CREATED, Json(version.to_json(Some(version.id)))).into_response(),
        Err(e) if e.code == "vault_write_failed" => {
            tracing::error!("Agent Shield: version of agent {} not stored: {}", row.id, e.detail);
            fail(StatusCode::INTERNAL_SERVER_ERROR, e.code)
        }
        Err(e) => {
            tracing::info!("Agent Shield: archive for agent {} refused: {} ({})", row.id, e.code, e.detail);
            let status = if e.code == "archive_too_large" { StatusCode::PAYLOAD_TOO_LARGE } else { StatusCode::BAD_REQUEST };
            fail(status, e.code)
        }
    }
}

pub async fn activate_version(State(ctx): State<AppContext>, scope: Scope, Path((id, vid)): Path<(String, String)>) -> Response {
    let row = match agent_of(&ctx, &id).await {
        Ok(row) => row,
        Err(response) => return response,
    };
    let Some(vid) = parse_id(&vid) else { return fail(StatusCode::NOT_FOUND, "version_not_found") };
    let version = match vault::load_version(&ctx.pool, row.id, vid).await {
        Ok(Some(version)) => version,
        Ok(None) => return fail(StatusCode::NOT_FOUND, "version_not_found"),
        Err(e) => return db_error(e),
    };
    if let Err(code) = vault::check_manifest(&ctx.settings.project_root, &version) {
        if vault::is_tamper(code) {
            integrity::report_failure(&ctx, row.id, "vault", code, false).await;
            return fail(StatusCode::CONFLICT, code);
        }
        return fail(StatusCode::INTERNAL_SERVER_ERROR, code);
    }
    if let Err(e) = sqlx::query("UPDATE shield_agents SET current_version_id = ?, updated_at = ? WHERE id = ?").bind(vid).bind(now()).bind(row.id).execute(&ctx.pool).await {
        return db_error(e);
    }
    let detail = json!({"version_no": version.version_no, "previous_version_no": row.version_no});
    audit(&ctx, Some(row.id), "version_activated", &actor(&scope), detail).await;
    agent_response(&ctx, row.id, StatusCode::OK).await
}

/// Checks the stored current version and, while a run is active, its app folder. A failure is
/// reported (audit, threat); a failing app folder, or a tampered version the run was started
/// from, also kills the agent.
pub async fn verify_agent(State(ctx): State<AppContext>, scope: Scope, Path(id): Path<String>) -> Response {
    let row = match agent_of(&ctx, &id).await {
        Ok(row) => row,
        Err(response) => return response,
    };
    if row.kind != "managed" {
        return fail(StatusCode::CONFLICT, "not_managed");
    }
    let Some(version_id) = row.current_version_id else { return fail(StatusCode::CONFLICT, "no_version") };
    let stored = vault::verify_stored(&ctx, row.id, version_id).await;
    if let Err(code) = stored {
        if !vault::is_tamper(code) {
            return fail(StatusCode::INTERNAL_SERVER_ERROR, code);
        }
    }
    let run = match integrity::active_run(&ctx, row.id).await {
        Ok(run) => run,
        Err(e) => return db_error(e),
    };
    let app = match run {
        Some((run_id, run_version)) => match integrity::check_run(&ctx, row.id, run_id, run_version).await {
            Ok(result) => Some(result),
            Err(e) => return db_error(e),
        },
        None => None,
    };
    let app_failure = app.clone().flatten();
    let vault_state = if stored.is_ok() { "ok" } else { "failed" };
    let app_state = match &app {
        None => "not_running",
        Some(None) => "ok",
        Some(Some(_)) => "failed",
    };
    let reason = app_failure.clone().or_else(|| stored.err().map(str::to_string));
    match (&app_failure, stored) {
        (Some(reason), _) => integrity::report_failure(&ctx, row.id, "app_dir", reason, true).await,
        (None, Err(code)) => {
            let run_uses_it = run.is_some_and(|(_, v)| v == version_id);
            integrity::report_failure(&ctx, row.id, "vault", code, run_uses_it).await;
        }
        (None, Ok(())) => {
            if let Err(e) = integrity::mark_ok(&ctx, row.id).await {
                return db_error(e);
            }
            let detail = json!({"version_no": row.version_no, "app_dir": app_state});
            audit(&ctx, Some(row.id), "integrity_ok", &actor(&scope), detail).await;
        }
    }
    Json(json!({"ok": reason.is_none(), "vault": vault_state, "app_dir": app_state, "reason": reason})).into_response()
}

fn query_number(params: &HashMap<String, String>, key: &str) -> Result<Option<i64>, Response> {
    match params.get(key).map(|v| v.trim()).filter(|v| !v.is_empty()) {
        None => Ok(None),
        Some(v) => v.parse::<i64>().map(Some).map_err(|_| fail(StatusCode::BAD_REQUEST, "invalid_query")),
    }
}

/// `?agent_id=&kind=&before_id=&limit=` (at most 200), newest first.
pub async fn list_audit(State(ctx): State<AppContext>, Query(params): Query<HashMap<String, String>>) -> Response {
    let parsed = (|| Ok::<_, Response>((query_number(&params, "agent_id")?, query_number(&params, "before_id")?, query_number(&params, "limit")?)))();
    let (agent_id, before_id, limit) = match parsed {
        Ok(values) => values,
        Err(response) => return response,
    };
    let limit = limit.unwrap_or(AUDIT_PAGE_DEFAULT);
    if !(1..=AUDIT_PAGE_MAX).contains(&limit) {
        return fail(StatusCode::BAD_REQUEST, "invalid_query");
    }
    let kind = params.get("kind").map(|k| k.trim()).filter(|k| !k.is_empty());
    if kind.is_some_and(|k| k.len() > 40 || !k.bytes().all(|b| b.is_ascii_lowercase() || b == b'_')) {
        return fail(StatusCode::BAD_REQUEST, "invalid_query");
    }
    if let Err(e) = super::db::ensure_schema(&ctx.pool).await {
        return db_error(e);
    }
    let rows: Result<Vec<(i64, String, Option<i64>, String, String, String)>, _> = sqlx::query_as(
        "SELECT id, at, agent_id, kind, actor, detail_json FROM shield_audit \
         WHERE (? IS NULL OR agent_id = ?) AND (? IS NULL OR kind = ?) AND (? IS NULL OR id < ?) ORDER BY id DESC LIMIT ?",
    )
    .bind(agent_id)
    .bind(agent_id)
    .bind(kind)
    .bind(kind)
    .bind(before_id)
    .bind(before_id)
    .bind(limit + 1)
    .fetch_all(&ctx.pool)
    .await;
    let mut rows = match rows {
        Ok(rows) => rows,
        Err(e) => return db_error(e),
    };
    let has_more = rows.len() as i64 > limit;
    rows.truncate(limit as usize);
    let rows: Vec<Value> = rows
        .into_iter()
        .map(|(id, at, agent_id, kind, actor, detail)| {
            let detail: Value = serde_json::from_str(&detail).unwrap_or(Value::String(detail));
            json!({"id": id, "at": at, "agent_id": agent_id, "kind": kind, "actor": actor, "detail": detail})
        })
        .collect();
    Json(json!({"rows": rows, "has_more": has_more})).into_response()
}

pub async fn verify_audit(State(ctx): State<AppContext>) -> Response {
    let broken_at = match audit_chain::verify(&ctx.pool).await {
        Ok(broken_at) => broken_at,
        Err(e) => return db_error(e),
    };
    match sqlx::query_as::<_, (i64,)>("SELECT COUNT(*) FROM shield_audit").fetch_one(&ctx.pool).await {
        Ok((rows,)) => Json(json!({"intact": broken_at.is_none(), "broken_at": broken_at, "rows": rows})).into_response(),
        Err(e) => db_error(e),
    }
}

/// Agent Shield threats of the last 24 hours (0 when the threat table is missing).
async fn alerts_24h(ctx: &AppContext) -> i64 {
    let placeholders = vec!["?"; ALERT_TYPES.len()].join(",");
    let sql = format!("SELECT COUNT(*) FROM Network_Threats WHERE threat_type IN ({placeholders}) AND created_at >= datetime('now', '-1 day')");
    let mut query = sqlx::query_as::<_, (i64,)>(&sql);
    for kind in ALERT_TYPES {
        query = query.bind(kind);
    }
    query.fetch_one(&ctx.pool).await.map(|(n,)| n).unwrap_or_else(|e| {
        tracing::warn!("Agent Shield: threats not counted: {e}");
        0
    })
}

pub async fn summary(State(ctx): State<AppContext>) -> Response {
    let agents = match inventory::list(&ctx.pool).await {
        Ok(agents) => agents,
        Err(e) => return db_error(e),
    };
    let count = |test: &dyn Fn(&Value) -> bool| agents.iter().filter(|a| test(a)).count();
    let pending: Result<(i64,), _> = sqlx::query_as("SELECT COUNT(*) FROM shield_guard_requests WHERE decision = 'pending'").fetch_one(&ctx.pool).await;
    let pending = match pending {
        Ok((n,)) => n,
        Err(e) => return db_error(e),
    };
    Json(json!({
        "agents": agents.len(),
        "managed": count(&|a| a["kind"] == "managed"),
        "external": count(&|a| a["kind"] == "external"),
        "running": count(&|a| a["status"] == "running" || a["status"] == "starting"),
        "killed": count(&|a| a["killed"] == true),
        "pending_approvals": pending,
        "high_risk": count(&|a| a["risk"] == "high"),
        "alerts_24h": alerts_24h(&ctx).await,
        "host": serde_json::to_value(super::sandbox::host_support(&ctx).await).unwrap_or(Value::Null),
    }))
    .into_response()
}
