// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Salvatore Lombardo (TerraSource)
//! Endpoint agent groups: an Admin names groups of Omnia agents (an agent is in one group at most)
//! and a group may carry file-integrity paths for all its members. Tables `endpoint_groups` and
//! `endpoint_agent_group`, created lazily like the other endpoint tables; `endpoint_agents` itself
//! is not changed.
//!
//! Routes: `GET|POST /api/endpoint/groups`, `PUT|DELETE /api/endpoint/groups/:id` (name and/or
//! `fim_paths`), `PUT /api/endpoint/agents/:id/group` `{"group_id": n | null}`. Reads are open to
//! any signed-in user who can see the page; changes are Admin only (access_control) and audited.
//!
//! A member's watched list is its own list (or the OS defaults) plus its group's paths, merged by
//! [`merge_paths`] (own paths first, no duplicates, at most `fim::MAX_PATHS`). When a group's paths
//! or membership change, the baseline of each affected agent drops the paths it no longer watches.
//! Names and paths come from the Admin: validated here, escaped by the frontend.

use crate::audit_chain::record_here;
use crate::context::AppContext;
use crate::log_collector::fim;
use crate::py_compat::internal_server_error;
use crate::util_parse::int_path;
use crate::util_time::now_secs;
use axum::body::Bytes;
use axum::extract::{Path, State};
use axum::http::StatusCode;
use axum::response::{IntoResponse, Response};
use axum::Json;
use serde_json::{json, Map, Value};
use sqlx::SqlitePool;
use std::collections::HashMap;

/// Groups at most (an Admin deletes one to make room).
pub const MAX_GROUPS: i64 = 100;
/// A group name: 1 to this many characters, no control characters.
pub const NAME_MAX_CHARS: usize = 60;

const TABLE: &str = "
    CREATE TABLE IF NOT EXISTS endpoint_groups (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        name TEXT NOT NULL,
        fim_paths_json TEXT,
        created_at REAL NOT NULL);
    CREATE UNIQUE INDEX IF NOT EXISTS endpoint_groups_name ON endpoint_groups (name COLLATE NOCASE);
    CREATE TABLE IF NOT EXISTS endpoint_agent_group (
        agent_id INTEGER PRIMARY KEY,
        group_id INTEGER NOT NULL);
";

/// Creates the tables if they are missing (idempotent, cheap).
pub async fn ensure_tables(pool: &SqlitePool) -> Result<(), sqlx::Error> {
    sqlx::raw_sql(TABLE).execute(pool).await.map(|_| ())
}

/// The trimmed name: 1 to [`NAME_MAX_CHARS`] characters, no control characters.
pub fn clean_name(value: &Value) -> Option<String> {
    let name = value.as_str()?.trim();
    let fits = !name.is_empty() && name.chars().count() <= NAME_MAX_CHARS && !name.chars().any(|c| c.is_control());
    fits.then(|| name.to_string())
}

/// Names are unique ignoring case (Unicode lower case, so `Ufficio` and `UFFICIO` clash).
fn same_name(a: &str, b: &str) -> bool {
    a.to_lowercase() == b.to_lowercase()
}

/// The group's FIM list, checked exactly like an agent's list (`fim::parse_paths`). An empty list
/// and null both mean "no group paths" (stored as NULL).
fn parse_fim(value: &Value) -> Result<Option<Vec<String>>, &'static str> {
    if value.is_null() {
        return Ok(None);
    }
    let list = fim::parse_paths(&json!({ "paths": value }))?;
    Ok((!list.is_empty()).then_some(list))
}

fn stored_paths(raw: Option<&str>) -> Vec<String> {
    raw.and_then(|r| serde_json::from_str::<Vec<String>>(r).ok()).unwrap_or_default()
}

fn encode_paths(list: Option<&Vec<String>>) -> Option<String> {
    list.map(|p| json!(p).to_string())
}

/// The merged watched list: `own` first, then the group's paths not already there, at most `fim::MAX_PATHS`.
pub fn merge_paths(own: Vec<String>, extra: Vec<String>) -> Vec<String> {
    let mut merged: Vec<String> = Vec::new();
    for path in own.into_iter().chain(extra) {
        if !merged.contains(&path) {
            merged.push(path);
        }
    }
    merged.truncate(fim::MAX_PATHS);
    merged
}

/// The watched list of an agent: `own` (its own list, see `fim::own_watched`) plus its group's paths.
pub async fn with_group_paths(pool: &SqlitePool, agent_id: i64, own: Vec<String>) -> Result<Vec<String>, sqlx::Error> {
    ensure_tables(pool).await?;
    let raw: Option<Option<String>> = sqlx::query_scalar(
        "SELECT g.fim_paths_json FROM endpoint_agent_group m JOIN endpoint_groups g ON g.id = m.group_id WHERE m.agent_id = ?",
    )
    .bind(agent_id)
    .fetch_optional(pool)
    .await?;
    Ok(merge_paths(own, stored_paths(raw.flatten().as_deref())))
}

/// Adds `group_id` and `group_name` (null when none) to every agent row of the agent list.
pub async fn add_to_agents(pool: &SqlitePool, agents: &mut [Value]) -> Result<(), sqlx::Error> {
    ensure_tables(pool).await?;
    let rows: Vec<(i64, i64, String)> =
        sqlx::query_as("SELECT m.agent_id, g.id, g.name FROM endpoint_agent_group m JOIN endpoint_groups g ON g.id = m.group_id").fetch_all(pool).await?;
    let by_agent: HashMap<i64, (i64, String)> = rows.into_iter().map(|(agent, group, name)| (agent, (group, name))).collect();
    for agent in agents.iter_mut() {
        let membership = agent["id"].as_i64().and_then(|id| by_agent.get(&id));
        agent["group_id"] = json!(membership.map(|m| m.0));
        agent["group_name"] = json!(membership.map(|m| m.1.clone()));
    }
    Ok(())
}

/// Removes an agent's membership when the agent row is removed.
pub async fn forget_agent(pool: &SqlitePool, agent_id: i64) -> Result<(), sqlx::Error> {
    ensure_tables(pool).await?;
    sqlx::query("DELETE FROM endpoint_agent_group WHERE agent_id = ?").bind(agent_id).execute(pool).await.map(|_| ())
}

/// The agents of a group with their OS (the defaults depend on it).
async fn members_of(pool: &SqlitePool, group_id: i64) -> Result<Vec<(i64, String)>, sqlx::Error> {
    sqlx::query_as("SELECT m.agent_id, a.os FROM endpoint_agent_group m JOIN endpoint_agents a ON a.id = m.agent_id WHERE m.group_id = ?")
        .bind(group_id)
        .fetch_all(pool)
        .await
}

/// Forgets the baseline of every path the agent no longer watches. Used after a change of group
/// paths or membership, the same way `fim::set_watched` does after a change of the agent's own list.
async fn prune_baseline(pool: &SqlitePool, agent_id: i64, os: &str) -> Result<(), sqlx::Error> {
    let (list, _) = fim::watched(pool, agent_id, os).await?;
    let windows = os == "windows";
    let stored: Vec<String> = sqlx::query_scalar("SELECT path FROM fim_baseline WHERE agent_id = ?").bind(agent_id).fetch_all(pool).await?;
    for path in stored.iter().filter(|p| !fim::covered(&list, p, windows)) {
        sqlx::query("DELETE FROM fim_baseline WHERE agent_id = ? AND path = ?").bind(agent_id).bind(path).execute(pool).await?;
    }
    Ok(())
}

async fn prune_members(pool: &SqlitePool, members: &[(i64, String)]) -> Result<(), sqlx::Error> {
    for (agent_id, os) in members {
        prune_baseline(pool, *agent_id, os).await?;
    }
    Ok(())
}

fn refuse(status: StatusCode, code: &str) -> Response {
    (status, Json(json!({ "detail": code, "code": code, "error": code }))).into_response()
}

fn storage_error(what: &str, e: sqlx::Error) -> Response {
    tracing::error!("{what}: {e}");
    internal_server_error()
}

/// HTTP status of a refusal code (the codes of this module only).
fn status_of(code: &str) -> StatusCode {
    match code {
        "group_not_found" | "agent_not_found" => StatusCode::NOT_FOUND,
        "group_name_taken" | "too_many_groups" | "agent_revoked" => StatusCode::CONFLICT,
        _ => StatusCode::BAD_REQUEST,
    }
}

fn body_object(body: &Bytes) -> Result<Map<String, Value>, Response> {
    match serde_json::from_slice::<Value>(body) {
        Ok(Value::Object(map)) => Ok(map),
        _ => Err(refuse(StatusCode::BAD_REQUEST, "invalid_body")),
    }
}

/// A name clash found by the unique index (a race with another request) is the same refusal.
fn is_name_clash(e: &sqlx::Error) -> bool {
    matches!(e, sqlx::Error::Database(db) if db.is_unique_violation())
}

fn group_view(row: (i64, String, Option<String>, f64, i64)) -> Value {
    let (id, name, fim_json, created_at, members) = row;
    json!({ "id": id, "name": name, "fim_paths": stored_paths(fim_json.as_deref()), "members": members, "created_at": created_at })
}

/// `GET /api/endpoint/groups`: every group with its member count and FIM paths.
pub async fn list_groups(State(ctx): State<AppContext>) -> Response {
    let result = async {
        ensure_tables(&ctx.pool).await?;
        let rows: Vec<(i64, String, Option<String>, f64, i64)> = sqlx::query_as(
            "SELECT g.id, g.name, g.fim_paths_json, g.created_at, \
             (SELECT COUNT(*) FROM endpoint_agent_group m WHERE m.group_id = g.id) FROM endpoint_groups g ORDER BY g.name COLLATE NOCASE, g.id",
        )
        .fetch_all(&ctx.pool)
        .await?;
        Ok::<_, sqlx::Error>(rows.into_iter().map(group_view).collect::<Vec<Value>>())
    }
    .await;
    match result {
        Ok(groups) => Json(json!({
            "status": "success",
            "count": groups.len(),
            "max_groups": MAX_GROUPS,
            "max_name_chars": NAME_MAX_CHARS,
            "max_paths": fim::MAX_PATHS,
            "groups": groups,
        }))
        .into_response(),
        Err(e) => storage_error("endpoint groups not read", e),
    }
}

/// Inserts a group unless the groups are full or the name is taken. Inner Err: the refusal code.
async fn insert_group(pool: &SqlitePool, name: &str, fim_paths: Option<&Vec<String>>) -> Result<Result<i64, &'static str>, sqlx::Error> {
    let mut tx = pool.begin().await?;
    let names: Vec<String> = sqlx::query_scalar("SELECT name FROM endpoint_groups").fetch_all(&mut *tx).await?;
    if names.len() as i64 >= MAX_GROUPS {
        return Ok(Err("too_many_groups"));
    }
    if names.iter().any(|existing| same_name(existing, name)) {
        return Ok(Err("group_name_taken"));
    }
    let id = sqlx::query("INSERT INTO endpoint_groups (name, fim_paths_json, created_at) VALUES (?, ?, ?)")
        .bind(name)
        .bind(encode_paths(fim_paths))
        .bind(now_secs())
        .execute(&mut *tx)
        .await?
        .last_insert_rowid();
    tx.commit().await?;
    Ok(Ok(id))
}

/// `POST /api/endpoint/groups` (Admin): `{"name": "...", "fim_paths": [...]?}`.
pub async fn create_group(State(ctx): State<AppContext>, body: Bytes) -> Response {
    let map = match body_object(&body) {
        Ok(map) => map,
        Err(response) => return response,
    };
    let Some(name) = map.get("name").and_then(clean_name) else { return refuse(StatusCode::BAD_REQUEST, "bad_name") };
    let fim_paths = match map.get("fim_paths").map_or(Ok(None), parse_fim) {
        Ok(list) => list,
        Err(code) => return refuse(StatusCode::BAD_REQUEST, code),
    };
    let result = async {
        ensure_tables(&ctx.pool).await?;
        insert_group(&ctx.pool, &name, fim_paths.as_ref()).await
    }
    .await;
    match result {
        Ok(Ok(id)) => {
            record_here(&ctx.pool, "endpoint_group_created", &format!("endpoint group {id} created: {name}")).await;
            Json(json!({ "status": "success", "id": id, "name": name })).into_response()
        }
        Ok(Err(code)) => refuse(status_of(code), code),
        Err(e) if is_name_clash(&e) => refuse(StatusCode::CONFLICT, "group_name_taken"),
        Err(e) => storage_error("endpoint group not created", e),
    }
}

/// Renames and/or re-lists a group. `fim` None: the list stays; Some(None): cleared.
/// Inner Err: the refusal code.
async fn update_group_row(pool: &SqlitePool, id: i64, name: Option<&str>, fim: Option<Option<&Vec<String>>>) -> Result<Result<(), &'static str>, sqlx::Error> {
    let mut tx = pool.begin().await?;
    let exists: Option<i64> = sqlx::query_scalar("SELECT id FROM endpoint_groups WHERE id = ?").bind(id).fetch_optional(&mut *tx).await?;
    if exists.is_none() {
        return Ok(Err("group_not_found"));
    }
    if let Some(name) = name {
        let others: Vec<(i64, String)> = sqlx::query_as("SELECT id, name FROM endpoint_groups").fetch_all(&mut *tx).await?;
        if others.iter().any(|(other, existing)| *other != id && same_name(existing, name)) {
            return Ok(Err("group_name_taken"));
        }
        sqlx::query("UPDATE endpoint_groups SET name = ? WHERE id = ?").bind(name).bind(id).execute(&mut *tx).await?;
    }
    if let Some(list) = fim {
        sqlx::query("UPDATE endpoint_groups SET fim_paths_json = ? WHERE id = ?").bind(encode_paths(list)).bind(id).execute(&mut *tx).await?;
    }
    tx.commit().await?;
    Ok(Ok(()))
}

/// `PUT /api/endpoint/groups/:id` (Admin): `{"name"?: "...", "fim_paths"?: [...] | null}`, at least one.
pub async fn update_group(State(ctx): State<AppContext>, Path(id): Path<String>, body: Bytes) -> Response {
    let id = match int_path("id", id) {
        Ok(id) => id,
        Err(response) => return response,
    };
    let map = match body_object(&body) {
        Ok(map) => map,
        Err(response) => return response,
    };
    let name = match map.get("name").map(clean_name) {
        None => None,
        Some(Some(name)) => Some(name),
        Some(None) => return refuse(StatusCode::BAD_REQUEST, "bad_name"),
    };
    let fim = match map.get("fim_paths").map(parse_fim) {
        None => None,
        Some(Ok(list)) => Some(list),
        Some(Err(code)) => return refuse(StatusCode::BAD_REQUEST, code),
    };
    if name.is_none() && fim.is_none() {
        return refuse(StatusCode::BAD_REQUEST, "nothing_to_change");
    }
    let fim_changed = fim.is_some();
    let result = async {
        ensure_tables(&ctx.pool).await?;
        let outcome = update_group_row(&ctx.pool, id, name.as_deref(), fim.as_ref().map(Option::as_ref)).await?;
        if outcome.is_ok() && fim_changed {
            prune_members(&ctx.pool, &members_of(&ctx.pool, id).await?).await?;
        }
        Ok::<_, sqlx::Error>(outcome)
    }
    .await;
    match result {
        Ok(Ok(())) => {
            record_here(&ctx.pool, "endpoint_group_changed", &format!("endpoint group {id} changed (name: {}, paths: {fim_changed})", name.is_some())).await;
            Json(json!({ "status": "success", "id": id })).into_response()
        }
        Ok(Err(code)) => refuse(status_of(code), code),
        Err(e) if is_name_clash(&e) => refuse(StatusCode::CONFLICT, "group_name_taken"),
        Err(e) => storage_error("endpoint group not saved", e),
    }
}

/// `DELETE /api/endpoint/groups/:id` (Admin): its memberships go, no agent does.
pub async fn delete_group(State(ctx): State<AppContext>, Path(id): Path<String>) -> Response {
    let id = match int_path("id", id) {
        Ok(id) => id,
        Err(response) => return response,
    };
    let result = async {
        ensure_tables(&ctx.pool).await?;
        let members = members_of(&ctx.pool, id).await?;
        let mut tx = ctx.pool.begin().await?;
        let exists: Option<i64> = sqlx::query_scalar("SELECT id FROM endpoint_groups WHERE id = ?").bind(id).fetch_optional(&mut *tx).await?;
        if exists.is_none() {
            return Ok::<_, sqlx::Error>(Err("group_not_found"));
        }
        sqlx::query("DELETE FROM endpoint_agent_group WHERE group_id = ?").bind(id).execute(&mut *tx).await?;
        sqlx::query("DELETE FROM endpoint_groups WHERE id = ?").bind(id).execute(&mut *tx).await?;
        tx.commit().await?;
        // the members watch less now: their baseline follows their own list again
        prune_members(&ctx.pool, &members).await?;
        Ok(Ok(members.len()))
    }
    .await;
    match result {
        Ok(Ok(members)) => {
            record_here(&ctx.pool, "endpoint_group_deleted", &format!("endpoint group {id} deleted ({members} agents left it)")).await;
            Json(json!({ "status": "success", "id": id, "members": members })).into_response()
        }
        Ok(Err(code)) => refuse(status_of(code), code),
        Err(e) => storage_error("endpoint group not deleted", e),
    }
}

/// Sets (or clears) an agent's group. Inner Err: the refusal code. Inner Ok: the agent's OS.
async fn assign(pool: &SqlitePool, agent_id: i64, group_id: Option<i64>) -> Result<Result<String, &'static str>, sqlx::Error> {
    let agent: Option<(String, i64)> = sqlx::query_as("SELECT os, revoked FROM endpoint_agents WHERE id = ?").bind(agent_id).fetch_optional(pool).await?;
    let Some((os, revoked)) = agent else { return Ok(Err("agent_not_found")) };
    if revoked != 0 {
        return Ok(Err("agent_revoked"));
    }
    match group_id {
        Some(group) => {
            let exists: Option<i64> = sqlx::query_scalar("SELECT id FROM endpoint_groups WHERE id = ?").bind(group).fetch_optional(pool).await?;
            if exists.is_none() {
                return Ok(Err("group_not_found"));
            }
            sqlx::query("INSERT INTO endpoint_agent_group (agent_id, group_id) VALUES (?, ?) ON CONFLICT(agent_id) DO UPDATE SET group_id = excluded.group_id")
                .bind(agent_id)
                .bind(group)
                .execute(pool)
                .await?;
        }
        None => {
            sqlx::query("DELETE FROM endpoint_agent_group WHERE agent_id = ?").bind(agent_id).execute(pool).await?;
        }
    }
    Ok(Ok(os))
}

/// `PUT /api/endpoint/agents/:id/group` (Admin): `{"group_id": n | null}`.
pub async fn set_agent_group(State(ctx): State<AppContext>, Path(id): Path<String>, body: Bytes) -> Response {
    let agent_id = match int_path("id", id) {
        Ok(id) => id,
        Err(response) => return response,
    };
    let map = match body_object(&body) {
        Ok(map) => map,
        Err(response) => return response,
    };
    let group_id = match map.get("group_id") {
        Some(Value::Null) => None,
        Some(value) => match value.as_i64().filter(|g| *g > 0) {
            Some(group) => Some(group),
            None => return refuse(StatusCode::BAD_REQUEST, "bad_group"),
        },
        None => return refuse(StatusCode::BAD_REQUEST, "bad_group"),
    };
    let result = async {
        ensure_tables(&ctx.pool).await?;
        crate::endpoint_agents::ensure_tables(&ctx.pool).await?;
        let outcome = assign(&ctx.pool, agent_id, group_id).await?;
        if let Ok(os) = &outcome {
            prune_baseline(&ctx.pool, agent_id, os).await?;
        }
        Ok::<_, sqlx::Error>(outcome)
    }
    .await;
    match result {
        Ok(Ok(_)) => {
            let text = group_id.map_or_else(|| "no group".to_string(), |g| format!("group {g}"));
            record_here(&ctx.pool, "endpoint_agent_group_set", &format!("endpoint agent {agent_id} now in {text}")).await;
            Json(json!({ "status": "success", "agent_id": agent_id, "group_id": group_id })).into_response()
        }
        Ok(Err(code)) => refuse(status_of(code), code),
        Err(e) => storage_error("endpoint agent group not saved", e),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::log_collector::store;

    fn strings(items: &[&str]) -> Vec<String> {
        items.iter().map(|s| s.to_string()).collect()
    }

    #[test]
    fn group_names_are_one_to_sixty_visible_characters() {
        assert_eq!(clean_name(&json!("  Ufficio 1 ")).as_deref(), Some("Ufficio 1"));
        assert_eq!(clean_name(&json!("x".repeat(NAME_MAX_CHARS))).map(|n| n.len()), Some(NAME_MAX_CHARS));
        assert_eq!(clean_name(&json!("è".repeat(NAME_MAX_CHARS))).map(|n| n.chars().count()), Some(NAME_MAX_CHARS));
        for bad in [json!(""), json!("   "), json!("x".repeat(NAME_MAX_CHARS + 1)), json!("a\nb"), json!("a\u{7}"), json!(12), json!(null)] {
            assert_eq!(clean_name(&bad), None, "{bad}");
        }
        assert!(same_name("Ufficio", "UFFICIO") && same_name("Città", "CITTÀ") && !same_name("A", "AB"));
    }

    #[test]
    fn group_paths_are_checked_like_agent_paths() {
        assert_eq!(parse_fim(&json!(null)), Ok(None));
        assert_eq!(parse_fim(&json!([])), Ok(None));
        assert_eq!(parse_fim(&json!(["/etc/hosts", " /etc/hosts ", "@services"])), Ok(Some(strings(&["/etc/hosts", "@services"]))));
        assert_eq!(parse_fim(&json!(["../x"])), Err("bad_path"));
        assert_eq!(parse_fim(&json!("/etc/hosts")), Err("bad_paths"));
        assert_eq!(parse_fim(&json!(vec!["/x"; fim::MAX_PATHS + 1])), Err("too_many_paths"));
    }

    #[test]
    fn effective_list_is_own_then_group_without_duplicates_and_capped() {
        assert_eq!(merge_paths(strings(&["/a", "/b"]), strings(&["/b", "/c"])), strings(&["/a", "/b", "/c"]));
        let own: Vec<String> = (0..fim::MAX_PATHS).map(|i| format!("/own/{i}")).collect();
        let merged = merge_paths(own.clone(), strings(&["/group/1", "/own/3"]));
        assert_eq!(merged, own, "a full own list keeps every own path and drops the group's");
        assert_eq!(merge_paths(strings(&["/a"]), (0..70).map(|i| format!("/g/{i}")).collect()).len(), fim::MAX_PATHS);
    }

    #[test]
    fn status_codes_follow_the_refusal() {
        assert_eq!(status_of("group_not_found"), StatusCode::NOT_FOUND);
        assert_eq!(status_of("group_name_taken"), StatusCode::CONFLICT);
        assert_eq!(status_of("bad_name"), StatusCode::BAD_REQUEST);
    }

    async fn agent_row(pool: &SqlitePool, id: i64, os: &str, revoked: i64) {
        sqlx::query("INSERT INTO endpoint_agents (id, hostname, os, token_hash, enrolled_at, revoked) VALUES (?, ?, ?, ?, 0, ?)")
            .bind(id)
            .bind(format!("pc{id}"))
            .bind(os)
            .bind(format!("hash{id}"))
            .bind(revoked)
            .execute(pool)
            .await
            .unwrap();
    }

    #[tokio::test]
    async fn endpoint_group_paths_reach_members_and_leave_with_them() {
        let pool = store::test_pool().await;
        ensure_tables(&pool).await.unwrap();
        crate::endpoint_agents::ensure_tables(&pool).await.unwrap();
        agent_row(&pool, 5, "linux", 0).await;
        let group = insert_group(&pool, "Web", Some(&strings(&["/srv/app/"]))).await.unwrap().unwrap();
        assert_eq!(insert_group(&pool, "WEB", None).await.unwrap(), Err("group_name_taken"));
        // the member's own list is the defaults; the group adds its folder
        assert_eq!(assign(&pool, 5, Some(group)).await.unwrap(), Ok("linux".to_string()));
        let (list, custom) = fim::watched(&pool, 5, "linux").await.unwrap();
        assert!(!custom && list.contains(&"/etc/passwd".to_string()) && list.contains(&"/srv/app/".to_string()));
        // a baseline entry under the group folder is kept while the member watches it
        sqlx::query("INSERT INTO fim_baseline (agent_id, path, sha256, size, mtime) VALUES (5, '/srv/app/x.php', NULL, 1, 1.0)").execute(&pool).await.unwrap();
        prune_members(&pool, &members_of(&pool, group).await.unwrap()).await.unwrap();
        assert_eq!(fim::baseline_count(&pool, 5).await.unwrap(), 1);
        // clearing the group paths drops it
        let members = members_of(&pool, group).await.unwrap();
        update_group_row(&pool, group, None, Some(None)).await.unwrap().unwrap();
        prune_members(&pool, &members).await.unwrap();
        assert_eq!(fim::baseline_count(&pool, 5).await.unwrap(), 0);
        assert!(!fim::watched(&pool, 5, "linux").await.unwrap().0.contains(&"/srv/app/".to_string()));
    }

    #[tokio::test]
    async fn endpoint_deleting_a_group_keeps_its_agents() {
        let pool = store::test_pool().await;
        ensure_tables(&pool).await.unwrap();
        crate::endpoint_agents::ensure_tables(&pool).await.unwrap();
        agent_row(&pool, 9, "windows", 0).await;
        let group = insert_group(&pool, "Ufficio", None).await.unwrap().unwrap();
        assign(&pool, 9, Some(group)).await.unwrap().unwrap();
        sqlx::query("DELETE FROM endpoint_agent_group WHERE group_id = ?").bind(group).execute(&pool).await.unwrap();
        sqlx::query("DELETE FROM endpoint_groups WHERE id = ?").bind(group).execute(&pool).await.unwrap();
        let mut agents = vec![json!({ "id": 9, "hostname": "pc9" })];
        add_to_agents(&pool, &mut agents).await.unwrap();
        assert_eq!(agents[0]["group_id"], Value::Null);
        assert_eq!(agents[0]["group_name"], Value::Null);
        let still: Option<String> = sqlx::query_scalar("SELECT hostname FROM endpoint_agents WHERE id = 9").fetch_optional(&pool).await.unwrap();
        assert_eq!(still.as_deref(), Some("pc9"));
    }
}
