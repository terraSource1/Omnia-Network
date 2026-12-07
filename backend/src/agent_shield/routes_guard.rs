// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Salvatore Lombardo (TerraSource)
//! Part C routes under `/api/agent-shield/` (Admin only). Contract: spec §API.
//!
//! Per agent: the egress list, the upstream secrets (write-only: a GET says `has_secret`, never
//! the value) and the tool rules; across agents: the guard requests and the Admin's answer.
//! Every change is a `policy_changed` row in the audit chain, with names only.

use super::audit_chain;
use super::guard;
use super::proxy::broker::{valid_secret_header, valid_upstream_name};
use super::proxy::egress::{self, Host};
use crate::access_control::{self, Access};
use crate::auth_routes::detail;
use crate::context::AppContext;
use crate::secret_box;
use axum::body::Bytes;
use axum::extract::{ConnectInfo, Path, Query, State};
use axum::http::{HeaderMap, Method, StatusCode};
use axum::response::{IntoResponse, Response};
use axum::routing::{delete, get, post};
use axum::{Json, Router};
use serde_json::{json, Map, Value};
use std::collections::HashMap;
use std::net::SocketAddr;

pub const MAX_EGRESS_PER_AGENT: i64 = 100;
pub const MAX_UPSTREAMS_PER_AGENT: i64 = 32;
pub const MAX_RULES_PER_AGENT: i64 = 200;
const MAX_BASE_URL: usize = 2048;
const MAX_SECRET_BYTES: usize = 8192;

pub fn routes() -> Router<AppContext> {
    Router::new()
        .route("/api/agent-shield/agents/:id/egress", get(list_egress).post(add_egress))
        .route("/api/agent-shield/agents/:id/egress/:eid", delete(remove_egress))
        .route("/api/agent-shield/agents/:id/upstreams", get(list_upstreams).post(add_upstream))
        .route("/api/agent-shield/agents/:id/upstreams/:uid", delete(remove_upstream))
        .route("/api/agent-shield/agents/:id/tool-rules", get(list_rules).post(set_rule))
        .route("/api/agent-shield/agents/:id/tool-rules/:rid", delete(remove_rule))
        .route("/api/agent-shield/guard/requests", get(list_requests))
        .route("/api/agent-shield/guard/requests/:id/approve", post(approve))
        .route("/api/agent-shield/guard/requests/:id/reject", post(reject))
}

type Result<T> = std::result::Result<T, Response>;

fn fail(status: StatusCode, code: &str) -> Response {
    detail(status, code)
}

fn internal(e: sqlx::Error) -> Response {
    tracing::warn!("agent shield routes: {e}");
    fail(StatusCode::INTERNAL_SERVER_ERROR, "internal_error")
}

fn now_text() -> String {
    chrono::Utc::now().to_rfc3339_opts(chrono::SecondsFormat::Millis, true)
}

/// The Admin's username (the local console has none).
async fn actor(ctx: &AppContext, peer: SocketAddr, headers: &HeaderMap, path: &str) -> String {
    match access_control::check(&ctx.pool, &ctx.settings, &Method::POST, path, peer.ip(), headers).await {
        Access::Allowed(Some(session)) => session.username,
        _ => "local_console".into(),
    }
}

async fn agent_exists(ctx: &AppContext, agent_id: i64) -> Result<()> {
    super::db::ensure_schema(&ctx.pool).await.map_err(internal)?;
    let found: Option<i64> = sqlx::query_scalar("SELECT id FROM shield_agents WHERE id = ?").bind(agent_id).fetch_optional(&ctx.pool).await.map_err(internal)?;
    found.map(|_| ()).ok_or_else(|| fail(StatusCode::NOT_FOUND, "agent_not_found"))
}

fn object(body: &Bytes) -> Result<Map<String, Value>> {
    match serde_json::from_slice::<Value>(body) {
        Ok(Value::Object(map)) => Ok(map),
        _ => Err(fail(StatusCode::BAD_REQUEST, "invalid_json")),
    }
}

async fn count(ctx: &AppContext, table: &str, agent_id: i64) -> Result<i64> {
    sqlx::query_scalar(&format!("SELECT COUNT(*) FROM {table} WHERE agent_id = ?")).bind(agent_id).fetch_one(&ctx.pool).await.map_err(internal)
}

async fn policy_changed(ctx: &AppContext, agent_id: i64, actor: &str, detail: Value) {
    if let Err(e) = audit_chain::record(&ctx.pool, Some(agent_id), "policy_changed", actor, &detail).await {
        tracing::warn!("agent shield: policy_changed row not written: {e}");
    }
}

fn is_unique_violation(e: &sqlx::Error) -> bool {
    matches!(e, sqlx::Error::Database(db) if db.message().contains("UNIQUE"))
}

// ---------- egress ----------

/// Normalised (host, port, internal) of an egress entry, or the error code.
pub fn parse_egress(body: &Map<String, Value>) -> std::result::Result<(String, u16, bool), &'static str> {
    let raw = body.get("host").and_then(Value::as_str).map(|h| h.trim().to_ascii_lowercase()).filter(|h| !h.is_empty() && h.len() <= 260).ok_or("invalid_host")?;
    let port = match body.get("port") {
        None | Some(Value::Null) => 443,
        Some(value) => value.as_u64().filter(|p| (1..=65535).contains(p)).ok_or("invalid_port")? as u16,
    };
    let internal = match body.get("internal") {
        None | Some(Value::Null) => false,
        Some(Value::Bool(b)) => *b,
        Some(value) => match value.as_i64() {
            Some(0) => false,
            Some(1) => true,
            _ => return Err("invalid_internal"),
        },
    };
    if let Some(suffix) = raw.strip_prefix("*.") {
        let suffix = suffix.strip_suffix('.').unwrap_or(suffix);
        if suffix == "localhost" || suffix.ends_with(".localhost") {
            return Err("egress_host_refused");
        }
        // a wildcard needs at least two labels: never a whole top-level domain
        if !egress::valid_dns_name(suffix) || !suffix.contains('.') {
            return Err("invalid_host");
        }
        return Ok((format!("*.{suffix}"), port, internal));
    }
    let host = Host::parse(&raw).ok_or("invalid_host")?;
    if host.is_localhost_name() {
        return Err("egress_host_refused");
    }
    if let Host::Ip(ip) = host {
        match egress::address_class(ip) {
            None => {}
            Some("private" | "cgnat") if internal => {}
            Some("private" | "cgnat") => return Err("internal_required"),
            Some(_) => return Err("egress_host_refused"),
        }
        if egress::host_addresses().iter().any(|own| own.to_canonical() == ip.to_canonical()) {
            return Err("egress_host_refused");
        }
    }
    Ok((host.key(), port, internal))
}

async fn list_egress(State(ctx): State<AppContext>, Path(id): Path<i64>) -> Response {
    let run = async {
        agent_exists(&ctx, id).await?;
        let rows: Vec<(i64, String, i64, i64, String, String)> =
            sqlx::query_as("SELECT id, host, port, internal, created_at, created_by FROM shield_egress WHERE agent_id = ? ORDER BY host, port")
                .bind(id)
                .fetch_all(&ctx.pool)
                .await
                .map_err(internal)?;
        let items: Vec<Value> = rows
            .into_iter()
            .map(|(eid, host, port, internal, created_at, created_by)| {
                json!({ "id": eid, "host": host, "port": port, "internal": internal != 0, "created_at": created_at, "created_by": created_by })
            })
            .collect();
        Ok::<_, Response>(Json(Value::Array(items)).into_response())
    };
    run.await.unwrap_or_else(|e| e)
}

async fn add_egress(State(ctx): State<AppContext>, ConnectInfo(peer): ConnectInfo<SocketAddr>, headers: HeaderMap, Path(id): Path<i64>, body: Bytes) -> Response {
    let run = async {
        agent_exists(&ctx, id).await?;
        let (host, port, is_internal) = parse_egress(&object(&body)?).map_err(|code| fail(StatusCode::UNPROCESSABLE_ENTITY, code))?;
        if count(&ctx, "shield_egress", id).await? >= MAX_EGRESS_PER_AGENT {
            return Err(fail(StatusCode::CONFLICT, "too_many_entries"));
        }
        let user = actor(&ctx, peer, &headers, "/api/agent-shield/agents").await;
        let now = now_text();
        let inserted = sqlx::query("INSERT INTO shield_egress (agent_id, host, port, internal, created_at, created_by) VALUES (?, ?, ?, ?, ?, ?)")
            .bind(id)
            .bind(&host)
            .bind(i64::from(port))
            .bind(i64::from(is_internal))
            .bind(&now)
            .bind(&user)
            .execute(&ctx.pool)
            .await;
        let eid = match inserted {
            Ok(done) => done.last_insert_rowid(),
            Err(e) if is_unique_violation(&e) => return Err(fail(StatusCode::CONFLICT, "egress_exists")),
            Err(e) => return Err(internal(e)),
        };
        policy_changed(&ctx, id, &user, json!({ "what": "egress", "op": "added", "host": host, "port": port, "internal": is_internal })).await;
        Ok(Json(json!({ "id": eid, "host": host, "port": port, "internal": is_internal, "created_at": now, "created_by": user })).into_response())
    };
    run.await.unwrap_or_else(|e| e)
}

async fn remove_egress(State(ctx): State<AppContext>, ConnectInfo(peer): ConnectInfo<SocketAddr>, headers: HeaderMap, Path((id, eid)): Path<(i64, i64)>) -> Response {
    let run = async {
        agent_exists(&ctx, id).await?;
        let row: Option<(String, i64)> =
            sqlx::query_as("SELECT host, port FROM shield_egress WHERE id = ? AND agent_id = ?").bind(eid).bind(id).fetch_optional(&ctx.pool).await.map_err(internal)?;
        let (host, port) = row.ok_or_else(|| fail(StatusCode::NOT_FOUND, "not_found"))?;
        sqlx::query("DELETE FROM shield_egress WHERE id = ? AND agent_id = ?").bind(eid).bind(id).execute(&ctx.pool).await.map_err(internal)?;
        let user = actor(&ctx, peer, &headers, "/api/agent-shield/agents").await;
        policy_changed(&ctx, id, &user, json!({ "what": "egress", "op": "removed", "host": host, "port": port })).await;
        Ok(Json(json!({ "deleted": eid })).into_response())
    };
    run.await.unwrap_or_else(|e| e)
}

// ---------- upstreams ----------

/// (name, base_url, header_name, secret) of a new upstream, or the error code.
pub fn parse_upstream(body: &Map<String, Value>) -> std::result::Result<(String, String, String, String), &'static str> {
    let text = |key: &str| body.get(key).and_then(Value::as_str).map(str::trim);
    let name = text("name").filter(|n| valid_upstream_name(n)).ok_or("invalid_name")?.to_string();
    let base_url = text("base_url").filter(|u| !u.is_empty() && u.len() <= MAX_BASE_URL).ok_or("invalid_url")?;
    let url = url::Url::parse(base_url).map_err(|_| "invalid_url")?;
    if url.scheme() != "https" {
        return Err("https_required");
    }
    if !url.username().is_empty() || url.password().is_some() || url.query().is_some() || url.fragment().is_some() {
        return Err("invalid_url");
    }
    let host = url.host_str().and_then(Host::parse).ok_or("invalid_url")?;
    if host.is_localhost_name() {
        return Err("egress_host_refused");
    }
    if let Host::Ip(ip) = host {
        if !matches!(egress::address_class(ip), None | Some("private" | "cgnat")) {
            return Err("egress_host_refused");
        }
    }
    let header_name = text("header_name").filter(|h| valid_secret_header(h)).ok_or("invalid_header_name")?.to_string();
    // the secret is kept as typed (no trim): only the header-value rules apply
    let secret = body.get("secret").and_then(Value::as_str).filter(|s| !s.is_empty() && s.len() <= MAX_SECRET_BYTES).ok_or("invalid_secret")?;
    if axum::http::HeaderValue::from_str(secret).is_err() {
        return Err("invalid_secret");
    }
    Ok((name, url.to_string().trim_end_matches('/').to_string(), header_name, secret.to_string()))
}

async fn list_upstreams(State(ctx): State<AppContext>, Path(id): Path<i64>) -> Response {
    let run = async {
        agent_exists(&ctx, id).await?;
        let rows: Vec<(i64, String, String, String, String, String)> =
            sqlx::query_as("SELECT id, name, base_url, header_name, created_at, created_by FROM shield_upstreams WHERE agent_id = ? ORDER BY name")
                .bind(id)
                .fetch_all(&ctx.pool)
                .await
                .map_err(internal)?;
        let items: Vec<Value> = rows
            .into_iter()
            .map(|(uid, name, base_url, header_name, created_at, created_by)| {
                json!({ "id": uid, "name": name, "base_url": base_url, "header_name": header_name, "has_secret": true, "created_at": created_at, "created_by": created_by })
            })
            .collect();
        Ok::<_, Response>(Json(Value::Array(items)).into_response())
    };
    run.await.unwrap_or_else(|e| e)
}

async fn add_upstream(State(ctx): State<AppContext>, ConnectInfo(peer): ConnectInfo<SocketAddr>, headers: HeaderMap, Path(id): Path<i64>, body: Bytes) -> Response {
    let run = async {
        agent_exists(&ctx, id).await?;
        let (name, base_url, header_name, secret) = parse_upstream(&object(&body)?).map_err(|code| fail(StatusCode::UNPROCESSABLE_ENTITY, code))?;
        if count(&ctx, "shield_upstreams", id).await? >= MAX_UPSTREAMS_PER_AGENT {
            return Err(fail(StatusCode::CONFLICT, "too_many_entries"));
        }
        let user = actor(&ctx, peer, &headers, "/api/agent-shield/agents").await;
        let now = now_text();
        let inserted = sqlx::query("INSERT INTO shield_upstreams (agent_id, name, base_url, header_name, secret_sealed, created_at, created_by) VALUES (?, ?, ?, ?, ?, ?, ?)")
            .bind(id)
            .bind(&name)
            .bind(&base_url)
            .bind(&header_name)
            .bind(secret_box::seal(&secret))
            .bind(&now)
            .bind(&user)
            .execute(&ctx.pool)
            .await;
        let uid = match inserted {
            Ok(done) => done.last_insert_rowid(),
            Err(e) if is_unique_violation(&e) => return Err(fail(StatusCode::CONFLICT, "upstream_exists")),
            Err(e) => return Err(internal(e)),
        };
        let host = url::Url::parse(&base_url).ok().and_then(|u| u.host_str().map(str::to_string)).unwrap_or_default();
        policy_changed(&ctx, id, &user, json!({ "what": "upstream", "op": "added", "name": name, "host": host, "header_name": header_name })).await;
        Ok(Json(json!({ "id": uid, "name": name, "base_url": base_url, "header_name": header_name, "has_secret": true, "created_at": now, "created_by": user })).into_response())
    };
    run.await.unwrap_or_else(|e| e)
}

async fn remove_upstream(State(ctx): State<AppContext>, ConnectInfo(peer): ConnectInfo<SocketAddr>, headers: HeaderMap, Path((id, uid)): Path<(i64, i64)>) -> Response {
    let run = async {
        agent_exists(&ctx, id).await?;
        let name: Option<String> =
            sqlx::query_scalar("SELECT name FROM shield_upstreams WHERE id = ? AND agent_id = ?").bind(uid).bind(id).fetch_optional(&ctx.pool).await.map_err(internal)?;
        let name = name.ok_or_else(|| fail(StatusCode::NOT_FOUND, "not_found"))?;
        sqlx::query("DELETE FROM shield_upstreams WHERE id = ? AND agent_id = ?").bind(uid).bind(id).execute(&ctx.pool).await.map_err(internal)?;
        let user = actor(&ctx, peer, &headers, "/api/agent-shield/agents").await;
        policy_changed(&ctx, id, &user, json!({ "what": "upstream", "op": "removed", "name": name })).await;
        Ok(Json(json!({ "deleted": uid })).into_response())
    };
    run.await.unwrap_or_else(|e| e)
}

// ---------- tool rules ----------

async fn list_rules(State(ctx): State<AppContext>, Path(id): Path<i64>) -> Response {
    let run = async {
        agent_exists(&ctx, id).await?;
        let rows: Vec<(i64, String, String, String, String)> =
            sqlx::query_as("SELECT id, tool_pattern, level, created_at, created_by FROM shield_tool_rules WHERE agent_id = ? ORDER BY tool_pattern")
                .bind(id)
                .fetch_all(&ctx.pool)
                .await
                .map_err(internal)?;
        let items: Vec<Value> = rows
            .into_iter()
            .map(|(rid, pattern, level, created_at, created_by)| json!({ "id": rid, "tool_pattern": pattern, "level": level, "created_at": created_at, "created_by": created_by }))
            .collect();
        Ok::<_, Response>(Json(Value::Array(items)).into_response())
    };
    run.await.unwrap_or_else(|e| e)
}

/// Adds a rule, or changes the level of the rule with the same pattern.
async fn set_rule(State(ctx): State<AppContext>, ConnectInfo(peer): ConnectInfo<SocketAddr>, headers: HeaderMap, Path(id): Path<i64>, body: Bytes) -> Response {
    let run = async {
        agent_exists(&ctx, id).await?;
        let body = object(&body)?;
        let pattern = body.get("tool_pattern").and_then(Value::as_str).map(str::trim).filter(|p| guard::valid_tool_pattern(p));
        let pattern = pattern.ok_or_else(|| fail(StatusCode::UNPROCESSABLE_ENTITY, "invalid_tool_pattern"))?.to_string();
        let level = body.get("level").and_then(Value::as_str).filter(|l| guard::LEVELS.contains(l));
        let level = level.ok_or_else(|| fail(StatusCode::UNPROCESSABLE_ENTITY, "invalid_level"))?.to_string();
        let exists: Option<i64> =
            sqlx::query_scalar("SELECT id FROM shield_tool_rules WHERE agent_id = ? AND tool_pattern = ?").bind(id).bind(&pattern).fetch_optional(&ctx.pool).await.map_err(internal)?;
        if exists.is_none() && count(&ctx, "shield_tool_rules", id).await? >= MAX_RULES_PER_AGENT {
            return Err(fail(StatusCode::CONFLICT, "too_many_entries"));
        }
        let user = actor(&ctx, peer, &headers, "/api/agent-shield/agents").await;
        let now = now_text();
        sqlx::query(
            "INSERT INTO shield_tool_rules (agent_id, tool_pattern, level, created_at, created_by) VALUES (?, ?, ?, ?, ?) \
             ON CONFLICT (agent_id, tool_pattern) DO UPDATE SET level = excluded.level, created_at = excluded.created_at, created_by = excluded.created_by",
        )
        .bind(id)
        .bind(&pattern)
        .bind(&level)
        .bind(&now)
        .bind(&user)
        .execute(&ctx.pool)
        .await
        .map_err(internal)?;
        let rid: i64 =
            sqlx::query_scalar("SELECT id FROM shield_tool_rules WHERE agent_id = ? AND tool_pattern = ?").bind(id).bind(&pattern).fetch_one(&ctx.pool).await.map_err(internal)?;
        policy_changed(&ctx, id, &user, json!({ "what": "tool_rule", "op": "set", "tool_pattern": pattern, "level": level })).await;
        Ok(Json(json!({ "id": rid, "tool_pattern": pattern, "level": level, "created_at": now, "created_by": user })).into_response())
    };
    run.await.unwrap_or_else(|e| e)
}

async fn remove_rule(State(ctx): State<AppContext>, ConnectInfo(peer): ConnectInfo<SocketAddr>, headers: HeaderMap, Path((id, rid)): Path<(i64, i64)>) -> Response {
    let run = async {
        agent_exists(&ctx, id).await?;
        let pattern: Option<String> =
            sqlx::query_scalar("SELECT tool_pattern FROM shield_tool_rules WHERE id = ? AND agent_id = ?").bind(rid).bind(id).fetch_optional(&ctx.pool).await.map_err(internal)?;
        let pattern = pattern.ok_or_else(|| fail(StatusCode::NOT_FOUND, "not_found"))?;
        sqlx::query("DELETE FROM shield_tool_rules WHERE id = ? AND agent_id = ?").bind(rid).bind(id).execute(&ctx.pool).await.map_err(internal)?;
        let user = actor(&ctx, peer, &headers, "/api/agent-shield/agents").await;
        policy_changed(&ctx, id, &user, json!({ "what": "tool_rule", "op": "removed", "tool_pattern": pattern })).await;
        Ok(Json(json!({ "deleted": rid })).into_response())
    };
    run.await.unwrap_or_else(|e| e)
}

// ---------- guard requests ----------

async fn list_requests(State(ctx): State<AppContext>, Query(params): Query<HashMap<String, String>>) -> Response {
    let all = match params.get("status").map(String::as_str) {
        None | Some("") | Some("pending") => false,
        Some("all") => true,
        Some(_) => return fail(StatusCode::UNPROCESSABLE_ENTITY, "invalid_status"),
    };
    let agent_id = match params.get("agent_id").map(|v| v.trim()).filter(|v| !v.is_empty()) {
        None => None,
        Some(v) => match v.parse::<i64>() {
            Ok(id) => Some(id),
            Err(_) => return fail(StatusCode::UNPROCESSABLE_ENTITY, "invalid_agent_id"),
        },
    };
    match guard::list_requests(&ctx.pool, all, agent_id).await {
        Ok(items) => Json(Value::Array(items)).into_response(),
        Err(e) => internal(e),
    }
}

async fn answer(ctx: AppContext, peer: SocketAddr, headers: HeaderMap, id: i64, approve: bool) -> Response {
    let user = actor(&ctx, peer, &headers, "/api/agent-shield/guard/requests").await;
    match guard::answer(&ctx.pool, id, approve, &user).await {
        Ok(value) => Json(value).into_response(),
        Err((status, code)) => fail(status, code),
    }
}

async fn approve(State(ctx): State<AppContext>, ConnectInfo(peer): ConnectInfo<SocketAddr>, headers: HeaderMap, Path(id): Path<i64>) -> Response {
    answer(ctx, peer, headers, id, true).await
}

async fn reject(State(ctx): State<AppContext>, ConnectInfo(peer): ConnectInfo<SocketAddr>, headers: HeaderMap, Path(id): Path<i64>) -> Response {
    answer(ctx, peer, headers, id, false).await
}

#[cfg(test)]
mod tests {
    use super::*;

    fn map(value: Value) -> Map<String, Value> {
        value.as_object().unwrap().clone()
    }

    #[test]
    fn egress_entries_are_normalised_and_dangerous_ones_refused() {
        assert_eq!(parse_egress(&map(json!({"host": "API.OpenAI.com"}))), Ok(("api.openai.com".into(), 443, false)));
        assert_eq!(parse_egress(&map(json!({"host": "*.example.com", "port": 8443, "internal": 1}))), Ok(("*.example.com".into(), 8443, true)));
        assert_eq!(parse_egress(&map(json!({"host": "10.0.0.5", "port": 502, "internal": true}))), Ok(("10.0.0.5".into(), 502, true)));
        assert_eq!(parse_egress(&map(json!({"host": "10.0.0.5"}))), Err("internal_required"));
        for refused in ["localhost", "db.localhost", "127.0.0.1", "::1", "169.254.169.254", "0.0.0.0", "::ffff:10.0.0.1", "*.localhost"] {
            assert_eq!(parse_egress(&map(json!({"host": refused, "internal": true}))), Err("egress_host_refused"), "{refused}");
        }
        for invalid in ["*", "*.com", "a b", "", "http://x.com", "127.1"] {
            assert_eq!(parse_egress(&map(json!({"host": invalid}))), Err("invalid_host"), "{invalid}");
        }
        assert_eq!(parse_egress(&map(json!({"host": "a.com", "port": 0}))), Err("invalid_port"));
        assert_eq!(parse_egress(&map(json!({"host": "a.com", "port": 70000}))), Err("invalid_port"));
        assert_eq!(parse_egress(&map(json!({"host": "a.com", "internal": "yes"}))), Err("invalid_internal"));
    }

    #[test]
    fn upstreams_are_https_with_a_valid_header_and_secret() {
        let ok = json!({"name": "openai", "base_url": "https://api.openai.com/v1/", "header_name": "Authorization", "secret": "Bearer sk-x"});
        assert_eq!(parse_upstream(&map(ok)), Ok(("openai".into(), "https://api.openai.com/v1".into(), "Authorization".into(), "Bearer sk-x".into())));
        let cases = [
            (json!({"name": "a b", "base_url": "https://x.com", "header_name": "x-api-key", "secret": "s"}), "invalid_name"),
            (json!({"name": "a", "base_url": "http://x.com", "header_name": "x-api-key", "secret": "s"}), "https_required"),
            (json!({"name": "a", "base_url": "https://u:p@x.com", "header_name": "x-api-key", "secret": "s"}), "invalid_url"),
            (json!({"name": "a", "base_url": "https://x.com/?k=1", "header_name": "x-api-key", "secret": "s"}), "invalid_url"),
            (json!({"name": "a", "base_url": "https://localhost", "header_name": "x-api-key", "secret": "s"}), "egress_host_refused"),
            (json!({"name": "a", "base_url": "https://127.0.0.1:8000", "header_name": "x-api-key", "secret": "s"}), "egress_host_refused"),
            (json!({"name": "a", "base_url": "https://x.com", "header_name": "Host", "secret": "s"}), "invalid_header_name"),
            (json!({"name": "a", "base_url": "https://x.com", "header_name": "x-api-key", "secret": ""}), "invalid_secret"),
            (json!({"name": "a", "base_url": "https://x.com", "header_name": "x-api-key", "secret": "a\r\nInjected: 1"}), "invalid_secret"),
        ];
        for (body, code) in cases {
            assert_eq!(parse_upstream(&map(body.clone())).unwrap_err(), code, "{body}");
        }
    }
}
