// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Salvatore Lombardo (TerraSource)
//! `/api/logs/*`: state, search, settings (Admin), FIM lists per agent (Admin) and the Wazuh
//! connector (Admin). Refusals are `{"detail": <English text>, "code": <fixed code>}`; the UI
//! shows `logs.error.<code>`. Stored text is attacker data: the UI escapes every field.

use super::store::{self, LogSettings, Origin, Search};
use super::wazuh::{self, WazuhSettings};
use super::{fim, ingest, rules, syslog};
use crate::context::AppContext;
use crate::endpoint_groups;
use crate::py_compat::internal_server_error;
use axum::body::Bytes;
use axum::extract::{ConnectInfo, Path, Query, State};
use axum::http::{HeaderMap, StatusCode};
use axum::response::{IntoResponse, Response};
use axum::Json;
use serde_json::{json, Value};
use std::collections::HashMap;
use std::net::SocketAddr;

const MAX_SINCE_HOURS: i64 = 24 * 365;
const MAX_AGENTS_LISTED: i64 = 500;

fn refused(status: StatusCode, text: &str, code: &str) -> Response {
    (status, Json(json!({ "detail": text, "code": code }))).into_response()
}

fn bad(code: &str) -> Response {
    refused(StatusCode::BAD_REQUEST, "Invalid value", code)
}

fn failed(what: &str, e: sqlx::Error) -> Response {
    tracing::error!("{what}: {e}");
    internal_server_error()
}

fn body_json(body: &Bytes) -> Result<Value, Response> {
    serde_json::from_slice::<Value>(body).map_err(|_| bad("invalid_body"))
}

async fn audit(ctx: &AppContext, peer: SocketAddr, headers: &HeaderMap, path: &str, action: &str, text: String) {
    let user = crate::security_routes::current_user(ctx, peer, headers, path).await;
    let ip = crate::firewall::client_ip(peer.ip(), headers);
    ctx.audit.record(action, &format!("{text} (by '{user}')"), &ip);
}

/// `GET /api/logs/status`
pub async fn status(State(ctx): State<AppContext>) -> Response {
    let lite = ctx.settings.lite;
    let summary = match store::summary(&ctx.pool).await {
        Ok(s) => s,
        Err(e) => return failed("log summary not read", e),
    };
    let settings = LogSettings::load(&ctx.pool).await;
    Json(json!({
        "env": { "logs": super::logs_env_on(), "syslog": super::syslog_env_on(), "wazuh": super::wazuh_env_on() },
        "syslog": { "enabled": settings.syslog_enabled, "listening": syslog::listening(), "address": syslog::bind_addr(), "allow_count": settings.syslog_allow.len(), "stats": syslog::STATS.json() },
        "caps": {
            "rows": store::row_cap(lite), "message_chars": super::max_message_chars(lite), "queue": syslog::queue_cap(lite),
            "batch_events": ingest::max_events(lite), "fim_entries": fim::max_entries(lite), "fim_paths": fim::MAX_PATHS,
        },
        "retention_days": settings.retention_days,
        "lite": lite,
        "rules": rules::all_rule_ids(),
        "summary": summary,
    }))
    .into_response()
}

fn int_param(params: &HashMap<String, String>, name: &str) -> Result<Option<i64>, Response> {
    match params.get(name).map(|v| v.trim()).filter(|v| !v.is_empty()) {
        None => Ok(None),
        Some(v) => v.parse::<i64>().map(Some).map_err(|_| bad("bad_filter")),
    }
}

/// `GET /api/logs/events?q=&rule=&origin=&severity=&hours=&before_id=&agent_id=&limit=`
pub async fn events(State(ctx): State<AppContext>, Query(params): Query<HashMap<String, String>>) -> Response {
    let parsed = (|| -> Result<Search, Response> {
        let rule_id = match params.get("rule").map(|r| r.trim()).filter(|r| !r.is_empty()) {
            None => None,
            Some(r) if r.len() <= 32 && r.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'.' || b == b'_') => Some(r.to_string()),
            Some(_) => return Err(bad("bad_filter")),
        };
        let origin = match params.get("origin").map(|o| o.trim()).filter(|o| !o.is_empty()) {
            None => None,
            Some(o) => Some(Origin::parse(o).ok_or_else(|| bad("bad_filter"))?),
        };
        let max_severity = int_param(&params, "severity")?.map(|s| s.clamp(0, 7) as u8);
        let since = int_param(&params, "hours")?.map(|h| crate::util_time::now_secs() - h.clamp(1, MAX_SINCE_HOURS) as f64 * 3600.0);
        Ok(Search {
            text: params.get("q").map(|q| q.trim().to_string()).filter(|q| !q.is_empty()),
            rule_id,
            origin,
            max_severity,
            since,
            before_id: int_param(&params, "before_id")?,
            agent_id: int_param(&params, "agent_id")?,
            limit: int_param(&params, "limit")?.unwrap_or(100),
        })
    })();
    let search = match parsed {
        Ok(s) => s,
        Err(r) => return r,
    };
    match store::search(&ctx.pool, &search).await {
        Ok(rows) => Json(json!({ "events": rows, "limit": search.limit.clamp(1, store::MAX_SEARCH_ROWS) })).into_response(),
        Err(e) => failed("log search failed", e),
    }
}

/// `GET /api/logs/settings`
pub async fn get_settings(State(ctx): State<AppContext>) -> Response {
    Json(LogSettings::load(&ctx.pool).await).into_response()
}

/// `PUT /api/logs/settings` (Admin)
pub async fn put_settings(State(ctx): State<AppContext>, ConnectInfo(peer): ConnectInfo<SocketAddr>, headers: HeaderMap, body: Bytes) -> Response {
    let body = match body_json(&body) {
        Ok(b) => b,
        Err(r) => return r,
    };
    let current = LogSettings::load(&ctx.pool).await;
    let settings = match LogSettings::parse(&body, &current) {
        Ok(s) => s,
        Err(code) => return bad(code),
    };
    if let Err(e) = settings.save(&ctx.pool).await {
        return failed("log settings not saved", e);
    }
    syslog::WAKE.notify_one();
    let text = format!("Log collection set: syslog {}, {} allowed sources, retention {} days", settings.syslog_enabled, settings.syslog_allow.len(), settings.retention_days);
    audit(&ctx, peer, &headers, "/api/logs/settings", "LOG_SETTINGS_CHANGED", text).await;
    Json(settings).into_response()
}

/// The enrolled agents (`endpoint_agents`, owned by the endpoint module), if the table exists.
async fn agents(ctx: &AppContext) -> Result<Vec<(i64, String, String, bool, Option<f64>)>, sqlx::Error> {
    let exists: Option<String> = sqlx::query_scalar("SELECT name FROM sqlite_master WHERE type = 'table' AND name = 'endpoint_agents'").fetch_optional(&ctx.pool).await?;
    if exists.is_none() {
        return Ok(Vec::new());
    }
    sqlx::query_as("SELECT id, hostname, os, revoked != 0, last_seen FROM endpoint_agents ORDER BY id LIMIT ?").bind(MAX_AGENTS_LISTED).fetch_all(&ctx.pool).await
}

fn os_of(os: &str) -> &'static str {
    match os {
        "windows" => "windows",
        "macos" => "macos",
        _ => "linux",
    }
}

/// `GET /api/logs/fim/agents`: every agent with its watched list and baseline size.
pub async fn fim_agents(State(ctx): State<AppContext>) -> Response {
    let list = match agents(&ctx).await {
        Ok(l) => l,
        Err(e) => return failed("agents not read", e),
    };
    let mut out = Vec::new();
    for (id, hostname, os, revoked, last_seen) in list {
        let os = os_of(&os);
        // `own_paths` is the editable list; `paths` adds the paths of the agent's endpoint group
        let (own, custom) = match fim::own_watched(&ctx.pool, id, os).await {
            Ok(w) => w,
            Err(e) => return failed("FIM list not read", e),
        };
        let paths = match endpoint_groups::with_group_paths(&ctx.pool, id, own.clone()).await {
            Ok(p) => p,
            Err(e) => return failed("FIM list not read", e),
        };
        let baseline = fim::baseline_count(&ctx.pool, id).await.unwrap_or(0);
        let hostname = super::clean(&hostname, super::MAX_FIELD_CHARS);
        out.push(json!({ "id": id, "hostname": hostname, "os": os, "revoked": revoked, "last_seen": last_seen, "paths": paths, "own_paths": own, "custom": custom, "baseline_files": baseline }));
    }
    Json(json!({ "agents": out, "defaults": { "linux": fim::defaults("linux"), "windows": fim::defaults("windows"), "macos": fim::defaults("macos") }, "max_paths": fim::MAX_PATHS, "max_entries": fim::max_entries(ctx.settings.lite) })).into_response()
}

async fn agent_os(ctx: &AppContext, id: i64) -> Result<Option<&'static str>, sqlx::Error> {
    Ok(agents(ctx).await?.into_iter().find(|a| a.0 == id).map(|a| os_of(&a.2)))
}

/// `PUT /api/logs/fim/agents/:id/paths` (Admin): `{"paths": [...]}` or `{"defaults": true}`.
pub async fn put_fim_paths(State(ctx): State<AppContext>, ConnectInfo(peer): ConnectInfo<SocketAddr>, headers: HeaderMap, Path(id): Path<String>, body: Bytes) -> Response {
    let id = match crate::util_parse::int_path("id", id) {
        Ok(id) => id,
        Err(r) => return r,
    };
    let body = match body_json(&body) {
        Ok(b) => b,
        Err(r) => return r,
    };
    let os = match agent_os(&ctx, id).await {
        Ok(Some(os)) => os,
        Ok(None) => return refused(StatusCode::NOT_FOUND, "No such agent", "agent_not_found"),
        Err(e) => return failed("agents not read", e),
    };
    let paths = if body.get("defaults").and_then(Value::as_bool) == Some(true) {
        None
    } else {
        match fim::parse_paths(&body) {
            Ok(p) => Some(p),
            Err(code) => return bad(code),
        }
    };
    if let Err(e) = fim::set_watched(&ctx.pool, id, os, paths.as_deref()).await {
        return failed("FIM list not saved", e);
    }
    let text = match &paths {
        Some(p) => format!("FIM list of agent {id} set: {} paths", p.len()),
        None => format!("FIM list of agent {id} back to the defaults"),
    };
    audit(&ctx, peer, &headers, "/api/logs/fim/agents", "FIM_PATHS_CHANGED", text).await;
    match fim::watched(&ctx.pool, id, os).await {
        Ok((paths, custom)) => Json(json!({ "id": id, "paths": paths, "custom": custom })).into_response(),
        Err(e) => failed("FIM list not read", e),
    }
}

/// `POST /api/logs/fim/agents/:id/reset-baseline` (Admin): the next report becomes the baseline.
pub async fn reset_baseline(State(ctx): State<AppContext>, ConnectInfo(peer): ConnectInfo<SocketAddr>, headers: HeaderMap, Path(id): Path<String>) -> Response {
    let id = match crate::util_parse::int_path("id", id) {
        Ok(id) => id,
        Err(r) => return r,
    };
    match agent_os(&ctx, id).await {
        Ok(Some(_)) => {}
        Ok(None) => return refused(StatusCode::NOT_FOUND, "No such agent", "agent_not_found"),
        Err(e) => return failed("agents not read", e),
    }
    match fim::reset_baseline(&ctx.pool, id).await {
        Ok(n) => {
            audit(&ctx, peer, &headers, "/api/logs/fim/agents", "FIM_BASELINE_RESET", format!("FIM baseline of agent {id} reset ({n} files)")).await;
            Json(json!({ "id": id, "removed": n })).into_response()
        }
        Err(e) => failed("FIM baseline not reset", e),
    }
}

fn wazuh_view(settings: &WazuhSettings) -> Value {
    let mut v = settings.public();
    v["env_enabled"] = json!(super::wazuh_env_on());
    v
}

/// `GET /api/logs/wazuh`
pub async fn get_wazuh(State(ctx): State<AppContext>) -> Response {
    Json(wazuh_view(&WazuhSettings::load(&ctx.pool).await)).into_response()
}

/// `PUT /api/logs/wazuh` (Admin)
pub async fn put_wazuh(State(ctx): State<AppContext>, ConnectInfo(peer): ConnectInfo<SocketAddr>, headers: HeaderMap, body: Bytes) -> Response {
    let body = match body_json(&body) {
        Ok(b) => b,
        Err(r) => return r,
    };
    let current = WazuhSettings::load(&ctx.pool).await;
    let settings = match current.apply(&body) {
        Ok(s) => s,
        Err(code) => return bad(code),
    };
    if let Err(e) = settings.save(&ctx.pool).await {
        return failed("Wazuh settings not saved", e);
    }
    wazuh::WAKE.notify_one();
    let text = format!("Wazuh connector set: enabled {}, pinned certificate {}", settings.enabled, !settings.fingerprint.is_empty());
    audit(&ctx, peer, &headers, "/api/logs/wazuh", "WAZUH_SETTINGS_CHANGED", text).await;
    Json(wazuh_view(&settings)).into_response()
}

/// `POST /api/logs/wazuh/test` (Admin): one search of one alert with the saved settings.
pub async fn test_wazuh(State(ctx): State<AppContext>) -> Response {
    if !super::wazuh_env_on() {
        return refused(StatusCode::SERVICE_UNAVAILABLE, "The Wazuh connector is switched off on this server", "wazuh_off");
    }
    let settings = WazuhSettings::load(&ctx.pool).await;
    let status = match wazuh::fetch(&settings, 1, ctx.settings.lite, crate::service_checks::Policy::from_env()).await {
        Ok(_) => "ok",
        Err(code) => code,
    };
    Json(json!({ "status": status })).into_response()
}
