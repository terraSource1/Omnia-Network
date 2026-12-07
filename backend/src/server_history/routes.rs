// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Salvatore Lombardo (TerraSource)
//! Routes of the server history (session 20b-srv A), area `infrastruttura-rete`, reads at Read
//! level and writes Admin (the default for writes):
//! - `GET /api/servers/:source/:id/history?metric=a,b&range=24h|7d|1y`: points `[ts, avg, min, max]`
//!   per metric (at most 16 metrics, 288/336/365 points), the metrics stored and the presence;
//! - `GET /api/servers/:source/:id/uptime?month=YYYY-MM[&format=csv]`: availability per day of the
//!   month, the month and the last 12 months, the outages; `format=csv` downloads the days;
//! - `GET|PUT /api/servers/thresholds`: the default thresholds (and which servers have their own);
//! - `GET|PUT|DELETE /api/servers/:source/:id/thresholds`: a server's own thresholds (DELETE: back
//!   to the default).
//!
//! `:source` is `node`, `agent` or `ssh`. A refusal carries an English `detail` and a fixed `code`
//! the frontend translates (`server_history.error.<code>`).

use super::thresholds::{self, Thresholds, BUILTIN, DEFAULT_SCOPE};
use super::uptime::{self, Availability};
use super::{alerts, store, target, valid_id, valid_metric, ServerSource};
use crate::context::AppContext;
use crate::metrics_store;
use crate::security_routes::current_user;
use axum::body::Bytes;
use axum::extract::{ConnectInfo, Path, Query, State};
use axum::http::{header, HeaderMap, StatusCode};
use axum::response::{IntoResponse, Response};
use axum::Json;
use serde_json::{json, Map, Value};
use std::collections::HashMap;
use std::net::SocketAddr;

/// `range` -> (seconds, points).
const RANGES: [(&str, f64, usize); 3] = [("24h", 86_400.0, 288), ("7d", 7.0 * 86_400.0, 336), ("1y", 365.0 * 86_400.0, 365)];
const MAX_METRICS_PER_REQUEST: usize = 16;
const MONTHS_LISTED: usize = 12;
const MAX_OUTAGES: usize = 100;
const MAX_OVERRIDES: usize = 1000;

fn refused(status: StatusCode, code: &'static str) -> Response {
    (status, Json(json!({ "detail": code.replace('_', " "), "code": code }))).into_response()
}

fn storage_error(e: sqlx::Error) -> Response {
    tracing::error!("server history routes: database error: {e}");
    refused(StatusCode::INTERNAL_SERVER_ERROR, "storage_error")
}

fn server_of(source: &str, id: &str) -> Result<(ServerSource, String), Response> {
    let source = ServerSource::parse(source).ok_or_else(|| refused(StatusCode::NOT_FOUND, "unknown_source"))?;
    if !valid_id(id) {
        return Err(refused(StatusCode::BAD_REQUEST, "invalid_id"));
    }
    Ok((source, id.to_string()))
}

fn body_object(body: &Bytes) -> Result<Map<String, Value>, Response> {
    serde_json::from_slice::<Value>(body).ok().and_then(|v| v.as_object().cloned()).ok_or_else(|| refused(StatusCode::BAD_REQUEST, "invalid_body"))
}

async fn presence(ctx: &AppContext, source: ServerSource, id: &str) -> Value {
    store::status(&ctx.pool, source, id).await.map_or(Value::Null, |s| s.to_json())
}

pub async fn history(State(ctx): State<AppContext>, Path((source, id)): Path<(String, String)>, Query(params): Query<HashMap<String, String>>) -> Response {
    let (source, id) = match server_of(&source, &id) {
        Ok(server) => server,
        Err(response) => return response,
    };
    let range = params.get("range").map_or("24h", String::as_str);
    let Some(&(name, secs, points)) = RANGES.iter().find(|(r, _, _)| *r == range) else {
        return refused(StatusCode::BAD_REQUEST, "invalid_range");
    };
    let names: Vec<&str> = params.get("metric").map(|m| m.split(',').map(str::trim).filter(|s| !s.is_empty()).collect()).unwrap_or_default();
    if names.len() > MAX_METRICS_PER_REQUEST || names.iter().any(|n| !valid_metric(n)) {
        return refused(StatusCode::BAD_REQUEST, "invalid_metric");
    }
    let to = crate::util_time::now_secs();
    let from = to - secs;
    let key = target(source, &id);
    let mut series = Vec::with_capacity(names.len());
    for metric in names {
        let list: Vec<Value> = metrics_store::series_detail(&ctx.pool, &key, metric, from, to, points).await.iter().map(|p| json!([p.ts, p.avg, p.min, p.max])).collect();
        series.push(json!({ "metric": metric, "points": list }));
    }
    Json(json!({
        "success": true, "source": source.as_str(), "id": id, "range": name, "from": from, "to": to,
        "series": series, "metrics": metrics_store::metrics_of(&ctx.pool, &key).await, "status": presence(&ctx, source, &id).await,
    }))
    .into_response()
}

fn availability_json(a: &Availability) -> Value {
    json!({ "availability": a.percent(), "online_secs": a.up_secs.round(), "offline_secs": a.down_secs.round() })
}

fn month_name(year: i32, month: u32) -> String {
    format!("{year:04}-{month:02}")
}

fn file_safe(id: &str) -> String {
    id.chars().map(|c| if c.is_ascii_alphanumeric() || c == '-' || c == '_' { c } else { '_' }).take(40).collect()
}

pub async fn uptime(State(ctx): State<AppContext>, Path((source, id)): Path<(String, String)>, Query(params): Query<HashMap<String, String>>) -> Response {
    let (source, id) = match server_of(&source, &id) {
        Ok(server) => server,
        Err(response) => return response,
    };
    let now = crate::util_time::now_secs();
    let months = uptime::recent_months(now, MONTHS_LISTED);
    let (year, month) = match params.get("month") {
        Some(raw) => match uptime::parse_month(raw) {
            Some(m) => m,
            None => return refused(StatusCode::BAD_REQUEST, "invalid_month"),
        },
        None => months[0],
    };
    let Some((month_start, month_end)) = uptime::month_bounds(year, month) else {
        return refused(StatusCode::BAD_REQUEST, "invalid_month");
    };
    let oldest = months.last().and_then(|(y, m)| uptime::month_bounds(*y, *m)).map_or(month_start, |(s, _)| s.min(month_start));
    let intervals = match store::intervals(&ctx.pool, source, &id, oldest, now.max(month_end)).await {
        Ok(list) => list,
        Err(e) => return storage_error(e),
    };
    let days: Vec<_> = uptime::month_days(year, month).into_iter().map(|(date, s, e)| (date, uptime::availability(&intervals, s, e, now))).collect();
    let name = month_name(year, month);
    if params.get("format").map(String::as_str) == Some("csv") {
        let disposition = format!("attachment; filename=\"uptime-{}-{}-{name}.csv\"", source.as_str(), file_safe(&id));
        return ([(header::CONTENT_TYPE, "text/csv; charset=utf-8".to_string()), (header::CONTENT_DISPOSITION, disposition)], uptime::csv(&days)).into_response();
    }
    let total = uptime::availability(&intervals, month_start, month_end, now);
    let per_month: Vec<Value> = months
        .iter()
        .filter_map(|(y, m)| {
            let (s, e) = uptime::month_bounds(*y, *m)?;
            let mut row = availability_json(&uptime::availability(&intervals, s, e, now));
            row["month"] = json!(month_name(*y, *m));
            Some(row)
        })
        .collect();
    let outages: Vec<Value> =
        uptime::outages(&intervals, month_start, month_end, now, MAX_OUTAGES).iter().map(|o| json!({ "start": o.start, "end": o.end, "secs": o.secs.round() })).collect();
    let day_rows: Vec<Value> = days
        .iter()
        .map(|(date, a)| {
            let mut row = availability_json(a);
            row["date"] = json!(date.to_string());
            row
        })
        .collect();
    let mut answer = json!({
        "success": true, "source": source.as_str(), "id": id, "month": name, "days": day_rows, "months": per_month,
        "outages": outages, "status": presence(&ctx, source, &id).await,
    });
    if let (Some(obj), Value::Object(t)) = (answer.as_object_mut(), availability_json(&total)) {
        obj.extend(t);
    }
    Json(answer).into_response()
}

pub async fn get_default_thresholds(State(ctx): State<AppContext>) -> Response {
    let (default, overrides) = match (thresholds::load_default(&ctx.pool).await, thresholds::overrides(&ctx.pool).await) {
        (Ok(d), Ok(o)) => (d, o),
        (Err(e), _) | (_, Err(e)) => return storage_error(e),
    };
    let overrides: Vec<Value> = overrides.iter().map(|(target, t)| json!({ "target": target, "thresholds": t.to_json() })).collect();
    Json(json!({
        "success": true, "thresholds": default.to_json(), "builtin": BUILTIN.to_json(), "overrides": overrides, "max_minutes": thresholds::MAX_MINUTES,
    }))
    .into_response()
}

async fn save_thresholds(ctx: &AppContext, peer: SocketAddr, headers: &HeaderMap, body: &Bytes, scope: &str, path: &str) -> Response {
    let config = match body_object(body).and_then(|b| Thresholds::parse(&b).map_err(|code| refused(StatusCode::BAD_REQUEST, code))) {
        Ok(c) => c,
        Err(response) => return response,
    };
    let actor = current_user(ctx, peer, headers, path).await;
    if let Err(e) = thresholds::save(&ctx.pool, scope, &config, &actor).await {
        return storage_error(e);
    }
    ctx.audit.record("SERVER_THRESHOLDS_CHANGED", &format!("server thresholds of {scope} changed (by {actor})"), &crate::firewall::client_ip(peer.ip(), headers));
    Json(json!({ "success": true, "thresholds": config.to_json() })).into_response()
}

pub async fn put_default_thresholds(State(ctx): State<AppContext>, ConnectInfo(peer): ConnectInfo<SocketAddr>, headers: HeaderMap, body: Bytes) -> Response {
    save_thresholds(&ctx, peer, &headers, &body, DEFAULT_SCOPE, "/api/servers/thresholds").await
}

pub async fn get_thresholds(State(ctx): State<AppContext>, Path((source, id)): Path<(String, String)>) -> Response {
    let (source, id) = match server_of(&source, &id) {
        Ok(server) => server,
        Err(response) => return response,
    };
    let loaded = async {
        let own = thresholds::load_override(&ctx.pool, source, &id).await?;
        let default = thresholds::load_default(&ctx.pool).await?;
        let firing = alerts::firing_kinds(&ctx.pool, source, &id).await?;
        Ok::<_, sqlx::Error>((own, default, firing))
    };
    match loaded.await {
        Ok((own, default, firing)) => Json(json!({
            "success": true, "source": source.as_str(), "id": id, "custom": own.is_some(),
            "thresholds": own.unwrap_or(default).to_json(), "default": default.to_json(), "firing": firing, "max_minutes": thresholds::MAX_MINUTES,
        }))
        .into_response(),
        Err(e) => storage_error(e),
    }
}

pub async fn put_thresholds(
    State(ctx): State<AppContext>,
    ConnectInfo(peer): ConnectInfo<SocketAddr>,
    Path((source, id)): Path<(String, String)>,
    headers: HeaderMap,
    body: Bytes,
) -> Response {
    let (source, id) = match server_of(&source, &id) {
        Ok(server) => server,
        Err(response) => return response,
    };
    match (thresholds::load_override(&ctx.pool, source, &id).await, thresholds::overrides(&ctx.pool).await) {
        (Ok(None), Ok(list)) if list.len() >= MAX_OVERRIDES => return refused(StatusCode::BAD_REQUEST, "too_many"),
        (Err(e), _) | (_, Err(e)) => return storage_error(e),
        _ => {}
    }
    save_thresholds(&ctx, peer, &headers, &body, &thresholds::scope_of(source, &id), "/api/servers/thresholds").await
}

pub async fn delete_thresholds(
    State(ctx): State<AppContext>,
    ConnectInfo(peer): ConnectInfo<SocketAddr>,
    Path((source, id)): Path<(String, String)>,
    headers: HeaderMap,
) -> Response {
    let (source, id) = match server_of(&source, &id) {
        Ok(server) => server,
        Err(response) => return response,
    };
    match thresholds::delete_override(&ctx.pool, source, &id).await {
        Ok(removed) => {
            if removed {
                let actor = current_user(&ctx, peer, &headers, "/api/servers/thresholds").await;
                let scope = thresholds::scope_of(source, &id);
                ctx.audit.record("SERVER_THRESHOLDS_CHANGED", &format!("server thresholds of {scope} back to the default (by {actor})"), &crate::firewall::client_ip(peer.ip(), &headers));
            }
            Json(json!({ "success": true, "removed": removed })).into_response()
        }
        Err(e) => storage_error(e),
    }
}
