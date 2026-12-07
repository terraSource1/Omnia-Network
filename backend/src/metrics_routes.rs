// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Salvatore Lombardo (TerraSource)
//! Routes of the metric history, the triggers and the service checks:
//! - `GET /api/metrics/targets`, `GET /api/metrics/list?target=`, `GET /api/metrics/series?target=&metric=&from=&to=&points=`
//! - `GET|POST /api/triggers`, `PUT|DELETE /api/triggers/:id`
//! - `GET|POST /api/service-checks`, `PUT|DELETE /api/service-checks/:id`, `POST /api/service-checks/:id/run`
//!
//! Area `infrastruttura-rete`; reads are Read level, writes Admin (the default for writes).
//! A refusal carries the English `detail` and a fixed `code` the frontend translates
//! (`metrics.error.<code>`).

use crate::context::AppContext;
use crate::security_routes::current_user;
use crate::service_checks::{self, Policy};
use crate::{metrics_store, triggers};
use axum::body::Bytes;
use axum::extract::{ConnectInfo, Path, Query, State};
use axum::http::{HeaderMap, StatusCode};
use axum::response::{IntoResponse, Response};
use axum::Json;
use serde_json::{json, Map, Value};
use std::collections::HashMap;
use std::net::SocketAddr;

const DEFAULT_RANGE_SECS: f64 = 6.0 * 3600.0;
const MAX_RANGE_SECS: f64 = 400.0 * 86_400.0;
const DEFAULT_POINTS: usize = 300;

fn refused(status: StatusCode, code: &'static str) -> Response {
    (status, Json(json!({ "detail": code.replace('_', " "), "code": code }))).into_response()
}

fn storage_error(e: sqlx::Error) -> Response {
    tracing::error!("metrics routes: database error: {e}");
    refused(StatusCode::INTERNAL_SERVER_ERROR, "storage_error")
}

fn body_object(body: &Bytes) -> Result<Map<String, Value>, Response> {
    serde_json::from_slice::<Value>(body)
        .ok()
        .and_then(|v| v.as_object().cloned())
        .ok_or_else(|| refused(StatusCode::BAD_REQUEST, "invalid_body"))
}

fn id_of(raw: &str) -> Result<i64, Response> {
    raw.parse::<i64>().ok().filter(|id| *id > 0).ok_or_else(|| refused(StatusCode::NOT_FOUND, "not_found"))
}

// ---------- metrics ----------

pub async fn targets(State(ctx): State<AppContext>) -> Response {
    let list: Vec<Value> = metrics_store::targets(&ctx.pool)
        .await
        .into_iter()
        .map(|t| json!({ "target": t.target, "source": t.source, "device_id": t.device_id }))
        .collect();
    Json(json!({ "success": true, "targets": list })).into_response()
}

pub async fn list_metrics(State(ctx): State<AppContext>, Query(params): Query<HashMap<String, String>>) -> Response {
    let target = params.get("target").map(|t| t.trim().to_string()).unwrap_or_default();
    if target.is_empty() || target.chars().count() > metrics_store::MAX_KEY_CHARS {
        return refused(StatusCode::BAD_REQUEST, "invalid_metric");
    }
    let metrics = metrics_store::metrics_of(&ctx.pool, &target).await;
    Json(json!({ "success": true, "target": target, "metrics": metrics })).into_response()
}

/// The `from`/`to`/`points` of a series request, defaulted and bounded.
pub fn series_window(params: &HashMap<String, String>, now: f64) -> Result<(f64, f64, usize), &'static str> {
    let number = |key: &str| params.get(key).map(|v| v.trim().parse::<f64>().ok().filter(|n| n.is_finite()).ok_or("invalid_range")).transpose();
    let to = number("to")?.unwrap_or(now);
    let from = number("from")?.unwrap_or(to - DEFAULT_RANGE_SECS);
    if from >= to || to - from > MAX_RANGE_SECS || from < 0.0 {
        return Err("invalid_range");
    }
    let points = match params.get("points") {
        None => DEFAULT_POINTS,
        Some(raw) => raw.trim().parse::<usize>().ok().filter(|p| (1..=metrics_store::MAX_POINTS).contains(p)).ok_or("invalid_range")?,
    };
    Ok((from, to, points))
}

pub async fn series(State(ctx): State<AppContext>, Query(params): Query<HashMap<String, String>>) -> Response {
    let key = |name: &str| params.get(name).map(|v| v.trim().to_string()).unwrap_or_default();
    let (target, metric) = (key("target"), key("metric"));
    let too_long = |s: &str| s.is_empty() || s.chars().count() > metrics_store::MAX_KEY_CHARS;
    if too_long(&target) || too_long(&metric) {
        return refused(StatusCode::BAD_REQUEST, "invalid_metric");
    }
    let (from, to, points) = match series_window(&params, crate::util_time::now_secs()) {
        Ok(window) => window,
        Err(code) => return refused(StatusCode::BAD_REQUEST, code),
    };
    let detail = metrics_store::series_detail(&ctx.pool, &target, &metric, from, to, points).await;
    let points: Vec<Value> = detail.iter().map(|p| json!([p.ts, p.avg, p.min, p.max])).collect();
    Json(json!({ "success": true, "target": target, "metric": metric, "from": from, "to": to, "points": points })).into_response()
}

// ---------- triggers ----------

pub async fn list_triggers(State(ctx): State<AppContext>) -> Response {
    match triggers::list(&ctx.pool).await {
        Ok(list) => Json(json!({
            "success": true,
            "triggers": list.iter().map(triggers::Trigger::to_json).collect::<Vec<_>>(),
            "options": { "operators": triggers::OPERATORS, "severities": triggers::SEVERITIES, "channels": triggers::CHANNELS, "max_for_minutes": triggers::MAX_FOR_MINUTES },
        }))
        .into_response(),
        Err(e) => storage_error(e),
    }
}

async fn trigger_input(ctx: &AppContext, body: &Bytes) -> Result<triggers::TriggerInput, Response> {
    let map = body_object(body)?;
    let input = triggers::parse_input(&map).map_err(|code| refused(StatusCode::BAD_REQUEST, code))?;
    // the metric is picked from the stored ones, never typed freely
    if !metrics_store::metrics_of(&ctx.pool, &input.target).await.contains(&input.metric) {
        return Err(refused(StatusCode::BAD_REQUEST, "unknown_metric"));
    }
    Ok(input)
}

pub async fn create_trigger(State(ctx): State<AppContext>, ConnectInfo(peer): ConnectInfo<SocketAddr>, headers: HeaderMap, body: Bytes) -> Response {
    let input = match trigger_input(&ctx, &body).await {
        Ok(input) => input,
        Err(response) => return response,
    };
    match triggers::count(&ctx.pool).await {
        Ok(n) if n >= triggers::MAX_TRIGGERS => return refused(StatusCode::BAD_REQUEST, "too_many"),
        Ok(_) => {}
        Err(e) => return storage_error(e),
    }
    let actor = current_user(&ctx, peer, &headers, "/api/triggers").await;
    let id = match triggers::insert(&ctx.pool, &input, &actor).await {
        Ok(id) => id,
        Err(e) => return storage_error(e),
    };
    ctx.audit.record("METRIC_TRIGGER_CREATED", &format!("trigger {id} created (by {actor})"), &crate::firewall::client_ip(peer.ip(), &headers));
    match triggers::get(&ctx.pool, id).await {
        Ok(Some(t)) => (StatusCode::CREATED, Json(json!({ "success": true, "trigger": t.to_json() }))).into_response(),
        Ok(None) => refused(StatusCode::NOT_FOUND, "not_found"),
        Err(e) => storage_error(e),
    }
}

pub async fn update_trigger(State(ctx): State<AppContext>, Path(raw): Path<String>, body: Bytes) -> Response {
    let id = match id_of(&raw) {
        Ok(id) => id,
        Err(response) => return response,
    };
    let input = match trigger_input(&ctx, &body).await {
        Ok(input) => input,
        Err(response) => return response,
    };
    match triggers::update(&ctx.pool, id, &input).await {
        Ok(false) => refused(StatusCode::NOT_FOUND, "not_found"),
        Ok(true) => match triggers::get(&ctx.pool, id).await {
            Ok(Some(t)) => Json(json!({ "success": true, "trigger": t.to_json() })).into_response(),
            Ok(None) => refused(StatusCode::NOT_FOUND, "not_found"),
            Err(e) => storage_error(e),
        },
        Err(e) => storage_error(e),
    }
}

pub async fn delete_trigger(State(ctx): State<AppContext>, Path(raw): Path<String>) -> Response {
    let id = match id_of(&raw) {
        Ok(id) => id,
        Err(response) => return response,
    };
    match triggers::delete(&ctx.pool, id).await {
        Ok(true) => Json(json!({ "success": true })).into_response(),
        Ok(false) => refused(StatusCode::NOT_FOUND, "not_found"),
        Err(e) => storage_error(e),
    }
}

// ---------- service checks ----------

pub async fn list_checks(State(ctx): State<AppContext>) -> Response {
    match service_checks::list(&ctx.pool).await {
        Ok(list) => Json(json!({
            "success": true,
            "checks": list.iter().map(service_checks::StoredCheck::to_json).collect::<Vec<_>>(),
            "options": { "kinds": service_checks::KINDS, "min_interval": service_checks::MIN_INTERVAL_MINUTES, "max_interval": service_checks::MAX_INTERVAL_MINUTES },
        }))
        .into_response(),
        Err(e) => storage_error(e),
    }
}

fn check_input(body: &Bytes) -> Result<service_checks::CheckInput, Response> {
    let map = body_object(body)?;
    service_checks::parse_input(&map).map_err(|code| refused(StatusCode::BAD_REQUEST, code))
}

pub async fn create_check(State(ctx): State<AppContext>, ConnectInfo(peer): ConnectInfo<SocketAddr>, headers: HeaderMap, body: Bytes) -> Response {
    let input = match check_input(&body) {
        Ok(input) => input,
        Err(response) => return response,
    };
    match service_checks::count(&ctx.pool).await {
        Ok(n) if n >= service_checks::MAX_CHECKS => return refused(StatusCode::BAD_REQUEST, "too_many"),
        Ok(_) => {}
        Err(e) => return storage_error(e),
    }
    let actor = current_user(&ctx, peer, &headers, "/api/service-checks").await;
    let id = match service_checks::insert(&ctx.pool, &input, &actor).await {
        Ok(id) => id,
        Err(e) => return storage_error(e),
    };
    ctx.audit.record("SERVICE_CHECK_CREATED", &format!("service check {id} created (by {actor})"), &crate::firewall::client_ip(peer.ip(), &headers));
    match service_checks::get(&ctx.pool, id).await {
        Ok(Some(c)) => (StatusCode::CREATED, Json(json!({ "success": true, "check": c.to_json() }))).into_response(),
        Ok(None) => refused(StatusCode::NOT_FOUND, "not_found"),
        Err(e) => storage_error(e),
    }
}

pub async fn update_check(State(ctx): State<AppContext>, Path(raw): Path<String>, body: Bytes) -> Response {
    let id = match id_of(&raw) {
        Ok(id) => id,
        Err(response) => return response,
    };
    let input = match check_input(&body) {
        Ok(input) => input,
        Err(response) => return response,
    };
    match service_checks::update(&ctx.pool, id, &input).await {
        Ok(false) => refused(StatusCode::NOT_FOUND, "not_found"),
        Ok(true) => match service_checks::get(&ctx.pool, id).await {
            Ok(Some(c)) => Json(json!({ "success": true, "check": c.to_json() })).into_response(),
            Ok(None) => refused(StatusCode::NOT_FOUND, "not_found"),
            Err(e) => storage_error(e),
        },
        Err(e) => storage_error(e),
    }
}

pub async fn delete_check(State(ctx): State<AppContext>, Path(raw): Path<String>) -> Response {
    let id = match id_of(&raw) {
        Ok(id) => id,
        Err(response) => return response,
    };
    match service_checks::delete(&ctx.pool, id).await {
        Ok(true) => Json(json!({ "success": true })).into_response(),
        Ok(false) => refused(StatusCode::NOT_FOUND, "not_found"),
        Err(e) => storage_error(e),
    }
}

/// Runs one check now and stores its result.
pub async fn run_check_now(State(ctx): State<AppContext>, Path(raw): Path<String>) -> Response {
    let id = match id_of(&raw) {
        Ok(id) => id,
        Err(response) => return response,
    };
    let check = match service_checks::get(&ctx.pool, id).await {
        Ok(Some(check)) => check,
        Ok(None) => return refused(StatusCode::NOT_FOUND, "not_found"),
        Err(e) => return storage_error(e),
    };
    let result = service_checks::run_check(&check.input, Policy::from_env()).await;
    if let Err(e) = service_checks::save_result(&ctx.pool, id, &result, crate::util_time::now_secs()).await {
        return storage_error(e);
    }
    Json(json!({ "success": true, "result": result.to_json() })).into_response()
}

#[cfg(test)]
mod tests {
    use super::*;

    fn params(pairs: &[(&str, &str)]) -> HashMap<String, String> {
        pairs.iter().map(|(k, v)| (k.to_string(), v.to_string())).collect()
    }

    #[test]
    fn series_window_defaults_and_bounds() {
        assert_eq!(series_window(&params(&[]), 100_000.0), Ok((100_000.0 - DEFAULT_RANGE_SECS, 100_000.0, DEFAULT_POINTS)));
        assert_eq!(series_window(&params(&[("from", "10"), ("to", "20"), ("points", "5")]), 0.0), Ok((10.0, 20.0, 5)));
        for bad in [vec![("from", "20"), ("to", "10")], vec![("from", "x")], vec![("points", "0")], vec![("points", "99999")], vec![("from", "0"), ("to", "1e12")], vec![("to", "NaN")]] {
            assert_eq!(series_window(&params(&bad), 1e9), Err("invalid_range"), "{bad:?}");
        }
    }
}
