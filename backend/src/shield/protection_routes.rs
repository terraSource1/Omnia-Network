// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Salvatore Lombardo (TerraSource)
//! Routes of the protections (VP3). Writes are Admin-level (`access_control` default for writes);
//! the list is narrowed to the scope by the device address. Every write is audited by row id only
//! (no device names or feed text in the audit line).

use super::proposals::{self, ProposalRequest, Refusal};
use super::protections as store;
use crate::context::AppContext;
use crate::scope::Scope;
use axum::body::Bytes;
use axum::extract::{ConnectInfo, Path, Query, State};
use axum::http::{HeaderMap, StatusCode};
use axum::response::{IntoResponse, Response};
use axum::Json;
use serde_json::{json, Value};
use std::collections::HashMap;
use std::net::SocketAddr;

/// Bodies are small: a request with more is refused.
const MAX_BODY: usize = 16 * 1024;

fn refused(Refusal(status, code): Refusal) -> Response {
    (status, Json(json!({ "detail": code, "code": code }))).into_response()
}

fn bad(code: &'static str) -> Response {
    refused(Refusal(StatusCode::UNPROCESSABLE_ENTITY, code))
}

fn body_object(body: &Bytes) -> Result<serde_json::Map<String, Value>, Response> {
    if body.len() > MAX_BODY {
        return Err(refused(Refusal(StatusCode::PAYLOAD_TOO_LARGE, "body_too_large")));
    }
    if body.iter().all(u8::is_ascii_whitespace) {
        return Ok(serde_json::Map::new());
    }
    match serde_json::from_slice::<Value>(body) {
        Ok(Value::Object(map)) => Ok(map),
        _ => Err(bad("bad_json")),
    }
}

/// `expires_days`: absent or null -> default; anything but an integer is refused.
fn expires_days(map: &serde_json::Map<String, Value>) -> Result<Option<i64>, Response> {
    match map.get("expires_days") {
        None | Some(Value::Null) => Ok(None),
        Some(v) => v.as_i64().map(Some).ok_or_else(|| bad("expiry_out_of_range")),
    }
}

async fn user_and_audit(ctx: &AppContext, peer: SocketAddr, headers: &HeaderMap, path: &str, action: &str, text: &str) -> String {
    let user = crate::security_routes::current_user(ctx, peer, headers, path).await;
    let ip = crate::firewall::client_ip(peer.ip(), headers);
    ctx.audit.record(action, &format!("{text} (by '{user}')"), &ip);
    user
}

/// `GET /api/shield/protections` (`?include_removed=1`): the scope's protections, newest first.
pub async fn list(State(ctx): State<AppContext>, scope: Scope, Query(params): Query<HashMap<String, String>>) -> Response {
    let include_removed = params.get("include_removed").is_some_and(|v| v == "1" || v == "true");
    match store::list(&ctx.pool, &scope, include_removed).await {
        Ok(rows) => {
            let items: Vec<Value> = rows.iter().map(store::Protection::to_json).collect();
            Json(json!({ "protections": items, "count": items.len(), "default_expiry_days": store::DEFAULT_EXPIRY_DAYS, "max_expiry_days": store::MAX_EXPIRY_DAYS })).into_response()
        }
        Err(e) => refused(e.into()),
    }
}

/// `POST /api/shield/proposals` (Admin): `{asset_kind, asset_id, cve, measure_id,
/// allowed_sources: ["10.0.0.0/24", ...], expires_days?}` -> the proposal with its rule packs and
/// whether it can be applied on this server.
pub async fn create(State(ctx): State<AppContext>, ConnectInfo(peer): ConnectInfo<SocketAddr>, headers: HeaderMap, body: Bytes) -> Response {
    let map = match body_object(&body) {
        Ok(map) => map,
        Err(response) => return response,
    };
    let text = |key: &str| map.get(key).and_then(Value::as_str).map(|s| s.trim().to_string());
    let sources = match map.get("allowed_sources") {
        None | Some(Value::Null) => Vec::new(),
        Some(Value::Array(items)) => match items.iter().map(|v| v.as_str().map(str::to_string)).collect::<Option<Vec<_>>>() {
            Some(list) => list,
            None => return bad("invalid_source"),
        },
        Some(_) => return bad("invalid_source"),
    };
    let (Some(asset_kind), Some(asset_id), Some(cve), Some(measure_id)) = (text("asset_kind"), map.get("asset_id").and_then(Value::as_i64), text("cve"), text("measure_id")) else {
        return bad("invalid_request");
    };
    let days = match expires_days(&map) {
        Ok(days) => days,
        Err(response) => return response,
    };
    let request = ProposalRequest { asset_kind, asset_id, cve: cve.to_uppercase(), measure_id, allowed_sources: sources, expires_days: days };
    let user = crate::security_routes::current_user(&ctx, peer, &headers, "/api/shield/proposals").await;
    match proposals::create(&ctx, &request, &user).await {
        Ok(row) => {
            user_and_audit(&ctx, peer, &headers, "/api/shield/proposals", "SHIELD_PROPOSAL_CREATED", &format!("Shield protection {} proposed", row.id)).await;
            let apply = proposals::availability(&ctx, &row).await;
            Json(json!({ "status": "success", "protection": row.to_json(), "apply": apply })).into_response()
        }
        Err(refusal) => refused(refusal),
    }
}

/// `POST /api/shield/protections/:id/apply` (Admin): `{confirm: true, expires_days?}`. Applies the
/// rules in this host's firewall; without the permission the protection is `recorded_only` and
/// the answer says nothing is blocked.
pub async fn apply(State(ctx): State<AppContext>, ConnectInfo(peer): ConnectInfo<SocketAddr>, headers: HeaderMap, Path(id): Path<i64>, body: Bytes) -> Response {
    let map = match body_object(&body) {
        Ok(map) => map,
        Err(response) => return response,
    };
    if map.get("confirm") != Some(&Value::Bool(true)) {
        return refused(Refusal(StatusCode::BAD_REQUEST, "confirm_required"));
    }
    let days = match expires_days(&map) {
        Ok(days) => days,
        Err(response) => return response,
    };
    let path = format!("/api/shield/protections/{id}/apply");
    let user = crate::security_routes::current_user(&ctx, peer, &headers, &path).await;
    match proposals::apply(&ctx, id, days, &user).await {
        Ok(done) => {
            let what = if done.row.enforcement == store::ENFORCEMENT_FIREWALL { "applied in this host's firewall" } else { "recorded only (firewall not changed)" };
            user_and_audit(&ctx, peer, &headers, &path, "SHIELD_PROTECTION_APPLIED", &format!("Shield protection {id} {what}")).await;
            let blocked = done.row.enforcement == store::ENFORCEMENT_FIREWALL;
            Json(json!({ "status": "success", "protection": done.row.to_json(), "enforcement": done.row.enforcement, "traffic_filtered": blocked, "reason": done.reason }))
                .into_response()
        }
        Err(refusal) => refused(refusal),
    }
}

/// `POST /api/shield/protections/:id/mark-copied` (Admin): `{expires_days?}`.
pub async fn mark_copied(State(ctx): State<AppContext>, ConnectInfo(peer): ConnectInfo<SocketAddr>, headers: HeaderMap, Path(id): Path<i64>, body: Bytes) -> Response {
    let map = match body_object(&body) {
        Ok(map) => map,
        Err(response) => return response,
    };
    let days = match expires_days(&map) {
        Ok(days) => days,
        Err(response) => return response,
    };
    let path = format!("/api/shield/protections/{id}/mark-copied");
    let user = crate::security_routes::current_user(&ctx, peer, &headers, &path).await;
    match proposals::mark_copied(&ctx, id, days, &user).await {
        Ok(row) => {
            user_and_audit(&ctx, peer, &headers, &path, "SHIELD_PROTECTION_COPIED", &format!("Shield protection {id} marked as copied")).await;
            Json(json!({ "status": "success", "protection": row.to_json() })).into_response()
        }
        Err(refusal) => refused(refusal),
    }
}

/// `DELETE /api/shield/protections/:id` (Admin): rules out of this host's firewall, row `removed`.
pub async fn remove(State(ctx): State<AppContext>, ConnectInfo(peer): ConnectInfo<SocketAddr>, headers: HeaderMap, Path(id): Path<i64>) -> Response {
    match proposals::remove(&ctx, id, store::REMOVED_BY_ADMIN).await {
        Ok(row) => {
            let path = format!("/api/shield/protections/{id}");
            user_and_audit(&ctx, peer, &headers, &path, "SHIELD_PROTECTION_REMOVED", &format!("Shield protection {id} removed")).await;
            Json(json!({ "status": "success", "protection": row.to_json() })).into_response()
        }
        Err(refusal) => refused(refusal),
    }
}
