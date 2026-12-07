// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Salvatore Lombardo (TerraSource)
//! `/api/nis2/*` (Admin only, every method: incident text may hold personal data)
//!
//! - `GET /api/nis2/countries`: the country profiles with their sources
//! - `GET`/`POST /api/nis2/incidents`: the incidents with their countdown / a new incident
//! - `GET`/`PUT /api/nis2/incidents/:id`: one incident with countdown and history / edit it
//! - `POST /api/nis2/incidents/:id/stages/:stage/sent`: a person marks a stage as sent
//!   (`{sent_at?, reference?}`) or clears it (`{sent: false}`); Omnia sends nothing
//! - `POST /api/nis2/incidents/:id/close`, `/reopen`
//!
//! Writes go to the security audit log with the incident id only, never its text.

use super::countries::{self, Profile, STAGES};
use super::store::{self, Incident, StoreError};
use super::{deadlines, input};
use crate::context::AppContext;
use axum::body::Bytes;
use axum::extract::{ConnectInfo, Path, State};
use axum::http::{HeaderMap, StatusCode};
use axum::response::{IntoResponse, Response};
use axum::Json;
use serde_json::{json, Map, Value};
use std::net::SocketAddr;

fn refused(status: StatusCode, text: &str, code: &str) -> Response {
    (status, Json(json!({ "detail": text, "code": code }))).into_response()
}

fn store_error(e: StoreError) -> Response {
    match e {
        StoreError::NotFound => refused(StatusCode::NOT_FOUND, "Incident not found", "not_found"),
        StoreError::Full => refused(StatusCode::CONFLICT, "Too many incidents: close old ones first", "full"),
        StoreError::Db(e) => {
            tracing::warn!("NIS2 incident storage error: {e}");
            refused(StatusCode::INTERNAL_SERVER_ERROR, "Storage error", "storage")
        }
    }
}

fn bad_request(code: &str) -> Response {
    refused(StatusCode::BAD_REQUEST, "Invalid incident data", code)
}

fn body_map(body: &[u8]) -> Result<Map<String, Value>, Response> {
    match serde_json::from_slice::<Value>(body) {
        Ok(Value::Object(map)) => Ok(map),
        _ => Err(bad_request("bad_json")),
    }
}

fn parse_id(raw: String) -> Result<i64, Response> {
    crate::util_parse::int_path("id", raw)
}

fn profiles(ctx: &AppContext) -> Vec<Profile> {
    countries::load_all(&countries::dir(&ctx.settings.project_root))
}

/// An incident as the views read it: its fields, linked threats and countdown.
pub fn view(incident: &Incident, profile: Option<&Profile>, now: f64) -> Value {
    let mut out = serde_json::to_value(incident).unwrap_or_else(|_| json!({}));
    out["threat_ids"] = json!(incident.threat_ids());
    out["profile_found"] = json!(profile.is_some());
    out["deadlines"] = profile.map_or(json!([]), |p| json!(deadlines::countdown(incident, p, now)));
    out["authority"] = profile.map_or(Value::Null, |p| json!(p.authority));
    out
}

async fn user(ctx: &AppContext, peer: SocketAddr, headers: &HeaderMap, path: &str) -> String {
    crate::security_routes::current_user(ctx, peer, headers, path).await
}

/// `GET /api/nis2/countries`
pub async fn list_countries(State(ctx): State<AppContext>) -> Response {
    Json(json!({ "countries": profiles(&ctx), "stages": STAGES })).into_response()
}

/// `GET /api/nis2/incidents`
pub async fn list_incidents(State(ctx): State<AppContext>) -> Response {
    let all = match store::list(&ctx.pool).await {
        Ok(all) => all,
        Err(e) => return store_error(e.into()),
    };
    let profiles = profiles(&ctx);
    let now = crate::util_time::now_secs();
    let items: Vec<Value> = all.iter().map(|i| view(i, profiles.iter().find(|p| p.country == i.country), now)).collect();
    Json(json!({ "incidents": items, "now": now })).into_response()
}

/// `POST /api/nis2/incidents`
pub async fn create_incident(State(ctx): State<AppContext>, ConnectInfo(peer): ConnectInfo<SocketAddr>, headers: HeaderMap, body: Bytes) -> Response {
    let map = match body_map(&body) {
        Ok(map) => map,
        Err(r) => return r,
    };
    let profiles = profiles(&ctx);
    let now = crate::util_time::now_secs();
    let fields = match input::fields(&map, None, now, |c| profiles.iter().any(|p| p.country == c)) {
        Ok(fields) => fields,
        Err(code) => return bad_request(code),
    };
    let path = "/api/nis2/incidents";
    let who = user(&ctx, peer, &headers, path).await;
    match store::create(&ctx.pool, &fields, &who).await {
        Ok(id) => {
            crate::vuln::routes::audit(&ctx, peer, &headers, path, "NIS2_INCIDENT_CREATED", &format!("NIS2 incident #{id} recorded ({})", fields.country)).await;
            let Some(incident) = store::incident(&ctx.pool, id).await else { return store_error(StoreError::NotFound) };
            (StatusCode::CREATED, Json(view(&incident, profiles.iter().find(|p| p.country == incident.country), now))).into_response()
        }
        Err(e) => store_error(e),
    }
}

/// `GET /api/nis2/incidents/:id`
pub async fn get_incident(State(ctx): State<AppContext>, Path(raw): Path<String>) -> Response {
    let id = match parse_id(raw) {
        Ok(id) => id,
        Err(r) => return r,
    };
    let Some(incident) = store::incident(&ctx.pool, id).await else { return store_error(StoreError::NotFound) };
    let profile = countries::load(&countries::dir(&ctx.settings.project_root), &incident.country);
    let mut out = view(&incident, profile.as_ref(), crate::util_time::now_secs());
    out["events"] = match store::events(&ctx.pool, id).await {
        Ok(events) => json!(events),
        Err(e) => return store_error(e.into()),
    };
    Json(out).into_response()
}

/// `PUT /api/nis2/incidents/:id`
pub async fn update_incident(
    State(ctx): State<AppContext>,
    ConnectInfo(peer): ConnectInfo<SocketAddr>,
    headers: HeaderMap,
    Path(raw): Path<String>,
    body: Bytes,
) -> Response {
    let id = match parse_id(raw) {
        Ok(id) => id,
        Err(r) => return r,
    };
    let map = match body_map(&body) {
        Ok(map) => map,
        Err(r) => return r,
    };
    let Some(before) = store::incident(&ctx.pool, id).await else { return store_error(StoreError::NotFound) };
    let profiles = profiles(&ctx);
    let now = crate::util_time::now_secs();
    let fields = match input::fields(&map, Some(&before), now, |c| profiles.iter().any(|p| p.country == c)) {
        Ok(fields) => fields,
        Err(code) => return bad_request(code),
    };
    let path = format!("/api/nis2/incidents/{id}");
    let who = user(&ctx, peer, &headers, &path).await;
    match store::update(&ctx.pool, id, &fields, &who).await {
        Ok(incident) => {
            crate::vuln::routes::audit(&ctx, peer, &headers, &path, "NIS2_INCIDENT_UPDATED", &format!("NIS2 incident #{id} edited")).await;
            Json(view(&incident, profiles.iter().find(|p| p.country == incident.country), now)).into_response()
        }
        Err(e) => store_error(e),
    }
}

/// `POST /api/nis2/incidents/:id/stages/:stage/sent`
pub async fn mark_stage_sent(
    State(ctx): State<AppContext>,
    ConnectInfo(peer): ConnectInfo<SocketAddr>,
    headers: HeaderMap,
    Path((raw, stage)): Path<(String, String)>,
    body: Bytes,
) -> Response {
    let id = match parse_id(raw) {
        Ok(id) => id,
        Err(r) => return r,
    };
    if !STAGES.contains(&stage.as_str()) {
        return refused(StatusCode::NOT_FOUND, "Unknown stage", "bad_stage");
    }
    let map = if body.is_empty() { Map::new() } else {
        match body_map(&body) {
            Ok(map) => map,
            Err(r) => return r,
        }
    };
    let now = crate::util_time::now_secs();
    let (sent_at, reference) = match input::sent(&map, now) {
        Ok(parsed) => parsed,
        Err(code) => return bad_request(code),
    };
    let path = format!("/api/nis2/incidents/{id}/stages/{stage}/sent");
    let who = user(&ctx, peer, &headers, &path).await;
    match store::mark_sent(&ctx.pool, id, &stage, sent_at, &reference, &who).await {
        Ok(incident) => {
            let note = match sent_at {
                Some(_) => format!("NIS2 incident #{id}: stage {stage} marked as sent by a person"),
                None => format!("NIS2 incident #{id}: stage {stage} no longer marked as sent"),
            };
            crate::vuln::routes::audit(&ctx, peer, &headers, &path, "NIS2_STAGE_SENT", &note).await;
            let profile = countries::load(&countries::dir(&ctx.settings.project_root), &incident.country);
            Json(view(&incident, profile.as_ref(), now)).into_response()
        }
        Err(e) => store_error(e),
    }
}

async fn set_open(ctx: AppContext, peer: SocketAddr, headers: HeaderMap, raw: String, open: bool) -> Response {
    let id = match parse_id(raw) {
        Ok(id) => id,
        Err(r) => return r,
    };
    let path = format!("/api/nis2/incidents/{id}/{}", if open { "reopen" } else { "close" });
    let who = user(&ctx, peer, &headers, &path).await;
    match store::set_open(&ctx.pool, id, open, &who).await {
        Ok(incident) => {
            let action = if open { "NIS2_INCIDENT_REOPENED" } else { "NIS2_INCIDENT_CLOSED" };
            crate::vuln::routes::audit(&ctx, peer, &headers, &path, action, &format!("NIS2 incident #{id} {}", if open { "reopened" } else { "closed" })).await;
            let profile = countries::load(&countries::dir(&ctx.settings.project_root), &incident.country);
            Json(view(&incident, profile.as_ref(), crate::util_time::now_secs())).into_response()
        }
        Err(e) => store_error(e),
    }
}

/// `POST /api/nis2/incidents/:id/close`
pub async fn close_incident(State(ctx): State<AppContext>, ConnectInfo(peer): ConnectInfo<SocketAddr>, headers: HeaderMap, Path(raw): Path<String>) -> Response {
    set_open(ctx, peer, headers, raw, false).await
}

/// `POST /api/nis2/incidents/:id/reopen`
pub async fn reopen_incident(State(ctx): State<AppContext>, ConnectInfo(peer): ConnectInfo<SocketAddr>, headers: HeaderMap, Path(raw): Path<String>) -> Response {
    set_open(ctx, peer, headers, raw, true).await
}
