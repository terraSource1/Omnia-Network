// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Salvatore Lombardo (TerraSource)
//! `/api/threat-news/*` (session 11, part A).
//!
//! - `GET /api/threat-news`: items, newest first; filters `source`, `country`, `severity`,
//!   `since`, `until` (dates), `exploited` (true/false); paging `limit` (1..=200, default 50) and
//!   `offset`. Holds no site data (FREE for every scope).
//! - `GET /api/threat-news/sources`: the registry with licence, attribution and status.
//! - `PUT /api/threat-news/sources/:id` (Admin): `{enabled: bool}`.
//! - `POST /api/threat-news/refresh` (Admin): downloads the enabled sources now, in the
//!   background (each source at most once per `job::MANUAL_GAP_SECS`).
//!
//! Refusals are `{"detail": <English text>, "code": <fixed code>}`.

use super::import;
use super::job;
use super::sources::{self, SOURCES};
use super::{NewsFilter, SEVERITIES};
use crate::context::AppContext;
use crate::paging::{self, Page};
use axum::body::Bytes;
use axum::extract::{ConnectInfo, Path, Query, State};
use axum::http::{HeaderMap, StatusCode};
use axum::response::{IntoResponse, Response};
use axum::Json;
use serde_json::{json, Value};
use std::collections::HashMap;
use std::net::SocketAddr;

pub const PAGE_DEFAULT: i64 = 50;
pub const PAGE_MAX: i64 = 200;

fn refused(status: StatusCode, text: &str, code: &str) -> Response {
    (status, Json(json!({ "detail": text, "code": code }))).into_response()
}

fn storage_error(e: sqlx::Error) -> Response {
    tracing::warn!("threat news storage error: {e}");
    refused(StatusCode::INTERNAL_SERVER_ERROR, "Storage error", "storage")
}

/// The filter of the query string; unknown values are refused (422), never passed on.
pub fn parse_filter(params: &HashMap<String, String>) -> Result<NewsFilter, (&'static str, &'static str)> {
    let get = |k: &str| params.get(k).map(|v| v.trim()).filter(|v| !v.is_empty());
    let mut filter = NewsFilter::default();
    if let Some(v) = get("source") {
        filter.source = Some(sources::find(v).ok_or(("Unknown source", "bad_source"))?.id.to_string());
    }
    if let Some(v) = get("country") {
        let upper = v.to_ascii_uppercase();
        filter.country = Some(SOURCES.iter().find(|s| s.country == upper).ok_or(("Unknown country", "bad_country"))?.country.to_string());
    }
    if let Some(v) = get("severity") {
        let lower = v.to_ascii_lowercase();
        filter.severity = Some(SEVERITIES.iter().find(|s| **s == lower).ok_or(("Unknown severity", "bad_severity"))?.to_string());
    }
    for (key, slot) in [("since", &mut filter.since), ("until", &mut filter.until)] {
        if let Some(v) = get(key) {
            if v.len() > 40 {
                return Err(("Expected a date (YYYY-MM-DD or RFC 3339)", "bad_date"));
            }
            let date = super::parse::normalize_date(v);
            if date.is_empty() {
                return Err(("Expected a date (YYYY-MM-DD or RFC 3339)", "bad_date"));
            }
            *slot = Some(date);
        }
    }
    if let Some(v) = get("exploited") {
        filter.exploited = Some(match v {
            "true" | "1" => true,
            "false" | "0" => false,
            _ => return Err(("Expected exploited=true or false", "bad_bool")),
        });
    }
    Ok(filter)
}

/// The newest successful update of any enabled source (what "last updated" shows offline).
fn last_updated(states: &[import::SourceState]) -> Option<String> {
    states.iter().filter(|s| s.enabled).filter_map(|s| s.last_ok.clone()).max()
}

/// `GET /api/threat-news`
pub async fn list_items(State(ctx): State<AppContext>, Query(params): Query<HashMap<String, String>>) -> Response {
    let page = match paging::from_params(&params, PAGE_DEFAULT, PAGE_MAX) {
        Ok(p) => p.unwrap_or(Page { limit: PAGE_DEFAULT, offset: 0 }),
        Err(r) => return r,
    };
    let filter = match parse_filter(&params) {
        Ok(f) => f,
        Err((text, code)) => return refused(StatusCode::UNPROCESSABLE_ENTITY, text, code),
    };
    let paged = match super::list(&ctx.pool, &filter, page).await {
        Ok(p) => p,
        Err(e) => return storage_error(e),
    };
    let states = match import::states(&ctx.pool).await {
        Ok(s) => s,
        Err(e) => return storage_error(e),
    };
    let items: Vec<Value> = paged
        .items
        .iter()
        .map(|item| {
            let mut v = serde_json::to_value(item).unwrap_or(Value::Null);
            if let Some(src) = sources::find(&item.source) {
                v["source_name"] = json!(src.name);
                v["attribution"] = json!(src.attribution);
                v["language"] = json!(src.language);
            }
            v
        })
        .collect();
    Json(json!({
        "items": items, "total": paged.total, "limit": page.limit, "offset": page.offset,
        "last_updated": last_updated(&states),
        "enabled_sources": states.iter().filter(|s| s.enabled).count(),
    }))
    .into_response()
}

/// `GET /api/threat-news/sources`
pub async fn list_sources(State(ctx): State<AppContext>) -> Response {
    let states = match import::states(&ctx.pool).await {
        Ok(s) => s,
        Err(e) => return storage_error(e),
    };
    let rows: Vec<Value> = SOURCES
        .iter()
        .zip(&states)
        .map(|(s, st)| {
            json!({
                "id": s.id, "name": s.name, "country": s.country, "url": s.url, "format": s.format.as_str(), "language": s.language,
                "licence": s.licence, "licence_url": s.licence_url, "attribution": s.attribution,
                "summary_allowed": s.summary_allowed, "default_on": s.default_on, "note": s.note, "refresh_hours": s.refresh_secs as f64 / 3600.0,
                "enabled": st.enabled, "last_ok": st.last_ok, "last_error": st.last_error, "last_attempt": st.last_attempt, "items": st.items,
            })
        })
        .collect();
    Json(json!({
        "sources": rows, "env_enabled": job::env_enabled(), "running": job::is_running(), "last_updated": last_updated(&states),
        "retention": { "max_items": import::Retention::new(ctx.settings.lite).max_items, "max_days": import::Retention::new(ctx.settings.lite).max_days },
    }))
    .into_response()
}

/// `PUT /api/threat-news/sources/:id` (Admin)
pub async fn put_source(State(ctx): State<AppContext>, ConnectInfo(peer): ConnectInfo<SocketAddr>, headers: HeaderMap, Path(id): Path<String>, body: Bytes) -> Response {
    let Some(source) = sources::find(&id) else {
        return refused(StatusCode::NOT_FOUND, "Unknown source", "unknown_source");
    };
    let enabled = match serde_json::from_slice::<Value>(&body) {
        Ok(Value::Object(map)) => match map.get("enabled") {
            Some(Value::Bool(b)) => *b,
            _ => return refused(StatusCode::BAD_REQUEST, "Expected {enabled} as true or false", "bad_bool"),
        },
        _ => return refused(StatusCode::BAD_REQUEST, "Expected {enabled} as true or false", "bad_json"),
    };
    if let Err(e) = import::set_enabled(&ctx.pool, source, enabled).await {
        return storage_error(e);
    }
    let text = format!("Threat news source '{}' {}", source.id, if enabled { "enabled" } else { "disabled" });
    crate::vuln::routes::audit(&ctx, peer, &headers, "/api/threat-news/sources", "THREAT_NEWS_SOURCE_CHANGED", &text).await;
    Json(json!({ "id": source.id, "enabled": enabled })).into_response()
}

/// `POST /api/threat-news/refresh` (Admin)
pub async fn refresh_now(State(ctx): State<AppContext>, ConnectInfo(peer): ConnectInfo<SocketAddr>, headers: HeaderMap) -> Response {
    if !job::env_enabled() || crate::threats::is_test_env() || cfg!(test) {
        return refused(StatusCode::CONFLICT, "Threat news downloads are switched off on this server", "env_off");
    }
    if job::is_running() {
        return refused(StatusCode::CONFLICT, "An update is already running", "running");
    }
    crate::vuln::routes::audit(&ctx, peer, &headers, "/api/threat-news/refresh", "THREAT_NEWS_REFRESH_STARTED", "Threat news update started").await;
    tokio::spawn(async move {
        job::refresh(&ctx, true).await;
    });
    (StatusCode::ACCEPTED, Json(json!({ "status": "started" }))).into_response()
}

