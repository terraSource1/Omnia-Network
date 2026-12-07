// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Salvatore Lombardo (TerraSource)
//! `/api/suppliers*`, Admin only for every method (`access_control::ANY_METHOD`): supplier data
//! may hold personal data (contacts). Each change is written to the security audit log by id and
//! level only, never with names or contacts.
//!
//! - `GET /api/suppliers`: `{suppliers, rules, max}` each with its computed risk and the level that counts
//! - `POST /api/suppliers`: create; `GET`/`PUT`/`DELETE /api/suppliers/:id`
//! - `PUT /api/suppliers/:id/override`: `{level, reason}` or `{level: null}` to clear
//! - `GET /api/suppliers/export.csv`: the register as CSV (formula cells neutralised)
//!
//! Refusals are `{"detail": <English text>, "code": <fixed code>}`.

use super::{export, risk, store};
use crate::context::AppContext;
use axum::body::Bytes;
use axum::extract::{ConnectInfo, Path, State};
use axum::http::{header, HeaderMap, HeaderValue, StatusCode};
use axum::response::{IntoResponse, Response};
use axum::Json;
use chrono::NaiveDate;
use serde_json::{json, Value};
use std::net::SocketAddr;

const BASE: &str = "/api/suppliers";

fn refused(status: StatusCode, text: &str, code: &str) -> Response {
    (status, Json(json!({ "detail": text, "code": code }))).into_response()
}

fn storage_error(e: sqlx::Error) -> Response {
    tracing::warn!("supplier register storage error: {e}");
    refused(StatusCode::INTERNAL_SERVER_ERROR, "Storage error", "storage")
}

fn bad_input(code: &str) -> Response {
    refused(StatusCode::BAD_REQUEST, "Invalid supplier data", code)
}

fn not_found() -> Response {
    refused(StatusCode::NOT_FOUND, "Supplier not found", "not_found")
}

fn today() -> NaiveDate {
    chrono::Local::now().date_naive()
}

fn parse_id(raw: &str) -> Result<i64, Response> {
    raw.parse::<i64>().ok().filter(|id| *id > 0).ok_or_else(|| refused(StatusCode::NOT_FOUND, "Supplier not found", "not_found"))
}

async fn ready(ctx: &AppContext) -> Result<(), Response> {
    store::ensure_tables(&ctx.pool).await.map_err(storage_error)
}

async fn user(ctx: &AppContext, peer: SocketAddr, headers: &HeaderMap) -> String {
    crate::security_routes::current_user(ctx, peer, headers, BASE).await
}

async fn audit(ctx: &AppContext, peer: SocketAddr, headers: &HeaderMap, action: &str, text: &str) {
    crate::vuln::routes::audit(ctx, peer, headers, BASE, action, text).await;
}

/// The rules as data, for the UI and the docs.
pub fn rules_json() -> Value {
    json!({
        "access_level": { "none": 0, "read": 1, "user": 2, "admin": 3 },
        "access_type": { "none": 0, "onsite": 1, "remote": 1, "both": 2 },
        "data_access": { "none": 0, "internal": 1, "personal": 2, "sensitive": 3 },
        "missing_clause": 1,
        "assessment_stale": 1,
        "assessment_max_age_days": risk::ASSESSMENT_MAX_AGE_DAYS,
        "thresholds": { "medium": risk::MEDIUM_FROM, "high": risk::HIGH_FROM, "critical": risk::CRITICAL_FROM },
        "reminder_days": super::reminders::REMINDER_DAYS,
    })
}

/// `GET /api/suppliers`
pub async fn list(State(ctx): State<AppContext>) -> Response {
    if let Err(r) = ready(&ctx).await {
        return r;
    }
    let today = today();
    match store::list(&ctx.pool).await {
        Ok(all) => Json(json!({
            "suppliers": all.iter().map(|s| s.to_json(today)).collect::<Vec<_>>(),
            "rules": rules_json(),
            "max": store::max_suppliers(ctx.settings.lite),
        }))
        .into_response(),
        Err(e) => storage_error(e),
    }
}

/// `GET /api/suppliers/:id`
pub async fn get_one(State(ctx): State<AppContext>, Path(raw): Path<String>) -> Response {
    let id = match parse_id(&raw) {
        Ok(id) => id,
        Err(r) => return r,
    };
    if let Err(r) = ready(&ctx).await {
        return r;
    }
    match store::get(&ctx.pool, id).await {
        Ok(Some(s)) => Json(s.to_json(today())).into_response(),
        Ok(None) => not_found(),
        Err(e) => storage_error(e),
    }
}

async fn answer(ctx: &AppContext, id: i64, status: StatusCode) -> Response {
    match store::get(&ctx.pool, id).await {
        Ok(Some(s)) => (status, Json(s.to_json(today()))).into_response(),
        Ok(None) => not_found(),
        Err(e) => storage_error(e),
    }
}

/// `POST /api/suppliers`
pub async fn create(State(ctx): State<AppContext>, ConnectInfo(peer): ConnectInfo<SocketAddr>, headers: HeaderMap, body: Bytes) -> Response {
    let draft = match store::parse_draft(&body) {
        Ok(d) => d,
        Err(code) => return bad_input(code),
    };
    if let Err(r) = ready(&ctx).await {
        return r;
    }
    match store::count(&ctx.pool).await {
        Ok(n) if n >= store::max_suppliers(ctx.settings.lite) => return refused(StatusCode::CONFLICT, "Supplier register full", "too_many_suppliers"),
        Ok(_) => {}
        Err(e) => return storage_error(e),
    }
    let by = user(&ctx, peer, &headers).await;
    match store::insert(&ctx.pool, &draft, &by).await {
        Ok(id) => {
            audit(&ctx, peer, &headers, "SUPPLIER_CREATED", &format!("Supplier #{id} added to the register")).await;
            answer(&ctx, id, StatusCode::CREATED).await
        }
        Err(e) => storage_error(e),
    }
}

/// `PUT /api/suppliers/:id`
pub async fn update(State(ctx): State<AppContext>, ConnectInfo(peer): ConnectInfo<SocketAddr>, headers: HeaderMap, Path(raw): Path<String>, body: Bytes) -> Response {
    let id = match parse_id(&raw) {
        Ok(id) => id,
        Err(r) => return r,
    };
    let draft = match store::parse_draft(&body) {
        Ok(d) => d,
        Err(code) => return bad_input(code),
    };
    if let Err(r) = ready(&ctx).await {
        return r;
    }
    let by = user(&ctx, peer, &headers).await;
    match store::update(&ctx.pool, id, &draft, &by).await {
        Ok(true) => {
            audit(&ctx, peer, &headers, "SUPPLIER_UPDATED", &format!("Supplier #{id} changed")).await;
            answer(&ctx, id, StatusCode::OK).await
        }
        Ok(false) => not_found(),
        Err(e) => storage_error(e),
    }
}

/// `PUT /api/suppliers/:id/override`
pub async fn set_override(State(ctx): State<AppContext>, ConnectInfo(peer): ConnectInfo<SocketAddr>, headers: HeaderMap, Path(raw): Path<String>, body: Bytes) -> Response {
    let id = match parse_id(&raw) {
        Ok(id) => id,
        Err(r) => return r,
    };
    let value = match store::parse_override(&body) {
        Ok(v) => v,
        Err(code) => return refused(StatusCode::BAD_REQUEST, "Expected {level, reason} (reason 3 to 500 characters) or {level: null}", code),
    };
    if let Err(r) = ready(&ctx).await {
        return r;
    }
    let note = match &value {
        Some((level, _)) => format!("Supplier #{id} risk level set by hand to {level}"),
        None => format!("Supplier #{id} risk level back to the computed one"),
    };
    let by = user(&ctx, peer, &headers).await;
    match store::set_override(&ctx.pool, id, value, &by).await {
        Ok(true) => {
            audit(&ctx, peer, &headers, "SUPPLIER_RISK_OVERRIDE", &note).await;
            answer(&ctx, id, StatusCode::OK).await
        }
        Ok(false) => not_found(),
        Err(e) => storage_error(e),
    }
}

/// `DELETE /api/suppliers/:id`
pub async fn delete(State(ctx): State<AppContext>, ConnectInfo(peer): ConnectInfo<SocketAddr>, headers: HeaderMap, Path(raw): Path<String>) -> Response {
    let id = match parse_id(&raw) {
        Ok(id) => id,
        Err(r) => return r,
    };
    if let Err(r) = ready(&ctx).await {
        return r;
    }
    match store::delete(&ctx.pool, id).await {
        Ok(true) => {
            audit(&ctx, peer, &headers, "SUPPLIER_DELETED", &format!("Supplier #{id} removed from the register")).await;
            Json(json!({ "deleted": id })).into_response()
        }
        Ok(false) => not_found(),
        Err(e) => storage_error(e),
    }
}

/// `GET /api/suppliers/export.csv`
pub async fn export_csv(State(ctx): State<AppContext>, ConnectInfo(peer): ConnectInfo<SocketAddr>, headers: HeaderMap) -> Response {
    if let Err(r) = ready(&ctx).await {
        return r;
    }
    let all = match store::list(&ctx.pool).await {
        Ok(all) => all,
        Err(e) => return storage_error(e),
    };
    audit(&ctx, peer, &headers, "SUPPLIER_EXPORT", &format!("Supplier register exported as CSV ({} rows)", all.len())).await;
    let name = format!("attachment; filename=\"omnia_suppliers_{}.csv\"", chrono::Local::now().format("%Y-%m-%d"));
    let disposition = HeaderValue::from_str(&name).unwrap_or(HeaderValue::from_static("attachment"));
    (
        [(header::CONTENT_TYPE, HeaderValue::from_static("text/csv; charset=utf-8")), (header::CONTENT_DISPOSITION, disposition), (header::CACHE_CONTROL, HeaderValue::from_static("no-store"))],
        export::csv(&all, today()),
    )
        .into_response()
}
