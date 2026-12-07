// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Salvatore Lombardo (TerraSource)
//! Routes of session 19k part B, Admin only (`access_control::ANY_METHOD`, reads included):
//!
//! - `GET /api/security/self-defense/integrity` → `{"enabled", "interval_minutes", "status":
//!   "ok"|"changed"|"unknown", "checked_at", "baseline_at", "changed": [path] (at most 50),
//!   "changed_total"}`
//! - `PUT /api/security/self-defense/integrity` `{"enabled"?, "interval_minutes"? (5–1440)}` →
//!   the same answer; other fields are ignored. When enabled, the files are checked at once.
//! - `POST /api/security/self-defense/integrity/accept` → `{"status": "accepted"}`
//! - `GET /api/security/audit?page=&per_page=&event=` → `{"items": [{"id", "at", "actor", "ip",
//!   "event", "details"}], "total"}`, newest first; `page` from 1, `per_page` 1–200 (50).
//! - `GET /api/security/audit/verify` → `{"ok", "checked", "broken_at": id|null}`
//!
//! Refusals: `{"detail": code, "code": code, "error": code}`, 400 `invalid_request`,
//! 500 `internal_error`.

use crate::context::AppContext;
use crate::integrity;
use axum::body::Bytes;
use axum::extract::{Query, State};
use axum::http::StatusCode;
use axum::response::{IntoResponse, Response};
use axum::routing::{get, post};
use axum::{Json, Router};
use serde_json::{json, Value};
use std::collections::HashMap;

const PER_PAGE_DEFAULT: i64 = 50;
const PER_PAGE_MAX: i64 = 200;
/// Pages beyond this are refused (the offset stays a small number).
const PAGE_MAX: i64 = 100_000;

pub fn routes() -> Router<AppContext> {
    Router::new()
        .route("/api/security/self-defense/integrity", get(get_integrity).put(put_integrity))
        .route("/api/security/self-defense/integrity/accept", post(accept_integrity))
        .route("/api/security/audit", get(list_audit))
        .route("/api/security/audit/verify", get(verify_audit))
}

fn refusal(status: StatusCode, code: &'static str) -> Response {
    (status, Json(json!({ "detail": code, "code": code, "error": code }))).into_response()
}

fn internal(what: &str, e: impl std::fmt::Display) -> Response {
    tracing::error!("{what}: {e}");
    refusal(StatusCode::INTERNAL_SERVER_ERROR, "internal_error")
}

async fn integrity_answer(ctx: &AppContext, settings: &integrity::IntegritySettings) -> Response {
    match integrity::status(&ctx.pool).await {
        Ok(status) => Json(integrity::answer(settings, &status)).into_response(),
        Err(e) => internal("Integrity status not read", e),
    }
}

pub async fn get_integrity(State(ctx): State<AppContext>) -> Response {
    let settings = integrity::load_settings(&ctx.pool).await;
    integrity_answer(&ctx, &settings).await
}

pub async fn put_integrity(State(ctx): State<AppContext>, body: Bytes) -> Response {
    let Ok(body) = serde_json::from_slice::<Value>(&body) else { return refusal(StatusCode::BAD_REQUEST, "invalid_request") };
    let current = integrity::load_settings(&ctx.pool).await;
    let Some(next) = current.updated(&body) else { return refusal(StatusCode::BAD_REQUEST, "invalid_request") };
    if let Err(e) = crate::self_defense_store::save(&ctx.pool, integrity::SECTION, &next).await {
        return internal("Integrity settings not saved", e);
    }
    let details = serde_json::to_string(&next).unwrap_or_default();
    crate::audit_chain::record_here(&ctx.pool, "settings_changed:integrity", &details).await;
    if next.enabled {
        if let Err(e) = integrity::check(&ctx).await {
            tracing::warn!("Integrity check after the settings change not run: {e}");
        }
    }
    integrity_answer(&ctx, &next).await
}

pub async fn accept_integrity(State(ctx): State<AppContext>) -> Response {
    match integrity::accept(&ctx).await {
        Ok(files) => {
            crate::audit_chain::record_here(&ctx.pool, "integrity_accepted", &format!("Current files accepted ({files} file(s))")).await;
            Json(json!({ "status": "accepted" })).into_response()
        }
        Err(e) => internal("Integrity baseline not accepted", e),
    }
}

/// A positive whole number from the query, `fallback` when absent; `None` when invalid.
fn number(params: &HashMap<String, String>, name: &str, fallback: i64, max: i64) -> Option<i64> {
    match params.get(name).map(|v| v.trim()).filter(|v| !v.is_empty()) {
        None => Some(fallback),
        Some(raw) => raw.parse::<i64>().ok().filter(|n| (1..=max).contains(n)),
    }
}

pub async fn list_audit(State(ctx): State<AppContext>, Query(params): Query<HashMap<String, String>>) -> Response {
    let (Some(page), Some(per_page)) = (number(&params, "page", 1, PAGE_MAX), number(&params, "per_page", PER_PAGE_DEFAULT, PER_PAGE_MAX)) else {
        return refusal(StatusCode::BAD_REQUEST, "invalid_request");
    };
    let event = params.get("event").map(String::as_str);
    if event.is_some_and(|e| e.chars().count() > 100) {
        return refusal(StatusCode::BAD_REQUEST, "invalid_request");
    }
    match crate::audit_chain::list(&ctx.pool, event, per_page, (page - 1) * per_page).await {
        Ok((items, total)) => Json(json!({ "items": items, "total": total })).into_response(),
        Err(e) => internal("Security audit not read", e),
    }
}

pub async fn verify_audit(State(ctx): State<AppContext>) -> Response {
    match crate::audit_chain::verify(&ctx.pool).await {
        Ok(result) => Json(result.to_json()).into_response(),
        Err(e) => internal("Security audit not verified", e),
    }
}
