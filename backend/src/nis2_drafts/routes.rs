// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Salvatore Lombardo (TerraSource)
//! `/api/nis2/drafts/*` (Admin only, reads included: drafts may hold personal data). Every save,
//! reset and export is written to the security audit log without the draft's content; the content
//! is never logged.
//!
//! - `GET /api/nis2/drafts/:id/:stage?lang=it`: the draft (fields, prefilled texts, facts)
//! - `PUT /api/nis2/drafts/:id/:stage` `{fields: {id: text}}`: saves the edited fields
//! - `DELETE /api/nis2/drafts/:id/:stage`: back to the prefilled texts
//! - `GET /api/nis2/drafts/:id/:stage/pdf?lang=` and `/text?lang=`: the exports
//!
//! Omnia never sends a draft anywhere: the company submits it through the authority's channel.

use super::draft::{self, Draft};
use super::{gather, source, store, template};
use crate::context::AppContext;
use axum::body::Bytes;
use axum::extract::{ConnectInfo, Path, Query, State};
use axum::http::{header, HeaderMap, HeaderValue, StatusCode};
use axum::response::{IntoResponse, Response};
use axum::Json;
use serde_json::json;
use std::collections::HashMap;
use std::net::SocketAddr;

fn refused(status: StatusCode, text: &str, code: &str) -> Response {
    (status, Json(json!({ "detail": text, "code": code }))).into_response()
}

fn storage_error(e: sqlx::Error) -> Response {
    tracing::warn!("NIS2 draft storage error: {e}");
    refused(StatusCode::INTERNAL_SERVER_ERROR, "Storage error", "storage")
}

fn lang_of(params: &HashMap<String, String>) -> &str {
    params.get("lang").map(String::as_str).filter(|l| template::LANGS.contains(l)).unwrap_or("it")
}

async fn company(ctx: &AppContext) -> String {
    crate::py_compat::py_str(&ctx.branding.get(&ctx.pool).await["company_name"])
}

/// The draft of incident `id` at `stage`, or the refusal to send.
async fn load(ctx: &AppContext, id: i64, stage: &str, lang: &str) -> Result<Draft, Response> {
    if template::fields(stage).is_none() {
        return Err(refused(StatusCode::NOT_FOUND, "Unknown stage", "bad_stage"));
    }
    let Some(incident) = source::incident_view(&ctx.pool, &ctx.settings.project_root, id).await else { return Err(refused(StatusCode::NOT_FOUND, "Incident not found", "not_found")) };
    let until = incident.stages.iter().find(|s| s.stage == stage).and_then(|s| s.sent_at).unwrap_or_else(|| crate::util_time::now_secs() as i64);
    let facts = gather::facts(&ctx.pool, &incident.threat_ids, incident.detected_at, until).await;
    let saved = store::load(&ctx.pool, id, stage).await.map_err(storage_error)?;
    draft::build(stage, lang, &incident, facts, &saved).ok_or_else(|| refused(StatusCode::NOT_FOUND, "Unknown stage", "bad_stage"))
}

async fn audit(ctx: &AppContext, peer: SocketAddr, headers: &HeaderMap, id: i64, stage: &str, action: &str, what: &str) {
    let path = format!("/api/nis2/drafts/{id}/{stage}");
    crate::vuln::routes::audit(ctx, peer, headers, &path, action, &format!("NIS2 draft {what}: incident #{id}, stage {stage}")).await;
}

/// `GET /api/nis2/drafts/:id/:stage?lang=`
pub async fn get_draft(State(ctx): State<AppContext>, Path((id, stage)): Path<(i64, String)>, Query(params): Query<HashMap<String, String>>) -> Response {
    match load(&ctx, id, &stage, lang_of(&params)).await {
        Ok(d) => Json(d).into_response(),
        Err(r) => r,
    }
}

/// `PUT /api/nis2/drafts/:id/:stage`
pub async fn put_draft(
    State(ctx): State<AppContext>,
    ConnectInfo(peer): ConnectInfo<SocketAddr>,
    headers: HeaderMap,
    Path((id, stage)): Path<(i64, String)>,
    Query(params): Query<HashMap<String, String>>,
    body: Bytes,
) -> Response {
    let fields = match store::parse_fields(&stage, &body) {
        Ok(f) => f,
        Err("bad_stage") => return refused(StatusCode::NOT_FOUND, "Unknown stage", "bad_stage"),
        Err(code) => return refused(StatusCode::BAD_REQUEST, "Expected {fields: {id: text}} with the stage's fields (at most 8000 characters each)", code),
    };
    if source::incident_view(&ctx.pool, &ctx.settings.project_root, id).await.is_none() {
        return refused(StatusCode::NOT_FOUND, "Incident not found", "not_found");
    }
    let user = crate::security_routes::current_user(&ctx, peer, &headers, "/api/nis2/drafts").await;
    if let Err(e) = store::save(&ctx.pool, id, &stage, &fields, &user).await {
        return storage_error(e);
    }
    audit(&ctx, peer, &headers, id, &stage, "NIS2_DRAFT_SAVED", &format!("saved ({} fields)", fields.len())).await;
    match load(&ctx, id, &stage, lang_of(&params)).await {
        Ok(d) => Json(d).into_response(),
        Err(r) => r,
    }
}

/// `DELETE /api/nis2/drafts/:id/:stage`
pub async fn reset_draft(State(ctx): State<AppContext>, ConnectInfo(peer): ConnectInfo<SocketAddr>, headers: HeaderMap, Path((id, stage)): Path<(i64, String)>, Query(params): Query<HashMap<String, String>>) -> Response {
    if template::fields(&stage).is_none() {
        return refused(StatusCode::NOT_FOUND, "Unknown stage", "bad_stage");
    }
    if let Err(e) = store::reset(&ctx.pool, id, &stage).await {
        return storage_error(e);
    }
    audit(&ctx, peer, &headers, id, &stage, "NIS2_DRAFT_RESET", "reset to the prefilled texts").await;
    match load(&ctx, id, &stage, lang_of(&params)).await {
        Ok(d) => Json(d).into_response(),
        Err(r) => r,
    }
}

fn attachment(id: i64, stage: &str, ext: &str) -> HeaderValue {
    let name = format!("attachment; filename=\"omnia_nis2_{id}_{stage}_{}.{ext}\"", chrono::Local::now().format("%Y-%m-%d"));
    HeaderValue::from_str(&name).unwrap_or(HeaderValue::from_static("attachment"))
}

/// `GET /api/nis2/drafts/:id/:stage/pdf?lang=`
pub async fn draft_pdf(State(ctx): State<AppContext>, ConnectInfo(peer): ConnectInfo<SocketAddr>, headers: HeaderMap, Path((id, stage)): Path<(i64, String)>, Query(params): Query<HashMap<String, String>>) -> Response {
    let d = match load(&ctx, id, &stage, lang_of(&params)).await {
        Ok(d) => d,
        Err(r) => return r,
    };
    let report = super::pdf::build(&company(&ctx).await, &d);
    match crate::pdf_render::render_async(report).await {
        Ok(pdf) => {
            audit(&ctx, peer, &headers, id, &stage, "NIS2_DRAFT_EXPORTED", "exported as PDF").await;
            ([(header::CONTENT_TYPE, HeaderValue::from_static("application/pdf")), (header::CONTENT_DISPOSITION, attachment(id, &stage, "pdf"))], pdf).into_response()
        }
        Err(e) => {
            tracing::error!("NIS2 draft PDF not rendered: {e}");
            refused(StatusCode::INTERNAL_SERVER_ERROR, "PDF generation failed", "pdf")
        }
    }
}

/// `GET /api/nis2/drafts/:id/:stage/text?lang=`
pub async fn draft_text(State(ctx): State<AppContext>, ConnectInfo(peer): ConnectInfo<SocketAddr>, headers: HeaderMap, Path((id, stage)): Path<(i64, String)>, Query(params): Query<HashMap<String, String>>) -> Response {
    let d = match load(&ctx, id, &stage, lang_of(&params)).await {
        Ok(d) => d,
        Err(r) => return r,
    };
    let text = draft::plain_text(&company(&ctx).await, &d);
    audit(&ctx, peer, &headers, id, &stage, "NIS2_DRAFT_EXPORTED", "exported as text").await;
    ([(header::CONTENT_TYPE, HeaderValue::from_static("text/plain; charset=utf-8")), (header::CONTENT_DISPOSITION, attachment(id, &stage, "txt"))], text).into_response()
}
