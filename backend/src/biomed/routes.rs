// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Salvatore Lombardo (TerraSource)
//! Part B: the biomedical card routes under `/api/biomed/` (see `session19b-spec.md`).
//! Area `monitor-struttura`; reads need Read, writes Management (`access_control`). Every answer
//! is cut to the caller's scope as the sectors list (`store`). Writes go to the security audit
//! log with ids and names only.
//!
//! - `GET /api/biomed/assets?sector_id=&room_id=&q=&status=&kind=manual|networked`: `{items}`
//!   (`room_id=none`: the products without a room)
//! - `GET /api/biomed/assets/:id`: the product with `notes`, `nics` and `maintenance`
//! - `POST /api/biomed/assets` (201), `PUT`/`DELETE /api/biomed/assets/:id`
//! - `POST /api/biomed/assets/:id/nics` (201), `PUT`/`DELETE /api/biomed/nics/:id`
//! - `GET /api/biomed/maintenance?from=&to=` (dates, at most 400 days apart): `{items}` for the calendar
//! - `POST /api/biomed/assets/:id/maintenance` (201), `PUT`/`DELETE /api/biomed/maintenance/:id`
//! - `GET /api/biomed/report/pdf?sector_id=&lang=`: the biomedical inventory PDF
//!
//! A product with no `hardware_id` is a manual inventory item: nothing here makes Omnia ping or
//! watch it, and the network monitor reads only `Asset_Hardware`.
//! Refusals are `{"detail": <English text>, "code": <fixed code>}`.
//!
//! The submodules are declared here (not in `biomed/mod.rs`, which belongs to the skeleton).

#[path = "card.rs"]
pub mod card;
#[path = "report.rs"]
pub mod report;
#[path = "store.rs"]
pub mod store;

use super::db;
use crate::context::AppContext;
use crate::scope::Scope;
use axum::body::Bytes;
use axum::extract::{ConnectInfo, Path, Query, State};
use axum::http::{header, HeaderMap, HeaderValue, StatusCode};
use axum::response::{IntoResponse, Response};
use axum::routing::{get, post, put};
use axum::{Json, Router};
use serde_json::json;
use std::collections::HashMap;
use std::net::SocketAddr;
use store::{Child, Filters};

const BASE: &str = "/api/biomed/assets";
/// Widest calendar window in days.
const CALENDAR_SPAN_DAYS: i64 = 400;

pub fn routes() -> Router<AppContext> {
    Router::new()
        .route("/api/biomed/assets", get(list).post(create))
        .route("/api/biomed/assets/:id", get(get_one).put(update).delete(remove))
        .route("/api/biomed/assets/:id/nics", post(nic_create))
        .route("/api/biomed/nics/:id", put(nic_update).delete(nic_delete))
        .route("/api/biomed/maintenance", get(calendar))
        .route("/api/biomed/assets/:id/maintenance", post(maintenance_create))
        .route("/api/biomed/maintenance/:id", put(maintenance_update).delete(maintenance_delete))
        .route("/api/biomed/report/pdf", get(report_pdf))
}

fn refused(status: StatusCode, text: &str, code: &str) -> Response {
    (status, Json(json!({ "detail": text, "code": code }))).into_response()
}

fn storage_error(e: sqlx::Error) -> Response {
    tracing::warn!("biomedical inventory storage error: {e}");
    refused(StatusCode::INTERNAL_SERVER_ERROR, "Storage error", "storage")
}

fn bad_input(code: &str) -> Response {
    let status = if code == "hardware_taken" { StatusCode::CONFLICT } else { StatusCode::BAD_REQUEST };
    refused(status, "Invalid biomedical data", code)
}

fn not_found() -> Response {
    refused(StatusCode::NOT_FOUND, "Not found", "not_found")
}

fn parse_id(raw: &str) -> Result<i64, Response> {
    raw.parse::<i64>().ok().filter(|id| *id > 0).ok_or_else(not_found)
}

async fn ready(ctx: &AppContext) -> Result<(), Response> {
    db::ensure_schema(&ctx.pool).await.map_err(storage_error)
}

async fn audit(ctx: &AppContext, peer: SocketAddr, headers: &HeaderMap, action: &str, text: &str) {
    crate::vuln::routes::audit(ctx, peer, headers, BASE, action, text).await;
}

fn optional_id(params: &HashMap<String, String>, key: &str) -> Result<Option<i64>, Response> {
    match params.get(key).map(|v| v.trim()).filter(|v| !v.is_empty()) {
        None => Ok(None),
        Some(v) => v.parse::<i64>().ok().filter(|id| *id > 0).map(Some).ok_or_else(|| bad_input("bad_id")),
    }
}

fn filters(params: &HashMap<String, String>) -> Result<Filters, Response> {
    let room_id = match params.get("room_id").map(|v| v.trim()) {
        Some("none") => Some(None),
        _ => optional_id(params, "room_id")?.map(Some),
    };
    let status = params.get("status").map(|s| s.trim().to_lowercase()).filter(|s| !s.is_empty());
    if status.as_deref().is_some_and(|s| !db::STATUSES.contains(&s)) {
        return Err(bad_input("bad_status"));
    }
    let manual = match params.get("kind").map(|k| k.trim()) {
        None | Some("") => None,
        Some("manual") => Some(true),
        Some("networked") => Some(false),
        Some(_) => return Err(bad_input("bad_kind")),
    };
    let q: String = params.get("q").map(|q| q.trim().chars().take(card::TEXT_MAX).collect()).unwrap_or_default();
    Ok(Filters { id: None, sector_id: optional_id(params, "sector_id")?, room_id, q, status, manual })
}

/// `GET /api/biomed/assets`
pub async fn list(State(ctx): State<AppContext>, scope: Scope, Query(params): Query<HashMap<String, String>>) -> Response {
    let filters = match filters(&params) {
        Ok(f) => f,
        Err(r) => return r,
    };
    match store::list(&ctx.pool, &scope, &filters).await {
        Ok(items) => Json(json!({ "items": items })).into_response(),
        Err(e) => storage_error(e),
    }
}

/// `GET /api/biomed/assets/:id`
pub async fn get_one(State(ctx): State<AppContext>, scope: Scope, Path(raw): Path<String>) -> Response {
    let id = match parse_id(&raw) {
        Ok(id) => id,
        Err(r) => return r,
    };
    match store::get(&ctx.pool, &scope, id).await {
        Ok(Some(product)) => Json(product).into_response(),
        Ok(None) => not_found(),
        Err(e) => storage_error(e),
    }
}

/// Every reference of a draft checked: the device, the "connected through" product, the
/// department and room (and that a limited user may place it there).
async fn check_draft(ctx: &AppContext, scope: &Scope, draft: &card::ProductDraft, own_id: Option<i64>) -> Result<store::Location, Response> {
    let pool = &ctx.pool;
    if let Some(hardware) = draft.hardware_id {
        if let Some(code) = store::check_hardware(pool, scope, hardware, own_id).await.map_err(storage_error)? {
            return Err(bad_input(code));
        }
    }
    if let Some(via) = draft.connected_via_id {
        if let Some(code) = store::check_via(pool, via, own_id).await.map_err(storage_error)? {
            return Err(bad_input(code));
        }
    }
    let location = store::resolve_location(pool, draft.sector_id, draft.room_id).await.map_err(storage_error)?.map_err(bad_input)?;
    let sector_name = location.sector.as_ref().map(|(_, name)| name.as_str());
    if draft.hardware_id.is_none() && !store::sector_in_scope(scope, sector_name) {
        return Err(refused(StatusCode::FORBIDDEN, "Department outside your scope", "out_of_scope"));
    }
    Ok(location)
}

async fn answer(ctx: &AppContext, scope: &Scope, id: i64, status: StatusCode) -> Response {
    match store::get(&ctx.pool, scope, id).await {
        Ok(Some(product)) => (status, Json(product)).into_response(),
        // saved, but now outside the caller's scope (a device placed elsewhere)
        Ok(None) => (status, Json(json!({ "id": id }))).into_response(),
        Err(e) => storage_error(e),
    }
}

/// `POST /api/biomed/assets`
pub async fn create(State(ctx): State<AppContext>, ConnectInfo(peer): ConnectInfo<SocketAddr>, headers: HeaderMap, scope: Scope, body: Bytes) -> Response {
    let draft = match card::parse_product(&body) {
        Ok(d) => d,
        Err(code) => return bad_input(code),
    };
    if let Err(r) = ready(&ctx).await {
        return r;
    }
    let location = match check_draft(&ctx, &scope, &draft, None).await {
        Ok(l) => l,
        Err(r) => return r,
    };
    let id = match store::save_product(&ctx.pool, None, &draft, &location).await {
        Ok(id) => id,
        Err(e) => return storage_error(e),
    };
    audit(&ctx, peer, &headers, "biomed_product_created", &format!("Biomedical product #{id} '{}' created", draft.name)).await;
    super::vulns::check_product(&ctx, id);
    answer(&ctx, &scope, id, StatusCode::CREATED).await
}

/// `PUT /api/biomed/assets/:id`: the whole card (fields left out are emptied).
pub async fn update(
    State(ctx): State<AppContext>,
    ConnectInfo(peer): ConnectInfo<SocketAddr>,
    headers: HeaderMap,
    scope: Scope,
    Path(raw): Path<String>,
    body: Bytes,
) -> Response {
    let id = match parse_id(&raw) {
        Ok(id) => id,
        Err(r) => return r,
    };
    let draft = match card::parse_product(&body) {
        Ok(d) => d,
        Err(code) => return bad_input(code),
    };
    match store::reaches(&ctx.pool, &scope, id).await {
        Ok(true) => {}
        Ok(false) => return not_found(),
        Err(e) => return storage_error(e),
    }
    if let Err(r) = ready(&ctx).await {
        return r;
    }
    let location = match check_draft(&ctx, &scope, &draft, Some(id)).await {
        Ok(l) => l,
        Err(r) => return r,
    };
    if let Err(e) = store::save_product(&ctx.pool, Some(id), &draft, &location).await {
        return storage_error(e);
    }
    audit(&ctx, peer, &headers, "biomed_product_updated", &format!("Biomedical product #{id} '{}' updated", draft.name)).await;
    super::vulns::check_product(&ctx, id);
    answer(&ctx, &scope, id, StatusCode::OK).await
}

/// `DELETE /api/biomed/assets/:id`
pub async fn remove(State(ctx): State<AppContext>, ConnectInfo(peer): ConnectInfo<SocketAddr>, headers: HeaderMap, scope: Scope, Path(raw): Path<String>) -> Response {
    let id = match parse_id(&raw) {
        Ok(id) => id,
        Err(r) => return r,
    };
    match store::reaches(&ctx.pool, &scope, id).await {
        Ok(true) => {}
        Ok(false) => return not_found(),
        Err(e) => return storage_error(e),
    }
    let name = store::product_name(&ctx.pool, id).await.unwrap_or_default();
    match store::delete_product(&ctx.pool, id).await {
        Ok(true) => {}
        Ok(false) => return not_found(),
        Err(e) => return storage_error(e),
    }
    if let Err(e) = super::vulns::forget_product(&ctx.pool, id).await {
        tracing::warn!("biomedical product #{id}: findings not removed: {e}");
    }
    audit(&ctx, peer, &headers, "biomed_product_deleted", &format!("Biomedical product #{id} '{name}' deleted")).await;
    Json(json!({ "deleted": id })).into_response()
}

/// The product a child row belongs to, when the scope reaches it.
async fn reached_owner(ctx: &AppContext, scope: &Scope, child: Child, id: i64) -> Result<i64, Response> {
    let owner = store::owner_of(&ctx.pool, child, id).await.map_err(storage_error)?.ok_or_else(not_found)?;
    if !store::reaches(&ctx.pool, scope, owner).await.map_err(storage_error)? {
        return Err(not_found());
    }
    Ok(owner)
}

/// A product the scope reaches, by its path id, with room for one more child row.
async fn reached_parent(ctx: &AppContext, scope: &Scope, raw: &str, child: Child) -> Result<i64, Response> {
    let id = parse_id(raw)?;
    if !store::reaches(&ctx.pool, scope, id).await.map_err(storage_error)? {
        return Err(not_found());
    }
    let max = match child {
        Child::Nic => store::NICS_MAX,
        Child::Maintenance => store::MAINTENANCE_MAX,
    };
    if store::count_children(&ctx.pool, child, id).await.map_err(storage_error)? >= max {
        return Err(refused(StatusCode::CONFLICT, "Limit reached", "limit_reached"));
    }
    Ok(id)
}

/// `POST /api/biomed/assets/:id/nics`
pub async fn nic_create(
    State(ctx): State<AppContext>,
    ConnectInfo(peer): ConnectInfo<SocketAddr>,
    headers: HeaderMap,
    scope: Scope,
    Path(raw): Path<String>,
    body: Bytes,
) -> Response {
    let draft = match card::parse_nic(&body) {
        Ok(d) => d,
        Err(code) => return bad_input(code),
    };
    let product = match reached_parent(&ctx, &scope, &raw, Child::Nic).await {
        Ok(id) => id,
        Err(r) => return r,
    };
    match store::insert_nic(&ctx.pool, product, &draft).await {
        Ok(id) => {
            audit(&ctx, peer, &headers, "biomed_nic_created", &format!("Network card #{id} added to biomedical product #{product}")).await;
            (StatusCode::CREATED, Json(json!({ "id": id, "biomed_id": product }))).into_response()
        }
        Err(e) => storage_error(e),
    }
}

/// `PUT /api/biomed/nics/:id`
pub async fn nic_update(
    State(ctx): State<AppContext>,
    ConnectInfo(peer): ConnectInfo<SocketAddr>,
    headers: HeaderMap,
    scope: Scope,
    Path(raw): Path<String>,
    body: Bytes,
) -> Response {
    let id = match parse_id(&raw) {
        Ok(id) => id,
        Err(r) => return r,
    };
    let draft = match card::parse_nic(&body) {
        Ok(d) => d,
        Err(code) => return bad_input(code),
    };
    let product = match reached_owner(&ctx, &scope, Child::Nic, id).await {
        Ok(p) => p,
        Err(r) => return r,
    };
    if let Err(e) = store::update_nic(&ctx.pool, id, &draft).await {
        return storage_error(e);
    }
    audit(&ctx, peer, &headers, "biomed_nic_updated", &format!("Network card #{id} of biomedical product #{product} updated")).await;
    Json(json!({ "id": id, "biomed_id": product })).into_response()
}

/// `DELETE /api/biomed/nics/:id`
pub async fn nic_delete(State(ctx): State<AppContext>, ConnectInfo(peer): ConnectInfo<SocketAddr>, headers: HeaderMap, scope: Scope, Path(raw): Path<String>) -> Response {
    delete_child(ctx, peer, headers, scope, raw, Child::Nic).await
}

async fn delete_child(ctx: AppContext, peer: SocketAddr, headers: HeaderMap, scope: Scope, raw: String, child: Child) -> Response {
    let id = match parse_id(&raw) {
        Ok(id) => id,
        Err(r) => return r,
    };
    let product = match reached_owner(&ctx, &scope, child, id).await {
        Ok(p) => p,
        Err(r) => return r,
    };
    if let Err(e) = store::delete_child(&ctx.pool, child, id).await {
        return storage_error(e);
    }
    let (action, what) = match child {
        Child::Nic => ("biomed_nic_deleted", "Network card"),
        Child::Maintenance => ("biomed_maintenance_deleted", "Maintenance"),
    };
    audit(&ctx, peer, &headers, action, &format!("{what} #{id} of biomedical product #{product} deleted")).await;
    Json(json!({ "deleted": id })).into_response()
}

/// `GET /api/biomed/maintenance?from=&to=`: default from 31 days ago to 92 days ahead.
pub async fn calendar(State(ctx): State<AppContext>, scope: Scope, Query(params): Query<HashMap<String, String>>) -> Response {
    let today = chrono::Local::now().date_naive();
    let date = |key: &str, default: chrono::NaiveDate| match params.get(key).map(|v| v.trim()).filter(|v| !v.is_empty()) {
        None => Some(default),
        Some(v) if card::valid_date(v) => chrono::NaiveDate::parse_from_str(v, "%Y-%m-%d").ok(),
        Some(_) => None,
    };
    let (Some(from), Some(to)) = (date("from", today - chrono::Duration::days(31)), date("to", today + chrono::Duration::days(92))) else {
        return bad_input("bad_date");
    };
    if to < from || (to - from).num_days() > CALENDAR_SPAN_DAYS {
        return bad_input("bad_range");
    }
    let (from, to) = (from.format("%Y-%m-%d").to_string(), to.format("%Y-%m-%d").to_string());
    match store::maintenance_between(&ctx.pool, &scope, &from, &to).await {
        Ok(items) => Json(json!({ "from": from, "to": to, "items": items })).into_response(),
        Err(e) => storage_error(e),
    }
}

/// `POST /api/biomed/assets/:id/maintenance`
pub async fn maintenance_create(
    State(ctx): State<AppContext>,
    ConnectInfo(peer): ConnectInfo<SocketAddr>,
    headers: HeaderMap,
    scope: Scope,
    Path(raw): Path<String>,
    body: Bytes,
) -> Response {
    let draft = match card::parse_maintenance(&body) {
        Ok(d) => d,
        Err(code) => return bad_input(code),
    };
    let product = match reached_parent(&ctx, &scope, &raw, Child::Maintenance).await {
        Ok(id) => id,
        Err(r) => return r,
    };
    match store::insert_maintenance(&ctx.pool, product, &draft).await {
        Ok(id) => {
            audit(&ctx, peer, &headers, "biomed_maintenance_created", &format!("Maintenance #{id} ({}) added to biomedical product #{product}", draft.kind)).await;
            (StatusCode::CREATED, Json(json!({ "id": id, "biomed_id": product }))).into_response()
        }
        Err(e) => storage_error(e),
    }
}

/// `PUT /api/biomed/maintenance/:id`: the whole entry; `done_at` marks it done.
pub async fn maintenance_update(
    State(ctx): State<AppContext>,
    ConnectInfo(peer): ConnectInfo<SocketAddr>,
    headers: HeaderMap,
    scope: Scope,
    Path(raw): Path<String>,
    body: Bytes,
) -> Response {
    let id = match parse_id(&raw) {
        Ok(id) => id,
        Err(r) => return r,
    };
    let draft = match card::parse_maintenance(&body) {
        Ok(d) => d,
        Err(code) => return bad_input(code),
    };
    let product = match reached_owner(&ctx, &scope, Child::Maintenance, id).await {
        Ok(p) => p,
        Err(r) => return r,
    };
    if let Err(e) = store::update_maintenance(&ctx.pool, id, &draft).await {
        return storage_error(e);
    }
    let what = if draft.done_at.is_some() { "done" } else { "updated" };
    audit(&ctx, peer, &headers, "biomed_maintenance_updated", &format!("Maintenance #{id} of biomedical product #{product} {what}")).await;
    Json(json!({ "id": id, "biomed_id": product })).into_response()
}

/// `DELETE /api/biomed/maintenance/:id`
pub async fn maintenance_delete(
    State(ctx): State<AppContext>,
    ConnectInfo(peer): ConnectInfo<SocketAddr>,
    headers: HeaderMap,
    scope: Scope,
    Path(raw): Path<String>,
) -> Response {
    delete_child(ctx, peer, headers, scope, raw, Child::Maintenance).await
}

/// `GET /api/biomed/report/pdf?sector_id=&lang=`
pub async fn report_pdf(State(ctx): State<AppContext>, scope: Scope, Query(params): Query<HashMap<String, String>>) -> Response {
    let sector_id = match optional_id(&params, "sector_id") {
        Ok(s) => s,
        Err(r) => return r,
    };
    let lang = params.get("lang").map(String::as_str).filter(|l| report::LANGS.contains(l)).unwrap_or("it");
    let items = match store::list(&ctx.pool, &scope, &Filters { sector_id, ..Default::default() }).await {
        Ok(items) => items,
        Err(e) => return storage_error(e),
    };
    let company = crate::py_compat::py_str(&ctx.branding.get(&ctx.pool).await["company_name"]);
    match crate::pdf_render::render_async(report::build(&company, lang, items)).await {
        Ok(pdf) => {
            let disposition = format!("attachment; filename=\"biomed_inventory_{}.pdf\"", chrono::Local::now().format("%Y-%m-%d"));
            let disposition = HeaderValue::from_str(&disposition).unwrap_or_else(|_| HeaderValue::from_static("attachment"));
            ([(header::CONTENT_TYPE, HeaderValue::from_static("application/pdf")), (header::CONTENT_DISPOSITION, disposition)], pdf).into_response()
        }
        Err(e) => {
            tracing::error!("biomedical report PDF failed: {e}");
            refused(StatusCode::INTERNAL_SERVER_ERROR, "PDF generation failed", "pdf_failed")
        }
    }
}
