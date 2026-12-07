// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Salvatore Lombardo (TerraSource)
//! Session 20a-man part B: maintenance plans and due dates (see `session20a-man-spec.md`).
//!
//! - `GET /api/maintenance/plans`: `{items: [plan + counts {overdue, due_soon, scheduled}], total}`
//! - `POST /api/maintenance/plans` (201): a plan `{scope_kind, scope_value, kind, interval_days,
//!   notice_days?, checklist?, active?}`, or a suggestion `{suggested: id, lang?}`;
//!   answers `{plan, created_due}`
//! - `PUT /api/maintenance/plans/:id`: the given fields; answers `{plan, created_due, removed_due}`
//! - `DELETE /api/maintenance/plans/:id`: answers `{deleted, removed_due}` (closed items stay)
//! - `GET /api/maintenance/plans/suggested?lang=`: `{items: [...], links: [...]}`
//! - `GET /api/maintenance/due?state=&key=&plan_id=&from=&to=&limit=&offset=`: `{items, total,
//!   limit, offset, counts}`, in the caller's scope (also the calendar's source: `from`/`to`)
//!
//! Plans are Admin, reading the due items Operator+ (`access_control`). Creating or changing a plan
//! creates its due items at once; the daily job (`plans_job`) does it for new devices. Refusals are
//! `{"detail": <English text>, "code": <fixed code>}`. Plan writes go to the security audit log.

#[path = "plans_job.rs"]
pub mod job;
#[path = "plans_store.rs"]
pub mod store;
#[path = "plans_suggested.rs"]
pub mod suggested;

use crate::context::AppContext;
use crate::iot::advice::Lang;
use crate::scope::Scope;
use axum::body::Bytes;
use axum::extract::{ConnectInfo, Path, Query, State};
use axum::http::{HeaderMap, StatusCode};
use axum::response::{IntoResponse, Response};
use axum::routing::{get, put};
use axum::{Json, Router};
use chrono::NaiveDate;
use serde_json::{json, Value};
use sqlx::SqlitePool;
use std::collections::HashMap;
use std::net::SocketAddr;
use store::DueQuery;

const BASE: &str = "/api/maintenance/plans";
pub const DUE_LIMIT_DEFAULT: i64 = 100;
pub const DUE_LIMIT_MAX: i64 = 500;
/// Widest `from`..`to` window in days.
pub const DUE_SPAN_MAX: i64 = 400;

pub fn routes() -> Router<AppContext> {
    Router::new()
        .route("/api/maintenance/plans", get(list).post(create))
        .route("/api/maintenance/plans/suggested", get(suggestions))
        .route("/api/maintenance/plans/:id", put(update).delete(remove))
        .route("/api/maintenance/due", get(due))
}

/// Marks the due item done by check `check_id` on `done_on` and creates the next one from the
/// plan's interval. Called by part C when a check closes a due item. Part B keeps this signature.
/// See `store::close_due` (missing item: `RowNotFound`; already closed: Ok, nothing changes).
pub async fn close_due(pool: &SqlitePool, due_id: i64, done_on: &str, check_id: i64) -> Result<(), sqlx::Error> {
    store::close_due(pool, due_id, done_on, check_id).await
}

fn refused(status: StatusCode, text: &str, code: &str) -> Response {
    (status, Json(json!({ "detail": text, "code": code }))).into_response()
}

fn bad_input(code: &str) -> Response {
    refused(StatusCode::BAD_REQUEST, "Invalid maintenance data", code)
}

fn not_found() -> Response {
    refused(StatusCode::NOT_FOUND, "Not found", "not_found")
}

fn storage_error(e: sqlx::Error) -> Response {
    tracing::warn!("maintenance plans storage error: {e}");
    refused(StatusCode::INTERNAL_SERVER_ERROR, "Storage error", "storage")
}

fn exists() -> Response {
    refused(StatusCode::CONFLICT, "A plan with this scope and kind exists", "plan_exists")
}

fn today() -> NaiveDate {
    chrono::Local::now().date_naive()
}

fn by(scope: &Scope) -> String {
    if scope.username.is_empty() {
        "local console".into()
    } else {
        scope.username.clone()
    }
}

async fn audit(ctx: &AppContext, peer: SocketAddr, headers: &HeaderMap, action: &str, text: &str) {
    crate::vuln::routes::audit(ctx, peer, headers, BASE, action, text).await;
}

fn parse_body(body: &Bytes) -> Result<Value, Response> {
    serde_json::from_slice::<Value>(body).map_err(|_| bad_input("bad_json"))
}

fn parse_id(raw: &str) -> Result<i64, Response> {
    raw.parse::<i64>().ok().filter(|id| *id > 0).ok_or_else(not_found)
}

fn lang_of(value: Option<&str>) -> Lang {
    Lang::parse(value.unwrap_or("en"))
}

/// `GET /api/maintenance/plans`
pub async fn list(State(ctx): State<AppContext>) -> Response {
    let result = async {
        let plans = store::list_plans(&ctx.pool).await?;
        let counts = store::counts_per_plan(&ctx.pool, today()).await?;
        Ok::<_, sqlx::Error>((plans, counts))
    }
    .await;
    match result {
        Ok((plans, counts)) => {
            let items: Vec<Value> = plans
                .iter()
                .map(|p| {
                    let mut v = p.to_json();
                    v["counts"] = counts.get(&p.id).cloned().unwrap_or_else(|| json!({ "overdue": 0, "due_soon": 0, "scheduled": 0 }));
                    v
                })
                .collect();
            Json(json!({ "total": items.len(), "items": items })).into_response()
        }
        Err(e) => storage_error(e),
    }
}

/// `POST /api/maintenance/plans`
pub async fn create(State(ctx): State<AppContext>, ConnectInfo(peer): ConnectInfo<SocketAddr>, headers: HeaderMap, scope: Scope, body: Bytes) -> Response {
    let body = match parse_body(&body) {
        Ok(b) => b,
        Err(r) => return r,
    };
    let draft = match body.get("suggested") {
        Some(id) => match id.as_str().and_then(suggested::find) {
            Some(s) => s.draft(lang_of(body.get("lang").and_then(Value::as_str))),
            None => return bad_input("bad_suggestion"),
        },
        None => match store::parse_draft(&body, None) {
            Ok(d) => d,
            Err(code) => return bad_input(code),
        },
    };
    let pool = &ctx.pool;
    match store::plan_count(pool).await {
        Ok(n) if n >= store::MAX_PLANS => return refused(StatusCode::CONFLICT, "Too many plans", "too_many_plans"),
        Ok(_) => {}
        Err(e) => return storage_error(e),
    }
    match store::same_plan(pool, &draft).await {
        Ok(Some(_)) => return exists(),
        Ok(None) => {}
        Err(e) => return storage_error(e),
    }
    let id = match store::insert_plan(pool, &draft, &by(&scope)).await {
        Ok(id) => id,
        Err(e) if store::is_unique_violation(&e) => return exists(),
        Err(e) => return storage_error(e),
    };
    let result = async {
        let plan = store::load_plan(pool, id).await?.ok_or(sqlx::Error::RowNotFound)?;
        let (created, _) = store::sync_one(&ctx, &plan, today()).await?;
        Ok::<_, sqlx::Error>((plan, created))
    }
    .await;
    match result {
        Ok((plan, created)) => {
            let d = &plan.draft;
            audit(&ctx, peer, &headers, "maintenance_plan_created", &format!("Maintenance plan #{id} ({} {} {}, every {} days) created", d.kind, d.scope_kind, d.scope_value, d.interval_days)).await;
            (StatusCode::CREATED, Json(json!({ "plan": plan.to_json(), "created_due": created }))).into_response()
        }
        Err(e) => storage_error(e),
    }
}

/// `PUT /api/maintenance/plans/:id`
pub async fn update(State(ctx): State<AppContext>, ConnectInfo(peer): ConnectInfo<SocketAddr>, headers: HeaderMap, Path(raw): Path<String>, body: Bytes) -> Response {
    let id = match parse_id(&raw) {
        Ok(id) => id,
        Err(r) => return r,
    };
    let body = match parse_body(&body) {
        Ok(b) => b,
        Err(r) => return r,
    };
    let pool = &ctx.pool;
    let old = match store::load_plan(pool, id).await {
        Ok(Some(p)) => p,
        Ok(None) => return not_found(),
        Err(e) => return storage_error(e),
    };
    let new = match store::parse_draft(&body, Some(&old.draft)) {
        Ok(d) => d,
        Err(code) => return bad_input(code),
    };
    match store::same_plan(pool, &new).await {
        Ok(Some(other)) if other != id => return exists(),
        Ok(_) => {}
        Err(e) => return storage_error(e),
    }
    match store::update_plan(pool, id, &old.draft, &new).await {
        Ok(()) => {}
        Err(e) if store::is_unique_violation(&e) => return exists(),
        Err(e) => return storage_error(e),
    }
    let result = async {
        let plan = store::load_plan(pool, id).await?.ok_or(sqlx::Error::RowNotFound)?;
        let (created, removed) = store::sync_one(&ctx, &plan, today()).await?;
        Ok::<_, sqlx::Error>((plan, created, removed))
    }
    .await;
    match result {
        Ok((plan, created, removed)) => {
            let d = &plan.draft;
            audit(&ctx, peer, &headers, "maintenance_plan_updated", &format!("Maintenance plan #{id} ({} {} {}, every {} days, active {}) updated", d.kind, d.scope_kind, d.scope_value, d.interval_days, d.active)).await;
            Json(json!({ "plan": plan.to_json(), "created_due": created, "removed_due": removed })).into_response()
        }
        Err(e) => storage_error(e),
    }
}

/// `DELETE /api/maintenance/plans/:id`
pub async fn remove(State(ctx): State<AppContext>, ConnectInfo(peer): ConnectInfo<SocketAddr>, headers: HeaderMap, Path(raw): Path<String>) -> Response {
    let id = match parse_id(&raw) {
        Ok(id) => id,
        Err(r) => return r,
    };
    match store::delete_plan(&ctx.pool, id).await {
        Ok(Some(removed)) => {
            audit(&ctx, peer, &headers, "maintenance_plan_deleted", &format!("Maintenance plan #{id} deleted ({removed} open due items removed)")).await;
            Json(json!({ "deleted": id, "removed_due": removed })).into_response()
        }
        Ok(None) => not_found(),
        Err(e) => storage_error(e),
    }
}

/// `GET /api/maintenance/plans/suggested?lang=`
pub async fn suggestions(State(ctx): State<AppContext>, Query(params): Query<HashMap<String, String>>) -> Response {
    let lang = lang_of(params.get("lang").map(String::as_str));
    let mut items = Vec::new();
    for s in &suggested::SUGGESTIONS {
        let draft = s.draft(lang);
        let plan_id = match store::same_plan(&ctx.pool, &draft).await {
            Ok(id) => id,
            Err(e) => return storage_error(e),
        };
        items.push(json!({
            "id": s.id,
            "scope_kind": draft.scope_kind,
            "scope_value": draft.scope_value,
            "kind": draft.kind,
            "interval_days": draft.interval_days,
            "notice_days": draft.notice_days,
            "checklist": draft.checklist,
            "exists": plan_id.is_some(),
            "plan_id": plan_id,
        }));
    }
    // medical devices keep their plans in the biomedical card: linked, not duplicated
    Json(json!({ "items": items, "links": [{ "category": "medical", "page": "biomed", "reason": "biomed_plans" }] })).into_response()
}

fn due_query(params: &HashMap<String, String>) -> Result<DueQuery, Response> {
    let get = |k: &str| params.get(k).map(|v| v.trim()).filter(|v| !v.is_empty());
    let state = get("state").unwrap_or("open").to_string();
    if !store::DUE_STATE_FILTERS.contains(&state.as_str()) {
        return Err(bad_input("bad_state"));
    }
    let key = match get("key") {
        Some(k) if store::valid_asset_key(k) => Some(k.to_string()),
        Some(_) => return Err(bad_input("bad_asset_key")),
        None => None,
    };
    let plan_id = match get("plan_id") {
        Some(v) => Some(v.parse::<i64>().ok().filter(|n| *n > 0).ok_or_else(|| bad_input("bad_id"))?),
        None => None,
    };
    let date = |k: &str| match get(k) {
        Some(v) if v.len() == 10 => store::parse_day(v).map(Some).ok_or_else(|| bad_input("bad_date")),
        Some(_) => Err(bad_input("bad_date")),
        None => Ok(None),
    };
    let (from, to) = (date("from")?, date("to")?);
    if let (Some(f), Some(t)) = (from, to) {
        if t < f || (t - f).num_days() > DUE_SPAN_MAX {
            return Err(bad_input("bad_range"));
        }
    }
    let number = |k: &str, default: i64, max: i64| match get(k) {
        Some(v) => v.parse::<i64>().ok().filter(|n| (0..=max).contains(n)).ok_or_else(|| bad_input("bad_paging")),
        None => Ok(default),
    };
    let limit = number("limit", DUE_LIMIT_DEFAULT, DUE_LIMIT_MAX)?;
    let offset = number("offset", 0, i64::from(i32::MAX))?;
    Ok(DueQuery { state, key, plan_id, from, to, limit, offset })
}

/// `GET /api/maintenance/due`
pub async fn due(State(ctx): State<AppContext>, scope: Scope, Query(params): Query<HashMap<String, String>>) -> Response {
    let q = match due_query(&params) {
        Ok(q) => q,
        Err(r) => return r,
    };
    match store::list_due(&ctx, &scope, &q, today()).await {
        Ok((items, total, counts)) => Json(json!({ "items": items, "total": total, "limit": q.limit, "offset": q.offset, "counts": counts })).into_response(),
        Err(e) => storage_error(e),
    }
}
