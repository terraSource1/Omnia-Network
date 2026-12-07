// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Salvatore Lombardo (TerraSource)
//! Session 20a-man part C: manual maintenance checks with a checklist, their history per device,
//! and the one-time copy of the old register (`Valutazioni_Operative_Hardware`, `legacy`).
//!
//! - `GET /api/maintenance/checks?key=&from=&to=&limit=&offset=`: `{items, total, limit, offset}`,
//!   newest first (`checked_on`, then `id`); `from`/`to` are `YYYY-MM-DD`, inclusive
//! - `POST /api/maintenance/checks` (201): `{item, due_closed}`; with `due_id` the due item is
//!   closed through `plans::close_due`
//! - `PUT /api/maintenance/checks/:id`: the fields sent change, the others stay; `{item}`
//! - `DELETE /api/maintenance/checks/:id` (Admin): `{deleted}`
//!
//! Reads and writes need Operational, deleting Admin (`required_level`). Edits and deletions go to
//! the security audit chain with the old and new state, never with names or notes. A Local user
//! sees and writes only checks of inventory devices (`it:<MAC>`) of their site; other kinds are
//! not placed in a site yet, so they stay hidden from such a user (fail closed).
//! Refusals are `{"detail": <English text>, "code": <fixed code>}`.
//!
//! The table `maintenance_checks` is created on first use (`ensure_schema`), which also runs the
//! copy of the old register once.

#[path = "checks_legacy.rs"]
pub mod legacy;

use super::codes::{CATEGORIES, CHECK_STATES, PLAN_KINDS};
use crate::access_control::Level;
use crate::context::AppContext;
use crate::privacy::table_exists;
use crate::scope::{Filter, Scope};
use axum::body::Bytes;
use axum::extract::{Path, Query, State};
use axum::http::{Method, StatusCode};
use axum::response::{IntoResponse, Response};
use axum::routing::{get, put};
use axum::{Json, Router};
use serde::{Deserialize, Serialize};
use serde_json::{json, Map, Value};
use sqlx::SqlitePool;
use std::collections::HashMap;

const BASE: &str = "/api/maintenance/checks";
const PAGE_DEFAULT: i64 = 100;
const PAGE_MAX: i64 = 500;
/// Longest asset key (`<kind>:<id>`), in characters.
pub const KEY_MAX: usize = 200;
/// Checklist size, as a plan's checklist (part B).
pub const CHECKLIST_MAX_ITEMS: usize = 30;
pub const CHECKLIST_ITEM_MAX: usize = 200;
pub const NOTES_MAX: usize = 4000;
pub const OPERATOR_MAX: usize = 100;
pub const AREA_MAX: usize = 200;
/// A check may be dated at most this many days after the server's today (time zones).
const FUTURE_DAYS: i64 = 1;

const SCHEMA: [&str; 4] = [
    "CREATE TABLE IF NOT EXISTS maintenance_checks (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        asset_key TEXT,
        due_id INTEGER,
        plan_kind TEXT,
        state TEXT NOT NULL,
        score INTEGER,
        category TEXT,
        checklist_json TEXT NOT NULL DEFAULT '[]',
        notes TEXT,
        operator TEXT,
        area TEXT,
        checked_on TEXT NOT NULL,
        created_by TEXT,
        updated_by TEXT,
        updated_at TEXT NOT NULL,
        legacy_id INTEGER UNIQUE
    )",
    "CREATE INDEX IF NOT EXISTS idx_maintenance_checks_key ON maintenance_checks(asset_key, checked_on)",
    "CREATE INDEX IF NOT EXISTS idx_maintenance_checks_date ON maintenance_checks(checked_on)",
    "CREATE INDEX IF NOT EXISTS idx_maintenance_checks_due ON maintenance_checks(due_id)",
];

pub fn routes() -> Router<AppContext> {
    Router::new()
        .route("/api/maintenance/checks", get(list).post(create))
        .route("/api/maintenance/checks/:id", put(update).delete(remove))
}

/// The level these routes need, asked by `access_control::required_level` before its tables:
/// reading and recording checks is day-to-day work, deleting one is Admin.
pub fn required_level(method: &Method, path: &str) -> Option<Level> {
    if path != BASE && !path.starts_with("/api/maintenance/checks/") {
        return None;
    }
    Some(if method == Method::DELETE { Level::Admin } else { Level::Operational })
}

/// Creates the table and copies the old register once (both idempotent).
pub async fn ensure_schema(pool: &SqlitePool) -> Result<(), sqlx::Error> {
    for statement in SCHEMA {
        sqlx::query(statement).execute(pool).await?;
    }
    legacy::migrate(pool).await
}

// ---------- the entry ----------

/// One line of a check's checklist.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ChecklistItem {
    pub item: String,
    pub done: bool,
}

/// The editable fields of a check.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct Draft {
    pub asset_key: Option<String>,
    pub due_id: Option<i64>,
    pub plan_kind: Option<String>,
    pub state: String,
    pub score: Option<i64>,
    pub category: Option<String>,
    pub checklist: Vec<ChecklistItem>,
    pub notes: Option<String>,
    pub operator: Option<String>,
    pub area: Option<String>,
    pub checked_on: String,
}

#[derive(Debug, sqlx::FromRow)]
struct Row {
    id: i64,
    asset_key: Option<String>,
    due_id: Option<i64>,
    plan_kind: Option<String>,
    state: String,
    score: Option<i64>,
    category: Option<String>,
    checklist_json: String,
    notes: Option<String>,
    operator: Option<String>,
    area: Option<String>,
    checked_on: String,
    created_by: Option<String>,
    updated_by: Option<String>,
    updated_at: String,
    legacy_id: Option<i64>,
}

const COLUMNS: &str = "c.id, c.asset_key, c.due_id, c.plan_kind, c.state, c.score, c.category, c.checklist_json, c.notes, \
                       c.operator, c.area, c.checked_on, c.created_by, c.updated_by, c.updated_at, c.legacy_id";

impl Row {
    fn checklist(&self) -> Vec<ChecklistItem> {
        serde_json::from_str(&self.checklist_json).unwrap_or_default()
    }

    fn draft(&self) -> Draft {
        Draft {
            asset_key: self.asset_key.clone(),
            due_id: self.due_id,
            plan_kind: self.plan_kind.clone(),
            state: self.state.clone(),
            score: self.score,
            category: self.category.clone(),
            checklist: self.checklist(),
            notes: self.notes.clone(),
            operator: self.operator.clone(),
            area: self.area.clone(),
            checked_on: self.checked_on.clone(),
        }
    }

    fn to_json(&self) -> Value {
        json!({
            "id": self.id,
            "asset_key": self.asset_key,
            "due_id": self.due_id,
            "plan_kind": self.plan_kind,
            "state": self.state,
            "score": self.score,
            "category": self.category,
            "checklist": self.checklist(),
            "notes": self.notes,
            "operator": self.operator,
            "area": self.area,
            "checked_on": self.checked_on,
            "created_by": self.created_by,
            "updated_by": self.updated_by,
            "updated_at": self.updated_at,
            "migrated": self.legacy_id.is_some(),
        })
    }
}

// ---------- validation ----------

fn today() -> chrono::NaiveDate {
    chrono::Local::now().date_naive()
}

fn parse_date(value: &str) -> Option<chrono::NaiveDate> {
    (value.len() == 10).then(|| chrono::NaiveDate::parse_from_str(value, "%Y-%m-%d").ok()).flatten()
}

/// A trimmed text of at most `max` characters; empty is none. Only notes may span lines.
fn optional_text(value: &Value, max: usize, multiline: bool, code: &'static str) -> Result<Option<String>, &'static str> {
    match value {
        Value::Null => Ok(None),
        Value::String(s) => {
            let s = s.trim();
            let bad_char = s.chars().any(|c| c.is_control() && !(multiline && matches!(c, '\n' | '\r' | '\t')));
            if s.chars().count() > max || bad_char {
                return Err(code);
            }
            Ok((!s.is_empty()).then(|| s.to_string()))
        }
        _ => Err(code),
    }
}

/// One of `codes`, or none for null.
fn optional_code(value: &Value, codes: &[&str], code: &'static str) -> Result<Option<String>, &'static str> {
    match value {
        Value::Null => Ok(None),
        Value::String(s) if codes.contains(&s.as_str()) => Ok(Some(s.clone())),
        _ => Err(code),
    }
}

/// An asset key `<kind>:<id>` (lower-case kind, non-empty id). Otherwise opaque here: part A's
/// `assets::parse_key` knows the kinds.
pub fn valid_key(key: &str) -> bool {
    let Some((kind, id)) = key.split_once(':') else { return false };
    !kind.is_empty()
        && kind.chars().all(|c| c.is_ascii_lowercase())
        && !id.trim().is_empty()
        && key.chars().count() <= KEY_MAX
        && !key.chars().any(char::is_control)
}

fn parse_checklist(value: &Value) -> Result<Vec<ChecklistItem>, &'static str> {
    if value.is_null() {
        return Ok(Vec::new());
    }
    let items: Vec<ChecklistItem> = serde_json::from_value(value.clone()).map_err(|_| "bad_checklist")?;
    if items.len() > CHECKLIST_MAX_ITEMS {
        return Err("bad_checklist");
    }
    items
        .into_iter()
        .map(|i| {
            let item = i.item.trim().to_string();
            if item.is_empty() || item.chars().count() > CHECKLIST_ITEM_MAX || item.chars().any(char::is_control) {
                return Err("bad_checklist");
            }
            Ok(ChecklistItem { item, done: i.done })
        })
        .collect()
}

/// Applies the fields of `body` over `draft`. On create (`creating`) the asset key and the due
/// item may be set; an edit may only send them unchanged. Unknown fields are refused.
pub fn apply(draft: &mut Draft, body: &Map<String, Value>, creating: bool) -> Result<(), &'static str> {
    for (field, value) in body {
        match field.as_str() {
            "asset_key" => {
                let key = value.as_str().map(str::trim).filter(|k| valid_key(k)).ok_or("bad_key")?.to_string();
                if !creating && draft.asset_key.as_deref() != Some(key.as_str()) {
                    return Err("immutable_field");
                }
                draft.asset_key = Some(key);
            }
            "due_id" => {
                let due = match value {
                    Value::Null => None,
                    v => Some(v.as_i64().filter(|id| *id > 0).ok_or("bad_due")?),
                };
                if !creating && draft.due_id != due {
                    return Err("immutable_field");
                }
                draft.due_id = due;
            }
            "state" => draft.state = optional_code(value, &CHECK_STATES, "bad_state")?.ok_or("bad_state")?,
            "plan_kind" => draft.plan_kind = optional_code(value, &PLAN_KINDS, "bad_plan_kind")?,
            "category" => draft.category = optional_code(value, &CATEGORIES, "bad_category")?,
            "score" => {
                draft.score = match value {
                    Value::Null => None,
                    v => Some(v.as_i64().filter(|s| (1..=5).contains(s)).ok_or("bad_score")?),
                }
            }
            "checklist" => draft.checklist = parse_checklist(value)?,
            "notes" => draft.notes = optional_text(value, NOTES_MAX, true, "bad_notes")?,
            // an empty operator is an anonymous check (no name stored), as in the old register
            "operator" => draft.operator = optional_text(value, OPERATOR_MAX, false, "bad_operator")?,
            "area" => draft.area = optional_text(value, AREA_MAX, false, "bad_area")?,
            "checked_on" => {
                let date = value.as_str().and_then(parse_date).ok_or("bad_date")?;
                if date > today() + chrono::Duration::days(FUTURE_DAYS) {
                    return Err("bad_date");
                }
                draft.checked_on = date.format("%Y-%m-%d").to_string();
            }
            _ => return Err("unknown_field"),
        }
    }
    if creating && draft.asset_key.is_none() {
        return Err("bad_key");
    }
    if !CHECK_STATES.contains(&draft.state.as_str()) {
        return Err("bad_state");
    }
    Ok(())
}

// ---------- answers ----------

fn refused(status: StatusCode, text: &str, code: &str) -> Response {
    (status, Json(json!({ "detail": text, "code": code }))).into_response()
}

fn storage_error(e: sqlx::Error) -> Response {
    tracing::warn!("maintenance checks storage error: {e}");
    refused(StatusCode::INTERNAL_SERVER_ERROR, "Storage error", "storage")
}

fn bad_input(code: &str) -> Response {
    refused(StatusCode::BAD_REQUEST, "Invalid maintenance check", code)
}

fn not_found() -> Response {
    refused(StatusCode::NOT_FOUND, "Not found", "not_found")
}

fn due_not_found() -> Response {
    refused(StatusCode::NOT_FOUND, "Due item not found", "due_not_found")
}

fn parse_id(raw: &str) -> Result<i64, Response> {
    raw.parse::<i64>().ok().filter(|id| *id > 0).ok_or_else(not_found)
}

fn parse_object(body: &Bytes) -> Result<Map<String, Value>, Response> {
    match serde_json::from_slice::<Value>(body) {
        Ok(Value::Object(map)) => Ok(map),
        _ => Err(bad_input("invalid_json")),
    }
}

async fn ready(ctx: &AppContext) -> Result<(), Response> {
    ensure_schema(&ctx.pool).await.map_err(storage_error)
}

fn now_text() -> String {
    chrono::Utc::now().to_rfc3339_opts(chrono::SecondsFormat::Secs, true)
}

/// Who acts: the session's user, or the audit chain's name for the local console.
fn actor(scope: &Scope) -> String {
    if scope.username.is_empty() {
        crate::audit_chain::current_actor()
    } else {
        scope.username.clone()
    }
}

// ---------- scope ----------

/// Checks the scope reaches (alias `c`): every check for an unrestricted scope; for a Local user
/// only those of inventory devices of their site.
fn in_scope(scope: &Scope) -> Filter {
    if !scope.is_restricted() {
        return Filter::default();
    }
    let mac = scope.by_mac("SUBSTR(c.asset_key, 4)");
    Filter { sql: format!(" AND SUBSTR(c.asset_key, 1, 3) = 'it:'{}", mac.sql), binds: mac.binds }
}

async fn reaches_key(pool: &SqlitePool, scope: &Scope, key: &str) -> Result<bool, sqlx::Error> {
    if !scope.is_restricted() {
        return Ok(true);
    }
    match key.strip_prefix("it:") {
        Some(mac) => scope.reaches_hardware(pool, mac).await,
        None => Ok(false),
    }
}

async fn fetch(pool: &SqlitePool, scope: &Scope, id: i64) -> Result<Option<Row>, sqlx::Error> {
    let filter = in_scope(scope);
    let sql = format!("SELECT {COLUMNS} FROM maintenance_checks c WHERE c.id = ?{}", filter.sql);
    let mut query = sqlx::query_as::<_, Row>(&sql).bind(id);
    for value in &filter.binds {
        query = query.bind(value.as_str());
    }
    query.fetch_optional(pool).await
}

// ---------- handlers ----------

/// `GET /api/maintenance/checks?key=&from=&to=&limit=&offset=`
pub async fn list(State(ctx): State<AppContext>, scope: Scope, Query(params): Query<HashMap<String, String>>) -> Response {
    let page = match crate::paging::from_params(&params, PAGE_DEFAULT, PAGE_MAX) {
        Ok(page) => page.unwrap_or(crate::paging::Page { limit: PAGE_DEFAULT, offset: 0 }),
        Err(response) => return response,
    };
    let param = |name: &str| params.get(name).map(|v| v.trim().to_string()).filter(|v| !v.is_empty());
    let (key, from, to) = (param("key"), param("from"), param("to"));
    if key.as_deref().is_some_and(|k| !valid_key(k)) {
        return bad_input("bad_key");
    }
    let (from_date, to_date) = (from.as_deref().map(parse_date), to.as_deref().map(parse_date));
    if matches!(from_date, Some(None)) || matches!(to_date, Some(None)) {
        return bad_input("bad_date");
    }
    if let (Some(Some(from)), Some(Some(to))) = (from_date, to_date) {
        if to < from {
            return bad_input("bad_range");
        }
    }
    if let Err(r) = ready(&ctx).await {
        return r;
    }
    let mut sql = String::from(" FROM maintenance_checks c WHERE 1=1");
    let mut binds: Vec<String> = Vec::new();
    for (value, condition) in [(key, " AND c.asset_key = ?"), (from, " AND c.checked_on >= ?"), (to, " AND c.checked_on <= ?")] {
        if let Some(value) = value {
            sql.push_str(condition);
            binds.push(value);
        }
    }
    let filter = in_scope(&scope);
    sql.push_str(&filter.sql);
    binds.extend(filter.binds);
    let result = async {
        let count_sql = format!("SELECT COUNT(*){sql}");
        let mut count = sqlx::query_scalar::<_, i64>(&count_sql);
        for value in &binds {
            count = count.bind(value.as_str());
        }
        let total = count.fetch_one(&ctx.pool).await?;
        let select = format!("SELECT {COLUMNS}{sql} ORDER BY c.checked_on DESC, c.id DESC LIMIT ? OFFSET ?");
        let mut rows = sqlx::query_as::<_, Row>(&select);
        for value in &binds {
            rows = rows.bind(value.as_str());
        }
        let rows = rows.bind(page.limit).bind(page.offset).fetch_all(&ctx.pool).await?;
        Ok::<_, sqlx::Error>((total, rows))
    }
    .await;
    match result {
        Ok((total, rows)) => Json(json!({
            "items": rows.iter().map(Row::to_json).collect::<Vec<_>>(),
            "total": total,
            "limit": page.limit,
            "offset": page.offset,
        }))
        .into_response(),
        Err(e) => storage_error(e),
    }
}

/// The due item a new check closes must exist and be about the same device: `Ok(plan kind)`
/// (when the plans table knows it) or the refusal.
async fn due_of(pool: &SqlitePool, due_id: i64, key: &str) -> Result<Result<Option<String>, Response>, sqlx::Error> {
    if !table_exists(pool, "maintenance_due").await? {
        return Ok(Err(due_not_found()));
    }
    let owner: Option<Option<String>> = sqlx::query_scalar("SELECT asset_key FROM maintenance_due WHERE id = ?").bind(due_id).fetch_optional(pool).await?;
    match owner {
        None => return Ok(Err(due_not_found())),
        Some(owner) if owner.as_deref() != Some(key) => return Ok(Err(bad_input("due_other_asset"))),
        Some(_) => {}
    }
    if !table_exists(pool, "maintenance_plans").await? {
        return Ok(Ok(None));
    }
    let kind: Option<Option<String>> = sqlx::query_scalar("SELECT p.kind FROM maintenance_due d JOIN maintenance_plans p ON p.id = d.plan_id WHERE d.id = ?")
        .bind(due_id)
        .fetch_optional(pool)
        .await?;
    Ok(Ok(kind.flatten().filter(|k| PLAN_KINDS.contains(&k.as_str()))))
}

async fn insert(pool: &SqlitePool, d: &Draft, by: &str) -> Result<i64, sqlx::Error> {
    let checklist = serde_json::to_string(&d.checklist).unwrap_or_else(|_| "[]".into());
    let done = sqlx::query(
        "INSERT INTO maintenance_checks (asset_key, due_id, plan_kind, state, score, category, checklist_json, notes, operator, area, \
         checked_on, created_by, updated_by, updated_at) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
    )
    .bind(&d.asset_key)
    .bind(d.due_id)
    .bind(&d.plan_kind)
    .bind(&d.state)
    .bind(d.score)
    .bind(&d.category)
    .bind(checklist)
    .bind(&d.notes)
    .bind(&d.operator)
    .bind(&d.area)
    .bind(&d.checked_on)
    .bind(by)
    .bind(by)
    .bind(now_text())
    .execute(pool)
    .await?;
    Ok(done.last_insert_rowid())
}

/// `POST /api/maintenance/checks`
pub async fn create(State(ctx): State<AppContext>, scope: Scope, body: Bytes) -> Response {
    let body = match parse_object(&body) {
        Ok(b) => b,
        Err(r) => return r,
    };
    let by = actor(&scope);
    // the operator is the logged-in user unless the form names someone else (or nobody: "")
    let session_user = (!scope.username.is_empty()).then(|| scope.username.clone());
    let mut draft = Draft { operator: session_user, checked_on: today().format("%Y-%m-%d").to_string(), ..Draft::default() };
    if let Err(code) = apply(&mut draft, &body, true) {
        return bad_input(code);
    }
    if let Err(r) = ready(&ctx).await {
        return r;
    }
    let pool = &ctx.pool;
    let key = draft.asset_key.clone().unwrap_or_default();
    match reaches_key(pool, &scope, &key).await {
        Ok(true) => {}
        Ok(false) => return crate::scope::not_allowed(),
        Err(e) => return storage_error(e),
    }
    if let Some(due_id) = draft.due_id {
        match due_of(pool, due_id, &key).await {
            Ok(Ok(kind)) => draft.plan_kind = draft.plan_kind.take().or(kind),
            Ok(Err(r)) => return r,
            Err(e) => return storage_error(e),
        }
    }
    let id = match insert(pool, &draft, &by).await {
        Ok(id) => id,
        Err(e) => return storage_error(e),
    };
    if let Some(due_id) = draft.due_id {
        if let Err(e) = super::plans::close_due(pool, due_id, &draft.checked_on, id).await {
            // the check is taken back so a retry does not record it twice
            if let Err(undo) = sqlx::query("DELETE FROM maintenance_checks WHERE id = ?").bind(id).execute(pool).await {
                tracing::error!("maintenance check #{id} not taken back after a failed due closure: {undo}");
            }
            return storage_error(e);
        }
    }
    match fetch(pool, &Scope::unrestricted(), id).await {
        Ok(Some(row)) => (StatusCode::CREATED, Json(json!({ "item": row.to_json(), "due_closed": draft.due_id.is_some() }))).into_response(),
        Ok(None) => not_found(),
        Err(e) => storage_error(e),
    }
}

/// The names of the fields an edit changed (for the audit line; never their values).
fn changed_fields(old: &Draft, new: &Draft) -> Vec<&'static str> {
    [
        ("state", old.state != new.state),
        ("score", old.score != new.score),
        ("plan_kind", old.plan_kind != new.plan_kind),
        ("category", old.category != new.category),
        ("checklist", old.checklist != new.checklist),
        ("notes", old.notes != new.notes),
        ("operator", old.operator != new.operator),
        ("area", old.area != new.area),
        ("checked_on", old.checked_on != new.checked_on),
    ]
    .into_iter()
    .filter_map(|(name, changed)| changed.then_some(name))
    .collect()
}

/// `PUT /api/maintenance/checks/:id`
pub async fn update(State(ctx): State<AppContext>, scope: Scope, Path(raw): Path<String>, body: Bytes) -> Response {
    let id = match parse_id(&raw) {
        Ok(id) => id,
        Err(r) => return r,
    };
    let body = match parse_object(&body) {
        Ok(b) => b,
        Err(r) => return r,
    };
    if let Err(r) = ready(&ctx).await {
        return r;
    }
    let pool = &ctx.pool;
    let row = match fetch(pool, &scope, id).await {
        Ok(Some(row)) => row,
        Ok(None) => return not_found(),
        Err(e) => return storage_error(e),
    };
    let old = row.draft();
    let mut new = old.clone();
    if let Err(code) = apply(&mut new, &body, false) {
        return bad_input(code);
    }
    let checklist = serde_json::to_string(&new.checklist).unwrap_or_else(|_| "[]".into());
    let saved = sqlx::query(
        "UPDATE maintenance_checks SET plan_kind = ?, state = ?, score = ?, category = ?, checklist_json = ?, notes = ?, operator = ?, \
         area = ?, checked_on = ?, updated_by = ?, updated_at = ? WHERE id = ?",
    )
    .bind(&new.plan_kind)
    .bind(&new.state)
    .bind(new.score)
    .bind(&new.category)
    .bind(checklist)
    .bind(&new.notes)
    .bind(&new.operator)
    .bind(&new.area)
    .bind(&new.checked_on)
    .bind(actor(&scope))
    .bind(now_text())
    .bind(id)
    .execute(pool)
    .await;
    if let Err(e) = saved {
        return storage_error(e);
    }
    let fields = changed_fields(&old, &new);
    let details = format!(
        "Maintenance check #{id} of {} edited: state {} -> {}; fields changed: {}",
        old.asset_key.as_deref().unwrap_or("-"),
        old.state,
        new.state,
        if fields.is_empty() { "none".to_string() } else { fields.join(", ") }
    );
    crate::audit_chain::record_here(pool, "maintenance_check_updated", &details).await;
    match fetch(pool, &Scope::unrestricted(), id).await {
        Ok(Some(row)) => Json(json!({ "item": row.to_json() })).into_response(),
        Ok(None) => not_found(),
        Err(e) => storage_error(e),
    }
}

/// `DELETE /api/maintenance/checks/:id` (Admin)
pub async fn remove(State(ctx): State<AppContext>, scope: Scope, Path(raw): Path<String>) -> Response {
    let id = match parse_id(&raw) {
        Ok(id) => id,
        Err(r) => return r,
    };
    if let Err(r) = ready(&ctx).await {
        return r;
    }
    let pool = &ctx.pool;
    let row = match fetch(pool, &scope, id).await {
        Ok(Some(row)) => row,
        Ok(None) => return not_found(),
        Err(e) => return storage_error(e),
    };
    if let Err(e) = sqlx::query("DELETE FROM maintenance_checks WHERE id = ?").bind(id).execute(pool).await {
        return storage_error(e);
    }
    let details = format!("Maintenance check #{id} of {} dated {} deleted (state {})", row.asset_key.as_deref().unwrap_or("-"), row.checked_on, row.state);
    crate::audit_chain::record_here(pool, "maintenance_check_deleted", &details).await;
    Json(json!({ "deleted": id })).into_response()
}

#[cfg(test)]
mod tests {
    use super::*;

    fn body(v: Value) -> Map<String, Value> {
        v.as_object().unwrap().clone()
    }

    #[test]
    fn levels_are_operational_and_delete_admin() {
        assert_eq!(required_level(&Method::GET, BASE), Some(Level::Operational));
        assert_eq!(required_level(&Method::POST, BASE), Some(Level::Operational));
        assert_eq!(required_level(&Method::PUT, "/api/maintenance/checks/3"), Some(Level::Operational));
        assert_eq!(required_level(&Method::DELETE, "/api/maintenance/checks/3"), Some(Level::Admin));
        assert_eq!(required_level(&Method::GET, "/api/maintenance/checksum"), None);
        assert_eq!(required_level(&Method::GET, "/api/maintenance/plans"), None);
    }

    #[test]
    fn create_needs_a_key_and_a_state_and_refuses_unknown_fields() {
        let mut d = Draft { checked_on: "2026-01-01".into(), ..Draft::default() };
        assert_eq!(apply(&mut d.clone(), &body(json!({"state": "ok"})), true), Err("bad_key"));
        assert_eq!(apply(&mut d.clone(), &body(json!({"asset_key": "it:AA"})), true), Err("bad_state"));
        assert_eq!(apply(&mut d.clone(), &body(json!({"asset_key": "it:AA", "state": "Voll einsatzbereit"})), true), Err("bad_state"));
        assert_eq!(apply(&mut d.clone(), &body(json!({"asset_key": "it:AA", "state": "ok", "x": 1})), true), Err("unknown_field"));
        assert_eq!(apply(&mut d, &body(json!({"asset_key": " snmp:4 ", "state": "ok"})), true), Ok(()));
        assert_eq!(d.asset_key.as_deref(), Some("snmp:4"));
    }

    #[test]
    fn field_limits_are_enforced() {
        let base = Draft { asset_key: Some("it:AA".into()), state: "ok".into(), checked_on: "2026-01-01".into(), ..Draft::default() };
        let try_one = |v: Value| apply(&mut base.clone(), &body(v), true);
        assert_eq!(try_one(json!({"score": 0})), Err("bad_score"));
        assert_eq!(try_one(json!({"score": 6})), Err("bad_score"));
        assert_eq!(try_one(json!({"score": 5})), Ok(()));
        assert_eq!(try_one(json!({"plan_kind": "wash"})), Err("bad_plan_kind"));
        assert_eq!(try_one(json!({"category": "Terminale Rugged"})), Err("bad_category"));
        assert_eq!(try_one(json!({"checked_on": "2026-13-01"})), Err("bad_date"));
        assert_eq!(try_one(json!({"checked_on": "2999-01-01"})), Err("bad_date"));
        assert_eq!(try_one(json!({"due_id": 0})), Err("bad_due"));
        assert_eq!(try_one(json!({"asset_key": "AA"})), Err("bad_key"));
        assert_eq!(try_one(json!({"asset_key": "IT:AA"})), Err("bad_key"));
        assert_eq!(try_one(json!({"operator": "x".repeat(OPERATOR_MAX + 1)})), Err("bad_operator"));
        assert_eq!(try_one(json!({"notes": "line one\nline two"})), Ok(()));
        assert_eq!(try_one(json!({"area": "a\nb"})), Err("bad_area"));
        let many: Vec<Value> = (0..=CHECKLIST_MAX_ITEMS).map(|i| json!({"item": format!("step {i}"), "done": true})).collect();
        assert_eq!(try_one(json!({"checklist": many})), Err("bad_checklist"));
        assert_eq!(try_one(json!({"checklist": [{"item": "x".repeat(CHECKLIST_ITEM_MAX + 1), "done": false}]})), Err("bad_checklist"));
        assert_eq!(try_one(json!({"checklist": [{"item": "  ", "done": false}]})), Err("bad_checklist"));
        assert_eq!(try_one(json!({"checklist": ["just text"]})), Err("bad_checklist"));
        assert_eq!(try_one(json!({"checklist": [{"item": "Clean", "done": true}]})), Ok(()));
    }

    #[test]
    fn an_edit_changes_only_what_it_sends_and_keeps_key_and_due() {
        let old = Draft {
            asset_key: Some("it:AA".into()),
            due_id: Some(4),
            state: "ok".into(),
            score: Some(4),
            notes: Some("n".into()),
            operator: Some("mario".into()),
            checked_on: "2026-01-01".into(),
            ..Draft::default()
        };
        let mut new = old.clone();
        assert_eq!(apply(&mut new, &body(json!({"state": "out_of_service", "asset_key": "it:AA", "due_id": 4, "operator": ""})), false), Ok(()));
        assert_eq!(new.state, "out_of_service");
        assert_eq!(new.operator, None);
        assert_eq!(new.notes.as_deref(), Some("n"));
        assert_eq!(changed_fields(&old, &new), vec!["state", "operator"]);
        assert_eq!(apply(&mut old.clone(), &body(json!({"asset_key": "it:BB"})), false), Err("immutable_field"));
        assert_eq!(apply(&mut old.clone(), &body(json!({"due_id": null})), false), Err("immutable_field"));
        assert_eq!(apply(&mut old.clone(), &body(json!({"state": null})), false), Err("bad_state"));
    }
}
