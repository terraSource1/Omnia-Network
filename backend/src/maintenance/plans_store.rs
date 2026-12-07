// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Salvatore Lombardo (TerraSource)
//! Session 20a-man part B: the storage of maintenance plans and their due items.
//!
//! - `maintenance_plans`: one plan per (scope, kind). A `category` plan covers every current and
//!   future device of that category, an `asset` plan one device (`<kind>:<id>` key).
//! - `maintenance_due`: one open item per plan and device (`state = 'open'`, a partial unique
//!   index), closed items (`state = 'done'`) stay as history. `overdue` / `due_soon` /
//!   `scheduled` are computed from the date at each read, never stored. `notified_state` is the
//!   state the daily summary last reported (`plans_job`).
//!
//! The tables are created when the first plan is saved; reads and the job check `sqlite_master`
//! first. Every query has a LIMIT.

use crate::maintenance::codes::{CATEGORIES, DEFAULT_NOTICE_DAYS, PLAN_KINDS};
use crate::context::AppContext;
use crate::scope::Scope;
use chrono::{Duration, NaiveDate};
use serde_json::{json, Value};
use sqlx::SqlitePool;
use std::collections::{HashMap, HashSet};

pub const SCOPE_KINDS: [&str; 2] = ["category", "asset"];
/// The kinds of an asset key `<kind>:<id>` (shared contract of session 20a-man).
pub const ASSET_KINDS: [&str; 8] = ["it", "iot", "snmp", "ssh", "winrm", "agent", "biomed", "ot"];
pub const INTERVAL_MAX: i64 = 3650;
pub const NOTICE_MAX: i64 = 365;
pub const CHECKLIST_MAX_ITEMS: usize = 30;
pub const CHECKLIST_ITEM_MAX: usize = 200;
/// Plans at most (each one is synced by the daily job).
pub const MAX_PLANS: i64 = 200;
/// Devices read for the category plans at most; above it nothing is removed (the list is partial).
pub const MAX_DEVICES: i64 = 5000;
const KEY_MAX: usize = 100;
pub const OPEN: &str = "open";
pub const DONE: &str = "done";
const DAY: &str = "%Y-%m-%d";

const SCHEMA: &str = "
CREATE TABLE IF NOT EXISTS maintenance_plans (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    scope_kind TEXT NOT NULL,
    scope_value TEXT NOT NULL,
    kind TEXT NOT NULL,
    interval_days INTEGER NOT NULL,
    notice_days INTEGER NOT NULL DEFAULT 14,
    checklist_json TEXT NOT NULL DEFAULT '[]',
    active INTEGER NOT NULL DEFAULT 1,
    created_by TEXT NOT NULL DEFAULT '',
    created_at TEXT NOT NULL,
    updated_at TEXT NOT NULL
);
CREATE UNIQUE INDEX IF NOT EXISTS maintenance_plans_scope ON maintenance_plans (scope_kind, scope_value, kind);
CREATE TABLE IF NOT EXISTS maintenance_due (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    plan_id INTEGER NOT NULL,
    asset_key TEXT NOT NULL,
    plan_kind TEXT NOT NULL,
    due_date TEXT NOT NULL,
    state TEXT NOT NULL DEFAULT 'open',
    done_on TEXT,
    check_id INTEGER,
    notified_state TEXT,
    created_at TEXT NOT NULL
);
CREATE UNIQUE INDEX IF NOT EXISTS maintenance_due_open ON maintenance_due (plan_id, asset_key) WHERE state = 'open';
CREATE INDEX IF NOT EXISTS maintenance_due_key ON maintenance_due (asset_key, due_date);
CREATE INDEX IF NOT EXISTS maintenance_due_state ON maintenance_due (state, due_date);
";

pub async fn ensure_tables(pool: &SqlitePool) -> Result<(), sqlx::Error> {
    sqlx::raw_sql(SCHEMA).execute(pool).await.map(|_| ())
}

async fn table_exists(pool: &SqlitePool, name: &str) -> Result<bool, sqlx::Error> {
    crate::iot::advice_job::table_exists(pool, name).await
}

/// True when both tables exist (a plan was saved once on this database).
pub async fn tables_exist(pool: &SqlitePool) -> Result<bool, sqlx::Error> {
    Ok(table_exists(pool, "maintenance_plans").await? && table_exists(pool, "maintenance_due").await?)
}

pub fn day(date: NaiveDate) -> String {
    date.format(DAY).to_string()
}

/// A date `YYYY-MM-DD`, or the date part of a longer ISO timestamp.
pub fn parse_day(text: &str) -> Option<NaiveDate> {
    let text = text.trim();
    NaiveDate::parse_from_str(text.get(..10).unwrap_or(text), DAY).ok()
}

/// A device key `<kind>:<id>` of the shared contract. Until part A's `assets::parse_key` lands.
pub fn valid_asset_key(key: &str) -> bool {
    let Some((kind, id)) = key.split_once(':') else { return false };
    ASSET_KINDS.contains(&kind) && !id.is_empty() && key.len() <= KEY_MAX && !key.chars().any(|c| c.is_whitespace() || c.is_control())
}

#[derive(Debug, Clone, PartialEq)]
pub struct PlanDraft {
    pub scope_kind: String,
    pub scope_value: String,
    pub kind: String,
    pub interval_days: i64,
    pub notice_days: i64,
    pub checklist: Vec<String>,
    pub active: bool,
}

#[derive(Debug, Clone, PartialEq)]
pub struct Plan {
    pub id: i64,
    pub draft: PlanDraft,
    pub created_by: String,
    pub created_at: String,
    pub updated_at: String,
}

impl Plan {
    pub fn to_json(&self) -> Value {
        let d = &self.draft;
        json!({
            "id": self.id,
            "scope_kind": d.scope_kind,
            "scope_value": d.scope_value,
            "kind": d.kind,
            "interval_days": d.interval_days,
            "notice_days": d.notice_days,
            "checklist": d.checklist,
            "active": d.active,
            "created_by": self.created_by,
            "created_at": self.created_at,
            "updated_at": self.updated_at,
        })
    }
}

fn text_field(object: &serde_json::Map<String, Value>, key: &str, code: &'static str) -> Result<Option<String>, &'static str> {
    match object.get(key) {
        None => Ok(None),
        Some(Value::String(s)) => Ok(Some(s.trim().to_string())),
        Some(_) => Err(code),
    }
}

fn int_field(object: &serde_json::Map<String, Value>, key: &str, max: i64, min: i64, code: &'static str) -> Result<Option<i64>, &'static str> {
    match object.get(key) {
        None => Ok(None),
        Some(v) => v.as_i64().filter(|n| (min..=max).contains(n)).map(Some).ok_or(code),
    }
}

fn checklist(value: &Value) -> Result<Vec<String>, &'static str> {
    let items = value.as_array().filter(|a| a.len() <= CHECKLIST_MAX_ITEMS).ok_or("bad_checklist")?;
    items
        .iter()
        .map(|item| {
            let text = item.as_str().ok_or("bad_checklist")?;
            let clean = crate::threat_news_alerts::message::one_line(text, usize::MAX);
            if clean.is_empty() || clean.chars().count() > CHECKLIST_ITEM_MAX {
                return Err("bad_checklist");
            }
            Ok(clean)
        })
        .collect()
}

/// A plan from a JSON body: every field required for a new plan (`base` None) except
/// `notice_days` (14), `checklist` ([]) and `active` (true); for a change, the given fields over
/// `base`. Errors are the refusal codes of the routes.
pub fn parse_draft(body: &Value, base: Option<&PlanDraft>) -> Result<PlanDraft, &'static str> {
    let object = body.as_object().ok_or("bad_json")?;
    let scope_kind = text_field(object, "scope_kind", "bad_scope_kind")?;
    let scope_value = text_field(object, "scope_value", "bad_scope_value")?;
    let kind = text_field(object, "kind", "bad_kind")?;
    let interval = int_field(object, "interval_days", INTERVAL_MAX, 1, "bad_interval")?;
    let notice = int_field(object, "notice_days", NOTICE_MAX, 0, "bad_notice")?;
    let list = object.get("checklist").map(checklist).transpose()?;
    let active = match object.get("active") {
        None => None,
        Some(v) => Some(v.as_bool().ok_or("bad_active")?),
    };
    let draft = match base {
        Some(b) => PlanDraft {
            scope_kind: scope_kind.unwrap_or_else(|| b.scope_kind.clone()),
            scope_value: scope_value.unwrap_or_else(|| b.scope_value.clone()),
            kind: kind.unwrap_or_else(|| b.kind.clone()),
            interval_days: interval.unwrap_or(b.interval_days),
            notice_days: notice.unwrap_or(b.notice_days),
            checklist: list.unwrap_or_else(|| b.checklist.clone()),
            active: active.unwrap_or(b.active),
        },
        None => PlanDraft {
            scope_kind: scope_kind.ok_or("bad_scope_kind")?,
            scope_value: scope_value.ok_or("bad_scope_value")?,
            kind: kind.ok_or("bad_kind")?,
            interval_days: interval.ok_or("bad_interval")?,
            notice_days: notice.unwrap_or(DEFAULT_NOTICE_DAYS),
            checklist: list.unwrap_or_default(),
            active: active.unwrap_or(true),
        },
    };
    validate(draft)
}

fn validate(mut d: PlanDraft) -> Result<PlanDraft, &'static str> {
    match d.scope_kind.as_str() {
        "category" => {
            d.scope_value = d.scope_value.to_lowercase();
            if !CATEGORIES.contains(&d.scope_value.as_str()) {
                return Err("bad_category");
            }
        }
        "asset" if !valid_asset_key(&d.scope_value) => return Err("bad_asset_key"),
        "asset" => {}
        _ => return Err("bad_scope_kind"),
    }
    if !PLAN_KINDS.contains(&d.kind.as_str()) {
        return Err("bad_kind");
    }
    Ok(d)
}

type PlanRow = (i64, String, String, String, i64, i64, String, bool, String, String, String);

fn plan_of(row: PlanRow) -> Plan {
    let (id, scope_kind, scope_value, kind, interval_days, notice_days, checklist_json, active, created_by, created_at, updated_at) = row;
    let checklist = serde_json::from_str::<Vec<String>>(&checklist_json).unwrap_or_default();
    Plan { id, draft: PlanDraft { scope_kind, scope_value, kind, interval_days, notice_days, checklist, active }, created_by, created_at, updated_at }
}

const PLAN_COLUMNS: &str = "id, scope_kind, scope_value, kind, interval_days, notice_days, checklist_json, active, created_by, created_at, updated_at";

pub async fn list_plans(pool: &SqlitePool) -> Result<Vec<Plan>, sqlx::Error> {
    if !tables_exist(pool).await? {
        return Ok(Vec::new());
    }
    let sql = format!("SELECT {PLAN_COLUMNS} FROM maintenance_plans ORDER BY scope_kind, scope_value, kind, id LIMIT ?");
    let rows: Vec<PlanRow> = sqlx::query_as(&sql).bind(MAX_PLANS).fetch_all(pool).await?;
    Ok(rows.into_iter().map(plan_of).collect())
}

pub async fn load_plan(pool: &SqlitePool, id: i64) -> Result<Option<Plan>, sqlx::Error> {
    if !tables_exist(pool).await? {
        return Ok(None);
    }
    let sql = format!("SELECT {PLAN_COLUMNS} FROM maintenance_plans WHERE id = ? LIMIT 1");
    let row: Option<PlanRow> = sqlx::query_as(&sql).bind(id).fetch_optional(pool).await?;
    Ok(row.map(plan_of))
}

pub async fn plan_count(pool: &SqlitePool) -> Result<i64, sqlx::Error> {
    if !tables_exist(pool).await? {
        return Ok(0);
    }
    sqlx::query_scalar("SELECT COUNT(*) FROM maintenance_plans").fetch_one(pool).await
}

/// The plan with the same scope and kind, if any.
pub async fn same_plan(pool: &SqlitePool, d: &PlanDraft) -> Result<Option<i64>, sqlx::Error> {
    if !tables_exist(pool).await? {
        return Ok(None);
    }
    sqlx::query_scalar("SELECT id FROM maintenance_plans WHERE scope_kind = ? AND scope_value = ? AND kind = ? LIMIT 1")
        .bind(&d.scope_kind)
        .bind(&d.scope_value)
        .bind(&d.kind)
        .fetch_optional(pool)
        .await
}

pub fn is_unique_violation(e: &sqlx::Error) -> bool {
    e.as_database_error().is_some_and(|d| d.is_unique_violation())
}

pub async fn insert_plan(pool: &SqlitePool, d: &PlanDraft, by: &str) -> Result<i64, sqlx::Error> {
    ensure_tables(pool).await?;
    let now = crate::util_time::now_iso();
    let done = sqlx::query(
        "INSERT INTO maintenance_plans (scope_kind, scope_value, kind, interval_days, notice_days, checklist_json, active, created_by, created_at, updated_at) \
         VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
    )
    .bind(&d.scope_kind)
    .bind(&d.scope_value)
    .bind(&d.kind)
    .bind(d.interval_days)
    .bind(d.notice_days)
    .bind(json!(d.checklist).to_string())
    .bind(d.active)
    .bind(by)
    .bind(&now)
    .bind(&now)
    .execute(pool)
    .await?;
    Ok(done.last_insert_rowid())
}

/// Saves `new` over plan `id` (whose stored values are `old`): an interval change moves the open
/// items by the difference, a kind change renames them; the job's sync then adds and removes.
pub async fn update_plan(pool: &SqlitePool, id: i64, old: &PlanDraft, new: &PlanDraft) -> Result<(), sqlx::Error> {
    let mut tx = pool.begin().await?;
    sqlx::query(
        "UPDATE maintenance_plans SET scope_kind = ?, scope_value = ?, kind = ?, interval_days = ?, notice_days = ?, checklist_json = ?, active = ?, updated_at = ? WHERE id = ?",
    )
    .bind(&new.scope_kind)
    .bind(&new.scope_value)
    .bind(&new.kind)
    .bind(new.interval_days)
    .bind(new.notice_days)
    .bind(json!(new.checklist).to_string())
    .bind(new.active)
    .bind(crate::util_time::now_iso())
    .bind(id)
    .execute(&mut *tx)
    .await?;
    let shift = new.interval_days - old.interval_days;
    if shift != 0 {
        sqlx::query("UPDATE maintenance_due SET due_date = date(due_date, ?) WHERE plan_id = ? AND state = 'open'")
            .bind(format!("{shift:+} days"))
            .bind(id)
            .execute(&mut *tx)
            .await?;
    }
    if new.kind != old.kind {
        sqlx::query("UPDATE maintenance_due SET plan_kind = ? WHERE plan_id = ? AND state = 'open'").bind(&new.kind).bind(id).execute(&mut *tx).await?;
    }
    tx.commit().await
}

/// Deletes plan `id` and its open items; the closed ones stay as history. Returns the open items
/// removed, None when the plan does not exist.
pub async fn delete_plan(pool: &SqlitePool, id: i64) -> Result<Option<u64>, sqlx::Error> {
    if !tables_exist(pool).await? {
        return Ok(None);
    }
    let mut tx = pool.begin().await?;
    let gone = sqlx::query("DELETE FROM maintenance_plans WHERE id = ?").bind(id).execute(&mut *tx).await?;
    if gone.rows_affected() == 0 {
        return Ok(None);
    }
    let removed = sqlx::query("DELETE FROM maintenance_due WHERE plan_id = ? AND state = 'open'").bind(id).execute(&mut *tx).await?;
    tx.commit().await?;
    Ok(Some(removed.rows_affected()))
}

/// A registered device as the plans need it.
#[derive(Debug, Clone, PartialEq)]
pub struct Device {
    pub key: String,
    pub name: String,
    pub category: &'static str,
}

/// Every registered device the plans can cover (part A's merged list, every kind of the shared
/// contract), and whether the list is complete (not cut at `MAX_DEVICES`). Read fresh, not from
/// the list's cache, so a device registered a moment ago gets its due items.
pub async fn known_devices(ctx: &AppContext) -> Result<(Vec<Device>, bool), sqlx::Error> {
    let list = crate::maintenance::assets::build(ctx).await?;
    let complete = list.assets.len() as i64 <= MAX_DEVICES;
    let devices = list
        .assets
        .iter()
        .take(MAX_DEVICES as usize)
        .map(|a| Device { key: a.key.clone(), name: a.name.clone(), category: a.category })
        .filter(|d| valid_asset_key(&d.key))
        .collect();
    Ok((devices, complete))
}

/// Brings the open items of `plan` in line with its devices on `today`: each device covered gets
/// an open item (first due `today` + interval) if it has none; the open items of devices no
/// longer covered are removed (for a category plan only when `complete`). An inactive plan has no
/// open item. Returns (created, removed).
pub async fn sync_plan(pool: &SqlitePool, plan: &Plan, today: NaiveDate, devices: &[Device], complete: bool) -> Result<(u64, u64), sqlx::Error> {
    let d = &plan.draft;
    let mut tx = pool.begin().await?;
    if !d.active {
        let removed = sqlx::query("DELETE FROM maintenance_due WHERE plan_id = ? AND state = 'open'").bind(plan.id).execute(&mut *tx).await?;
        tx.commit().await?;
        return Ok((0, removed.rows_affected()));
    }
    let targets: HashSet<&str> = match d.scope_kind.as_str() {
        "category" => devices.iter().filter(|x| x.category == d.scope_value).map(|x| x.key.as_str()).collect(),
        _ => HashSet::from([d.scope_value.as_str()]),
    };
    let first_due = day(today + Duration::days(d.interval_days));
    let now = crate::util_time::now_iso();
    let mut created = 0;
    for key in &targets {
        let done = sqlx::query("INSERT OR IGNORE INTO maintenance_due (plan_id, asset_key, plan_kind, due_date, state, created_at) VALUES (?, ?, ?, ?, 'open', ?)")
            .bind(plan.id)
            .bind(*key)
            .bind(&d.kind)
            .bind(&first_due)
            .bind(&now)
            .execute(&mut *tx)
            .await?;
        created += done.rows_affected();
    }
    let mut removed = 0;
    if d.scope_kind == "asset" || complete {
        let open: Vec<(i64, String)> = sqlx::query_as("SELECT id, asset_key FROM maintenance_due WHERE plan_id = ? AND state = 'open' LIMIT ?")
            .bind(plan.id)
            .bind(MAX_DEVICES * 2)
            .fetch_all(&mut *tx)
            .await?;
        for (id, _) in open.iter().filter(|(_, key)| !targets.contains(key.as_str())) {
            removed += sqlx::query("DELETE FROM maintenance_due WHERE id = ? AND state = 'open'").bind(id).execute(&mut *tx).await?.rows_affected();
        }
    }
    tx.commit().await?;
    Ok((created, removed))
}

/// `sync_plan` for one plan, reading the devices.
pub async fn sync_one(ctx: &AppContext, plan: &Plan, today: NaiveDate) -> Result<(u64, u64), sqlx::Error> {
    let (devices, complete) = known_devices(ctx).await?;
    sync_plan(&ctx.pool, plan, today, &devices, complete).await
}

/// `sync_plan` for every plan (the daily job). Nothing when no plan was ever saved.
pub async fn sync_all(ctx: &AppContext, today: NaiveDate) -> Result<(u64, u64), sqlx::Error> {
    let pool = &ctx.pool;
    if !tables_exist(pool).await? {
        return Ok((0, 0));
    }
    let plans = list_plans(pool).await?;
    if plans.is_empty() {
        return Ok((0, 0));
    }
    let (devices, complete) = known_devices(ctx).await?;
    let (mut created, mut removed) = (0, 0);
    for plan in &plans {
        let (c, r) = sync_plan(pool, plan, today, &devices, complete).await?;
        created += c;
        removed += r;
    }
    Ok((created, removed))
}

/// Closes due item `due_id` (done on `done_on`, by check `check_id`) and opens the next one,
/// `done_on` + the plan's interval, when the plan still exists and is active. An item already
/// closed is left as it is (Ok). A missing item is `RowNotFound`; `done_on` must start with a
/// `YYYY-MM-DD` date. Call it after the check is committed (it opens its own transaction).
pub async fn close_due(pool: &SqlitePool, due_id: i64, done_on: &str, check_id: i64) -> Result<(), sqlx::Error> {
    let done = parse_day(done_on).ok_or_else(|| sqlx::Error::Protocol(format!("done_on is not a date: {done_on:?}")))?;
    if !tables_exist(pool).await? {
        return Err(sqlx::Error::RowNotFound);
    }
    let mut tx = pool.begin().await?;
    let row: Option<(i64, String, String)> = sqlx::query_as("SELECT plan_id, asset_key, state FROM maintenance_due WHERE id = ?").bind(due_id).fetch_optional(&mut *tx).await?;
    let Some((plan_id, key, state)) = row else { return Err(sqlx::Error::RowNotFound) };
    if state != OPEN {
        return Ok(());
    }
    sqlx::query("UPDATE maintenance_due SET state = 'done', done_on = ?, check_id = ? WHERE id = ? AND state = 'open'")
        .bind(day(done))
        .bind(check_id)
        .bind(due_id)
        .execute(&mut *tx)
        .await?;
    let plan: Option<(String, i64, bool)> = sqlx::query_as("SELECT kind, interval_days, active FROM maintenance_plans WHERE id = ?").bind(plan_id).fetch_optional(&mut *tx).await?;
    if let Some((kind, interval, true)) = plan {
        sqlx::query("INSERT OR IGNORE INTO maintenance_due (plan_id, asset_key, plan_kind, due_date, state, created_at) VALUES (?, ?, ?, ?, 'open', ?)")
            .bind(plan_id)
            .bind(&key)
            .bind(&kind)
            .bind(day(done + Duration::days(interval)))
            .bind(crate::util_time::now_iso())
            .execute(&mut *tx)
            .await?;
    }
    tx.commit().await
}

/// The SQL of an item's state on `today` (`d` = maintenance_due, `p` = maintenance_plans, LEFT
/// JOIN). `today` comes from `day()` (digits and dashes only), so it is written in the text.
pub fn state_sql(today: NaiveDate) -> String {
    let t = day(today);
    format!(
        "(CASE WHEN d.state = 'done' THEN 'done' WHEN d.due_date < '{t}' THEN 'overdue' \
         WHEN d.due_date <= date('{t}', '+' || COALESCE(p.notice_days, {DEFAULT_NOTICE_DAYS}) || ' days') THEN 'due_soon' ELSE 'scheduled' END)"
    )
}

/// The open items per plan on `today`: plan id → {overdue, due_soon, scheduled}.
pub async fn counts_per_plan(pool: &SqlitePool, today: NaiveDate) -> Result<HashMap<i64, Value>, sqlx::Error> {
    if !tables_exist(pool).await? {
        return Ok(HashMap::new());
    }
    let sql = format!(
        "SELECT d.plan_id, {s}, COUNT(*) FROM maintenance_due d LEFT JOIN maintenance_plans p ON p.id = d.plan_id \
         WHERE d.state = 'open' GROUP BY d.plan_id, {s} LIMIT ?",
        s = state_sql(today)
    );
    let rows: Vec<(i64, String, i64)> = sqlx::query_as(&sql).bind(MAX_PLANS * 4).fetch_all(pool).await?;
    let mut out: HashMap<i64, Value> = HashMap::new();
    for (plan, state, n) in rows {
        let entry = out.entry(plan).or_insert_with(|| json!({ "overdue": 0, "due_soon": 0, "scheduled": 0 }));
        entry[state.as_str()] = json!(n);
    }
    Ok(out)
}

/// A filter of `GET /api/maintenance/due`.
#[derive(Debug, Clone, Default, PartialEq)]
pub struct DueQuery {
    /// `overdue`, `due_soon`, `scheduled`, `open` (the three), `done` or `all`.
    pub state: String,
    pub key: Option<String>,
    pub plan_id: Option<i64>,
    pub from: Option<NaiveDate>,
    pub to: Option<NaiveDate>,
    pub limit: i64,
    pub offset: i64,
}

pub const DUE_STATE_FILTERS: [&str; 6] = ["overdue", "due_soon", "scheduled", "open", "done", "all"];

/// The items `q` asks for on `today`, in the scope: (items, total, counts of the open ones by
/// state in the scope and key).
pub async fn list_due(ctx: &AppContext, scope: &Scope, q: &DueQuery, today: NaiveDate) -> Result<(Vec<Value>, i64, Value), sqlx::Error> {
    let pool = &ctx.pool;
    let mut counts = json!({ "overdue": 0, "due_soon": 0, "scheduled": 0 });
    if !tables_exist(pool).await? {
        return Ok((Vec::new(), 0, counts));
    }
    let state = state_sql(today);
    // a restricted scope sees the items of the devices part A's list puts in its reach
    let (mut filter, mut binds) = match crate::maintenance::assets::visible_keys(ctx, scope).await? {
        None => (String::new(), Vec::new()),
        Some(keys) => {
            let keys: Vec<&String> = keys.iter().collect();
            (" AND d.asset_key IN (SELECT value FROM json_each(?))".to_string(), vec![json!(serde_json::to_string(&keys).unwrap_or_else(|_| "[]".into()))])
        }
    };
    if let Some(key) = &q.key {
        filter.push_str(" AND d.asset_key = ?");
        binds.push(json!(key));
    }
    if let Some(plan) = q.plan_id {
        filter.push_str(" AND d.plan_id = ?");
        binds.push(json!(plan));
    }
    let from_where = format!("FROM maintenance_due d LEFT JOIN maintenance_plans p ON p.id = d.plan_id WHERE 1=1{filter}");
    let count_sql = format!("SELECT {state}, COUNT(*) FROM maintenance_due d LEFT JOIN maintenance_plans p ON p.id = d.plan_id WHERE d.state = 'open'{filter} GROUP BY 1 LIMIT 4");
    let rows: Vec<(String, i64)> = crate::db_json::bind_values(sqlx::query(&count_sql), &binds)
        .fetch_all(pool)
        .await?
        .iter()
        .map(|r| (sqlx::Row::get::<String, _>(r, 0), sqlx::Row::get::<i64, _>(r, 1)))
        .collect();
    for (s, n) in rows {
        counts[s.as_str()] = json!(n);
    }
    let mut narrow = String::new();
    match q.state.as_str() {
        "all" => {}
        "open" => narrow.push_str(" AND d.state = 'open'"),
        "done" => narrow.push_str(" AND d.state = 'done'"),
        other => {
            narrow.push_str(&format!(" AND d.state = 'open' AND {state} = ?"));
            binds.push(json!(other));
        }
    }
    if let Some(from) = q.from {
        narrow.push_str(" AND d.due_date >= ?");
        binds.push(json!(day(from)));
    }
    if let Some(to) = q.to {
        narrow.push_str(" AND d.due_date <= ?");
        binds.push(json!(day(to)));
    }
    let total: i64 = crate::db_json::bind_values(sqlx::query(&format!("SELECT COUNT(*) {from_where}{narrow}")), &binds)
        .fetch_one(pool)
        .await
        .map(|r| sqlx::Row::get::<i64, _>(&r, 0))?;
    // the device name from part A's list (every kind), filled in below
    let name = "NULL";
    let assets = crate::maintenance::assets::all(ctx).await?;
    let sql = format!(
        "SELECT d.id, d.plan_id, d.asset_key, d.plan_kind, d.due_date, {state}, d.done_on, d.check_id, \
         COALESCE(p.notice_days, {DEFAULT_NOTICE_DAYS}), p.interval_days, COALESCE(p.checklist_json, '[]'), {name} \
         {from_where}{narrow} ORDER BY CASE WHEN d.state = 'done' THEN 1 ELSE 0 END, d.due_date, d.id LIMIT ? OFFSET ?"
    );
    binds.push(json!(q.limit));
    binds.push(json!(q.offset));
    type Row = (i64, i64, String, String, String, String, Option<String>, Option<i64>, i64, Option<i64>, String, Option<String>);
    let rows: Vec<Row> = {
        let mut query = sqlx::query_as::<_, Row>(&sql);
        for v in &binds {
            query = match v {
                Value::Number(n) => query.bind(n.as_i64()),
                other => query.bind(other.as_str().map(str::to_string)),
            };
        }
        query.fetch_all(pool).await?
    };
    let items = rows
        .into_iter()
        .map(|(id, plan_id, key, kind, due, state, done_on, check_id, notice, interval, list, name)| {
            let days_left = parse_day(&due).map(|d| (d - today).num_days());
            let name = name.or_else(|| assets.find(&key).map(|a| a.name.clone()));
            json!({
                "id": id,
                "plan_id": plan_id,
                "asset_key": key,
                "name": name,
                "kind": kind,
                "due_date": due,
                "state": state,
                "days_left": days_left,
                "done_on": done_on,
                "check_id": check_id,
                "notice_days": notice,
                "interval_days": interval,
                "checklist": serde_json::from_str::<Value>(&list).unwrap_or_else(|_| json!([])),
            })
        })
        .collect();
    Ok((items, total, counts))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn asset_keys_of_the_contract() {
        for good in ["it:AA:BB:CC:00:11:22", "iot:4", "snmp:12", "ssh:3", "winrm:1", "agent:9", "biomed:2", "ot:7"] {
            assert!(valid_asset_key(good), "{good}");
        }
        for bad in ["", "it", "it:", "pc:1", "it:a b", "ssh:1\n", &format!("it:{}", "A".repeat(120))] {
            assert!(!valid_asset_key(bad), "{bad:?}");
        }
    }
}
