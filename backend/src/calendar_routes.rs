// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Salvatore Lombardo (TerraSource)
//! Calendar items, scan-result archive, holidays and exports (`/api/calendar/*`),
//! ported from src/routers/calendar_scheduler.py. "Run now" and the background
//! scheduler are in calendar_runner.rs.

use crate::auth_routes::{detail, locked_response, sanitize};
use crate::context::AppContext;
use crate::firewall::client_ip;
use crate::db_json::{bind_values, row_to_object};
use crate::passwords;
use crate::scope::Scope;
pub(crate) use crate::util_parse::int_path;
use crate::py_compat::{self, internal_server_error};
use crate::validation::{optional, parse_body, parse_body_set, parse_params, required, text, Field, Kind};
use axum::body::Bytes;
use crate::access_control::{self, Access, Level};
use axum::extract::{ConnectInfo, Path, Query, State};
use axum::http::{header, HeaderMap, StatusCode};
use axum::response::{IntoResponse, Response};
use axum::Json;
use chrono::{Datelike, NaiveDate, Weekday};
use regex::Regex;
use serde_json::{json, Map, Value};
use sqlx::SqlitePool;
use std::collections::HashMap;
use std::net::SocketAddr;
use std::sync::LazyLock;

// strptime("%Y-%m-%d") and ("%H:%M"): one-digit months, days, hours and minutes are accepted
static DATE: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"^(\d{4})-(1[0-2]|0[1-9]|[1-9])-(3[01]|[12]\d|0[1-9]|[1-9]| [1-9])$").unwrap());
static TIME: LazyLock<Regex> = LazyLock::new(|| Regex::new(r"^(2[0-3]|[01]\d|\d):([0-5]\d|\d)$").unwrap());
const ALL_LOCATIONS: [&str; 4] = ["Tutte", "Tutti", "All", ""];

const CREATE_FIELDS: [Field; 15] = [
    required("title").min(2).max(150),
    required("item_type").or("\"scan\""),
    required("scan_type").or("\"globale\""),
    required("target").or("\"\"").nullable(),
    required("department").or("\"\"").nullable(),
    required("device_filter").or("\"\"").nullable(),
    required("scheduled_date"),
    required("scheduled_time"),
    Field::int("send_email").kind(Kind::Bool).or("true"),
    required("recipient_email").or("\"\"").nullable(),
    required("notes").or("\"\"").nullable(),
    required("location").or("\"Tutte\"").nullable(),
    // accepted for old clients, never stored: the author is the caller (`create_item`)
    required("created_by").or("\"\"").nullable(),
    required("priority").or("\"Media\"").nullable(),
    required("recurrence").or("\"none\"").nullable(),
];
const UPDATE_FIELDS: [Field; 16] = [
    optional("title"), optional("item_type"), optional("scan_type"), optional("target"), optional("department"),
    optional("device_filter"), optional("scheduled_date"), optional("scheduled_time"),
    Field::int("send_email").kind(Kind::Bool).or("null").nullable(),
    optional("recipient_email"), optional("notes"), optional("location"), optional("priority"), optional("status"),
    optional("recurrence"), optional("admin_password"),
];
/// Text columns an update may change, in Python's order.
const UPDATABLE: [&str; 14] = [
    "title", "item_type", "scan_type", "target", "department", "device_filter", "scheduled_date", "scheduled_time",
    "recipient_email", "notes", "location", "priority", "status", "recurrence",
];

/// `datetime.strptime(s, "%Y-%m-%d").date()`
pub(crate) fn parse_date(s: &str) -> Option<NaiveDate> {
    let c = DATE.captures(s)?;
    let n = |i: usize| c[i].trim().parse::<u32>().unwrap_or(0);
    NaiveDate::from_ymd_opt(n(1) as i32, n(2), n(3))
}

fn valid_date(s: &str) -> bool {
    parse_date(s).is_some()
}

fn valid_time(s: &str) -> bool {
    TIME.is_match(s)
}

/// `check_admin_password`: any Administrator or IT Manager password.
async fn is_admin_password(pool: &SqlitePool, password: &str) -> bool {
    if password.is_empty() {
        return false;
    }
    let pwd = password.trim();
    let hashes: Vec<String> = sqlx::query_scalar("SELECT password FROM users WHERE role IN ('Administrator', 'IT Manager')")
        .fetch_all(pool)
        .await
        .unwrap_or_default();
    passwords::verify_any_async(pwd.to_string(), hashes).await
}

/// The refusal of a request whose `admin_password` is not an Administrator's or IT Manager's,
/// `None` when it is. A wrong password counts as a failed login of the caller's address, with the
/// same limiter and login defence as `/api/auth/verify-password` (s20o A1): without it any
/// Management session could guess admin passwords forever. The attempt is taken before Argon2
/// runs and given back when the password is right (s20t M4), so parallel guesses never get past
/// the limit. A locked address gets the 429 before any password is checked; no password at all
/// is refused without counting.
async fn admin_password_refusal(ctx: &AppContext, ip: &str, password: &str, wrong: &str) -> Option<Response> {
    let locked = |remaining: u64| {
        locked_response(
            format!("Troppi tentativi falliti. Accesso temporaneamente bloccato per motivi di sicurezza ({remaining}s rimanenti)."),
            remaining,
        )
    };
    if password.trim().is_empty() {
        let (is_locked, remaining) = ctx.brute_force.is_locked(ip);
        return Some(if is_locked { locked(remaining) } else { detail(StatusCode::UNAUTHORIZED, wrong) });
    }
    let attempt = match ctx.brute_force.reserve(ip) {
        Ok(attempt) => attempt,
        Err(remaining) => return Some(locked(remaining)),
    };
    if is_admin_password(&ctx.pool, password).await {
        ctx.brute_force.release(attempt);
        return None;
    }
    let outcome = crate::login_defense::on_login_failure(ctx, ip, None).await;
    ctx.audit.record("ADMIN_AUTH_FAILED", &format!("Calendar admin password verification failed from IP {ip}"), ip);
    if let Some(response) = outcome.response() {
        return Some(response);
    }
    // the attempt that reached the limit still answers as a wrong password; the next one gets the 429
    Some(detail(StatusCode::UNAUTHORIZED, wrong))
}

// ---------- items ----------

pub async fn list_items(State(ctx): State<AppContext>, scope: Scope, Query(params): Query<HashMap<String, String>>) -> Response {
    let fields = [
        Field::int("month").or("null").nullable().ge(1).le(12),
        Field::int("year").or("null").nullable().ge(2020).le(2050),
        optional("location"),
        optional("item_type"),
    ];
    let q = match parse_params(&params, &fields, "query") {
        Ok(q) => q,
        Err(response) => return response,
    };
    let in_scope = scope.by_location("location", Some("department"));
    let mut sql = format!("SELECT * FROM scheduled_scans WHERE 1=1{}", in_scope.sql);
    let mut binds: Vec<Value> = in_scope.json_binds().collect();
    match (q["year"].as_i64(), q["month"].as_i64()) {
        (Some(y), Some(m)) => {
            sql.push_str(" AND scheduled_date LIKE ?");
            binds.push(json!(format!("{y:04}-{m:02}-%")));
        }
        (Some(y), None) => {
            sql.push_str(" AND scheduled_date LIKE ?");
            binds.push(json!(format!("{y:04}-%")));
        }
        _ => {}
    }
    let location = text(&q, "location");
    if !ALL_LOCATIONS.contains(&location.as_str()) {
        sql.push_str(" AND (location = ? OR location = 'Tutte' OR location = '' OR location IS NULL)");
        binds.push(json!(location));
    }
    let kind = text(&q, "item_type");
    if !["all", "tutti", ""].contains(&kind.as_str()) {
        sql.push_str(" AND item_type = ?");
        binds.push(json!(kind));
    }
    sql.push_str(" ORDER BY scheduled_date ASC, scheduled_time ASC");
    match bind_values(sqlx::query(&sql), &binds).fetch_all(&ctx.pool).await {
        Ok(rows) => {
            let items: Vec<Value> = rows.iter().map(|r| Value::Object(row_to_object(r))).collect();
            Json(json!({ "status": "success", "count": items.len(), "items": items })).into_response()
        }
        Err(_) => internal_server_error(),
    }
}

/// Item type of a scheduled local malware scan (`target` = absolute folder on this server).
pub const MALWARE_SCAN: &str = "malware_scan";
/// A network scan item: Admin only, inside the Admin's subnet list (s20o M3).
pub const NETWORK_SCAN: &str = "scan";

/// `{"detail": message, "code": code}`: the code is what the calendar view translates.
fn coded(status: StatusCode, message: &str, code: &str) -> Response {
    (status, Json(json!({ "detail": message, "code": code }))).into_response()
}

/// The refusal of a network-scan target outside the Admin's subnet list.
async fn scan_target_refusal(ctx: &AppContext, target: &str) -> Option<Response> {
    if crate::calendar_runner::target_in_subnet_list(ctx, target).await {
        return None;
    }
    Some(coded(
        StatusCode::BAD_REQUEST,
        "Il bersaglio della scansione deve stare nella lista di sottoreti salvata dall'amministratore (vuoto: la lista intera).",
        "scan_target_outside_list",
    ))
}

/// Whether the row `id` of `table` (scheduled_scans or scheduled_scan_results) belongs to the
/// scope; for a restricted scope a row of another site does not exist (404).
async fn out_of_scope(ctx: &AppContext, scope: &Scope, table: &str, id: i64, missing: &str) -> Option<Response> {
    if !scope.is_restricted() {
        return None;
    }
    let in_scope = scope.by_location("location", Some("department"));
    // the table name is one of two constants, never input
    let sql = format!("SELECT COUNT(*) FROM {table} WHERE id = ?{}", in_scope.sql);
    match in_scope.bind(sqlx::query(&sql).bind(id)).fetch_one(&ctx.pool).await.and_then(|row| sqlx::Row::try_get::<i64, _>(&row, 0)) {
        Ok(0) => Some(detail(StatusCode::NOT_FOUND, missing.to_string())),
        Ok(_) => None,
        Err(_) => Some(internal_server_error()),
    }
}

/// Whether the caller of `path` holds the Admin level (the local console does when trusted).
async fn caller_is_admin(ctx: &AppContext, peer: SocketAddr, headers: &HeaderMap, path: &str) -> bool {
    match access_control::check(&ctx.pool, &ctx.settings, &axum::http::Method::POST, path, peer.ip(), headers).await {
        Access::Allowed(Some(session)) => access_control::role_level(&session.role) >= Level::Admin,
        Access::Allowed(None) => ctx.settings.local_console_trusted && access_control::is_local_console(peer.ip(), headers),
        _ => false,
    }
}

/// The checked, canonical scan folder of a `malware_scan` item.
fn malware_target(raw: &str) -> Result<String, Response> {
    crate::malware_engine::validate_scan_root(raw).map(|p| p.to_string_lossy().into_owned()).map_err(|message| detail(StatusCode::BAD_REQUEST, message))
}

pub async fn create_item(
    State(ctx): State<AppContext>,
    scope: Scope,
    ConnectInfo(peer): ConnectInfo<SocketAddr>,
    headers: HeaderMap,
    body: Bytes,
) -> Response {
    let mut p = match parse_body(&body, &CREATE_FIELDS) {
        Ok(p) => p,
        Err(response) => return response,
    };
    // a restricted scope plans for its own site (and department) only
    if let crate::scope::Reach::Site { location, department } = &scope.reach {
        p["location"] = json!(location);
        if let Some(department) = department {
            p["department"] = json!(department);
        }
    }
    if p["item_type"].as_str() == Some(NETWORK_SCAN) {
        // a network scan reaches any network the server can: Admin only, inside the Admin's list
        if !caller_is_admin(&ctx, peer, &headers, "/api/calendar/schedule").await {
            return coded(StatusCode::FORBIDDEN, "Solo un amministratore può pianificare una scansione di rete.", "scan_admin_only");
        }
        if let Some(refusal) = scan_target_refusal(&ctx, &text(&p, "target")).await {
            return refusal;
        }
    }
    if p["item_type"].as_str() == Some(MALWARE_SCAN) {
        // a malware scan reads any folder of this server: Admin only (the route itself is Management)
        if !caller_is_admin(&ctx, peer, &headers, "/api/calendar/schedule").await {
            return detail(StatusCode::FORBIDDEN, "Solo un amministratore può pianificare una scansione malware.");
        }
        match malware_target(&text(&p, "target")) {
            Ok(target) => p["target"] = json!(target),
            Err(response) => return response,
        }
        p["scan_type"] = json!("malware");
    }
    let title = sanitize(&text(&p, "title"));
    if title.is_empty() {
        return detail(StatusCode::BAD_REQUEST, "Il titolo dell'attività è obbligatorio.");
    }
    if !valid_date(&text(&p, "scheduled_date")) || !valid_time(&text(&p, "scheduled_time")) {
        return detail(StatusCode::BAD_REQUEST, "Formato data (YYYY-MM-DD) o ora (HH:MM) non valido.");
    }
    // who planned it: the session's user (or "local console"), never a name the client sends
    let author = crate::security_routes::current_user(&ctx, peer, &headers, "/api/calendar/schedule").await;
    let or = |k: &str, default: &str| {
        let v = text(&p, k);
        json!(if v.is_empty() { default.to_string() } else { v })
    };
    let values = vec![
        json!(title), p["item_type"].clone(), p["scan_type"].clone(), or("target", ""), or("department", ""), or("device_filter", ""),
        p["scheduled_date"].clone(), p["scheduled_time"].clone(), json!(p["send_email"].as_bool().unwrap_or(false) as i64),
        or("recipient_email", ""), or("notes", ""), or("location", "Tutte"), json!(author), or("priority", "Media"),
        or("recurrence", "none"),
    ];
    let sql = "INSERT INTO scheduled_scans (title, item_type, scan_type, target, department, device_filter, scheduled_date, \
               scheduled_time, send_email, recipient_email, notes, location, created_by, priority, recurrence, status) \
               VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, 'Pianificata')";
    match bind_values(sqlx::query(sql), &values).execute(&ctx.pool).await {
        Ok(done) => Json(json!({
            "status": "success",
            "message": "Attività registrata con successo nel calendario.",
            "id": done.last_insert_rowid(),
        }))
        .into_response(),
        Err(_) => internal_server_error(),
    }
}

pub async fn get_item(State(ctx): State<AppContext>, scope: Scope, Path(raw): Path<String>) -> Response {
    let id = match int_path("item_id", raw) {
        Ok(id) => id,
        Err(response) => return response,
    };
    if let Some(refusal) = out_of_scope(&ctx, &scope, "scheduled_scans", id, "Attività non trovata.").await {
        return refusal;
    }
    match sqlx::query("SELECT * FROM scheduled_scans WHERE id = ?").bind(id).fetch_optional(&ctx.pool).await {
        Ok(Some(row)) => Json(json!({ "status": "success", "item": row_to_object(&row) })).into_response(),
        Ok(None) => detail(StatusCode::NOT_FOUND, "Attività non trovata."),
        Err(_) => internal_server_error(),
    }
}

pub async fn update_item(
    State(ctx): State<AppContext>,
    scope: Scope,
    ConnectInfo(peer): ConnectInfo<SocketAddr>,
    headers: HeaderMap,
    Path(raw): Path<String>,
    body: Bytes,
) -> Response {
    let id = match int_path("item_id", raw) {
        Ok(id) => id,
        Err(response) => return response,
    };
    if let Some(refusal) = out_of_scope(&ctx, &scope, "scheduled_scans", id, "Attività non trovata.").await {
        return refusal;
    }
    let sent = match parse_body_set(&body, &UPDATE_FIELDS) {
        Ok(s) => s,
        Err(response) => return response,
    };
    let password = sent.get("admin_password").and_then(Value::as_str).unwrap_or("");
    let wrong = "Autenticazione amministratore richiesta. Inserire la password di amministratore corretta.";
    if let Some(refusal) = admin_password_refusal(&ctx, &client_ip(peer.ip(), &headers), password, wrong).await {
        return refusal;
    }
    let current: Option<(Option<String>, Option<String>)> =
        match sqlx::query_as("SELECT item_type, target FROM scheduled_scans WHERE id = ?").bind(id).fetch_optional(&ctx.pool).await {
            Ok(v) => v,
            Err(_) => return internal_server_error(),
        };
    let Some((kind, target)) = current else {
        return detail(StatusCode::NOT_FOUND, "Attività non trovata.");
    };
    let mut sent = sent;
    let new_kind = sent.get("item_type").and_then(Value::as_str).map(str::to_string).or(kind);
    let changes = |key: &str| sent.get(key).is_some_and(|v| !v.is_null());
    if new_kind.as_deref() == Some(NETWORK_SCAN) && (changes("item_type") || changes("target")) {
        // what a network scan sweeps is the Admin's choice, as when it is planned
        if !caller_is_admin(&ctx, peer, &headers, "/api/calendar/schedule").await {
            return coded(StatusCode::FORBIDDEN, "Solo un amministratore può pianificare una scansione di rete.", "scan_admin_only");
        }
        let raw = sent.get("target").and_then(Value::as_str).map(str::to_string).or(target.clone()).unwrap_or_default();
        if let Some(refusal) = scan_target_refusal(&ctx, &raw).await {
            return refusal;
        }
    }
    if new_kind.as_deref() == Some(MALWARE_SCAN) {
        // what a malware scan reads on this server is the Admin's choice, as when it is planned (s20t B18)
        if (changes("item_type") || changes("target")) && !caller_is_admin(&ctx, peer, &headers, "/api/calendar/schedule").await {
            return detail(StatusCode::FORBIDDEN, "Solo un amministratore può pianificare una scansione malware.");
        }
        let raw = sent.get("target").and_then(Value::as_str).map(str::to_string).or(target).unwrap_or_default();
        match malware_target(&raw) {
            Ok(checked) => {
                sent.insert("target".into(), json!(checked));
            }
            Err(response) => return response,
        }
    }
    let mut assignments = Vec::new();
    let mut values = Vec::new();
    for column in UPDATABLE {
        if let Some(value) = sent.get(column).filter(|v| !v.is_null()) {
            assignments.push(format!("{column} = ?"));
            values.push(value.clone());
        }
    }
    if let Some(send) = sent.get("send_email").and_then(Value::as_bool) {
        assignments.push("send_email = ?".into());
        values.push(json!(send as i64));
    }
    if assignments.is_empty() {
        return Json(json!({ "status": "no_change", "message": "Nessun dato da aggiornare." })).into_response();
    }
    assignments.push("updated_at = CURRENT_TIMESTAMP".into());
    values.push(json!(id));
    let sql = format!("UPDATE scheduled_scans SET {} WHERE id = ?", assignments.join(", "));
    match bind_values(sqlx::query(&sql), &values).execute(&ctx.pool).await {
        Ok(_) => Json(json!({ "status": "success", "message": "Attività aggiornata con successo." })).into_response(),
        Err(_) => internal_server_error(),
    }
}

pub async fn reschedule_item(
    State(ctx): State<AppContext>,
    scope: Scope,
    ConnectInfo(peer): ConnectInfo<SocketAddr>,
    headers: HeaderMap,
    Path(raw): Path<String>,
    body: Bytes,
) -> Response {
    let id = match int_path("item_id", raw) {
        Ok(id) => id,
        Err(response) => return response,
    };
    if let Some(refusal) = out_of_scope(&ctx, &scope, "scheduled_scans", id, "Attività non trovata.").await {
        return refusal;
    }
    let p = match parse_body(&body, &[required("new_date"), optional("new_time"), required("admin_password")]) {
        Ok(p) => p,
        Err(response) => return response,
    };
    let wrong = "Password di amministratore non valida per lo spostamento.";
    if let Some(refusal) = admin_password_refusal(&ctx, &client_ip(peer.ip(), &headers), &text(&p, "admin_password"), wrong).await {
        return refusal;
    }
    let current: Option<Option<String>> =
        match sqlx::query_scalar("SELECT scheduled_time FROM scheduled_scans WHERE id = ?").bind(id).fetch_optional(&ctx.pool).await {
            Ok(v) => v,
            Err(_) => return internal_server_error(),
        };
    let Some(current) = current else {
        return detail(StatusCode::NOT_FOUND, "Attività non trovata.");
    };
    let time = Some(text(&p, "new_time")).filter(|t| !t.is_empty()).or(current).unwrap_or_default();
    let date = text(&p, "new_date");
    if !valid_date(&date) || !valid_time(&time) {
        return detail(StatusCode::BAD_REQUEST, "Formato nuova data o ora non valido.");
    }
    let sql = "UPDATE scheduled_scans SET scheduled_date = ?, scheduled_time = ?, status = 'Pianificata', updated_at = CURRENT_TIMESTAMP WHERE id = ?";
    match sqlx::query(sql).bind(&date).bind(&time).bind(id).execute(&ctx.pool).await {
        Ok(_) => Json(json!({ "status": "success", "message": format!("Pianificazione spostata al {date} alle {time}.") })).into_response(),
        Err(_) => internal_server_error(),
    }
}

/// Optional `{"admin_password": ...}` body: absent or empty means no password.
fn optional_password(body: &Bytes) -> Result<String, Response> {
    if body.iter().all(u8::is_ascii_whitespace) {
        return Ok(String::new());
    }
    parse_body(body, &[optional("admin_password")]).map(|p| text(&p, "admin_password"))
}

pub async fn delete_item(
    State(ctx): State<AppContext>,
    scope: Scope,
    ConnectInfo(peer): ConnectInfo<SocketAddr>,
    headers: HeaderMap,
    Path(raw): Path<String>,
    body: Bytes,
) -> Response {
    let id = match int_path("item_id", raw) {
        Ok(id) => id,
        Err(response) => return response,
    };
    if let Some(refusal) = out_of_scope(&ctx, &scope, "scheduled_scans", id, "Attività non trovata.").await {
        return refusal;
    }
    let password = match optional_password(&body) {
        Ok(p) => p,
        Err(response) => return response,
    };
    let kind: Option<Option<String>> =
        match sqlx::query_scalar("SELECT item_type FROM scheduled_scans WHERE id = ?").bind(id).fetch_optional(&ctx.pool).await {
            Ok(v) => v,
            Err(_) => return internal_server_error(),
        };
    let Some(kind) = kind else {
        return detail(StatusCode::NOT_FOUND, "Attività non trovata.");
    };
    let is_note = kind.as_deref() == Some("agenda_note");
    if !is_note {
        let wrong = "Password di amministratore non corretta. Impossibile eliminare l'attività.";
        if let Some(refusal) = admin_password_refusal(&ctx, &client_ip(peer.ip(), &headers), &password, wrong).await {
            return refusal;
        }
    }
    if sqlx::query("DELETE FROM scheduled_scans WHERE id = ?").bind(id).execute(&ctx.pool).await.is_err() {
        return internal_server_error();
    }
    let message = if is_note { "Notizia rimossa con successo dal calendario." } else { "Attività rimossa con successo dal calendario." };
    Json(json!({ "status": "success", "message": message })).into_response()
}

// ---------- results archive ----------

pub async fn list_results(State(ctx): State<AppContext>, scope: Scope, Query(params): Query<HashMap<String, String>>) -> Response {
    let fields = [Field::int("limit").or("50").ge(1).le(200), optional("scan_type"), optional("location")];
    let q = match parse_params(&params, &fields, "query") {
        Ok(q) => q,
        Err(response) => return response,
    };
    let in_scope = scope.by_location("location", Some("department"));
    let mut sql = format!("SELECT * FROM scheduled_scan_results WHERE 1=1{}", in_scope.sql);
    let mut binds: Vec<Value> = in_scope.json_binds().collect();
    let scan_type = text(&q, "scan_type");
    if !["all", "tutti", ""].contains(&scan_type.as_str()) {
        sql.push_str(" AND scan_type = ?");
        binds.push(json!(scan_type));
    }
    let location = text(&q, "location");
    if !ALL_LOCATIONS.contains(&location.as_str()) {
        sql.push_str(" AND (location = ? OR location = 'Tutte' OR location = '' OR location IS NULL)");
        binds.push(json!(location));
    }
    sql.push_str(" ORDER BY execution_timestamp DESC LIMIT ?");
    binds.push(q["limit"].clone());
    match bind_values(sqlx::query(&sql), &binds).fetch_all(&ctx.pool).await {
        Ok(rows) => {
            let results: Vec<Value> = rows.iter().map(|r| Value::Object(row_to_object(r))).collect();
            Json(json!({ "status": "success", "count": results.len(), "results": results })).into_response()
        }
        Err(_) => internal_server_error(),
    }
}

/// Devices of a result keyed by MAC address (or IP), in their stored order.
fn keyed_devices(result: &Map<String, Value>) -> (Vec<Value>, Vec<(String, Value)>) {
    let raw = result.get("devices_json").and_then(Value::as_str).filter(|s| !s.is_empty()).unwrap_or("[]");
    let devices: Vec<Value> = serde_json::from_str(raw).unwrap_or_default();
    let mut keyed: Vec<(String, Value)> = Vec::new();
    for d in &devices {
        let key = [d.get("MAC_Address"), d.get("IP_Address")]
            .into_iter()
            .flatten()
            .find_map(|v| v.as_str().filter(|s| !s.is_empty()).map(str::to_string));
        if let Some(key) = key {
            // Later duplicates win, like a dict comprehension
            keyed.retain(|(k, _)| *k != key);
            keyed.push((key, d.clone()));
        }
    }
    (devices, keyed)
}

pub async fn compare_results(State(ctx): State<AppContext>, scope: Scope, Query(params): Query<HashMap<String, String>>) -> Response {
    let q = match parse_params(&params, &[Field::int("id1"), Field::int("id2")], "query") {
        Ok(q) => q,
        Err(response) => return response,
    };
    let (id1, id2) = (q["id1"].as_i64().unwrap_or(0), q["id2"].as_i64().unwrap_or(0));
    let in_scope = scope.by_location("location", Some("department"));
    let sql = format!("SELECT * FROM scheduled_scan_results WHERE id IN (?, ?){}", in_scope.sql);
    let Ok(rows) = in_scope.bind(sqlx::query(&sql).bind(id1).bind(id2)).fetch_all(&ctx.pool).await
    else {
        return internal_server_error();
    };
    let by_id: HashMap<i64, Map<String, Value>> =
        rows.iter().map(row_to_object).map(|r| (r.get("id").and_then(Value::as_i64).unwrap_or(-1), r)).collect();
    let (Some(a), Some(b)) = (by_id.get(&id1), by_id.get(&id2)) else {
        return detail(StatusCode::NOT_FOUND, "Uno o entrambi i report di scansione non sono stati trovati.");
    };
    let ts = |r: &Map<String, Value>| r.get("execution_timestamp").and_then(Value::as_str).unwrap_or("").to_string();
    let (older, newer) = if ts(a) > ts(b) { (b, a) } else { (a, b) };
    let ((devs1, map1), (devs2, map2)) = (keyed_devices(older), keyed_devices(newer));
    let has = |map: &[(String, Value)], k: &str| map.iter().any(|(key, _)| key == k);
    // Python iterates sets here, so its order is arbitrary; Rust keeps the stored order
    let new_devices: Vec<Value> = map2.iter().filter(|(k, _)| !has(&map1, k)).map(|(_, d)| d.clone()).collect();
    let missing: Vec<Value> = map1.iter().filter(|(k, _)| !has(&map2, k)).map(|(_, d)| d.clone()).collect();
    let common: Vec<Value> = map2.iter().filter(|(k, _)| has(&map1, k)).map(|(_, d)| d.clone()).collect();
    let summary = |r: &Map<String, Value>, total: usize| {
        json!({ "id": r.get("id"), "title": r.get("scan_title"), "timestamp": r.get("execution_timestamp"), "total_devices": total })
    };
    Json(json!({
        "status": "success",
        "scan1": summary(older, devs1.len()),
        "scan2": summary(newer, devs2.len()),
        "summary": { "new_count": new_devices.len(), "missing_count": missing.len(), "common_count": common.len() },
        "new_devices": new_devices,
        "missing_devices": missing,
        "common_devices": common,
    }))
    .into_response()
}

pub async fn get_result(State(ctx): State<AppContext>, scope: Scope, Path(raw): Path<String>) -> Response {
    let id = match int_path("result_id", raw) {
        Ok(id) => id,
        Err(response) => return response,
    };
    if let Some(refusal) = out_of_scope(&ctx, &scope, "scheduled_scan_results", id, "Risultato di scansione non trovato.").await {
        return refusal;
    }
    match sqlx::query("SELECT * FROM scheduled_scan_results WHERE id = ?").bind(id).fetch_optional(&ctx.pool).await {
        Ok(Some(row)) => {
            let mut data = row_to_object(&row);
            let raw = data.shift_remove("devices_json");
            let devices = raw
                .and_then(|v| v.as_str().map(str::to_string))
                .and_then(|s| serde_json::from_str::<Value>(&s).ok())
                .unwrap_or_else(|| json!([]));
            data.insert("devices".into(), devices);
            Json(json!({ "status": "success", "result": data })).into_response()
        }
        Ok(None) => detail(StatusCode::NOT_FOUND, "Risultato di scansione non trovato."),
        Err(_) => internal_server_error(),
    }
}

pub async fn delete_result(
    State(ctx): State<AppContext>,
    scope: Scope,
    ConnectInfo(peer): ConnectInfo<SocketAddr>,
    headers: HeaderMap,
    Path(raw): Path<String>,
    body: Bytes,
) -> Response {
    let id = match int_path("result_id", raw) {
        Ok(id) => id,
        Err(response) => return response,
    };
    if let Some(refusal) = out_of_scope(&ctx, &scope, "scheduled_scan_results", id, "Risultato di scansione non trovato.").await {
        return refusal;
    }
    // The body model is required here: no body is a validation error
    if body.iter().all(u8::is_ascii_whitespace) {
        let error = json!([{ "type": "missing", "loc": ["body"], "msg": "Field required", "input": null }]);
        return (StatusCode::UNPROCESSABLE_ENTITY, Json(json!({ "detail": error }))).into_response();
    }
    let password = match parse_body(&body, &[optional("admin_password")]) {
        Ok(p) => text(&p, "admin_password"),
        Err(response) => return response,
    };
    if let Some(refusal) = admin_password_refusal(&ctx, &client_ip(peer.ip(), &headers), &password, "Password amministratore non corretta.").await {
        return refusal;
    }
    match sqlx::query("DELETE FROM scheduled_scan_results WHERE id = ?").bind(id).execute(&ctx.pool).await {
        Ok(_) => Json(json!({ "status": "success", "message": "Report scansione eliminato con successo." })).into_response(),
        Err(_) => internal_server_error(),
    }
}

// ---------- holidays ----------

/// Western Easter Sunday (Meeus/Jones/Butcher), as `calculate_easter`.
fn easter(year: i32) -> NaiveDate {
    let (a, b, c) = (year % 19, year / 100, year % 100);
    let (d, e) = (b / 4, b % 4);
    let f = (b + 8) / 25;
    let g = (b - f + 1) / 3;
    let h = (19 * a + b - d - g + 15) % 30;
    let (i, k) = (c / 4, c % 4);
    let l = (32 + 2 * e + 2 * i - h - k) % 7;
    let m = (a + 11 * h + 22 * l) / 451;
    let month = (h + l - 7 * m + 114) / 31;
    let day = (h + l - 7 * m + 114) % 31 + 1;
    NaiveDate::from_ymd_opt(year, month as u32, day as u32).expect("valid Easter date")
}

fn monday_on_or_after(d: NaiveDate) -> NaiveDate {
    d.iter_days().find(|x| x.weekday() == Weekday::Mon).expect("a Monday within a week")
}

fn monday_on_or_before(d: NaiveDate) -> NaiveDate {
    let back = d.weekday().num_days_from_monday() as i64;
    d - chrono::Duration::days(back)
}

pub fn holidays_for(year: i32, country: &str) -> Vec<Value> {
    let c = country.trim().to_lowercase();
    let e = easter(year);
    let shift = |days: i64| (e + chrono::Duration::days(days)).format("%Y-%m-%d").to_string();
    let fixed = |md: &str| format!("{year}-{md}");
    let mut out = Vec::new();
    let mut add = |code: &str, items: Vec<(String, &str, &str, &str, &str)>| {
        for (date, name, short, en, de) in items {
            out.push(json!({ "date": date, "country": code, "name": name, "short_name": short, "name_en": en, "name_de": de, "is_holiday": true }));
        }
    };
    if c == "it" || c == "all" {
        add("IT", vec![
            (fixed("01-01"), "Capodanno", "Capodanno", "New Year's Day", "Neujahr"),
            (fixed("01-06"), "Epifania", "Epifania", "Epiphany", "Heilige Drei Könige"),
            (shift(0), "Pasqua", "Pasqua", "Easter Sunday", "Ostersonntag"),
            (shift(1), "Lunedì dell'Angelo / Pasquetta", "Pasquetta", "Easter Monday", "Ostermontag"),
            (fixed("04-25"), "Festa della Liberazione", "Liberazione", "Liberation Day", "Befreiungstag"),
            (fixed("05-01"), "Festa del Lavoro", "Festa Lavoro", "Labor Day", "Tag der Arbeit"),
            (fixed("06-02"), "Festa della Repubblica", "Repubblica", "Republic Day", "Tag der Republik"),
            (fixed("08-15"), "Ferragosto / Assunzione", "Ferragosto", "Assumption", "Mariä Himmelfahrt"),
            (fixed("11-01"), "Tutti i Santi", "Ognissanti", "All Saints", "Allerheiligen"),
            (fixed("12-08"), "Immacolata Concezione", "Immacolata", "Immaculate Conception", "Mariä Empfängnis"),
            (fixed("12-25"), "Natale", "Natale", "Christmas Day", "1. Weihnachtstag"),
            (fixed("12-26"), "Santo Stefano", "S. Stefano", "Boxing Day / St. Stephen", "2. Weihnachtstag"),
        ]);
    }
    if c == "de" || c == "all" {
        add("DE", vec![
            (fixed("01-01"), "Neujahr", "Neujahr", "New Year's Day", "Neujahr"),
            (shift(-2), "Karfreitag", "Karfreitag", "Good Friday", "Karfreitag"),
            (shift(0), "Ostersonntag", "Ostersonntag", "Easter Sunday", "Ostersonntag"),
            (shift(1), "Ostermontag", "Ostermontag", "Easter Monday", "Ostermontag"),
            (fixed("05-01"), "Tag der Arbeit", "1. Mai", "Labor Day", "Tag der Arbeit"),
            (shift(39), "Christi Himmelfahrt", "Himmelfahrt", "Ascension Day", "Christi Himmelfahrt"),
            (shift(50), "Pfingstmontag", "Pfingstmontag", "Whit Monday", "Pfingstmontag"),
            (fixed("10-03"), "Tag der Deutschen Einheit", "Dt. Einheit", "German Unity Day", "Tag der Dt. Einheit"),
            (fixed("10-31"), "Reformationstag", "Reformation", "Reformation Day", "Reformationstag"),
            (fixed("12-25"), "1. Weihnachtsfeiertag", "1. Weihnacht", "Christmas Day", "1. Weihnachtstag"),
            (fixed("12-26"), "2. Weihnachtsfeiertag", "2. Weihnacht", "St. Stephen's Day", "2. Weihnachtstag"),
        ]);
    }
    if ["en", "uk", "eng", "all"].contains(&c.as_str()) {
        let day = |m: u32, d: u32| NaiveDate::from_ymd_opt(year, m, d).expect("valid date");
        let ymd = |d: NaiveDate| d.format("%Y-%m-%d").to_string();
        add("ENG", vec![
            (fixed("01-01"), "New Year's Day", "New Year", "New Year's Day", "Neujahr"),
            (shift(-2), "Good Friday", "Good Friday", "Good Friday", "Karfreitag"),
            (shift(1), "Easter Monday", "Easter Mon", "Easter Monday", "Ostermontag"),
            (ymd(monday_on_or_after(day(5, 1))), "Early May Bank Holiday", "May Bank", "Early May Holiday", "Früher Maifeiertag"),
            (ymd(monday_on_or_before(day(5, 31))), "Spring Bank Holiday", "Spring Bank", "Spring Bank Holiday", "Frühlingsfeiertag"),
            (ymd(monday_on_or_before(day(8, 31))), "Summer Bank Holiday", "Summer Bank", "Summer Bank Holiday", "Sommerfeiertag"),
            (fixed("12-25"), "Christmas Day", "Christmas", "Christmas Day", "1. Weihnachtstag"),
            (fixed("12-26"), "Boxing Day", "Boxing Day", "Boxing Day", "2. Weihnachtstag"),
        ]);
    }
    out
}

pub async fn holidays(Query(params): Query<HashMap<String, String>>) -> Response {
    let q = match parse_params(&params, &[Field::int("year").or("null").nullable(), required("country").or("\"all\"")], "query") {
        Ok(q) => q,
        Err(response) => return response,
    };
    let year = q["year"].as_i64().filter(|y| *y != 0).unwrap_or(chrono::Local::now().year() as i64);
    let Ok(year32) = i32::try_from(year) else {
        return internal_server_error();
    };
    let country = text(&q, "country");
    let list = holidays_for(year32, if country.is_empty() { "all" } else { &country });
    Json(json!({ "status": "success", "year": year, "country": country, "count": list.len(), "holidays": list })).into_response()
}

// ---------- exports ----------

/// Python's f-string rendering of a column value.
fn py_text(value: Option<&Value>) -> String {
    match value {
        None | Some(Value::Null) => "None".into(),
        Some(Value::String(s)) => s.clone(),
        Some(other) => other.to_string(),
    }
}

async fn all_items(pool: &SqlitePool, scope: &Scope) -> Result<Vec<Map<String, Value>>, sqlx::Error> {
    let in_scope = scope.by_location("location", Some("department"));
    let sql = format!("SELECT * FROM scheduled_scans WHERE 1=1{} ORDER BY scheduled_date ASC, scheduled_time ASC", in_scope.sql);
    let rows = in_scope.bind(sqlx::query(&sql)).fetch_all(pool).await?;
    Ok(rows.iter().map(row_to_object).collect())
}

pub async fn export_ical(State(ctx): State<AppContext>, scope: Scope) -> Response {
    let Ok(items) = all_items(&ctx.pool, &scope).await else {
        return internal_server_error();
    };
    let mut lines: Vec<String> = ["BEGIN:VCALENDAR", "VERSION:2.0", "PRODID:-//Omnia Network//Calendar Scheduler//IT", "CALSCALE:GREGORIAN",
        "METHOD:PUBLISH", "X-WR-CALNAME:Omnia Network Plan"].iter().map(|s| s.to_string()).collect();
    for d in &items {
        let (Some(date), Some(time)) = (d.get("scheduled_date").and_then(Value::as_str), d.get("scheduled_time").and_then(Value::as_str)) else {
            // Python calls .replace() on the value and fails on NULL
            return internal_server_error();
        };
        let start = format!("{}T{}00", date.replace('-', ""), time.replace(':', ""));
        let mut desc = format!(
            "Tipo: {} | Ambito: {} | Stato: {}",
            py_text(d.get("item_type")), py_text(d.get("scan_type")), py_text(d.get("status"))
        );
        if let Some(notes) = d.get("notes").and_then(Value::as_str).filter(|n| !n.is_empty()) {
            desc.push_str(&format!(" | Note: {notes}"));
        }
        lines.extend([
            "BEGIN:VEVENT".to_string(),
            format!("UID:omnia-plan-{}@omnia-network", py_text(d.get("id"))),
            format!("DTSTART:{start}"),
            format!("DTEND:{start}"),
            format!("SUMMARY:{}", py_text(d.get("title"))),
            format!("DESCRIPTION:{desc}"),
            format!("LOCATION:{}", py_text(d.get("location"))),
            "STATUS:CONFIRMED".to_string(),
            "END:VEVENT".to_string(),
        ]);
    }
    lines.push("END:VCALENDAR".into());
    (
        [
            (header::CONTENT_TYPE, "text/calendar; charset=utf-8"),
            (header::CONTENT_DISPOSITION, "attachment; filename=\"omnia_calendar_plan.ics\""),
        ],
        lines.join("\r\n"),
    )
        .into_response()
}

pub async fn export_csv(State(ctx): State<AppContext>, scope: Scope) -> Response {
    let Ok(items) = all_items(&ctx.pool, &scope).await else {
        return internal_server_error();
    };
    let cell = |v: Option<&Value>| match v {
        None | Some(Value::Null) => String::new(),
        Some(Value::String(s)) => s.clone(),
        Some(other) => other.to_string(),
    };
    let header_row: Vec<String> = ["ID", "Data_Ora_Completa", "Data", "Orario", "Titolo", "Tipo", "Ambito_Scan", "Sede", "Stato", "Ricorrenza",
        "Note", "Ultimo_Aggiornamento"].iter().map(|s| s.to_string()).collect();
    let mut out = String::from("\u{feff}");
    out.push_str(&py_compat::csv_row(&header_row, ';'));
    for d in &items {
        let when = format!("{} {}", py_text(d.get("scheduled_date")), py_text(d.get("scheduled_time"))).trim().to_string();
        let updated = [d.get("updated_at"), d.get("created_at")]
            .into_iter()
            .flatten()
            .find(|v| v.as_str().is_some_and(|s| !s.is_empty()))
            .cloned();
        let fields = vec![
            cell(d.get("id")), when, cell(d.get("scheduled_date")), cell(d.get("scheduled_time")), cell(d.get("title")),
            cell(d.get("item_type")), cell(d.get("scan_type")), cell(d.get("location")), cell(d.get("status")),
            cell(d.get("recurrence")), cell(d.get("notes")), cell(updated.as_ref()),
        ];
        out.push_str(&py_compat::csv_row(&fields, ';'));
    }
    (
        [
            (header::CONTENT_TYPE, "text/csv; charset=utf-8"),
            (header::CONTENT_DISPOSITION, "attachment; filename=\"omnia_piano_attivita.csv\""),
        ],
        out,
    )
        .into_response()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn strptime_leniency_matches_python() {
        for ok in ["2026-1-5", "2026-01-05", "2026-01- 5"] {
            assert!(valid_date(ok), "{ok}");
        }
        for bad in [" 2026-01-05", "2026-02-30", "26-01-05"] {
            assert!(!valid_date(bad), "{bad}");
        }
        for ok in ["9:5", "09:05"] {
            assert!(valid_time(ok), "{ok}");
        }
        for bad in ["24:00", "9:60", " 9:05", "09:05 "] {
            assert!(!valid_time(bad), "{bad}");
        }
    }

    #[test]
    fn easter_and_bank_holidays() {
        assert_eq!(easter(2026), NaiveDate::from_ymd_opt(2026, 4, 5).unwrap());
        let uk = holidays_for(2026, "en");
        assert_eq!(uk[3]["date"], "2026-05-04");
        assert_eq!(uk[4]["date"], "2026-05-25");
        assert_eq!(uk[5]["date"], "2026-08-31");
        assert_eq!(holidays_for(2026, "all").len(), 12 + 11 + 8);
    }
}
