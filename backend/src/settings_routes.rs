// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Salvatore Lombardo (TerraSource)
//! Users, departments, warehouses, session timeout, alert e-mail and the branding (read only)
//! (`src/routers/settings.py`), with Python's answers and permissions.
//! The level each route needs from a session is set in access_control::required_level.

use crate::access_control;
use crate::alert_channel_routes;
use crate::auth_routes::detail;
use crate::context::AppContext;
use crate::db_json::row_to_object;
use crate::notifier::{self, MASKED_PASSWORD};
use crate::passwords;
use crate::py_compat;
use crate::py_json;
use crate::scope::Scope;
use crate::sessions;
use crate::util_parse::int_path;
use crate::validation::{optional, parse_body, parse_params, required, text, Field, Kind};
use axum::body::Bytes;
use axum::extract::{ConnectInfo, Path, Query, State};
use axum::http::{HeaderMap, StatusCode};
use axum::response::{IntoResponse, Response};
use axum::Json;
use serde_json::{json, Value};
use std::collections::HashMap;
use std::net::SocketAddr;

const USER_FIELDS: [Field; 7] = [
    required("username"),
    required("password").or("\"\""),
    required("role"),
    required("scope"),
    required("assigned_location"),
    required("assigned_department").or("\"Tutti\""),
    Field::list("allowed_areas"),
];
const USER_QUERY: [Field; 5] = [
    Field::int("page").or("1"),
    Field::int("limit").or("50"),
    required("search").or("\"\""),
    required("location").or("\"\""),
    Field::int("all").kind(Kind::Bool).or("false"),
];
const WAREHOUSE_FIELDS: [Field; 5] = [
    required("name"),
    required("city"),
    required("code").or("\"\""),
    required("address").or("\"\""),
    required("notes").or("\"\""),
];
const EMAIL_FIELDS: [Field; 11] = [
    Field::int("enabled").kind(Kind::Bool).or("false"),
    required("smtp_server").or("\"\""),
    Field::int("smtp_port").or("587"),
    required("smtp_user").or("\"\""),
    required("smtp_password").or("\"\""),
    Field::int("use_tls").kind(Kind::Bool).or("true"),
    Field::int("use_ssl").kind(Kind::Bool).or("false"),
    required("sender_name").or("\"Omnia-Network Security\""),
    required("sender_email").or("\"\""),
    Field::list("recipient_emails").or("[]"),
    required("min_severity").or("\"MEDIUM\""),
];
const ADMIN_SCOPES_ALL: [&str; 3] = ["all", "tutte le sedi", "global"];

fn success() -> Response {
    Json(json!({ "success": true })).into_response()
}

// ---------- users ----------

fn format_users(rows: &[sqlx::sqlite::SqliteRow]) -> Vec<Value> {
    rows.iter()
        .map(|row| {
            let r = row_to_object(row);
            let allowed = r
                .get("allowed_areas")
                .and_then(Value::as_str)
                .filter(|s| !s.is_empty())
                .and_then(|s| serde_json::from_str::<Value>(s).ok())
                .unwrap_or_else(|| json!([]));
            let department = r.get("assigned_department").filter(|v| v.as_str().is_some_and(|s| !s.is_empty()));
            json!({
                "username": r.get("username"),
                "role": r.get("role"),
                "scope": r.get("scope"),
                "assigned_location": r.get("assigned_location"),
                "assigned_department": department.cloned().unwrap_or_else(|| json!("Tutti")),
                "allowed_areas": allowed,
            })
        })
        .collect()
}

pub async fn list_users(State(ctx): State<AppContext>, Query(params): Query<HashMap<String, String>>) -> Response {
    let query = match parse_params(&params, &USER_QUERY, "query") {
        Ok(q) => q,
        Err(response) => return response,
    };
    let paged = ["page", "limit", "search", "location"].iter().any(|k| params.contains_key(*k));
    let limit = query["limit"].as_i64().unwrap_or(50);
    match users_page(&ctx, &query, paged, limit).await {
        Ok(response) => response,
        Err(_) if !paged => Json(json!([])).into_response(),
        Err(_) => Json(json!({ "items": [], "total": 0, "page": 1, "limit": limit, "pages": 1 })).into_response(),
    }
}

async fn users_page(ctx: &AppContext, query: &Value, paged: bool, limit: i64) -> Result<Response, sqlx::Error> {
    let mut clauses = Vec::new();
    let mut binds: Vec<String> = Vec::new();
    let search = text(query, "search");
    if !search.trim().is_empty() {
        let pattern = format!("%{}%", search.trim()).to_lowercase();
        clauses.push("(LOWER(username) LIKE ? OR LOWER(role) LIKE ? OR LOWER(assigned_department) LIKE ?)");
        binds.extend([pattern.clone(), pattern.clone(), pattern]);
    }
    let location = text(query, "location").trim().to_lowercase();
    if !location.is_empty() && !ADMIN_SCOPES_ALL.contains(&location.as_str()) {
        clauses.push("LOWER(assigned_location) = ?");
        binds.push(location);
    }
    let where_sql = if clauses.is_empty() { String::new() } else { format!("WHERE {}", clauses.join(" AND ")) };
    let columns = "username, role, scope, assigned_location, assigned_department, allowed_areas";

    let count_sql = format!("SELECT COUNT(*) FROM users {where_sql}");
    let mut count = sqlx::query_scalar::<_, i64>(&count_sql);
    for b in &binds {
        count = count.bind(b.clone());
    }
    let total = count.fetch_one(&ctx.pool).await?;

    let all = query["all"].as_bool().unwrap_or(false);
    if (!paged && !all) || all || limit <= 0 {
        let sql = format!("SELECT {columns} FROM users {where_sql} ORDER BY username ASC");
        let mut q = sqlx::query(&sql);
        for b in &binds {
            q = q.bind(b.clone());
        }
        return Ok(Json(format_users(&q.fetch_all(&ctx.pool).await?)).into_response());
    }
    let page = query["page"].as_i64().unwrap_or(1).max(1);
    let page_sql = format!("SELECT {columns} FROM users {where_sql} ORDER BY username ASC LIMIT ? OFFSET ?");
    let mut q = sqlx::query(&page_sql);
    for b in &binds {
        q = q.bind(b.clone());
    }
    // huge `page` / `limit` values saturate instead of overflowing (s20o I3)
    let rows = q.bind(limit).bind((page - 1).saturating_mul(limit)).fetch_all(&ctx.pool).await?;
    Ok(Json(json!({
        "items": format_users(&rows),
        "total": total,
        "page": page,
        "limit": limit,
        "pages": (total.saturating_add(limit - 1) / limit).max(1),
    }))
    .into_response())
}

/// Argon2id hash on the blocking pool (an empty password stays empty: that account cannot log in).
async fn hashed(password: String) -> Result<String, Response> {
    if password.is_empty() {
        return Ok(String::new());
    }
    passwords::hash_password_async(password)
        .await
        .ok_or_else(|| detail(StatusCode::INTERNAL_SERVER_ERROR, "Internal Server Error"))
}

fn invalid_field(id: &str, field: &str, value: &Value) -> Response {
    (StatusCode::BAD_REQUEST, Json(json!({ "detail": id, "field": field, "value": value }))).into_response()
}

/// A role, scope and areas the access control knows; anything else would be stored and never
/// mean anything (or mean more than intended).
pub(crate) fn validate_user(user: &Value) -> Result<(), Response> {
    let role = text(user, "role");
    if !access_control::KNOWN_ROLES.contains(&role.as_str()) {
        return Err(invalid_field("invalid_role", "role", &user["role"]));
    }
    if !access_control::KNOWN_SCOPES.contains(&text(user, "scope").as_str()) {
        return Err(invalid_field("invalid_scope", "scope", &user["scope"]));
    }
    // a Local user below the admin level sees only their site: without one they would see nothing
    if text(user, "scope") == "Local" && access_control::role_level(&role) < access_control::Level::Admin && !has_site(&text(user, "assigned_location")) {
        return Err(invalid_field("site_required", "assigned_location", &user["assigned_location"]));
    }
    let areas = user["allowed_areas"].as_array().map(Vec::as_slice).unwrap_or_default();
    if let Some(bad) = areas.iter().find(|a| !a.as_str().is_some_and(|a| crate::areas::AREA_IDS.contains(&a))) {
        return Err(invalid_field("invalid_area", "allowed_areas", bad));
    }
    Ok(())
}

/// A site a Local user can be limited to: not empty and not the "Global" choice of the site list.
fn has_site(location: &str) -> bool {
    let location = location.trim();
    !location.is_empty() && !location.eq_ignore_ascii_case("Global")
}

/// True for a row that is NOT the last active Administrator: an Admin-level role with a password
/// (an empty one cannot log in) and no other such account that is not locked (s20t B15: a locked
/// account cannot log in either). A DELETE or a demoting UPDATE carries it in its WHERE clause, so
/// checking and writing are one statement. Locks are keyed by the trimmed lower-case name
/// (`login_defense`), their end in Unix seconds.
pub(crate) const LAST_ADMIN_GUARD: &str = "NOT (role IN ('Administrator', 'IT Manager') AND COALESCE(password, '') != '' AND NOT EXISTS \
     (SELECT 1 FROM users o WHERE o.role IN ('Administrator', 'IT Manager') AND COALESCE(o.password, '') != '' AND LOWER(o.username) != LOWER(users.username) \
      AND NOT EXISTS (SELECT 1 FROM login_account_locks l WHERE l.username = LOWER(TRIM(o.username)) \
      AND l.until > (julianday('now') - 2440587.5) * 86400.0)))";

fn last_admin_refusal() -> Response {
    detail(StatusCode::CONFLICT, "last_admin")
}

async fn user_exists(ctx: &AppContext, username: &str) -> bool {
    sqlx::query_scalar::<_, i64>("SELECT 1 FROM users WHERE username = ?").bind(username).fetch_optional(&ctx.pool).await.ok().flatten().is_some()
}

/// The stored name and role of the account `raw` names, without case (s20t B19): the one account
/// that answers to it in any case, or, in an old database that holds names differing only by
/// case, the one spelled exactly so. Err: 404 `user_not_found`, 409 `ambiguous_name`.
async fn resolve_user(ctx: &AppContext, raw: &str) -> Result<(String, String), Response> {
    let rows: Vec<(String, String)> = match sqlx::query_as("SELECT username, role FROM users WHERE LOWER(username) = LOWER(?) LIMIT 50")
        .bind(raw)
        .fetch_all(&ctx.pool)
        .await
    {
        Ok(rows) => rows,
        Err(e) => return Err(detail(StatusCode::INTERNAL_SERVER_ERROR, e.to_string())),
    };
    match rows.len() {
        0 => Err(detail(StatusCode::NOT_FOUND, "user_not_found")),
        1 => Ok(rows.into_iter().next().unwrap_or_default()),
        _ => rows.into_iter().find(|(name, _)| name == raw).ok_or_else(|| detail(StatusCode::CONFLICT, "ambiguous_name")),
    }
}

/// The role whose password, role and existence only an Administrator or IT Manager who re-types
/// their own password may change (user decision 2026-11-17 for s20t B15).
const GUARDED_ROLE: &str = "Administrator";

/// The refusal of a change to an Administrator account, `None` when the caller re-typed their own
/// password (`current_password`). A wrong one counts as a failed login of the address, taken before
/// Argon2 runs and given back when it is right (as `/api/auth/verify-password`). The local console
/// has no password of its own to re-type: it is refused (`reset-admin` stays for the console).
pub(crate) async fn admin_change_refusal(ctx: &AppContext, peer: SocketAddr, headers: &HeaderMap, current_password: &str) -> Option<Response> {
    let caller = match crate::user_language::session_user(ctx, headers).await {
        Ok(caller) => caller,
        Err(_) => return Some(detail(StatusCode::FORBIDDEN, "session_required")),
    };
    let ip = crate::firewall::client_ip(peer.ip(), headers);
    let attempt = match ctx.brute_force.reserve(&ip) {
        Ok(attempt) => attempt,
        Err(remaining) => return Some(crate::auth_routes::locked_response("too_many_attempts".to_string(), remaining)),
    };
    let current = current_password.trim().to_string();
    if current.is_empty() {
        ctx.brute_force.release(attempt);
        return Some(detail(StatusCode::BAD_REQUEST, "current_password_required"));
    }
    let lookup = "SELECT password FROM users WHERE LOWER(username) = LOWER(?) ORDER BY username = ? DESC LIMIT 1";
    let stored: Option<String> = match sqlx::query_scalar(lookup).bind(&caller).bind(&caller).fetch_optional(&ctx.pool).await {
        Ok(stored) => stored,
        Err(e) => {
            ctx.brute_force.release(attempt);
            return Some(detail(StatusCode::INTERNAL_SERVER_ERROR, e.to_string()));
        }
    };
    if passwords::verify_password_async(current, stored).await {
        ctx.brute_force.release(attempt);
        return None;
    }
    let outcome = crate::login_defense::on_login_failure(ctx, &ip, None).await;
    let what = format!("Wrong own password given by '{caller}' to change an administrator account");
    crate::audit_chain::record(&ctx.pool, &caller, &ip, "admin_change_auth_failed", &what).await;
    if let Some(response) = outcome.response() {
        return Some(response);
    }
    if attempt.locked_now() {
        return Some(crate::auth_routes::locked_response("too_many_attempts".to_string(), attempt.lockout_secs()));
    }
    Some(detail(StatusCode::BAD_REQUEST, "current_password_wrong"))
}

/// `current_password` of a request body (absent, or no body at all: empty).
fn current_password(body: &Bytes) -> Result<String, Response> {
    if body.iter().all(u8::is_ascii_whitespace) {
        return Ok(String::new());
    }
    parse_body(body, &[optional("current_password")]).map(|p| text(&p, "current_password"))
}

/// Inserts a new user; a two-factor secret left under the same name by a user deleted before
/// s20o B3 is removed in the same transaction, so the new account never inherits it. False when
/// an account answers to the name in another case already (s20t B19; one statement, no race).
async fn insert_user(pool: &sqlx::SqlitePool, user: &Value, password_hash: String) -> Result<bool, sqlx::Error> {
    crate::two_factor::ensure_tables(pool).await?;
    let username = text(user, "username");
    let mut tx = pool.begin().await?;
    let inserted = sqlx::query(
        "INSERT INTO users (username, password, role, scope, assigned_location, assigned_department, allowed_areas) \
         SELECT ?, ?, ?, ?, ?, ?, ? WHERE NOT EXISTS (SELECT 1 FROM users WHERE LOWER(username) = LOWER(?))",
    )
    .bind(&username)
    .bind(password_hash)
    .bind(text(user, "role"))
    .bind(text(user, "scope"))
    .bind(text(user, "assigned_location"))
    .bind(text(user, "assigned_department"))
    .bind(py_json::dumps(&user["allowed_areas"]))
    .bind(&username)
    .execute(&mut *tx)
    .await?
    .rows_affected();
    if inserted == 0 {
        return Ok(false);
    }
    clear_name_leftovers(&mut tx, &username, 1).await?;
    tx.commit().await?;
    Ok(true)
}

pub async fn add_user(State(ctx): State<AppContext>, body: Bytes) -> Response {
    let user = match parse_body(&body, &USER_FIELDS) {
        Ok(u) => u,
        Err(response) => return response,
    };
    if let Err(response) = validate_user(&user) {
        return response;
    }
    // an empty password stays allowed: that account cannot log in
    let password = text(&user, "password");
    if !password.is_empty() {
        if let Err(response) = crate::password_policy::ensure_strong(&ctx.pool, &password, &text(&user, "username")).await {
            return response;
        }
    }
    let password_hash = match hashed(password).await {
        Ok(hash) => hash,
        Err(response) => return response,
    };
    let result = insert_user(&ctx.pool, &user, password_hash).await;
    if matches!(result, Ok(true)) { crate::audit_chain::record_here(&ctx.pool, "user_created", &format!("User '{}' created with role '{}'", text(&user, "username"), text(&user, "role"))).await; }
    match result {
        Ok(true) => success(),
        Ok(false) => detail(StatusCode::BAD_REQUEST, "L'utente esiste già"),
        Err(sqlx::Error::Database(e)) if e.is_unique_violation() => detail(StatusCode::BAD_REQUEST, "L'utente esiste già"),
        Err(e) => detail(StatusCode::INTERNAL_SERVER_ERROR, e.to_string()),
    }
}

pub async fn update_user(
    State(ctx): State<AppContext>,
    ConnectInfo(peer): ConnectInfo<SocketAddr>,
    headers: HeaderMap,
    Path(raw_name): Path<String>,
    body: Bytes,
) -> Response {
    let user = match parse_body(&body, &USER_FIELDS) {
        Ok(u) => u,
        Err(response) => return response,
    };
    if let Err(response) = validate_user(&user) {
        return response;
    }
    // the account the path names in any case; none is a 404 (s20t B19)
    let (username, current_role) = match resolve_user(&ctx, &raw_name).await {
        Ok(found) => found,
        Err(response) => return response,
    };
    let password = text(&user, "password");
    // the password or role of an Administrator: only with the caller's own password (s20t B15)
    if current_role == GUARDED_ROLE && (!password.trim().is_empty() || text(&user, "role") != current_role) {
        let given = match current_password(&body) {
            Ok(given) => given,
            Err(response) => return response,
        };
        if let Some(refusal) = admin_change_refusal(&ctx, peer, &headers, &given).await {
            return refusal;
        }
    }
    let areas = py_json::dumps(&user["allowed_areas"]);
    let password_hash = if password.trim().is_empty() {
        String::new()
    } else {
        if let Err(response) = crate::password_policy::ensure_strong(&ctx.pool, &password, &username).await {
            return response;
        }
        match hashed(password.clone()).await {
            Ok(hash) => hash,
            Err(response) => return response,
        }
    };
    // a demotion of the last active Administrator matches no row (one statement: no race)
    let demoting = access_control::role_level(&text(&user, "role")) < access_control::Level::Admin;
    let guard = if demoting { format!(" AND {LAST_ADMIN_GUARD}") } else { String::new() };
    let set_password = if password.trim().is_empty() { "" } else { "password=?, " };
    let sql = format!("UPDATE users SET {set_password}role=?, scope=?, assigned_location=?, assigned_department=?, allowed_areas=? WHERE username=?{guard}");
    let mut query = sqlx::query(&sql);
    if !set_password.is_empty() {
        query = query.bind(password_hash);
    }
    let result = query
        .bind(text(&user, "role"))
        .bind(text(&user, "scope"))
        .bind(text(&user, "assigned_location"))
        .bind(text(&user, "assigned_department"))
        .bind(areas)
        .bind(&username)
        .execute(&ctx.pool)
        .await;
    if demoting && matches!(&result, Ok(done) if done.rows_affected() == 0) && user_exists(&ctx, &username).await {
        return last_admin_refusal();
    }
    // a demoted user or one whose password was changed must not keep the old sessions
    let result = match result {
        Ok(_) => sessions::revoke_user(&ctx.pool, &username, &text(&user, "role"), !password.trim().is_empty()).await,
        Err(e) => Err(e),
    };
    if result.is_ok() { crate::audit_chain::record_here(&ctx.pool, "user_changed", &format!("User '{username}' saved with role '{}'", text(&user, "role"))).await; }
    if result.is_ok() && !password.trim().is_empty() { crate::audit_chain::record_here(&ctx.pool, "password_changed", &format!("Password of '{username}' set by an administrator")).await; }
    match result {
        Ok(()) => success(),
        Err(e) => detail(StatusCode::INTERNAL_SERVER_ERROR, e.to_string()),
    }
}

/// Deletes the user row (never the last admin) and, in the same transaction, its two-factor
/// secret and recovery codes: a user created again with the same name must not inherit them
/// (s20o B3). The number of user rows deleted.
async fn delete_user_rows(pool: &sqlx::SqlitePool, username: &str) -> Result<u64, sqlx::Error> {
    crate::two_factor::ensure_tables(pool).await?;
    let mut tx = pool.begin().await?;
    let sql = format!("DELETE FROM users WHERE username=? AND {LAST_ADMIN_GUARD}");
    let deleted = sqlx::query(&sql).bind(username).execute(&mut *tx).await?.rows_affected();
    if deleted > 0 {
        clear_name_leftovers(&mut tx, username, 0).await?;
    }
    tx.commit().await?;
    Ok(deleted)
}

/// Removes what is stored under `username` besides the user row: the two-factor secret and
/// recovery codes, and the addresses it logged in from (`login_known_ips`), all keyed without
/// case. Kept when more than `accounts` user rows answer to that name in any case: then they
/// belong to another account too.
pub(crate) async fn clear_name_leftovers(tx: &mut sqlx::Transaction<'_, sqlx::Sqlite>, username: &str, accounts: i64) -> Result<(), sqlx::Error> {
    let named: i64 = sqlx::query_scalar("SELECT COUNT(*) FROM users WHERE LOWER(username) = LOWER(?)").bind(username).fetch_one(&mut **tx).await?;
    if named > accounts {
        return Ok(());
    }
    sqlx::query("DELETE FROM user_totp WHERE username = ?").bind(username).execute(&mut **tx).await?;
    sqlx::query("DELETE FROM user_totp_recovery WHERE username = ?").bind(username).execute(&mut **tx).await?;
    // the login defence keys its tables by the trimmed lower-case name
    sqlx::query("DELETE FROM login_known_ips WHERE username = ?").bind(username.trim().to_lowercase()).execute(&mut **tx).await?;
    Ok(())
}

pub async fn delete_user(
    State(ctx): State<AppContext>,
    ConnectInfo(peer): ConnectInfo<SocketAddr>,
    headers: HeaderMap,
    Path(raw_name): Path<String>,
    body: Bytes,
) -> Response {
    // the local console has no session, so no "self" to protect; the last-admin rule still holds
    if let Ok(me) = crate::user_language::session_user(&ctx, &headers).await {
        if me.eq_ignore_ascii_case(raw_name.trim()) {
            return detail(StatusCode::CONFLICT, "cannot_delete_self");
        }
    }
    // a name no account answers to is a 404, and nobody's sessions end (s20t B19)
    let (username, role) = match resolve_user(&ctx, &raw_name).await {
        Ok(found) => found,
        Err(response) => return response,
    };
    // an Administrator is deleted only with the caller's own password (s20t B15)
    if role == GUARDED_ROLE {
        let given = match current_password(&body) {
            Ok(given) => given,
            Err(response) => return response,
        };
        if let Some(refusal) = admin_change_refusal(&ctx, peer, &headers, &given).await {
            return refusal;
        }
    }
    let deleted = match delete_user_rows(&ctx.pool, &username).await {
        Ok(deleted) => deleted,
        Err(e) => return detail(StatusCode::INTERNAL_SERVER_ERROR, e.to_string()),
    };
    if deleted == 0 {
        return if user_exists(&ctx, &username).await { last_admin_refusal() } else { detail(StatusCode::NOT_FOUND, "user_not_found") };
    }
    let result = sessions::revoke_user(&ctx.pool, &username, "", true).await;
    if result.is_ok() { crate::audit_chain::record_here(&ctx.pool, "user_deleted", &format!("User '{username}' deleted")).await; }
    // a manual lock must not carry over to a new account with the same name
    if deleted > 0 { let _ = crate::login_defense::unlock_account(&ctx, &username, "system", "", "user deleted").await; }
    match result {
        Ok(()) => success(),
        Err(e) => detail(StatusCode::INTERNAL_SERVER_ERROR, e.to_string()),
    }
}

// ---------- departments ----------

/// GET /api/departments: the names of the departments and of the Structure Monitor sectors, sorted and
/// without duplicates. With `?detail=1` (Configurazione › Sedi e reparti, session 4i) one object per
/// name, `{name, warehouse_id, source}`: `source` is "department" or "sector" (a sector that is not a
/// department as well), `warehouse_id` is null for every sector and for the departments of every site.
pub async fn list_departments(State(ctx): State<AppContext>, Query(params): Query<HashMap<String, String>>) -> Response {
    if params.contains_key("detail") {
        return Json(department_details(&ctx.pool).await).into_response();
    }
    let mut names = std::collections::BTreeSet::new();
    for sql in ["SELECT name FROM departments WHERE name IS NOT NULL", "SELECT Nome FROM Settori_Aziendali WHERE Nome IS NOT NULL"] {
        if let Ok(rows) = sqlx::query_scalar::<_, Option<String>>(sql).fetch_all(&ctx.pool).await {
            names.extend(rows.into_iter().flatten().map(|n| n.trim().to_string()).filter(|n| !n.is_empty()));
        }
    }
    Json(names.into_iter().collect::<Vec<_>>()).into_response()
}

async fn department_details(pool: &sqlx::SqlitePool) -> Vec<Value> {
    let clean = |name: Option<String>| name.map(|n| n.trim().to_string()).filter(|n| !n.is_empty());
    let mut found = std::collections::BTreeMap::new();
    // a table from before the site column (tests, a database not yet opened by this version) reads as "every site"
    let rows = match sqlx::query_as::<_, (Option<String>, Option<i64>)>("SELECT name, warehouse_id FROM departments").fetch_all(pool).await {
        Ok(rows) => Ok(rows),
        Err(_) => sqlx::query_scalar::<_, Option<String>>("SELECT name FROM departments")
            .fetch_all(pool)
            .await
            .map(|names| names.into_iter().map(|n| (n, None)).collect()),
    };
    if let Ok(rows) = rows {
        for (name, site) in rows {
            if let Some(name) = clean(name) {
                found.insert(name.clone(), json!({ "name": name, "warehouse_id": site, "source": "department" }));
            }
        }
    }
    if let Ok(rows) = sqlx::query_scalar::<_, Option<String>>("SELECT Nome FROM Settori_Aziendali").fetch_all(pool).await {
        for name in rows.into_iter().filter_map(clean) {
            found.entry(name.clone()).or_insert_with(|| json!({ "name": name, "warehouse_id": null, "source": "sector" }));
        }
    }
    found.into_values().collect()
}

/// POST /api/departments {name, warehouse_id?}: `warehouse_id` (session 4i) ties the department to a
/// site that must exist; without it the department is for every site, as before.
const DEPARTMENT_FIELDS: [Field; 2] = [required("name"), Field::int("warehouse_id").or("null").nullable()];

pub async fn add_department(State(ctx): State<AppContext>, body: Bytes) -> Response {
    let dept = match parse_body(&body, &DEPARTMENT_FIELDS) {
        Ok(d) => d,
        Err(response) => return response,
    };
    let name = text(&dept, "name");
    let inserted = match dept.get("warehouse_id").and_then(Value::as_i64) {
        None => sqlx::query("INSERT INTO departments (name) VALUES (?)").bind(&name).execute(&ctx.pool).await,
        Some(site) => {
            let known: Option<i64> = sqlx::query_scalar("SELECT id FROM warehouses WHERE id=?")
                .bind(site)
                .fetch_optional(&ctx.pool)
                .await
                .ok()
                .flatten();
            if known.is_none() {
                return detail(StatusCode::BAD_REQUEST, "Unknown site");
            }
            sqlx::query("INSERT INTO departments (name, warehouse_id) VALUES (?, ?)").bind(&name).bind(site).execute(&ctx.pool).await
        }
    };
    match inserted {
        Ok(_) => success(),
        Err(_) => detail(StatusCode::BAD_REQUEST, "Department already exists or error occurred"),
    }
}

pub async fn delete_department(State(ctx): State<AppContext>, Path(name): Path<String>) -> Response {
    match sqlx::query("DELETE FROM departments WHERE name=?").bind(&name).execute(&ctx.pool).await {
        Ok(_) => success(),
        Err(e) => detail(StatusCode::INTERNAL_SERVER_ERROR, e.to_string()),
    }
}

// ---------- warehouses ----------

pub async fn list_warehouses(State(ctx): State<AppContext>, scope: Scope) -> Response {
    let locations: Vec<String> = sqlx::query_scalar::<_, Option<String>>("SELECT assigned_location FROM users WHERE assigned_location IS NOT NULL")
        .fetch_all(&ctx.pool)
        .await
        .map(|v| v.into_iter().map(|l| l.unwrap_or_default().trim().to_lowercase()).collect())
        .unwrap_or_default();
    // a restricted scope sees its own site (matched by city or name, as personnel_count does)
    let (filter, site) = match scope.location() {
        Some(site) => (" WHERE TRIM(?1) != '' AND (LOWER(TRIM(city)) = LOWER(TRIM(?1)) OR LOWER(TRIM(name)) = LOWER(TRIM(?1)))", site),
        None => ("", ""),
    };
    let sql = format!("SELECT * FROM warehouses{filter} ORDER BY city, name");
    let query = if filter.is_empty() { sqlx::query(&sql) } else { sqlx::query(&sql).bind(site) };
    let Ok(rows) = query.fetch_all(&ctx.pool).await else {
        return Json(json!([])).into_response();
    };
    let result: Vec<Value> = rows
        .iter()
        .map(|row| {
            let mut object = row_to_object(row);
            let field = |k: &str| object.get(k).and_then(Value::as_str).unwrap_or("").trim().to_lowercase();
            let (city, name) = (field("city"), field("name"));
            let count = locations.iter().filter(|l| **l == city || **l == name).count();
            object.insert("personnel_count".into(), json!(count));
            Value::Object(object)
        })
        .collect();
    Json(result).into_response()
}

pub async fn add_warehouse(State(ctx): State<AppContext>, body: Bytes) -> Response {
    let wh = match parse_body(&body, &WAREHOUSE_FIELDS) {
        Ok(w) => w,
        Err(response) => return response,
    };
    let t = |k: &str| text(&wh, k).trim().to_string();
    let result = sqlx::query("INSERT INTO warehouses (name, city, code, address, notes) VALUES (?, ?, ?, ?, ?)")
        .bind(t("name"))
        .bind(t("city"))
        .bind(t("code"))
        .bind(t("address"))
        .bind(t("notes"))
        .execute(&ctx.pool)
        .await;
    match result {
        Ok(_) => success(),
        Err(e) => detail(StatusCode::BAD_REQUEST, e.to_string()),
    }
}

pub async fn update_warehouse(State(ctx): State<AppContext>, Path(raw_id): Path<String>, body: Bytes) -> Response {
    let id = match int_path("warehouse_id", &raw_id) {
        Ok(id) => id,
        Err(response) => return response,
    };
    let wh = match parse_body(&body, &WAREHOUSE_FIELDS) {
        Ok(w) => w,
        Err(response) => return response,
    };
    let t = |k: &str| text(&wh, k).trim().to_string();
    let result = async {
        let exists: Option<i64> = sqlx::query_scalar("SELECT id FROM warehouses WHERE id=?").bind(id).fetch_optional(&ctx.pool).await?;
        if exists.is_none() {
            return Ok(None);
        }
        sqlx::query("UPDATE warehouses SET name = ?, city = ?, code = ?, address = ?, notes = ? WHERE id = ?")
            .bind(t("name"))
            .bind(t("city"))
            .bind(t("code"))
            .bind(t("address"))
            .bind(t("notes"))
            .bind(id)
            .execute(&ctx.pool)
            .await
            .map(Some)
    }
    .await;
    match result {
        Ok(Some(_)) => Json(json!({ "success": true, "id": id, "name": t("name"), "city": t("city") })).into_response(),
        Ok(None) => detail(StatusCode::NOT_FOUND, "Warehouse not found."),
        Err(e) => detail(StatusCode::INTERNAL_SERVER_ERROR, e.to_string()),
    }
}

pub async fn delete_warehouse(State(ctx): State<AppContext>, Path(raw_id): Path<String>) -> Response {
    let id = match int_path("warehouse_id", &raw_id) {
        Ok(id) => id,
        Err(response) => return response,
    };
    match sqlx::query("DELETE FROM warehouses WHERE id=?").bind(id).execute(&ctx.pool).await {
        Ok(_) => success(),
        Err(e) => detail(StatusCode::INTERNAL_SERVER_ERROR, e.to_string()),
    }
}

// ---------- alert e-mail ----------

pub async fn get_email_config(State(ctx): State<AppContext>) -> Response {
    let mut config = notifier::load_config_map(&ctx.pool).await;
    let has_password = match config.get("smtp_password") {
        Some(Value::String(s)) => !s.is_empty(),
        Some(Value::Null) | None => false,
        Some(_) => true,
    };
    if has_password {
        config.insert("smtp_password".into(), json!(MASKED_PASSWORD));
    }
    Json(json!({ "success": true, "config": config })).into_response()
}

pub async fn save_email_config(State(ctx): State<AppContext>, ConnectInfo(peer): ConnectInfo<SocketAddr>, headers: HeaderMap, body: Bytes) -> Response {
    let model = match parse_body(&body, &EMAIL_FIELDS) {
        Ok(Value::Object(m)) => m,
        Ok(_) => unreachable!("parse_body returns an object"),
        Err(response) => return response,
    };
    let previous = notifier::load_config_map(&ctx.pool).await;
    let switched_off = alert_channel_routes::enabled_flag(&previous) && !alert_channel_routes::enabled_flag(&model);
    match notifier::save_config(&ctx.pool, model).await {
        Ok(()) => {
            crate::audit_chain::record_here(&ctx.pool, "settings_changed:email", "E-mail notification settings saved").await;
            if switched_off {
                let old = notifier::EmailConfig::from_saved(Some(&Value::Object(previous)));
                alert_channel_routes::channel_disabled(&ctx, "email", peer, &headers, "/api/notifications/email", alert_channel_routes::Farewell::Email(old)).await;
            }
            Json(json!({ "success": true, "message": "Email notification configuration saved successfully." })).into_response()
        }
        Err(_) => detail(StatusCode::INTERNAL_SERVER_ERROR, "500: Unable to save email configuration."),
    }
}

pub async fn test_email(State(ctx): State<AppContext>, body: Bytes) -> Response {
    let target = if body.iter().all(u8::is_ascii_whitespace) {
        None
    } else {
        match parse_body(&body, &[required("recipient_email").or("\"\"")]) {
            Ok(b) => Some(text(&b, "recipient_email")),
            Err(response) => return response,
        }
    };
    let (sent, message) = notifier::send_test_email(&ctx.pool, target).await;
    Json(json!({ "success": sent, "message": message })).into_response()
}

// ---------- branding ----------

pub async fn get_branding(State(ctx): State<AppContext>) -> Response {
    Json(json!({ "success": true, "branding": ctx.branding.get(&ctx.pool).await })).into_response()
}

// ---------- session timeout ----------

const TIMEOUT_FIELDS: [Field; 1] = [Field::int("idle_minutes").ge(0).le(MAX_IDLE_MINUTES)];
/// 0 turns the timeout off; shorter ones would log people out while they read a page.
const MIN_IDLE_MINUTES: i64 = 5;
const MAX_IDLE_MINUTES: i64 = 1440;

pub async fn get_session_timeout(State(ctx): State<AppContext>) -> Response {
    match sessions::idle_minutes(&ctx.pool).await {
        Ok(minutes) => Json(json!({ "idle_minutes": minutes })).into_response(),
        Err(_) => py_compat::internal_server_error(),
    }
}

pub async fn set_session_timeout(State(ctx): State<AppContext>, body: Bytes) -> Response {
    let data = match parse_body(&body, &TIMEOUT_FIELDS) {
        Ok(d) => d,
        Err(response) => return response,
    };
    let minutes = data["idle_minutes"].as_i64().unwrap_or_default();
    if minutes != 0 && minutes < MIN_IDLE_MINUTES {
        let error = json!([{ "type": "value_error", "loc": ["body", "idle_minutes"],
                             "msg": "Value error, idle_minutes must be 0 or between 5 and 1440", "input": minutes }]);
        return (StatusCode::UNPROCESSABLE_ENTITY, Json(json!({ "detail": error }))).into_response();
    }
    let saved = sessions::set_idle_minutes(&ctx.pool, minutes).await;
    if saved.is_ok() { crate::audit_chain::record_here(&ctx.pool, "settings_changed:session_timeout", &format!("idle_minutes={minutes}")).await; }
    match saved {
        Ok(()) => Json(json!({ "idle_minutes": minutes })).into_response(),
        Err(_) => py_compat::internal_server_error(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn user(role: &str, scope: &str, location: &str) -> Value {
        json!({ "username": "u", "role": role, "scope": scope, "assigned_location": location, "allowed_areas": [] })
    }

    fn refusal(user: &Value) -> Option<String> {
        validate_user(user).err().map(|r| r.status().to_string())
    }

    #[test]
    fn a_local_user_below_admin_needs_a_site() {
        for location in ["", "  ", "Global"] {
            assert_eq!(refusal(&user("Worker", "Local", location)), Some("400 Bad Request".into()), "{location:?}");
            assert_eq!(refusal(&user("Manager", "Local", location)), Some("400 Bad Request".into()));
        }
        assert_eq!(refusal(&user("Worker", "Local", "Hannover")), None);
        assert_eq!(refusal(&user("Worker", "Global", "")), None);
        // an admin-level role reaches every site whatever its scope
        assert_eq!(refusal(&user("IT Manager", "Local", "")), None);
        assert_eq!(refusal(&user("Administrator", "Local", "")), None);
    }
}
