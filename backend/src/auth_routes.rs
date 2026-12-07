// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Salvatore Lombardo (TerraSource)
//! `/api/login`, `/api/logout` and `/api/auth/verify-password`, ported from
//! src/routers/auth.py with the same status codes and messages, and the expiry status of the
//! current session (`/api/auth/session`).
//!
//! Security test 2026-11-16: the session token travels only in the HttpOnly cookie (never in a
//! JSON answer, M1), `Secure` when the request came over HTTPS; a password check takes its
//! attempt from `brute_force` before Argon2 runs (B9); verify-password answers the same 401 for a
//! wrong password and for the right password of a non-admin (B5).
//!
//! Security test 2026-11-17: a good login forgets only the failures of its own user name (A2,
//! `brute_force::succeed`), and the own-password change takes its attempt before Argon2 runs (M4).

use crate::access_control;
use crate::brute_force::Attempt;
use crate::context::AppContext;
use crate::firewall::client_ip;
use crate::passwords;
use crate::sessions;
use crate::validation::{optional, parse_body, required, text};
use axum::body::Bytes;
use axum::extract::{ConnectInfo, State};
use axum::http::{header, HeaderMap, HeaderValue, StatusCode};
use axum::response::{IntoResponse, Response};
use axum::Json;
use serde::Serialize;
use serde_json::{json, Value};
use std::net::SocketAddr;

/// The cookie lives as long as a session may (12 h); the server also ends it after the idle
/// timeout (`sessions::IDLE_TIMEOUT_KEY`) and refuses it after 12 h even if a browser kept it.
const SESSION_COOKIE_MAX_AGE: i64 = sessions::MAX_LIFETIME_SECS;
const ADMIN_ROLES: [&str; 2] = ["Administrator", "IT Manager"];
/// `sanitize_input_text` limit
const MAX_USERNAME_CHARS: usize = 120;

#[derive(Serialize)]
struct UserProfile {
    username: String,
    role: String,
    scope: String,
    assigned_location: String,
    assigned_department: String,
    allowed_areas: Value,
    /// Only on an Admin who still has to enrol in 2FA (every other API answers 403 until then).
    #[serde(skip_serializing_if = "Option::is_none")]
    two_factor_setup_required: Option<bool>,
}

#[derive(sqlx::FromRow)]
struct UserRow {
    username: String,
    password: String,
    role: Option<String>,
    scope: Option<String>,
    assigned_location: Option<String>,
    allowed_areas: Option<String>,
    assigned_department: Option<String>,
}

const USER_COLUMNS: &str = "username, password, role, scope, assigned_location, allowed_areas, assigned_department";

pub(crate) fn detail(status: StatusCode, message: impl Into<String>) -> Response {
    (status, Json(json!({ "detail": message.into() }))).into_response()
}

fn or_default(value: Option<String>, default: &str) -> String {
    value.filter(|v| !v.is_empty()).unwrap_or_else(|| default.to_string())
}

/// `sanitize_input_text`: drop ASCII control characters, trim, cap the length.
pub(crate) fn sanitize(input: &str) -> String {
    let clean: String = input.chars().filter(|c| *c > '\x1f' && *c != '\x7f').collect();
    clean.trim().chars().take(MAX_USERNAME_CHARS).collect()
}

/// The request reached Omnia over HTTPS: on Omnia's own TLS (session 4n B, marked by the accept
/// loop, never by a header) or through a reverse proxy. Trusting the proxy header is harmless
/// here: it can only make the cookie stricter.
fn over_https(headers: &HeaderMap) -> bool {
    if crate::https::request_is_direct_tls() {
        return true;
    }
    let forwarded_proto = headers
        .get("x-forwarded-proto")
        .and_then(|v| v.to_str().ok())
        .and_then(|v| v.split(',').next())
        .is_some_and(|v| v.trim().eq_ignore_ascii_case("https"));
    let forwarded = headers
        .get(header::FORWARDED)
        .and_then(|v| v.to_str().ok())
        .is_some_and(|v| v.split([';', ',']).any(|part| part.trim().eq_ignore_ascii_case("proto=https")));
    forwarded_proto || forwarded
}

pub(crate) fn locked_response(detail_text: String, retry_after: u64) -> Response {
    let mut response = detail(StatusCode::TOO_MANY_REQUESTS, detail_text);
    if let Ok(v) = HeaderValue::from_str(&retry_after.to_string()) {
        response.headers_mut().insert(header::RETRY_AFTER, v);
    }
    response
}

pub async fn login(
    State(ctx): State<AppContext>,
    ConnectInfo(peer): ConnectInfo<SocketAddr>,
    headers: HeaderMap,
    body: Bytes,
) -> Response {
    let body = match parse_body(&body, &[required("username"), required("password")]) {
        Ok(body) => body,
        Err(response) => return response,
    };
    let ip = client_ip(peer.ip(), &headers);
    let username = sanitize(&text(&body, "username"));
    let password = text(&body, "password").trim().to_string();

    // the attempt counts before the password is checked, so parallel requests cannot all pass;
    // it is the typed name's (its own delay, forgotten only by that name's good login)
    let attempt = match ctx.brute_force.reserve_for(&ip, &username) {
        Ok(attempt) => attempt,
        Err(remaining) => {
            ctx.audit.record("LOGIN_BLOCKED_RATE_LIMIT", &format!("Access attempt from locked IP. Username={username}"), &ip);
            return locked_response(
                format!("Troppi tentativi falliti. Accesso temporaneamente bloccato per motivi di sicurezza ({remaining}s rimanenti)."),
                remaining,
            );
        }
    };
    if username.is_empty() || password.is_empty() {
        // counted as a failure, as before
        return detail(StatusCode::BAD_REQUEST, "Username e password sono obbligatori.");
    }
    // a locked name is refused before its password is checked, whether the account exists or not
    if let Some(response) = crate::login_defense::refuse_locked_account(&ctx, &ip, &username) {
        ctx.brute_force.release(attempt);
        return response;
    }

    match authenticate(&ctx, &ip, &username, &password, attempt, &headers).await {
        Ok(response) => response,
        Err(e) => {
            ctx.audit.record("LOGIN_DB_ERROR", &format!("Database error during login: {e}"), &ip);
            detail(StatusCode::INTERNAL_SERVER_ERROR, "Internal authentication error.")
        }
    }
}

async fn authenticate(ctx: &AppContext, ip: &str, username: &str, password: &str, attempt: Attempt, headers: &HeaderMap) -> Result<Response, sqlx::Error> {
    let row: Option<UserRow> = sqlx::query_as(&format!("SELECT {USER_COLUMNS} FROM users WHERE LOWER(username) = ?"))
        .bind(username.to_lowercase())
        .fetch_optional(&ctx.pool)
        .await?;

    // an unknown user is checked against a dummy hash: the answer time does not reveal who exists
    let matches = passwords::verify_password_async(password.to_string(), row.as_ref().map(|u| u.password.clone())).await;
    let Some(user) = row.filter(|_| matches) else {
        // the reserved attempt is the failure
        ctx.audit.record("LOGIN_FAILED", &format!("Invalid credentials for user '{username}'"), ip);
        crate::audit_chain::chain(&ctx.pool, username, ip, "login_failed", &format!("Invalid credentials for user '{username}'")).await;
        ctx.threats.record_auth_failure(ip, username, "Web Login Portal").await;
        if let Some(response) = crate::login_defense::on_login_failure(ctx, ip, Some(username)).await.response() {
            return Ok(response);
        }
        if attempt.locked_now() {
            return Ok(locked_response(
                format!("Too many failed attempts. IP address temporarily blocked for {} minutes.", attempt.lockout_secs() / 60),
                attempt.lockout_secs(),
            ));
        }
        return Ok(detail(StatusCode::UNAUTHORIZED, "Invalid credentials. Verify username and password."));
    };

    if !passwords::is_current_format(&user.password) {
        upgrade_hash(ctx, ip, &user.username, &user.password, password).await;
    }

    // with 2FA the password alone opens nothing: the lockout counter is cleared only by the code
    crate::two_factor::ensure_tables(&ctx.pool).await?;
    if crate::two_factor::is_enabled(&ctx.pool, &user.username).await? {
        ctx.brute_force.release(attempt);
        let role = or_default(user.role, "Worker");
        let challenge = crate::two_factor::new_challenge(&user.username, &role, ip, crate::totp::now_secs());
        ctx.audit.record("LOGIN_2FA_CHALLENGE", &format!("Password accepted for user '{}', waiting for the second factor", user.username), ip);
        return Ok(Json(json!({ "two_factor_required": true, "challenge": challenge })).into_response());
    }
    // gives the attempt back and forgets this name's failures, never those of other names (A2)
    ctx.brute_force.succeed(attempt);
    issue_session(ctx, ip, user, headers).await
}

/// The user behind a second factor that was just accepted (None: the account is gone).
pub(crate) async fn complete_two_factor_login(ctx: &AppContext, ip: &str, username: &str, headers: &HeaderMap) -> Result<Option<Response>, sqlx::Error> {
    let row: Option<UserRow> = sqlx::query_as(&format!("SELECT {USER_COLUMNS} FROM users WHERE LOWER(username) = ?"))
        .bind(username.to_lowercase())
        .fetch_optional(&ctx.pool)
        .await?;
    match row {
        Some(user) => issue_session(ctx, ip, user, headers).await.map(Some),
        None => Ok(None),
    }
}

/// Opens the session of an authenticated user: the profile answer (no token) with the session cookie.
async fn issue_session(ctx: &AppContext, ip: &str, user: UserRow, headers: &HeaderMap) -> Result<Response, sqlx::Error> {
    let allowed_areas = user
        .allowed_areas
        .as_deref()
        .filter(|a| !a.is_empty())
        .and_then(|a| serde_json::from_str::<Value>(a).ok())
        .filter(Value::is_array)
        .unwrap_or_else(|| json!([]));
    let role = or_default(user.role, "Worker");
    let setup_required = access_control::role_level(&role) >= access_control::Level::Admin
        && crate::two_factor::admin_required(&ctx.pool).await?
        && !crate::two_factor::is_enabled(&ctx.pool, &user.username).await?;
    let token = sessions::create(&ctx.pool, &user.username, &role, ip).await?;
    crate::login_defense::on_login_success(ctx, &user.username, &role, ip).await;
    ctx.audit.record("LOGIN_SUCCESS", &format!("User '{}' authenticated as '{role}'", user.username), ip);
    crate::audit_chain::chain(&ctx.pool, &user.username, ip, "login_ok", &format!("User '{}' authenticated as '{role}'", user.username)).await;

    let profile = UserProfile {
        username: user.username,
        role,
        scope: or_default(user.scope, "Local"),
        // no example site: a user without one has none (session 20c)
        assigned_location: user.assigned_location.unwrap_or_default(),
        assigned_department: or_default(user.assigned_department, "Tutti"),
        allowed_areas,
        two_factor_setup_required: setup_required.then_some(true),
    };
    let mut response = Json(profile).into_response();
    // over HTTPS the `__Host-` cookie (security test 2026-11-17, B16)
    for cookie in access_control::login_cookies(&token, SESSION_COOKIE_MAX_AGE as u64, over_https(headers)) {
        if let Ok(v) = HeaderValue::from_str(&cookie) {
            response.headers_mut().append(header::SET_COOKIE, v);
        }
    }
    Ok(response)
}

/// Re-hashes an older-format password with Argon2id after a successful login. The old hash is
/// in the WHERE clause, so a password changed meanwhile is never overwritten.
async fn upgrade_hash(ctx: &AppContext, ip: &str, username: &str, old_hash: &str, password: &str) {
    let Some(new_hash) = passwords::hash_password_async(password.to_string()).await else {
        return;
    };
    let upgraded = sqlx::query("UPDATE users SET password = ? WHERE username = ? AND password = ?")
        .bind(new_hash)
        .bind(username)
        .bind(old_hash)
        .execute(&ctx.pool)
        .await;
    match upgraded {
        Ok(done) if done.rows_affected() > 0 => {
            ctx.audit.record("PASSWORD_HASH_UPGRADED", &format!("Upgraded password hash to Argon2id for user {username}"), ip);
        }
        Ok(_) => {}
        Err(e) => tracing::warn!("could not upgrade the password hash of {username}: {e}"),
    }
}

pub async fn logout(State(ctx): State<AppContext>, headers: HeaderMap) -> Response {
    // the cookie is the only place a user session is read from (a Bearer is not a session)
    if let Some(token) = access_control::session_token(&headers) {
        if let Err(e) = sessions::revoke(&ctx.pool, &token).await {
            tracing::error!("could not revoke session: {e}");
        }
    }
    let mut response = Json(json!({ "status": "success", "message": "Logged out successfully." })).into_response();
    for cookie in access_control::logout_cookies(over_https(&headers)) {
        if let Ok(v) = HeaderValue::from_str(&cookie) {
            response.headers_mut().append(header::SET_COOKIE, v);
        }
    }
    response
}

pub async fn verify_password(
    State(ctx): State<AppContext>,
    ConnectInfo(peer): ConnectInfo<SocketAddr>,
    headers: HeaderMap,
    body: Bytes,
) -> Response {
    let body = match parse_body(&body, &[optional("username"), required("password")]) {
        Ok(body) => body,
        Err(response) => return response,
    };
    let ip = client_ip(peer.ip(), &headers);
    // guesses here count with the login's: without it any session could try admin passwords forever.
    // The attempt is taken before Argon2 runs, as the login does.
    let attempt = match ctx.brute_force.reserve(&ip) {
        Ok(attempt) => attempt,
        Err(remaining) => {
            return locked_response(
                format!("Troppi tentativi falliti. Accesso temporaneamente bloccato per motivi di sicurezza ({remaining}s rimanenti)."),
                remaining,
            );
        }
    };
    let password = text(&body, "password").trim().to_string();
    if password.is_empty() {
        ctx.brute_force.release(attempt);
        return detail(StatusCode::BAD_REQUEST, "Password obbligatoria.");
    }
    let username = text(&body, "username");
    let query = if username.is_empty() {
        format!("SELECT {USER_COLUMNS} FROM users WHERE role = 'Administrator' LIMIT 1")
    } else {
        format!("SELECT {USER_COLUMNS} FROM users WHERE LOWER(username) = ?")
    };
    let mut q = sqlx::query_as::<_, UserRow>(&query);
    if !username.is_empty() {
        q = q.bind(username.trim().to_lowercase());
    }
    let user = match q.fetch_optional(&ctx.pool).await {
        Ok(user) => user,
        Err(e) => {
            ctx.brute_force.release(attempt);
            tracing::error!("verify-password lookup failed: {e}");
            return detail(StatusCode::INTERNAL_SERVER_ERROR, "Internal Server Error");
        }
    };
    let matches = passwords::verify_password_async(password, user.as_ref().map(|u| u.password.clone())).await;
    let is_admin = |u: &UserRow| ADMIN_ROLES.contains(&u.role.as_deref().unwrap_or(""));
    // the right password of a non-admin gets the wrong password's answer: it tells nothing (B5)
    let Some(user) = user.filter(|u| matches && is_admin(u)) else {
        crate::login_defense::on_login_failure(&ctx, &ip, None).await;
        ctx.audit.record("ADMIN_AUTH_FAILED", &format!("Admin password verification failed for action from IP {ip}"), &ip);
        if attempt.locked_now() {
            return locked_response(
                format!("Too many failed attempts. IP address temporarily blocked for {} minutes.", attempt.lockout_secs() / 60),
                attempt.lockout_secs(),
            );
        }
        return detail(StatusCode::UNAUTHORIZED, "Password di autenticazione non corretta.");
    };
    ctx.brute_force.release(attempt);
    ctx.audit.record(
        "ADMIN_AUTH_SUCCESS",
        &format!("Admin '{}' verified credentials for sensitive operation", user.username),
        &ip,
    );
    Json(json!({ "success": true, "valid": true, "username": user.username })).into_response()
}

/// `POST /api/auth/me/password`: every logged-in user changes their own password. The current
/// password is checked first (a wrong one counts as a failed login of the address, like
/// verify-password), the new one must pass the password policy; then the other sessions of the
/// user end and the current one stays. Passwords are trimmed as the login trims them.
pub async fn change_own_password(
    State(ctx): State<AppContext>,
    ConnectInfo(peer): ConnectInfo<SocketAddr>,
    headers: HeaderMap,
    body: Bytes,
) -> Response {
    let body = match parse_body(&body, &[required("current_password"), required("new_password")]) {
        Ok(body) => body,
        Err(response) => return response,
    };
    let ip = client_ip(peer.ip(), &headers);
    let username = match crate::user_language::session_user(&ctx, &headers).await {
        Ok(username) => username,
        Err(response) => return response,
    };
    // the attempt counts before Argon2 runs: parallel guesses cannot pass the limit (M4)
    let attempt = match ctx.brute_force.reserve_for(&ip, &username) {
        Ok(attempt) => attempt,
        Err(remaining) => return locked_response("too_many_attempts".to_string(), remaining),
    };
    let (current, new) = (text(&body, "current_password").trim().to_string(), text(&body, "new_password").trim().to_string());
    let stored: Option<String> = match sqlx::query_scalar("SELECT password FROM users WHERE LOWER(username) = LOWER(?)").bind(&username).fetch_optional(&ctx.pool).await {
        Ok(stored) => stored,
        Err(e) => {
            ctx.brute_force.release(attempt);
            tracing::error!("own password change: lookup failed: {e}");
            return crate::py_compat::internal_server_error();
        }
    };
    if current.is_empty() || !passwords::verify_password_async(current, stored).await {
        // the reserved attempt is the failure
        crate::login_defense::on_login_failure(&ctx, &ip, Some(&username)).await;
        crate::audit_chain::record(&ctx.pool, &username, &ip, "password_change_failed", &format!("Wrong current password given by '{username}'")).await;
        if attempt.locked_now() {
            return locked_response("too_many_attempts".to_string(), attempt.lockout_secs());
        }
        return detail(StatusCode::BAD_REQUEST, "current_password_wrong");
    }
    // the password was right: whatever happens next, the attempt was not a failure
    ctx.brute_force.succeed(attempt);
    if let Err(response) = crate::password_policy::ensure_strong(&ctx.pool, &new, &username).await {
        return response;
    }
    let Some(hash) = passwords::hash_password_async(new).await else {
        return crate::py_compat::internal_server_error();
    };
    let keep = access_control::session_token(&headers).unwrap_or_default();
    let saved = async {
        sqlx::query("UPDATE users SET password = ? WHERE LOWER(username) = LOWER(?)").bind(hash).bind(&username).execute(&ctx.pool).await?;
        sessions::revoke_others(&ctx.pool, &username, &keep).await
    }
    .await;
    if let Err(e) = saved {
        tracing::error!("own password change of {username} not saved: {e}");
        return crate::py_compat::internal_server_error();
    }
    crate::audit_chain::record(&ctx.pool, &username, &ip, "password_changed", &format!("User '{username}' changed their own password; their other sessions were closed")).await;
    Json(json!({ "success": true })).into_response()
}

async fn session_status(ctx: &AppContext, headers: &HeaderMap, touch: bool) -> Response {
    let token = access_control::session_token(headers).unwrap_or_default();
    match sessions::remaining(&ctx.pool, &token, touch).await {
        Ok(Some(left)) => Json(json!({
            "idle_minutes": left.idle_minutes,
            "expires_in_seconds": left.seconds_left,
            "absolute_seconds_left": left.lifetime_left,
        }))
        .into_response(),
        // the local console passes the access check without a session
        Ok(None) => detail(StatusCode::UNAUTHORIZED, "Not authenticated"),
        Err(e) => {
            tracing::error!("session status failed: {e}");
            crate::py_compat::internal_server_error()
        }
    }
}

/// Time left before the session expires; reading it is not activity.
pub async fn session(State(ctx): State<AppContext>, headers: HeaderMap) -> Response {
    session_status(&ctx, &headers, false).await
}

/// Restarts the idle clock of the session (the user is still there).
pub async fn keepalive(State(ctx): State<AppContext>, headers: HeaderMap) -> Response {
    session_status(&ctx, &headers, true).await
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn sanitize_matches_python() {
        assert_eq!(sanitize("  admin\r\n\x00 "), "admin");
        assert_eq!(sanitize(&"x".repeat(200)).len(), 120);
    }
}
