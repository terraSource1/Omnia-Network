// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Salvatore Lombardo (TerraSource)
//! Two-factor authentication routes.
//!
//! - `POST /api/login/2fa {challenge, code}` (public): the second login step; a TOTP code or a
//!   recovery code turns the challenge `/api/login` handed out into a session. Wrong codes count
//!   in `brute_force` like wrong passwords.
//! - `GET /api/auth/2fa/status`, `POST /api/auth/2fa/setup`, `POST /api/auth/2fa/enable {code}`,
//!   `POST /api/auth/2fa/disable {password, code}`: the logged-in user's own second factor.
//! - `POST /api/auth/2fa/reset {username, current_password}` (Admin): clears another user's 2FA,
//!   with an audit entry and a `POLICY_CHANGED` alert. For an Administrator the actor re-types
//!   their own password (`reauth`, security test 2026-11-17, B15).
//! - `GET/PUT /api/auth/2fa/policy {admin_required}`: whether Admins must enrol (PUT is Admin;
//!   switching it off is audited and alerted).
//!
//! Errors answer `{"detail": "<id>"}` with a fixed id the frontend translates.
//!
//! Every code or password check takes its attempt from `brute_force` before it runs, and a login
//! challenge counts its code checks before the code is checked (security test 2026-11-17, M4):
//! requests sent in parallel cannot pass either limit. Passwords are verified on the blocking pool
//! behind the hashing semaphore (M6).

use crate::access_control::{self, Level};
use crate::alert_channel_routes::{policy_changed, PolicyChange};
use crate::auth_routes::{detail, locked_response};
use crate::brute_force::Attempt;
use crate::context::AppContext;
use crate::firewall::client_ip;
use crate::sessions::{self, Session, Validation};
use crate::two_factor::{self, CodeCheck, EnableOutcome};
use crate::validation::{optional, parse_body, required, text, Field, Kind};
use crate::{passwords, totp};
use axum::body::Bytes;
use axum::extract::{ConnectInfo, State};
use axum::http::{HeaderMap, StatusCode};
use axum::response::{IntoResponse, Response};
use axum::Json;
use serde_json::json;
use std::net::SocketAddr;

const CONSOLE_ACTOR: &str = "local console";

fn internal(e: sqlx::Error) -> Response {
    tracing::error!("2FA database error: {e}");
    detail(StatusCode::INTERNAL_SERVER_ERROR, "Internal Server Error")
}

async fn session(ctx: &AppContext, headers: &HeaderMap) -> Option<Session> {
    let token = access_control::session_token(headers)?;
    match sessions::validate(&ctx.pool, &token, false).await {
        Ok(Validation::Active(session)) => Some(session),
        _ => None,
    }
}

/// The logged-in user, or the 401 the local console gets here (it has no account to protect).
async fn user_or_401(ctx: &AppContext, headers: &HeaderMap) -> Result<Session, Response> {
    session(ctx, headers).await.ok_or_else(|| detail(StatusCode::UNAUTHORIZED, "not_authenticated"))
}

/// A wrong code or password, already counted by its reserved `attempt`: recorded like a failed
/// login (and towards the ban). Returns the answer to give when it bans or locks the IP.
async fn failed_attempt(ctx: &AppContext, ip: &str, username: &str, event: &str, attempt: &Attempt) -> Option<Response> {
    ctx.audit.record(event, &format!("Wrong second factor for user '{username}'"), ip);
    ctx.threats.record_auth_failure(ip, username, "Web Login 2FA").await;
    if let Some(response) = crate::login_defense::on_login_failure(ctx, ip, Some(username)).await.response() {
        return Some(response);
    }
    attempt.locked_now().then(|| {
        let secs = attempt.lockout_secs();
        locked_response(format!("Too many failed attempts. IP address temporarily blocked for {} minutes.", secs / 60), secs)
    })
}

fn locked_answer(remaining: u64) -> Response {
    locked_response(
        format!("Troppi tentativi falliti. Accesso temporaneamente bloccato per motivi di sicurezza ({remaining}s rimanenti)."),
        remaining,
    )
}

fn locked(ctx: &AppContext, ip: &str) -> Option<Response> {
    let (locked, remaining) = ctx.brute_force.is_locked(ip);
    locked.then(|| locked_answer(remaining))
}

/// Takes the attempt of a check of `username`'s code or password, or the 429 to answer.
fn reserve(ctx: &AppContext, ip: &str, username: &str) -> Result<Attempt, Response> {
    ctx.brute_force.reserve_for(ip, username).map_err(locked_answer)
}

pub async fn login_second_step(
    State(ctx): State<AppContext>,
    ConnectInfo(peer): ConnectInfo<SocketAddr>,
    headers: HeaderMap,
    body: Bytes,
) -> Response {
    let body = match parse_body(&body, &[required("challenge"), required("code")]) {
        Ok(body) => body,
        Err(response) => return response,
    };
    let ip = client_ip(peer.ip(), &headers);
    if let Some(response) = locked(&ctx, &ip) {
        return response;
    }
    let (challenge, code) = (text(&body, "challenge"), text(&body, "code"));
    let now = totp::now_secs();
    // one of the challenge's code checks is taken before the code is checked
    let Some((username, _role)) = two_factor::claim_challenge(&challenge, &ip, now) else {
        ctx.brute_force.record_failure(&ip);
        return detail(StatusCode::UNAUTHORIZED, "challenge_invalid");
    };
    if let Some(response) = crate::login_defense::refuse_locked_account(&ctx, &ip, &username) {
        return response;
    }
    let attempt = match reserve(&ctx, &ip, &username) {
        Ok(attempt) => attempt,
        Err(response) => return response,
    };
    let check = match two_factor::verify_code(&ctx.pool, &username, &code, now).await {
        Ok(check) => check,
        Err(e) => {
            ctx.brute_force.release(attempt);
            return internal(e);
        }
    };
    if check == CodeCheck::Invalid {
        if let Some(response) = failed_attempt(&ctx, &ip, &username, "LOGIN_2FA_FAILED", &attempt).await {
            return response;
        }
        return detail(StatusCode::UNAUTHORIZED, "invalid_code");
    }
    two_factor::consume_challenge(&challenge);
    // forgets this user's failures from the address, never those of other names (A2)
    ctx.brute_force.succeed(attempt);
    if check == CodeCheck::RecoveryCode {
        ctx.audit.record("LOGIN_2FA_RECOVERY_CODE", &format!("User '{username}' signed in with a recovery code"), &ip);
    }
    match crate::auth_routes::complete_two_factor_login(&ctx, &ip, &username, &headers).await {
        Ok(Some(response)) => response,
        Ok(None) => detail(StatusCode::UNAUTHORIZED, "challenge_invalid"),
        Err(e) => internal(e),
    }
}

async fn status_json(ctx: &AppContext, user: &Session) -> Result<serde_json::Value, sqlx::Error> {
    let status = two_factor::status(&ctx.pool, &user.username).await?;
    let policy = two_factor::admin_required(&ctx.pool).await?;
    let is_admin = access_control::role_level(&user.role) >= Level::Admin;
    Ok(json!({
        "enabled": status.enabled,
        "recovery_codes_left": status.recovery_codes_left,
        "required": is_admin && policy,
        "admin_required": policy,
    }))
}

pub async fn status(State(ctx): State<AppContext>, headers: HeaderMap) -> Response {
    let user = match user_or_401(&ctx, &headers).await {
        Ok(user) => user,
        Err(response) => return response,
    };
    match status_json(&ctx, &user).await {
        Ok(body) => Json(body).into_response(),
        Err(e) => internal(e),
    }
}

pub async fn setup(State(ctx): State<AppContext>, ConnectInfo(peer): ConnectInfo<SocketAddr>, headers: HeaderMap) -> Response {
    let user = match user_or_401(&ctx, &headers).await {
        Ok(user) => user,
        Err(response) => return response,
    };
    let secret = match two_factor::start_setup(&ctx.pool, &user.username).await {
        Ok(Some(secret)) => secret,
        Ok(None) => return detail(StatusCode::CONFLICT, "two_factor_already_enabled"),
        Err(e) => return internal(e),
    };
    let uri = totp::otpauth_uri(&user.username, &secret);
    let qr_svg = match totp::qr_svg(&uri) {
        Ok(svg) => svg,
        Err(e) => {
            tracing::error!("QR code not drawn: {e}");
            String::new()
        }
    };
    ctx.audit.record("2FA_SETUP_STARTED", &format!("User '{}' started two-factor enrolment", user.username), &client_ip(peer.ip(), &headers));
    Json(json!({ "secret": totp::base32(&secret), "otpauth_uri": uri, "qr_svg": qr_svg })).into_response()
}

pub async fn enable(State(ctx): State<AppContext>, ConnectInfo(peer): ConnectInfo<SocketAddr>, headers: HeaderMap, body: Bytes) -> Response {
    let user = match user_or_401(&ctx, &headers).await {
        Ok(user) => user,
        Err(response) => return response,
    };
    let body = match parse_body(&body, &[required("code")]) {
        Ok(body) => body,
        Err(response) => return response,
    };
    let ip = client_ip(peer.ip(), &headers);
    let attempt = match reserve(&ctx, &ip, &user.username) {
        Ok(attempt) => attempt,
        Err(response) => return response,
    };
    match two_factor::enable(&ctx.pool, &user.username, &text(&body, "code"), totp::now_secs()).await {
        Ok(EnableOutcome::Enabled(codes)) => {
            ctx.brute_force.release(attempt);
            ctx.audit.record("2FA_ENABLED", &format!("Two-factor authentication enabled for user '{}'", user.username), &ip);
            Json(json!({ "enabled": true, "recovery_codes": codes })).into_response()
        }
        Ok(EnableOutcome::NoPendingSetup) => {
            ctx.brute_force.release(attempt);
            detail(StatusCode::CONFLICT, "no_pending_setup")
        }
        Ok(EnableOutcome::WrongCode) => match failed_attempt(&ctx, &ip, &user.username, "2FA_ENABLE_FAILED", &attempt).await {
            Some(response) => response,
            None => detail(StatusCode::BAD_REQUEST, "invalid_code"),
        },
        Err(e) => {
            ctx.brute_force.release(attempt);
            internal(e)
        }
    }
}

pub async fn disable(State(ctx): State<AppContext>, ConnectInfo(peer): ConnectInfo<SocketAddr>, headers: HeaderMap, body: Bytes) -> Response {
    let user = match user_or_401(&ctx, &headers).await {
        Ok(user) => user,
        Err(response) => return response,
    };
    let body = match parse_body(&body, &[required("password"), required("code")]) {
        Ok(body) => body,
        Err(response) => return response,
    };
    let ip = client_ip(peer.ip(), &headers);
    if let Some(response) = locked(&ctx, &ip) {
        return response;
    }
    let result = async {
        if access_control::role_level(&user.role) >= Level::Admin && two_factor::admin_required(&ctx.pool).await? {
            return Ok(Err(detail(StatusCode::CONFLICT, "two_factor_required_for_admins")));
        }
        // the attempt counts before Argon2 runs (M4)
        let attempt = match reserve(&ctx, &ip, &user.username) {
            Ok(attempt) => attempt,
            Err(response) => return Ok(Err(response)),
        };
        let checked = async {
            let stored: Option<String> = sqlx::query_scalar("SELECT password FROM users WHERE LOWER(username) = LOWER(?)")
                .bind(&user.username)
                .fetch_optional(&ctx.pool)
                .await?;
            // on the blocking pool behind the hashing semaphore, never on the request thread (M6)
            let password_ok = passwords::verify_password_async(text(&body, "password").trim().to_string(), stored).await;
            // the code is checked (and a recovery code used up) only behind the right password
            Ok::<_, sqlx::Error>(password_ok && two_factor::verify_code(&ctx.pool, &user.username, &text(&body, "code"), totp::now_secs()).await? != CodeCheck::Invalid)
        }
        .await;
        let code_ok = match checked {
            Ok(code_ok) => code_ok,
            Err(e) => {
                ctx.brute_force.release(attempt);
                return Err(e);
            }
        };
        if !code_ok {
            return Ok(Err(failed_attempt(&ctx, &ip, &user.username, "2FA_DISABLE_FAILED", &attempt)
                .await
                .unwrap_or_else(|| detail(StatusCode::UNAUTHORIZED, "invalid_credentials"))));
        }
        ctx.brute_force.release(attempt);
        two_factor::remove(&ctx.pool, &user.username).await?;
        Ok::<_, sqlx::Error>(Ok(()))
    }
    .await;
    match result {
        Ok(Ok(())) => {
            ctx.audit.record("2FA_DISABLED", &format!("Two-factor authentication disabled by user '{}'", user.username), &ip);
            Json(json!({ "enabled": false })).into_response()
        }
        Ok(Err(response)) => response,
        Err(e) => internal(e),
    }
}

/// Admin action: clears the second factor of another user (lost phone). Your own goes through disable.
pub async fn reset(State(ctx): State<AppContext>, ConnectInfo(peer): ConnectInfo<SocketAddr>, headers: HeaderMap, raw: Bytes) -> Response {
    let body = match parse_body(&raw, &[required("username"), optional("current_password")]) {
        Ok(body) => body,
        Err(response) => return response,
    };
    let actor = session(&ctx, &headers).await.map_or_else(|| CONSOLE_ACTOR.to_string(), |s| s.username);
    let target = text(&body, "username").trim().to_string();
    if target.is_empty() {
        return detail(StatusCode::BAD_REQUEST, "username_required");
    }
    if target.eq_ignore_ascii_case(&actor) {
        return detail(StatusCode::BAD_REQUEST, "use_disable_for_own_account");
    }
    let exists: Result<Option<String>, _> =
        sqlx::query_scalar("SELECT username FROM users WHERE LOWER(username) = LOWER(?)").bind(&target).fetch_optional(&ctx.pool).await;
    let username = match exists {
        Ok(Some(username)) => username,
        Ok(None) => return detail(StatusCode::NOT_FOUND, "user_not_found"),
        Err(e) => return internal(e),
    };
    // an Administrator's second factor: the actor re-types their own password (B15)
    if let Err(response) = crate::reauth::confirm_for_target(&ctx, &client_ip(peer.ip(), &headers), &headers, &username, &raw).await {
        return response;
    }
    match two_factor::remove(&ctx.pool, &username).await {
        Ok(removed) => {
            let change = PolicyChange {
                actor,
                client_ip: client_ip(peer.ip(), &headers),
                details: format!("Two-factor authentication of user '{username}' reset by an administrator"),
                severity: "HIGH",
            };
            policy_changed(&ctx, change, None);
            Json(json!({ "reset": removed, "username": username })).into_response()
        }
        Err(e) => internal(e),
    }
}

pub async fn get_policy(State(ctx): State<AppContext>) -> Response {
    match two_factor::admin_required(&ctx.pool).await {
        Ok(required) => Json(json!({ "admin_required": required })).into_response(),
        Err(e) => internal(e),
    }
}

const POLICY_FIELDS: [Field; 1] = [required("admin_required").kind(Kind::Bool)];

pub async fn set_policy(State(ctx): State<AppContext>, ConnectInfo(peer): ConnectInfo<SocketAddr>, headers: HeaderMap, body: Bytes) -> Response {
    let body = match parse_body(&body, &POLICY_FIELDS) {
        Ok(body) => body,
        Err(response) => return response,
    };
    let required = body.get("admin_required").and_then(serde_json::Value::as_bool).unwrap_or(true);
    let actor = session(&ctx, &headers).await.map_or_else(|| CONSOLE_ACTOR.to_string(), |s| s.username);
    let ip = client_ip(peer.ip(), &headers);
    let before = match two_factor::admin_required(&ctx.pool).await {
        Ok(before) => before,
        Err(e) => return internal(e),
    };
    if let Err(e) = two_factor::set_admin_required(&ctx.pool, required).await {
        return internal(e);
    }
    crate::audit_chain::chain(&ctx.pool, &actor, &ip, "settings_changed:2fa_policy", &format!("Two-factor authentication required for administrators: {required}")).await;
    if before && !required {
        let details = "Two-factor authentication is no longer required for administrators".to_string();
        policy_changed(&ctx, PolicyChange { actor, client_ip: ip, details, severity: "HIGH" }, None);
    } else if before != required {
        ctx.audit.record("2FA_POLICY_CHANGED", &format!("Two-factor authentication required for administrators (by {actor})"), &ip);
    }
    Json(json!({ "admin_required": required })).into_response()
}
