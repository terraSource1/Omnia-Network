// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Salvatore Lombardo (TerraSource)
//! Re-typing one's own password before acting on an Administrator account (security test
//! 2026-11-17, B15; decision of the user, 2026-11-17): an Administrator or IT Manager may lock,
//! unlock or reset the second factor of an Administrator only with their own current password in
//! the same request (`current_password`). The check takes its attempt from `brute_force` before
//! Argon2 runs, so a wrong password counts as a failed attempt of the address and parallel
//! requests cannot pass the limit. The local console has no password of its own: it must log in.
//!
//! Refusals are `{"detail": code, "code": code, "error": code}`: 400 `current_password_required`,
//! 400 `current_password_wrong`, 403 `session_required`, 429 `too_many_attempts` (Retry-After).

use crate::access_control;
use crate::context::AppContext;
use crate::login_defense::refusal;
use crate::passwords;
use crate::sessions::{self, Validation};
use axum::http::{header, HeaderMap, HeaderValue, StatusCode};
use axum::response::Response;
use serde_json::Value;

/// The field holding the actor's own password.
pub const FIELD: &str = "current_password";

/// Whether `username` (any case variant) is an Administrator.
pub async fn is_administrator(pool: &sqlx::SqlitePool, username: &str) -> Result<bool, sqlx::Error> {
    let found: Option<i64> = sqlx::query_scalar("SELECT 1 FROM users WHERE LOWER(username) = LOWER(?) AND role = 'Administrator' LIMIT 1")
        .bind(username.trim())
        .fetch_optional(pool)
        .await?;
    Ok(found.is_some())
}

/// `current_password` of a JSON object body ("" when the body is empty or holds none).
pub fn password_in(body: &[u8]) -> String {
    serde_json::from_slice::<Value>(body)
        .ok()
        .and_then(|v| v.get(FIELD).and_then(Value::as_str).map(str::to_string))
        .unwrap_or_default()
}

/// The user of the session the request carries (None: no session, e.g. the local console).
pub async fn session_user(ctx: &AppContext, headers: &HeaderMap) -> Option<String> {
    let token = access_control::session_token(headers)?;
    match sessions::validate(&ctx.pool, &token, false).await {
        Ok(Validation::Active(session)) => Some(session.username),
        _ => None,
    }
}

fn too_many(remaining: u64) -> Response {
    let mut response = refusal(StatusCode::TOO_MANY_REQUESTS, "too_many_attempts");
    if let Ok(v) = HeaderValue::from_str(&remaining.max(1).to_string()) {
        response.headers_mut().insert(header::RETRY_AFTER, v);
    }
    response
}

/// Checks that `actor` (the session's user) typed their own password. Err is the answer to give.
pub async fn confirm(ctx: &AppContext, ip: &str, actor: Option<&str>, given: &str) -> Result<(), Response> {
    let Some(actor) = actor else {
        return Err(refusal(StatusCode::FORBIDDEN, "session_required"));
    };
    let given = given.trim();
    if given.is_empty() {
        return Err(refusal(StatusCode::BAD_REQUEST, "current_password_required"));
    }
    // the attempt counts before Argon2 runs (security test 2026-11-17, M4)
    let attempt = ctx.brute_force.reserve_for(ip, actor).map_err(too_many)?;
    let stored: Option<String> = match sqlx::query_scalar("SELECT password FROM users WHERE LOWER(username) = LOWER(?) LIMIT 1").bind(actor).fetch_optional(&ctx.pool).await {
        Ok(stored) => stored,
        Err(e) => {
            ctx.brute_force.release(attempt);
            tracing::error!("re-authentication: lookup failed: {e}");
            return Err(crate::py_compat::internal_server_error());
        }
    };
    if passwords::verify_password_async(given.to_string(), stored).await {
        ctx.brute_force.release(attempt);
        return Ok(());
    }
    crate::audit_chain::record(&ctx.pool, actor, ip, "reauth_failed", &format!("Wrong own password given by '{actor}' to act on an administrator")).await;
    if let Some(response) = crate::login_defense::on_login_failure(ctx, ip, Some(actor)).await.response() {
        return Err(response);
    }
    if attempt.locked_now() {
        return Err(too_many(attempt.lockout_secs()));
    }
    Err(refusal(StatusCode::BAD_REQUEST, "current_password_wrong"))
}

/// [`confirm`] only when `target` is an Administrator; acting on other accounts is unchanged.
pub async fn confirm_for_target(ctx: &AppContext, ip: &str, headers: &HeaderMap, target: &str, body: &[u8]) -> Result<(), Response> {
    match is_administrator(&ctx.pool, target).await {
        Ok(false) => Ok(()),
        Ok(true) => {
            let actor = session_user(ctx, headers).await;
            confirm(ctx, ip, actor.as_deref(), &password_in(body)).await
        }
        Err(e) => {
            tracing::error!("re-authentication: role lookup failed: {e}");
            Err(crate::py_compat::internal_server_error())
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_password_is_read_from_a_json_object_only() {
        assert_eq!(password_in(br#"{"current_password": " pw "}"#), " pw ");
        assert_eq!(password_in(b""), "");
        assert_eq!(password_in(b"[]"), "");
        assert_eq!(password_in(br#"{"current_password": 5}"#), "");
    }
}
