// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Salvatore Lombardo (TerraSource)
//! Invitation routes (session 4j, store in `user_invites.rs`).
//!
//! Administrator (`/api/user-invites`, Admin for every method in `access_control`):
//! - `GET /api/user-invites` → `{items: [{id, username, role, scope, assigned_location,
//!   assigned_department, created_by, created_at, expires_at, expired, used_at, used_ip}],
//!   ttl_hours}`: the waiting invites and those used in the last 30 days (when and from where).
//! - `POST /api/user-invites {username, role="Worker", scope="Global", assigned_location="",
//!   assigned_department="Tutti", origin?, current_password?}` → 201 with the link (below). An
//!   Administrator account is invited only with the caller's own password (as editing one).
//! - `POST /api/user-invites/:id/renew {origin?}`: new token, 48 h more, the old link stops working.
//! - `DELETE /api/user-invites/:id`: revoked, the link stops working.
//!
//! The link answer `{id, username, role, expires_at, link_path, link, qr_svg}`: `link_path` is
//! `/invite.html#<token>` (the token in the fragment never reaches a server log or a Referer);
//! `link` and its QR code need `origin`, the address the Administrator's browser uses
//! (`location.origin`). The token is in this answer only, never stored.
//!
//! Public (`/api/invite/`, rate limited like the login: each request takes a `brute_force` attempt,
//! an unknown token or a wrong code keeps it and counts towards the ban of `login_defense`):
//! - `POST /api/invite/check {token}` → `{username, role, scope, assigned_location, expires_at}`
//! - `POST /api/invite/two-factor {token}` → `{secret, otpauth_uri, qr_svg}` (TOTP enrolment)
//! - `POST /api/invite/accept {token, password, code}` → `{success, username, recovery_codes}`;
//!   the code is checked before the password is hashed (Argon2 is the slow part), the address it
//!   came from is kept with the invite and written to the audit entry.
//!
//! Refusals answer `{"detail": "<id>"}`: 404 `invite_invalid`, 410 `invite_used` /
//! `invite_expired` / `invite_revoked` / `invite_replaced` (the link of an invite renewed since: no
//! failed attempt is counted), 400 `weak_password` (with reasons) / `invalid_code` /
//! `invalid_username` / `invalid_role` / `invalid_scope` / `site_required`, 409 `user_exists` /
//! `invite_pending` / `no_pending_setup` / `too_many_invites`, 429 `too_many_attempts`.
//! Created, accepted, renewed and revoked invites are written to the security audit chain.

use crate::auth_routes::{detail, locked_response};
use crate::context::AppContext;
use crate::firewall::client_ip;
use crate::user_invites::{self, AcceptOutcome, CreateError, Created, Invite, Lookup, NewInvite};
use crate::validation::{optional, parse_body, required, text};
use crate::{passwords, totp};
use axum::body::Bytes;
use axum::extract::{ConnectInfo, Path, State};
use axum::http::{header, HeaderValue, StatusCode};
use axum::http::HeaderMap;
use axum::response::{IntoResponse, Response};
use axum::Json;
use serde_json::{json, Value};
use std::net::SocketAddr;

const CONSOLE_ACTOR: &str = "local console";
/// A token longer than this is no token of ours (43 characters): refused before any lookup.
const TOKEN_MAX: usize = 128;
const ORIGIN_MAX: usize = 255;
/// The page that accepts an invite; the token follows `#`.
pub const INVITE_PAGE: &str = "/invite.html";

fn now() -> i64 {
    crate::util_time::now_secs() as i64
}

fn internal(e: sqlx::Error) -> Response {
    tracing::error!("invite database error: {e}");
    detail(StatusCode::INTERNAL_SERVER_ERROR, "Internal Server Error")
}

/// An answer that carries a token or a secret: never kept by a cache.
fn no_store(status: StatusCode, body: Value) -> Response {
    let mut response = (status, Json(body)).into_response();
    response.headers_mut().insert(header::CACHE_CONTROL, HeaderValue::from_static("no-store"));
    response
}

fn locked_answer(remaining: u64) -> Response {
    locked_response("too_many_attempts".to_string(), remaining)
}

/// `scheme://host[:port]` as the browser names it, or None.
fn link_origin(raw: &str) -> Option<String> {
    let origin = raw.trim().trim_end_matches('/');
    let rest = origin.strip_prefix("https://").or_else(|| origin.strip_prefix("http://"))?;
    let plain = !rest.is_empty() && rest.chars().all(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '-' | ':' | '[' | ']'));
    (plain && origin.len() <= ORIGIN_MAX).then(|| origin.to_string())
}

fn link_answer(created: &Created, username: &str, role: &str, origin: &str) -> Value {
    let link_path = format!("{INVITE_PAGE}#{}", created.token);
    let link = link_origin(origin).map(|o| format!("{o}{link_path}"));
    let qr_svg = link.as_deref().and_then(|l| totp::qr_svg(l).map_err(|e| tracing::error!("invite QR not drawn: {e}")).ok());
    json!({
        "id": created.id,
        "username": username,
        "role": role,
        "expires_at": created.expires_at,
        "link_path": link_path,
        "link": link,
        "qr_svg": qr_svg.unwrap_or_default(),
    })
}

fn until_text(expires_at: i64) -> String {
    chrono::DateTime::from_timestamp(expires_at, 0).map(|d| d.format("%Y-%m-%d %H:%M UTC").to_string()).unwrap_or_default()
}

async fn actor(ctx: &AppContext, headers: &HeaderMap) -> String {
    crate::user_language::session_user(ctx, headers).await.unwrap_or_else(|_| CONSOLE_ACTOR.to_string())
}

// ---------------------------------------------------------------- Administrator

pub async fn list(State(ctx): State<AppContext>) -> Response {
    let now = now();
    let invites = match user_invites::list(&ctx.pool, now).await {
        Ok(invites) => invites,
        Err(e) => return internal(e),
    };
    let items: Vec<Value> = invites
        .into_iter()
        .map(|i| {
            json!({
                "id": i.id, "username": i.username, "role": i.role, "scope": i.scope,
                "assigned_location": i.assigned_location, "assigned_department": i.assigned_department,
                "created_by": i.created_by, "created_at": i.created_at, "expires_at": i.expires_at,
                "expired": i.used_at.is_none() && i.expires_at <= now,
                "used_at": i.used_at, "used_ip": i.used_ip,
            })
        })
        .collect();
    Json(json!({ "items": items, "ttl_hours": user_invites::TTL_SECS / 3600 })).into_response()
}

const CREATE_FIELDS: [crate::validation::Field; 7] = [
    required("username"),
    required("role").or("\"Worker\""),
    required("scope").or("\"Global\""),
    required("assigned_location").or("\"\""),
    required("assigned_department").or("\"Tutti\""),
    optional("origin"),
    optional("current_password"),
];

/// The invite the body asks for, checked like a user of `POST /api/users`.
fn new_invite(body: &Value) -> Result<NewInvite, Response> {
    let username = text(body, "username").trim().to_string();
    if !user_invites::valid_username(&username) {
        return Err(detail(StatusCode::BAD_REQUEST, "invalid_username"));
    }
    let department = text(body, "assigned_department").trim().to_string();
    let new = NewInvite {
        username,
        role: text(body, "role"),
        scope: text(body, "scope"),
        assigned_location: text(body, "assigned_location").trim().to_string(),
        assigned_department: if department.is_empty() { "Tutti".to_string() } else { department },
    };
    let user = json!({ "role": new.role, "scope": new.scope, "assigned_location": new.assigned_location, "allowed_areas": [] });
    crate::settings_routes::validate_user(&user)?;
    Ok(new)
}

pub async fn create(State(ctx): State<AppContext>, ConnectInfo(peer): ConnectInfo<SocketAddr>, headers: HeaderMap, body: Bytes) -> Response {
    let body = match parse_body(&body, &CREATE_FIELDS) {
        Ok(body) => body,
        Err(response) => return response,
    };
    let new = match new_invite(&body) {
        Ok(new) => new,
        Err(response) => return response,
    };
    // an Administrator account only with the caller's own password, as when one is edited (B15)
    if new.role == "Administrator" {
        if let Some(refusal) = crate::settings_routes::admin_change_refusal(&ctx, peer, &headers, &text(&body, "current_password")).await {
            return refusal;
        }
    }
    let by = actor(&ctx, &headers).await;
    let created = match user_invites::create(&ctx.pool, &new, &by, now()).await {
        Ok(Ok(created)) => created,
        Ok(Err(CreateError::UserExists)) => return detail(StatusCode::CONFLICT, "user_exists"),
        Ok(Err(CreateError::PendingExists)) => return detail(StatusCode::CONFLICT, "invite_pending"),
        Ok(Err(CreateError::TooManyPending)) => return detail(StatusCode::CONFLICT, "too_many_invites"),
        Err(e) => return internal(e),
    };
    let ip = client_ip(peer.ip(), &headers);
    let what = format!("Invite #{} for '{}' with role '{}' created, valid until {}", created.id, new.username, new.role, until_text(created.expires_at));
    crate::audit_chain::record(&ctx.pool, &by, &ip, "user_invite_created", &what).await;
    no_store(StatusCode::CREATED, link_answer(&created, &new.username, &new.role, &text(&body, "origin")))
}

pub async fn renew(State(ctx): State<AppContext>, ConnectInfo(peer): ConnectInfo<SocketAddr>, headers: HeaderMap, Path(id): Path<i64>, body: Bytes) -> Response {
    let origin = if body.iter().all(u8::is_ascii_whitespace) {
        String::new()
    } else {
        match parse_body(&body, &[optional("origin")]) {
            Ok(body) => text(&body, "origin"),
            Err(response) => return response,
        }
    };
    let role: Option<String> = match sqlx::query_scalar("SELECT role FROM user_invites WHERE id = ?").bind(id).fetch_optional(&ctx.pool).await {
        Ok(role) => role,
        Err(_) => None,
    };
    // renewing an Administrator invite hands out a new working link: the caller's password too
    if role.as_deref() == Some("Administrator") {
        let own = parse_body(&body, &[optional("current_password")]).map(|b| text(&b, "current_password")).unwrap_or_default();
        if let Some(refusal) = crate::settings_routes::admin_change_refusal(&ctx, peer, &headers, &own).await {
            return refusal;
        }
    }
    let (username, created) = match user_invites::renew(&ctx.pool, id, now()).await {
        Ok(Some(renewed)) => renewed,
        Ok(None) => return detail(StatusCode::NOT_FOUND, "invite_not_found"),
        Err(e) => return internal(e),
    };
    let (by, ip) = (actor(&ctx, &headers).await, client_ip(peer.ip(), &headers));
    let what = format!("Invite #{id} for '{username}' renewed with a new link, valid until {}", until_text(created.expires_at));
    crate::audit_chain::record(&ctx.pool, &by, &ip, "user_invite_renewed", &what).await;
    no_store(StatusCode::OK, link_answer(&created, &username, role.as_deref().unwrap_or_default(), &origin))
}

pub async fn revoke(State(ctx): State<AppContext>, ConnectInfo(peer): ConnectInfo<SocketAddr>, headers: HeaderMap, Path(id): Path<i64>) -> Response {
    let username = match user_invites::revoke(&ctx.pool, id, now()).await {
        Ok(Some(username)) => username,
        Ok(None) => return detail(StatusCode::NOT_FOUND, "invite_not_found"),
        Err(e) => return internal(e),
    };
    let (by, ip) = (actor(&ctx, &headers).await, client_ip(peer.ip(), &headers));
    crate::audit_chain::record(&ctx.pool, &by, &ip, "user_invite_revoked", &format!("Invite #{id} for '{username}' revoked")).await;
    Json(json!({ "success": true })).into_response()
}

// ---------------------------------------------------------------- public (the invited colleague)

/// The valid invite `token` names. Every lookup takes an attempt of the address first; an unknown
/// token keeps it (a guess) and counts towards the ban, any real token gives it back.
async fn invite_of(ctx: &AppContext, ip: &str, token: &str) -> Result<Invite, Response> {
    let attempt = ctx.brute_force.reserve(ip).map_err(locked_answer)?;
    let token = token.trim();
    let found = if token.is_empty() || token.len() > TOKEN_MAX { Ok(Lookup::Unknown) } else { user_invites::lookup(&ctx.pool, token, now()).await };
    match found {
        Ok(Lookup::Valid(invite)) => {
            ctx.brute_force.release(attempt);
            Ok(invite)
        }
        Ok(Lookup::Unknown) => {
            ctx.audit.record("INVITE_TOKEN_INVALID", "Unknown invite link used", ip);
            if let Some(response) = crate::login_defense::on_login_failure(ctx, ip, None).await.response() {
                return Err(response);
            }
            if attempt.locked_now() {
                return Err(locked_answer(attempt.lockout_secs()));
            }
            Err(detail(StatusCode::NOT_FOUND, "invite_invalid"))
        }
        Ok(other) => {
            ctx.brute_force.release(attempt);
            Err(detail(StatusCode::GONE, other.refusal().unwrap_or("invite_invalid")))
        }
        Err(e) => {
            ctx.brute_force.release(attempt);
            Err(internal(e))
        }
    }
}

fn token_body(body: &Bytes) -> Result<Value, Response> {
    parse_body(body, &[required("token")])
}

pub async fn check(State(ctx): State<AppContext>, ConnectInfo(peer): ConnectInfo<SocketAddr>, headers: HeaderMap, body: Bytes) -> Response {
    let body = match token_body(&body) {
        Ok(body) => body,
        Err(response) => return response,
    };
    let ip = client_ip(peer.ip(), &headers);
    match invite_of(&ctx, &ip, &text(&body, "token")).await {
        Ok(i) => no_store(
            StatusCode::OK,
            json!({ "username": i.username, "role": i.role, "scope": i.scope, "assigned_location": i.assigned_location, "expires_at": i.expires_at }),
        ),
        Err(response) => response,
    }
}

pub async fn two_factor(State(ctx): State<AppContext>, ConnectInfo(peer): ConnectInfo<SocketAddr>, headers: HeaderMap, body: Bytes) -> Response {
    let body = match token_body(&body) {
        Ok(body) => body,
        Err(response) => return response,
    };
    let ip = client_ip(peer.ip(), &headers);
    let invite = match invite_of(&ctx, &ip, &text(&body, "token")).await {
        Ok(invite) => invite,
        Err(response) => return response,
    };
    let secret = match user_invites::start_two_factor(&ctx.pool, invite.id).await {
        Ok(secret) => secret,
        Err(e) => return internal(e),
    };
    let uri = totp::otpauth_uri(&invite.username, &secret);
    let qr_svg = totp::qr_svg(&uri).unwrap_or_else(|e| {
        tracing::error!("QR code not drawn: {e}");
        String::new()
    });
    no_store(StatusCode::OK, json!({ "secret": totp::base32(&secret), "otpauth_uri": uri, "qr_svg": qr_svg }))
}

pub async fn accept(State(ctx): State<AppContext>, ConnectInfo(peer): ConnectInfo<SocketAddr>, headers: HeaderMap, body: Bytes) -> Response {
    let body = match parse_body(&body, &[required("token"), required("password"), required("code")]) {
        Ok(body) => body,
        Err(response) => return response,
    };
    let ip = client_ip(peer.ip(), &headers);
    let token = text(&body, "token");
    let invite = match invite_of(&ctx, &ip, &token).await {
        Ok(invite) => invite,
        Err(response) => return response,
    };
    let password = text(&body, "password");
    if let Err(response) = crate::password_policy::ensure_strong(&ctx.pool, &password, &invite.username).await {
        return response;
    }
    // the code check counts like a second factor at the login; it comes before the slow hash
    let attempt = match ctx.brute_force.reserve_for(&ip, &invite.username) {
        Ok(attempt) => attempt,
        Err(remaining) => return locked_answer(remaining),
    };
    let outcome = match user_invites::verify_code(&ctx.pool, &invite, &text(&body, "code"), now()).await {
        Ok(Ok(verified)) => match passwords::hash_password_async(password).await {
            Some(hash) => user_invites::accept(&ctx.pool, &invite, &token, &verified, &hash, &ip, now()).await,
            None => {
                ctx.brute_force.release(attempt);
                return detail(StatusCode::INTERNAL_SERVER_ERROR, "Internal Server Error");
            }
        },
        Ok(Err(refused)) => Ok(refused),
        Err(e) => Err(e),
    };
    let outcome = match outcome {
        Ok(outcome) => outcome,
        Err(e) => {
            ctx.brute_force.release(attempt);
            return internal(e);
        }
    };
    match outcome {
        AcceptOutcome::Accepted(codes) => {
            ctx.brute_force.succeed(attempt);
            let what = format!(
                "Invite #{} accepted from {ip}: user '{}' created with role '{}', two-step verification on",
                invite.id, invite.username, invite.role
            );
            crate::audit_chain::record(&ctx.pool, &invite.username, &ip, "user_invite_accepted", &what).await;
            no_store(StatusCode::OK, json!({ "success": true, "username": invite.username, "recovery_codes": codes }))
        }
        AcceptOutcome::WrongCode => {
            ctx.audit.record("INVITE_2FA_FAILED", &format!("Wrong two-step code while accepting the invite for '{}'", invite.username), &ip);
            if let Some(response) = crate::login_defense::on_login_failure(&ctx, &ip, None).await.response() {
                return response;
            }
            if attempt.locked_now() {
                return locked_answer(attempt.lockout_secs());
            }
            detail(StatusCode::BAD_REQUEST, "invalid_code")
        }
        other => {
            ctx.brute_force.release(attempt);
            match other {
                AcceptOutcome::NoPendingSetup => detail(StatusCode::CONFLICT, "no_pending_setup"),
                AcceptOutcome::UserExists => detail(StatusCode::CONFLICT, "user_exists"),
                _ => detail(StatusCode::GONE, "invite_used"),
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn only_a_plain_browser_origin_makes_a_link() {
        assert_eq!(link_origin("http://192.168.1.10:8000").as_deref(), Some("http://192.168.1.10:8000"));
        assert_eq!(link_origin("https://omnia.lan/").as_deref(), Some("https://omnia.lan"));
        assert_eq!(link_origin("https://[::1]:8443").as_deref(), Some("https://[::1]:8443"));
        for bad in ["", "omnia.lan", "javascript:alert(1)", "http://", "http://a/b", "http://a\"onload", "ftp://a"] {
            assert_eq!(link_origin(bad), None, "{bad}");
        }
    }

    #[test]
    fn the_link_keeps_the_token_in_the_fragment() {
        let created = Created { id: 7, token: "tok_EN-123".into(), expires_at: 0 };
        let answer = link_answer(&created, "anna", "Worker", "http://omnia.lan:8000");
        assert_eq!(answer["link_path"], "/invite.html#tok_EN-123");
        assert_eq!(answer["link"], "http://omnia.lan:8000/invite.html#tok_EN-123");
        assert!(answer["qr_svg"].as_str().unwrap_or_default().starts_with("<?xml") || answer["qr_svg"].as_str().unwrap_or_default().contains("<svg"));
        let no_origin = link_answer(&created, "anna", "Worker", "");
        assert!(no_origin["link"].is_null());
        assert_eq!(no_origin["qr_svg"], "");
    }
}
