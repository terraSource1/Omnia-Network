// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Salvatore Lombardo (TerraSource)
//! `/api/security/self-defense/login|bans|locked-accounts` (Admin, reads included:
//! `access_control` prefix `/api/security/self-defense/`). Only literal route paths here: the
//! route-level and area tests read this file. Refusals are `{"detail": code, "code": code,
//! "error": code}` with `invalid_request`, `not_found`, `already_locked` and `last_admin`.
//!
//! Locking or unlocking an Administrator needs the actor's own password in the body
//! (`{"current_password": ...}`, see `reauth`), and the last unlocked Administrator is never
//! locked (security test 2026-11-17, B15). Other accounts need no body, as before.

use super::{apply_update, lift_ban, lock_account_by_admin, refusal, unlock_account, LockOutcome, LoginSettings, MANUAL_LOCK_UNTIL, SECTION};
use crate::audit_chain;
use crate::context::AppContext;
use crate::firewall::client_ip;
use crate::py_compat::internal_server_error;
use crate::security_routes::current_user;
use crate::self_defense_store;
use crate::util_time::now_secs;
use axum::body::Bytes;
use axum::extract::{ConnectInfo, Path, State};
use axum::http::{HeaderMap, StatusCode};
use axum::response::{IntoResponse, Response};
use axum::routing::{delete, get, post};
use axum::{Json, Router};
use serde_json::{json, Value};
use std::net::SocketAddr;

pub fn routes() -> Router<AppContext> {
    Router::new()
        .route("/api/security/self-defense/login", get(get_settings).put(put_settings))
        .route("/api/security/self-defense/bans", get(list_bans))
        .route("/api/security/self-defense/bans/:ip", delete(remove_ban))
        .route("/api/security/self-defense/locked-accounts", get(list_locked))
        .route("/api/security/self-defense/locked-accounts/:username", post(add_lock).delete(remove_lock))
}

fn iso(secs: f64) -> String {
    chrono::DateTime::from_timestamp(secs as i64, 0).unwrap_or_default().to_rfc3339_opts(chrono::SecondsFormat::Secs, true)
}

async fn get_settings(State(ctx): State<AppContext>) -> Json<LoginSettings> {
    Json(ctx.login_defense.settings())
}

async fn put_settings(State(ctx): State<AppContext>, ConnectInfo(peer): ConnectInfo<SocketAddr>, headers: HeaderMap, body: Bytes) -> Response {
    let Ok(Value::Object(map)) = serde_json::from_slice::<Value>(&body) else {
        return refusal(StatusCode::BAD_REQUEST, "invalid_request");
    };
    let Some(next) = apply_update(&ctx.login_defense.settings(), &map) else {
        return refusal(StatusCode::BAD_REQUEST, "invalid_request");
    };
    if let Err(e) = self_defense_store::save(&ctx.pool, SECTION, &next).await {
        tracing::error!("login defence settings not saved: {e}");
        return internal_server_error();
    }
    ctx.login_defense.set_settings(next.clone());
    let actor = current_user(&ctx, peer, &headers, "/api/security/self-defense/login").await;
    let details = serde_json::to_string(&next).unwrap_or_default();
    audit_chain::record(&ctx.pool, &actor, &client_ip(peer.ip(), &headers), "settings_changed:login", &details).await;
    Json(next).into_response()
}

async fn list_bans(State(ctx): State<AppContext>) -> Response {
    let rows: Result<Vec<(String, String, f64, f64, bool)>, _> =
        sqlx::query_as("SELECT ip, reason, since, until, firewall FROM login_bans WHERE until > ? ORDER BY since DESC").bind(now_secs()).fetch_all(&ctx.pool).await;
    match rows {
        Ok(rows) => {
            let bans: Vec<Value> = rows
                .into_iter()
                .map(|(ip, reason, since, until, firewall)| json!({ "ip": ip, "reason": reason, "since": iso(since), "until": iso(until), "firewall": firewall }))
                .collect();
            Json(json!({ "bans": bans })).into_response()
        }
        Err(e) => {
            tracing::error!("bans not read: {e}");
            internal_server_error()
        }
    }
}

async fn remove_ban(State(ctx): State<AppContext>, ConnectInfo(peer): ConnectInfo<SocketAddr>, headers: HeaderMap, Path(ip): Path<String>) -> Response {
    let actor = current_user(&ctx, peer, &headers, "/api/security/self-defense/bans").await;
    match lift_ban(&ctx, ip.trim(), &actor, &client_ip(peer.ip(), &headers), "lifted by an administrator").await {
        Ok(true) => Json(json!({ "status": "removed" })).into_response(),
        Ok(false) => refusal(StatusCode::NOT_FOUND, "not_found"),
        Err(e) => {
            tracing::error!("ban not lifted: {e}");
            internal_server_error()
        }
    }
}

async fn list_locked(State(ctx): State<AppContext>) -> Response {
    let rows: Result<Vec<(String, f64)>, _> =
        sqlx::query_as("SELECT username, until FROM login_account_locks WHERE until > ? ORDER BY until DESC").bind(now_secs()).fetch_all(&ctx.pool).await;
    match rows {
        Ok(rows) => {
            // a lock made by hand has no end: `until` null
            let accounts: Vec<Value> = rows
                .into_iter()
                .map(|(username, until)| json!({ "username": username, "until": (until < MANUAL_LOCK_UNTIL).then(|| iso(until)) }))
                .collect();
            Json(json!({ "accounts": accounts })).into_response()
        }
        Err(e) => {
            tracing::error!("locked accounts not read: {e}");
            internal_server_error()
        }
    }
}

/// An Administrator locks an account by hand (wrong passwords never do, I6): 200 `locked`, 409
/// `already_locked`, 409 `last_admin`.
async fn add_lock(State(ctx): State<AppContext>, ConnectInfo(peer): ConnectInfo<SocketAddr>, headers: HeaderMap, Path(username): Path<String>, body: Bytes) -> Response {
    let username = username.trim();
    if username.is_empty() || username.chars().count() > 120 {
        return refusal(StatusCode::BAD_REQUEST, "invalid_request");
    }
    let actor = current_user(&ctx, peer, &headers, "/api/security/self-defense/locked-accounts").await;
    if actor.eq_ignore_ascii_case(username) {
        // an administrator cannot lock themselves out
        return refusal(StatusCode::BAD_REQUEST, "invalid_request");
    }
    let ip = client_ip(peer.ip(), &headers);
    if let Err(response) = crate::reauth::confirm_for_target(&ctx, &ip, &headers, username, &body).await {
        return response;
    }
    match lock_account_by_admin(&ctx, username, &actor, &ip).await {
        Ok(LockOutcome::Locked) => Json(json!({ "status": "locked" })).into_response(),
        Ok(LockOutcome::AlreadyLocked) => refusal(StatusCode::CONFLICT, "already_locked"),
        Ok(LockOutcome::LastAdministrator) => refusal(StatusCode::CONFLICT, "last_admin"),
        Err(e) => {
            tracing::error!("account not locked: {e}");
            internal_server_error()
        }
    }
}

async fn remove_lock(State(ctx): State<AppContext>, ConnectInfo(peer): ConnectInfo<SocketAddr>, headers: HeaderMap, Path(username): Path<String>, body: Bytes) -> Response {
    let actor = current_user(&ctx, peer, &headers, "/api/security/self-defense/locked-accounts").await;
    let ip = client_ip(peer.ip(), &headers);
    if let Err(response) = crate::reauth::confirm_for_target(&ctx, &ip, &headers, &username, &body).await {
        return response;
    }
    match unlock_account(&ctx, &username, &actor, &ip, "unlocked by an administrator").await {
        Ok(true) => Json(json!({ "status": "removed" })).into_response(),
        Ok(false) => refusal(StatusCode::NOT_FOUND, "not_found"),
        Err(e) => {
            tracing::error!("account not unlocked: {e}");
            internal_server_error()
        }
    }
}
