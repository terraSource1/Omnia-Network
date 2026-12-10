// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Salvatore Lombardo (TerraSource)
//! What Omnia shows after the first run, by installation kind (session 4j).
//!
//! - `GET /api/system/first-steps` (Read): `{install_kind, steps: [{id, done}], hidden, can_switch, menu}`
//!   (`menu`: the simplified menu's entries of a private installation, else null).
//!   A company gets five first steps (sites and sector, colleagues, servers and PCs, first scan,
//!   e-mail or Telegram alerts), a private installation three (scan, connect your PC, Telegram
//!   alerts). Each `done` is read from the data itself, so a step done elsewhere counts too; a
//!   table that does not exist yet counts as "not done".
//! - `PUT /api/system/first-steps {hidden}` (Admin): hides or shows the company checklist again.
//! - `PUT /api/system/install-kind {install_kind: "company", organization_name}` (Admin): a
//!   private installation becomes a company one (full menu, first steps). The organisation name is
//!   the one of the NIS2 documents, as in the setup; it is not branding (paid packs only, 4g).
//!   `{install_kind: "private"}` goes back (ADR 0001, section 10): no name is needed, the stored
//!   one is kept (never shown while the installation is private) so a second switch can offer it.
//!
//! An installation from before session 20a has no `install_kind`: it is a company.

use crate::auth_routes::detail;
use crate::context::AppContext;
use crate::firewall::client_ip;
use crate::validation::{dict_body, optional, parse_body, required, text, Field};
use axum::body::Bytes;
use axum::extract::{ConnectInfo, State};
use axum::http::{HeaderMap, StatusCode};
use axum::response::{IntoResponse, Response};
use axum::Json;
use serde_json::{json, Value};
use sqlx::SqlitePool;
use std::net::SocketAddr;

pub const KIND_KEY: &str = "install_kind";
const HIDDEN_KEY: &str = "first_steps_hidden";
const ORGANIZATION_CHARS: (usize, usize) = (2, 120);

/// The steps, in the order the home page shows them.
pub const COMPANY_STEPS: [&str; 5] = ["sites", "colleagues", "agents", "first_scan", "alerts"];
pub const PRIVATE_STEPS: [&str; 3] = ["first_scan", "agents", "alerts"];

async fn setting(pool: &SqlitePool, key: &str) -> Result<Option<String>, sqlx::Error> {
    sqlx::query_scalar("SELECT value FROM system_settings WHERE key = ? LIMIT 1").bind(key).fetch_optional(pool).await.map(Option::flatten)
}

async fn put_setting(conn: &mut sqlx::SqliteConnection, key: &str, value: &str) -> Result<(), sqlx::Error> {
    sqlx::query("INSERT OR REPLACE INTO system_settings (key, value) VALUES (?, ?)").bind(key).bind(value).execute(conn).await.map(|_| ())
}

/// "private" or "company" (also for an installation that never stored a kind).
pub async fn install_kind(pool: &SqlitePool) -> Result<&'static str, sqlx::Error> {
    Ok(if setting(pool, KIND_KEY).await?.as_deref() == Some("private") { "private" } else { "company" })
}

/// Whether `sql` finds a row; an error (a table not created yet) is "no".
async fn exists(pool: &SqlitePool, sql: &str) -> bool {
    sqlx::query_scalar::<_, i64>(sql).fetch_optional(pool).await.ok().flatten().is_some()
}

/// Whether one of the alert channels (e-mail, Telegram, webhook) is switched on.
async fn alerts_on(pool: &SqlitePool) -> bool {
    for key in ["email_alert_config", crate::alert_channels::TELEGRAM_KEY, crate::alert_channels::WEBHOOK_KEY] {
        let raw = setting(pool, key).await.ok().flatten().unwrap_or_default();
        if serde_json::from_str::<Value>(&raw).ok().and_then(|v| v.get("enabled").and_then(Value::as_bool)) == Some(true) {
            return true;
        }
    }
    false
}

async fn step_done(pool: &SqlitePool, step: &str) -> bool {
    match step {
        "sites" => {
            exists(pool, "SELECT 1 FROM warehouses LIMIT 1").await
                || exists(pool, "SELECT 1 FROM Settori_Aziendali LIMIT 1").await
                || exists(pool, "SELECT 1 FROM structure_sites LIMIT 1").await
        }
        "colleagues" => exists(pool, "SELECT 1 FROM users LIMIT 1 OFFSET 1").await,
        "agents" => exists(pool, "SELECT 1 FROM endpoint_agents WHERE revoked = 0 LIMIT 1").await || exists(pool, "SELECT 1 FROM server_nodes LIMIT 1").await,
        "first_scan" => exists(pool, "SELECT 1 FROM lan_scan_history LIMIT 1").await,
        "alerts" => alerts_on(pool).await,
        _ => false,
    }
}

fn is_admin(headers_role: Option<&str>) -> bool {
    headers_role.is_some_and(|role| crate::access_control::role_level(role) >= crate::access_control::Level::Admin)
}

/// The session's role, if the request carries one (the trusted local console has none).
async fn session_role(ctx: &AppContext, headers: &HeaderMap) -> Option<(String, String)> {
    let token = crate::access_control::session_token(headers)?;
    match crate::sessions::validate(&ctx.pool, &token, false).await {
        Ok(crate::sessions::Validation::Active(session)) => Some((session.username, session.role)),
        _ => None,
    }
}

fn internal(e: sqlx::Error) -> Response {
    tracing::error!("install experience: database error: {e}");
    crate::py_compat::internal_server_error()
}

pub async fn get_first_steps(State(ctx): State<AppContext>, headers: HeaderMap) -> Response {
    let kind = match install_kind(&ctx.pool).await {
        Ok(kind) => kind,
        Err(e) => return internal(e),
    };
    let ids: &[&str] = if kind == "private" { &PRIVATE_STEPS } else { &COMPANY_STEPS };
    let mut steps = Vec::with_capacity(ids.len());
    for id in ids {
        steps.push(json!({ "id": id, "done": step_done(&ctx.pool, id).await }));
    }
    let hidden = matches!(setting(&ctx.pool, HIDDEN_KEY).await, Ok(Some(v)) if v == "true");
    let admin = is_admin(session_role(&ctx, &headers).await.as_ref().map(|(_, role)| role.as_str()));
    // the simplified menu's entries (user_menu.rs), for its labels: Home, Devices, Alerts
    let menu = if kind == "private" { json!(crate::user_menu::PRIVATE_KEYS) } else { Value::Null };
    Json(json!({ "install_kind": kind, "steps": steps, "hidden": hidden, "can_switch": admin, "menu": menu })).into_response()
}

pub async fn put_first_steps(State(ctx): State<AppContext>, body: Bytes) -> Response {
    let body = match dict_body(&body) {
        Ok(body) => body,
        Err(response) => return response,
    };
    let Some(hidden) = body.get("hidden").and_then(Value::as_bool) else {
        return detail(StatusCode::BAD_REQUEST, "hidden_required");
    };
    let result = async {
        let mut conn = ctx.pool.acquire().await?;
        put_setting(&mut conn, HIDDEN_KEY, if hidden { "true" } else { "false" }).await
    }
    .await;
    match result {
        Ok(()) => Json(json!({ "hidden": hidden })).into_response(),
        Err(e) => internal(e),
    }
}

const KIND_FIELDS: [Field; 2] = [required("install_kind").max(16), optional("organization_name").max(240)];

/// The organisation name, checked like the setup's: 2 to 120 characters, no control characters.
fn organization(raw: &str) -> Result<String, &'static str> {
    let name = raw.trim();
    if name.is_empty() {
        return Err("organization_required");
    }
    let count = name.chars().count();
    if !(ORGANIZATION_CHARS.0..=ORGANIZATION_CHARS.1).contains(&count) || name.chars().any(char::is_control) {
        return Err("organization_invalid");
    }
    Ok(name.to_string())
}

fn refusal(code: &str) -> Response {
    (StatusCode::BAD_REQUEST, Json(json!({ "detail": code, "code": code }))).into_response()
}

pub async fn put_install_kind(State(ctx): State<AppContext>, ConnectInfo(peer): ConnectInfo<SocketAddr>, headers: HeaderMap, body: Bytes) -> Response {
    let body = match parse_body(&body, &KIND_FIELDS) {
        Ok(body) => body,
        Err(response) => return response,
    };
    let target = text(&body, "install_kind");
    if target != "company" && target != "private" {
        return refusal("install_kind_invalid");
    }
    let name = if target == "company" {
        match organization(&text(&body, "organization_name")) {
            Ok(name) => Some(name),
            Err(code) => return refusal(code),
        }
    } else {
        None
    };
    match install_kind(&ctx.pool).await {
        Ok(current) if current == target => return refusal(if target == "company" { "already_company" } else { "already_private" }),
        Ok(_) => {}
        Err(e) => return internal(e),
    }
    let result = async {
        let mut tx = ctx.pool.begin().await?;
        put_setting(&mut tx, KIND_KEY, &target).await?;
        if let Some(name) = &name {
            put_setting(&mut tx, "organization_name", name).await?;
        }
        tx.commit().await
    }
    .await;
    if let Err(e) = result {
        return internal(e);
    }
    let ip = client_ip(peer.ip(), &headers);
    let actor = session_role(&ctx, &headers).await.map_or_else(|| "local console".to_string(), |(user, _)| user);
    let details = match &name {
        Some(name) => format!("Installation switched from private use to company '{name}' by '{actor}'"),
        // a private installation is named after a person: the log does not repeat the name
        None => format!("Installation switched from company to private use by '{actor}'"),
    };
    ctx.audit.record("INSTALL_KIND_CHANGED", &details, &ip);
    crate::audit_chain::chain(&ctx.pool, &actor, &ip, "settings_changed:install_kind", &details).await;
    Json(json!({ "install_kind": target, "organization_name": name })).into_response()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_organisation_name_is_checked_like_the_setup() {
        assert_eq!(organization("  Acme Srl "), Ok("Acme Srl".to_string()));
        assert_eq!(organization("   "), Err("organization_required"));
        assert_eq!(organization("A"), Err("organization_invalid"));
        assert_eq!(organization("Ac\u{7}me"), Err("organization_invalid"));
        assert_eq!(organization(&"é".repeat(120)).map(|n| n.chars().count()), Ok(120), "characters, not bytes");
        assert_eq!(organization(&"x".repeat(121)), Err("organization_invalid"));
    }

    #[test]
    fn a_private_installation_has_fewer_steps_all_known() {
        assert!(PRIVATE_STEPS.iter().all(|step| COMPANY_STEPS.contains(step)));
        assert!(PRIVATE_STEPS.len() < COMPANY_STEPS.len());
    }
}
