// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Salvatore Lombardo (TerraSource)
//! "My menu" (session 19b): the left-menu entries each user chose to hide, kept on the server
//! (`GET/PUT /api/auth/me/menu`) so the menu looks the same on any browser.
//!
//! It only ever hides: permissions stay in `users.allowed_areas`, checked by the server on every
//! route, and a hidden view still opens from a direct link. The `user_menu_prefs` table is
//! Rust-only and created on first use.
//!
//! Two entries can never be hidden: the first view, "Monitor Struttura" (`monitor-struttura`,
//! where the app opens and where "home" and a refused view lead, see `frontend/js/router.js`),
//! and Settings (`settings`, the separate button under the menu), so the user can always find
//! the way back to this choice.
//!
//! A private installation (session 4j, `install_kind` = "private") gets the simplified menu:
//! Home (the first view), Devices (`scanner-lan`), Alerts (`dispositivi-non-autorizzati`) and
//! Settings, as long as the user has not chosen. "My menu" offers every entry there too, so a
//! person can bring back any area; that choice is kept apart (`user_menu_prefs_private`), so
//! switching to a company installation brings the full menu back with the user's company choice.
//! As for "My menu", this only hides; what each user may open stays decided by the server on
//! every route.

use crate::auth_routes::detail;
use crate::context::AppContext;
use crate::util_time::now_iso;
use crate::validation::dict_body;
use axum::body::Bytes;
use axum::extract::State;
use axum::http::{HeaderMap, StatusCode};
use axum::response::{IntoResponse, Response};
use axum::Json;
use serde_json::{json, Value};
use sqlx::SqlitePool;

/// The `key` of every entry of the left menu, in `renderSidebar` order
/// (`frontend/js/navigation.js`, `Omnia.nav.menuItems`). A test keeps the two lists equal.
pub const MENU_KEYS: [&str; 28] = [
    "monitor-struttura",
    "registro-disconnessioni",
    "scanner-lan",
    "infrastruttura-rete",
    "inventario-hardware",
    "it-assets-hub",
    "cloud",
    "directory-scan",
    "manutenzione",
    "calendario",
    "server",
    "snmp",
    "configurazioni-rete",
    "traffico",
    "macchinari-ot",
    "dispositivi-smart",
    "registro-azioni",
    "riepiloghi",
    "metriche",
    "dispositivi-non-autorizzati",
    "registro-log",
    "vulnerabilita",
    "centro-minacce",
    "omnia-shield",
    "conformita",
    "endpoint",
    "agent-shield",
    "incidenti-nis2",
];

/// Entries that always stay in the menu.
pub const LOCKED_KEYS: [&str; 2] = ["monitor-struttura", "settings"];

/// The entries of a private installation's menu, with Settings (the separate button).
pub const PRIVATE_KEYS: [&str; 3] = ["monitor-struttura", "scanner-lan", "dispositivi-non-autorizzati"];

/// The most keys one request may send.
pub const MAX_HIDDEN: usize = 40;

const SCHEMA: &str = "CREATE TABLE IF NOT EXISTS user_menu_prefs (
    user_id INTEGER PRIMARY KEY,
    hidden_json TEXT NOT NULL,
    updated_at TEXT NOT NULL
)";

/// The choice made on a private installation, kept apart from the company one.
const PRIVATE_SCHEMA: &str = "CREATE TABLE IF NOT EXISTS user_menu_prefs_private (
    user_id INTEGER PRIMARY KEY,
    hidden_json TEXT NOT NULL,
    updated_at TEXT NOT NULL
)";

pub async fn ensure_schema(pool: &SqlitePool) -> Result<(), sqlx::Error> {
    sqlx::query(SCHEMA).execute(pool).await?;
    sqlx::query(PRIVATE_SCHEMA).execute(pool).await.map(|_| ())
}

/// The table holding the choice for this installation kind (a fixed name, never user input).
fn prefs_table(private: bool) -> &'static str {
    if private {
        "user_menu_prefs_private"
    } else {
        "user_menu_prefs"
    }
}

/// Why a list of hidden keys is refused, as the `detail` code of the 400 answer.
fn validate(hidden: &Value) -> Result<Vec<String>, &'static str> {
    let Some(items) = hidden.as_array() else {
        return Err("invalid_menu");
    };
    if items.len() > MAX_HIDDEN {
        return Err("too_many_menu_entries");
    }
    let mut keys: Vec<String> = Vec::with_capacity(items.len());
    for item in items {
        let Some(key) = item.as_str() else {
            return Err("invalid_menu");
        };
        if LOCKED_KEYS.contains(&key) {
            return Err("menu_entry_locked");
        }
        if !MENU_KEYS.contains(&key) {
            return Err("unknown_menu_entry");
        }
        if !keys.iter().any(|k| k == key) {
            keys.push(key.to_string());
        }
    }
    // stored in menu order, so equal choices read back equal
    keys.sort_by_key(|k| MENU_KEYS.iter().position(|m| m == k));
    Ok(keys)
}

/// What was stored, without keys a later version no longer knows.
fn stored_keys(hidden_json: &str) -> Vec<String> {
    let parsed: Vec<String> = serde_json::from_str(hidden_json).unwrap_or_default();
    parsed.into_iter().filter(|k| MENU_KEYS.contains(&k.as_str()) && !LOCKED_KEYS.contains(&k.as_str())).collect()
}

async fn user_id(pool: &SqlitePool, username: &str) -> Result<Option<i64>, sqlx::Error> {
    sqlx::query_scalar("SELECT id FROM users WHERE LOWER(username) = LOWER(?) LIMIT 1").bind(username).fetch_optional(pool).await
}

/// The user id of the request's session, or the answer to send instead.
async fn session_user_id(ctx: &AppContext, headers: &HeaderMap) -> Result<i64, Response> {
    let username = crate::user_language::session_user(ctx, headers).await?;
    match user_id(&ctx.pool, &username).await {
        Ok(Some(id)) => Ok(id),
        Ok(None) => Err(detail(StatusCode::NOT_FOUND, "user_not_found")),
        Err(e) => {
            tracing::error!("menu: user lookup failed: {e}");
            Err(crate::py_compat::internal_server_error())
        }
    }
}

/// The user's stored choice for this installation kind; `None` when they never chose.
async fn read_hidden(pool: &SqlitePool, user_id: i64, private: bool) -> Result<Option<Vec<String>>, sqlx::Error> {
    ensure_schema(pool).await?;
    let sql = format!("SELECT hidden_json FROM {} WHERE user_id = ?", prefs_table(private));
    let stored: Option<String> = sqlx::query_scalar(&sql).bind(user_id).fetch_optional(pool).await?;
    Ok(stored.map(|json| stored_keys(&json)))
}

async fn write_hidden(pool: &SqlitePool, user_id: i64, hidden: &[String], private: bool) -> Result<(), sqlx::Error> {
    ensure_schema(pool).await?;
    let hidden_json = serde_json::to_string(hidden).unwrap_or_else(|_| "[]".into());
    let sql = format!(
        "INSERT INTO {} (user_id, hidden_json, updated_at) VALUES (?, ?, ?)
         ON CONFLICT(user_id) DO UPDATE SET hidden_json = excluded.hidden_json, updated_at = excluded.updated_at",
        prefs_table(private)
    );
    sqlx::query(&sql)
    .bind(user_id)
    .bind(hidden_json)
    .bind(now_iso())
    .execute(pool)
    .await
    .map(|_| ())
}

/// The entries a private installation hides until the user makes their own choice.
fn simplified_away() -> impl Iterator<Item = &'static str> {
    MENU_KEYS.into_iter().filter(|k| !PRIVATE_KEYS.contains(k) && !LOCKED_KEYS.contains(k))
}

/// The answer: the user's own choice (`None`: never chosen), in menu order. A private
/// installation starts from the simplified menu; `menu` lists its entries (renamed by the page).
fn menu_answer(own: Option<Vec<String>>, private: bool) -> Value {
    if !private {
        return json!({ "hidden": own.unwrap_or_default(), "install_kind": "company" });
    }
    let hidden = own.unwrap_or_else(|| simplified_away().map(String::from).collect());
    json!({ "hidden": hidden, "install_kind": "private", "menu": PRIVATE_KEYS })
}

async fn is_private(pool: &SqlitePool) -> Result<bool, sqlx::Error> {
    crate::install_experience::install_kind(pool).await.map(|kind| kind == "private")
}

pub async fn get_menu(State(ctx): State<AppContext>, headers: HeaderMap) -> Response {
    let user_id = match session_user_id(&ctx, &headers).await {
        Ok(id) => id,
        Err(response) => return response,
    };
    let read = async {
        let private = is_private(&ctx.pool).await?;
        Ok::<_, sqlx::Error>((read_hidden(&ctx.pool, user_id, private).await?, private))
    };
    match read.await {
        Ok((hidden, private)) => Json(menu_answer(hidden, private)).into_response(),
        Err(e) => {
            tracing::error!("menu: read failed: {e}");
            crate::py_compat::internal_server_error()
        }
    }
}

pub async fn put_menu(State(ctx): State<AppContext>, headers: HeaderMap, body: Bytes) -> Response {
    let user_id = match session_user_id(&ctx, &headers).await {
        Ok(id) => id,
        Err(response) => return response,
    };
    let body = match dict_body(&body) {
        Ok(body) => body,
        Err(response) => return response,
    };
    let hidden = match validate(body.get("hidden").unwrap_or(&Value::Null)) {
        Ok(hidden) => hidden,
        Err(code) => return detail(StatusCode::BAD_REQUEST, code),
    };
    let private = match is_private(&ctx.pool).await {
        Ok(private) => private,
        Err(e) => {
            tracing::error!("menu: installation kind not read: {e}");
            return crate::py_compat::internal_server_error();
        }
    };
    match write_hidden(&ctx.pool, user_id, &hidden, private).await {
        Ok(()) => Json(menu_answer(Some(hidden), private)).into_response(),
        Err(e) => {
            tracing::error!("menu: write failed: {e}");
            crate::py_compat::internal_server_error()
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn keys_are_checked_deduplicated_and_kept_in_menu_order() {
        assert_eq!(validate(&json!(["snmp", "cloud", "snmp"])), Ok(vec!["cloud".to_string(), "snmp".to_string()]));
        assert_eq!(validate(&json!([])), Ok(vec![]));
        assert_eq!(validate(&json!(["settings"])), Err("menu_entry_locked"));
        assert_eq!(validate(&json!(["monitor-struttura"])), Err("menu_entry_locked"));
        assert_eq!(validate(&json!(["admin-panel"])), Err("unknown_menu_entry"));
        assert_eq!(validate(&json!([1])), Err("invalid_menu"));
        assert_eq!(validate(&json!("snmp")), Err("invalid_menu"));
        assert_eq!(validate(&Value::Null), Err("invalid_menu"));
        assert_eq!(validate(&json!(vec!["snmp"; MAX_HIDDEN + 1])), Err("too_many_menu_entries"));
    }

    #[test]
    fn stored_keys_drop_what_is_no_longer_known() {
        assert_eq!(stored_keys(r#"["snmp","gone","settings"]"#), vec!["snmp".to_string()]);
        assert!(stored_keys("not json").is_empty());
    }

    #[test]
    fn a_private_installation_starts_simplified_and_then_keeps_the_users_own_choice() {
        // never chosen: Home, Devices, Alerts (and Settings)
        let answer = menu_answer(None, true);
        let hidden: Vec<&str> = answer["hidden"].as_array().unwrap().iter().map(|k| k.as_str().unwrap()).collect();
        let shown: Vec<&str> = MENU_KEYS.into_iter().filter(|k| !hidden.contains(k)).collect();
        assert_eq!(shown, vec!["monitor-struttura", "scanner-lan", "dispositivi-non-autorizzati"]);
        for gone in ["incidenti-nis2", "conformita", "macchinari-ot", "infrastruttura-rete", "server", "endpoint"] {
            assert!(hidden.contains(&gone), "{gone}");
        }
        assert!(!hidden.contains(&"settings") && !hidden.contains(&"monitor-struttura"), "locked entries stay");
        assert_eq!(answer["install_kind"], "private");
        assert_eq!(answer["menu"], json!(PRIVATE_KEYS));
        let sorted = hidden.windows(2).all(|w| MENU_KEYS.iter().position(|k| *k == w[0]) < MENU_KEYS.iter().position(|k| *k == w[1]));
        assert!(sorted, "in menu order");
        // once chosen, any area can come back: exactly the user's list
        assert_eq!(menu_answer(Some(vec!["snmp".into()]), true)["hidden"], json!(["snmp"]));
        assert_eq!(menu_answer(Some(vec![]), true)["hidden"], json!([]));
        // a company keeps exactly the user's choice
        assert_eq!(menu_answer(Some(vec!["snmp".into()]), false), json!({ "hidden": ["snmp"], "install_kind": "company" }));
        assert_eq!(menu_answer(None, false), json!({ "hidden": [], "install_kind": "company" }));
        assert!(PRIVATE_KEYS.iter().all(|k| MENU_KEYS.contains(k)));
        assert_eq!(prefs_table(true), "user_menu_prefs_private");
        assert_eq!(prefs_table(false), "user_menu_prefs");
    }

    /// The menu keys of `renderSidebar` and `MENU_KEYS` stay the same list.
    #[test]
    fn menu_keys_match_the_frontend_menu() {
        let source = include_str!("../../frontend/js/navigation.js");
        let start = source.find("Omnia.nav.menuItems = function").expect("menuItems in navigation.js");
        let end = start + source[start..].find("\n};").expect("end of menuItems");
        let key = regex::Regex::new(r"\bkey:\s*'([^']+)'").unwrap();
        let frontend: Vec<&str> = key.captures_iter(&source[start..end]).map(|c| c.get(1).unwrap().as_str()).collect();
        assert_eq!(frontend, MENU_KEYS.to_vec());
    }
}
