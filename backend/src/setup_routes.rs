// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Salvatore Lombardo (TerraSource)
//! First-run setup and credential recovery (`/api/setup/*`), ported from
//! src/routers/setup.py. Rescue resets share the login's brute-force counter.
//! Unlike Python, setup from another computer needs the one-time code in SETUP_CODE_FILE,
//! so whoever reaches a fresh install first cannot pick its administrator.
//! Since session 20a the setup asks who is installing (`install_kind`: a company, set up by its
//! administrator or a manager, or private use) and the administrator's first and last name; no
//! e-mail address is asked or stored. Refusals of those fields carry a fixed `code`.
//! Its first step is the language (it, de, en, fr, es only): it becomes the administrator's
//! `users.language` and the digests' `digest_language`, the settings Settings changes later.
//!
//! Security test 2026-11-17: only one setup can win (B14): setups are serialised in this process
//! and the seal is written only when no Administrator and no seal exist, in the same transaction
//! as the administrator. The rescue key and the setup code take their attempt before they are
//! checked (M4), and a rescue reset unlocks the account it resets (B15).
//!
//! Session 4j: the setup finishes only with a valid code of the authenticator app the wizard
//! showed as a QR (`setup_totp`): the administrator is created with two-step verification on, its
//! recovery codes come back with the rescue key, and the answer opens the administrator's session
//! (password and code were just proved), so no login and no separate enrolment follow. The status
//! says whether this browser needs the installation code (`setup_code_required`: any computer but
//! the server itself).

use crate::access_control::{self, Level};
use crate::auth_routes::detail;
use crate::context::AppContext;
use crate::firewall::client_ip;
use crate::passwords::{self, constant_time_eq};
use crate::validation::{optional, parse_body, required, text, Field};
use axum::body::Bytes;
use axum::extract::{ConnectInfo, State};
use axum::http::{HeaderMap, StatusCode};
use axum::response::{IntoResponse, Response};
use axum::Json;
use rand::RngCore;
use serde_json::{json, Value};
use sqlx::SqlitePool;
use std::net::SocketAddr;
use std::path::Path;

/// Relative to the project root; removed once the system is sealed.
pub const SETUP_CODE_FILE: &str = "data/setup_code.txt";
const NEW_INSTALL_IDLE_MINUTES: i64 = 60;
pub(crate) const ADMIN_AREAS: &str = r#"["monitor-struttura", "scanner-lan", "infrastruttura-rete", "inventario-hardware", "registro-disconnessioni", "manutenzione", "settings"]"#;
/// `install_kind` values, stored in `system_settings` as they are.
pub const INSTALL_KINDS: [&str; 2] = ["company", "private"];
const NAME_MAX_CHARS: usize = 60;
const ORGANIZATION_CHARS: (usize, usize) = (2, 120);
const USERNAME_CHARS: (usize, usize) = (3, 64);

// The identity fields are checked by `identity` (fixed codes), not by the 422 field rules.
const INIT_FIELDS: [Field; 11] = [
    optional("language"),
    optional("install_kind"),
    optional("first_name"),
    optional("last_name"),
    optional("organization_name"),
    optional("username"),
    required("password").min(8).max(128),
    optional("api_key").max(256),
    optional("setup_code").max(64),
    // the wizard's QR (setup_totp) and a code of the app, checked after the identity
    optional("totp_enrolment").max(crate::setup_totp::ENROLMENT_MAX_CHARS),
    optional("totp_code").max(16),
];

/// Who is setting Omnia up, as checked from the setup form.
#[derive(Debug, PartialEq)]
struct Identity {
    /// it, de, en, fr or es: the administrator's language, also the digests' language
    language: &'static str,
    kind: &'static str,
    first_name: String,
    last_name: String,
    organization: String,
    username: String,
}

pub(crate) fn refusal(code: &str) -> Response {
    (StatusCode::BAD_REQUEST, Json(json!({ "detail": code, "code": code, "error": code }))).into_response()
}

/// A refusal with a stable `code` the pages translate; `detail` keeps the old text (session 20c).
fn coded(status: StatusCode, code: &str, message: impl Into<String>) -> Response {
    (status, Json(json!({ "detail": message.into(), "code": code }))).into_response()
}

/// A lockout refusal: its code and the seconds left, for the pages to say in the user's language.
fn lockout(code: &str, message: String, remaining: u64) -> Response {
    (StatusCode::TOO_MANY_REQUESTS, Json(json!({ "detail": message, "code": code, "retry_after_seconds": remaining }))).into_response()
}

/// A person's name: 1 to 60 characters, no control characters, trimmed.
fn person_name(raw: &str) -> Option<String> {
    let name = raw.trim();
    let count = name.chars().count();
    ((1..=NAME_MAX_CHARS).contains(&count) && !name.chars().any(char::is_control)).then(|| name.to_string())
}

/// 3 to 64 characters among `a-z 0-9 . _ -` (what the form proposes from the names).
pub(crate) fn valid_username(name: &str) -> bool {
    (USERNAME_CHARS.0..=USERNAME_CHARS.1).contains(&name.len())
        && name.bytes().all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || matches!(b, b'.' | b'_' | b'-'))
}

/// The form's fields, or the code of the first one that is wrong. A private installation is
/// named after the person.
fn identity(body: &Value) -> Result<Identity, &'static str> {
    let language = crate::user_language::LANGUAGES.iter().find(|l| **l == text(body, "language")).copied().ok_or("language_invalid")?;
    let kind = INSTALL_KINDS.iter().find(|k| **k == text(body, "install_kind")).copied().ok_or("install_kind_invalid")?;
    let first_name = person_name(&text(body, "first_name")).ok_or("first_name_invalid")?;
    let last_name = person_name(&text(body, "last_name")).ok_or("last_name_invalid")?;
    let organization = if kind == "company" {
        let raw = text(body, "organization_name");
        let name = raw.trim();
        if name.is_empty() {
            return Err("organization_required");
        }
        let count = name.chars().count();
        if !(ORGANIZATION_CHARS.0..=ORGANIZATION_CHARS.1).contains(&count) || name.chars().any(char::is_control) {
            return Err("organization_invalid");
        }
        name.to_string()
    } else {
        format!("{first_name} {last_name}")
    };
    let username = text(body, "username").trim().to_string();
    if !valid_username(&username) {
        return Err("username_invalid");
    }
    Ok(Identity { language, kind, first_name, last_name, organization, username })
}

/// Adds `users.first_name` and `users.last_name` when missing. Rust-only columns, added on first
/// use like `users.language`, so the schema created at startup stays the one Python had.
pub async fn ensure_name_columns(pool: &SqlitePool) -> Result<(), sqlx::Error> {
    for column in ["first_name", "last_name"] {
        let found: Option<i64> =
            sqlx::query_scalar("SELECT 1 FROM pragma_table_info('users') WHERE name = ?").bind(column).fetch_optional(pool).await?;
        if found.is_some() {
            continue;
        }
        if let Err(e) = sqlx::query(&format!("ALTER TABLE users ADD COLUMN {column} TEXT")).execute(pool).await {
            // two requests racing: the loser's ALTER fails and the column is there
            let found: Option<i64> =
                sqlx::query_scalar("SELECT 1 FROM pragma_table_info('users') WHERE name = ?").bind(column).fetch_optional(pool).await?;
            if found.is_none() {
                return Err(e);
            }
        }
    }
    Ok(())
}
const RESCUE_FIELDS: [Field; 3] =
    [required("username").min(3).max(64), required("rescue_key").min(10).max(64), required("new_password").min(8).max(128)];
fn random_hex(bytes: usize) -> String {
    let mut buf = vec![0u8; bytes];
    rand::thread_rng().fill_bytes(&mut buf);
    hex::encode(buf)
}

/// `OMNIA-RESCUE-XXXX-XXXX-XXXX-XXXX`
pub(crate) fn new_rescue_key() -> String {
    let blocks: Vec<String> = (0..4).map(|_| random_hex(2).to_uppercase()).collect();
    format!("OMNIA-RESCUE-{}", blocks.join("-"))
}

async fn setting(pool: &SqlitePool, key: &str) -> Result<Option<String>, sqlx::Error> {
    let row: Option<(Option<String>,)> = sqlx::query_as("SELECT value FROM system_settings WHERE key = ? LIMIT 1")
        .bind(key)
        .fetch_optional(pool)
        .await?;
    Ok(row.map(|(v,)| v.unwrap_or_default()))
}

async fn admin_count(pool: &SqlitePool) -> Result<i64, sqlx::Error> {
    sqlx::query_scalar("SELECT COUNT(*) FROM users WHERE role = 'Administrator'").fetch_one(pool).await
}

pub(crate) async fn is_initialized(pool: &SqlitePool) -> bool {
    if matches!(setting(pool, "system_initialized").await, Ok(Some(v)) if v == "true") {
        return true;
    }
    admin_count(pool).await.map(|n| n > 0).unwrap_or(false)
}

/// The setup code in SETUP_CODE_FILE, created (owner-only) when missing; the log says only where.
fn setup_code(root: &Path) -> std::io::Result<String> {
    use std::io::Write;
    let path = root.join(SETUP_CODE_FILE);
    if let Ok(code) = std::fs::read_to_string(&path) {
        if code.trim().len() >= 16 {
            return Ok(code.trim().to_string());
        }
    }
    let code = random_hex(8).to_uppercase();
    let mut options = std::fs::OpenOptions::new();
    options.write(true).create(true).truncate(true);
    #[cfg(unix)]
    std::os::unix::fs::OpenOptionsExt::mode(&mut options, 0o600);
    options.open(&path)?.write_all(format!("{code}\n").as_bytes())?;
    // Windows: no file modes, an ACL limited to the owner (service account), SYSTEM and Administrators
    #[cfg(windows)]
    crate::key_protect::restrict_file(&path).map_err(std::io::Error::other)?;
    // never the code itself: logs reach backups and SIEMs
    tracing::warn!("A first-run setup code is needed to set up Omnia from another computer: read it in {} (owner-only file)", path.display());
    Ok(code)
}

/// Argon2id hash on the blocking pool; a failed hashing task becomes a server error.
async fn hash(secret: &str) -> Result<String, sqlx::Error> {
    passwords::hash_password_async(secret.to_string())
        .await
        .ok_or_else(|| sqlx::Error::Protocol("password hashing failed".into()))
}

fn server_error(e: sqlx::Error) -> Response {
    tracing::error!("setup route database error: {e}");
    detail(StatusCode::INTERNAL_SERVER_ERROR, "Internal Server Error")
}

pub async fn status(State(ctx): State<AppContext>, ConnectInfo(peer): ConnectInfo<SocketAddr>, headers: HeaderMap) -> Response {
    let initialized = is_initialized(&ctx.pool).await;
    if !initialized {
        // ready before the wizard asks for it
        if let Err(e) = setup_code(&ctx.settings.project_root) {
            tracing::error!("Could not write {SETUP_CODE_FILE}: {e}");
        }
    }
    // public route: a private installation is named after a person, so its name is not shown
    let private = matches!(setting(&ctx.pool, "install_kind").await, Ok(Some(kind)) if kind == "private");
    let organization_name = if initialized && !private { setting(&ctx.pool, "organization_name").await.ok().flatten() } else { None };
    // no count of the administrators: the pages need only whether setup is still open (I4)
    Json(json!({
        "initialized": initialized,
        "can_setup": !initialized,
        // the installation code is asked from any computer but the server itself (session 4j)
        "setup_code_required": !initialized && !crate::access_control::is_local_console(peer.ip(), &headers),
        "organization_name": organization_name,
        // the login page offers the Docker reset command only inside a container
        "in_docker": crate::net_probe::running_in_docker(),
    }))
    .into_response()
}

pub async fn initialize(
    State(ctx): State<AppContext>,
    ConnectInfo(peer): ConnectInfo<SocketAddr>,
    headers: HeaderMap,
    body: Bytes,
) -> Response {
    let body = match parse_body(&body, &INIT_FIELDS) {
        Ok(body) => body,
        Err(response) => return response,
    };
    let ip = client_ip(peer.ip(), &headers);
    // one setup at a time: the second one finds the system sealed (B14)
    let _one_setup = SETUP_RUNNING.lock().await;
    if is_initialized(&ctx.pool).await {
        return sealed_refusal(&ctx, &ip);
    }
    if !crate::access_control::is_local_console(peer.ip(), &headers) {
        if let Err(response) = check_setup_code(&ctx, &ip, &text(&body, "setup_code")) {
            return response;
        }
    }
    let who = match identity(&body) {
        Ok(who) => who,
        Err(code) => return refusal(code),
    };
    if let Err(response) = crate::password_policy::ensure_strong(&ctx.pool, &text(&body, "password"), &who.username).await {
        return response;
    }
    // the code of the authenticator app the wizard showed: no setup finishes without it (session 4j)
    let totp = match crate::setup_totp::confirm(&text(&body, "totp_enrolment"), &text(&body, "totp_code"), &who.username, crate::totp::now_secs()) {
        Ok(totp) => totp,
        Err(code) => return refusal(code),
    };
    let rescue_key = new_rescue_key();
    match seal(&ctx.pool, &who, &text(&body, "password"), &rescue_key, &totp).await {
        Ok(None) => sealed_refusal(&ctx, &ip),
        Ok(Some(recovery_codes)) => {
            let _ = std::fs::remove_file(ctx.settings.project_root.join(SETUP_CODE_FILE));
            let user = &who.username;
            // a private installation is named after a person: the audit log does not repeat the name
            let target = if who.kind == "company" { format!("for '{}'", who.organization) } else { "for private use".to_string() };
            ctx.audit.record("SYSTEM_SETUP_COMPLETED", &format!("Omnia Network successfully initialized {target} by '{user}'"), &ip);
            ctx.audit.record("2FA_ENABLED", &format!("Two-factor authentication enabled for user '{user}' during the setup"), &ip);
            let answer = json!({
                "success": true,
                "message": "Omnia Network initialized successfully.",
                "username": user,
                "organization_name": who.organization,
                "install_kind": who.kind,
                "rescue_key": rescue_key,
                "recovery_codes": recovery_codes,
                "sealed": true,
            });
            with_session(&ctx, &ip, user, &headers, answer).await
        }
        Err(e) => coded(StatusCode::INTERNAL_SERVER_ERROR, "setup_failed", format!("Failed to initialize system: {e}")),
    }
}

/// The setup's answer with the administrator's session: the login's own cookies and its profile
/// as `profile`. Without a session (it could not be opened) the answer goes out as it is and the
/// page falls back to the login form.
async fn with_session(ctx: &AppContext, ip: &str, username: &str, headers: &HeaderMap, mut answer: Value) -> Response {
    let login = match crate::auth_routes::complete_two_factor_login(ctx, ip, username, headers).await {
        Ok(Some(login)) if login.status().is_success() => login,
        Ok(_) => return Json(answer).into_response(),
        Err(e) => {
            tracing::error!("setup: the administrator's session was not opened: {e}");
            return Json(answer).into_response();
        }
    };
    let cookies: Vec<_> = login.headers().get_all(axum::http::header::SET_COOKIE).iter().cloned().collect();
    let profile = axum::body::to_bytes(login.into_body(), 64 * 1024).await.ok().and_then(|b| serde_json::from_slice::<Value>(&b).ok());
    answer["profile"] = profile.unwrap_or(Value::Null);
    let mut response = Json(answer).into_response();
    for cookie in cookies {
        response.headers_mut().append(axum::http::header::SET_COOKIE, cookie);
    }
    response
}

/// Serialises the setups of this process (B14).
static SETUP_RUNNING: tokio::sync::Mutex<()> = tokio::sync::Mutex::const_new(());

pub(crate) fn sealed_refusal(ctx: &AppContext, ip: &str) -> Response {
    ctx.audit.record("SETUP_SEALED_REJECT", &format!("Attempted re-initialization from {ip}"), ip);
    coded(StatusCode::FORBIDDEN, "setup_sealed", "System is already initialized and sealed. Setup cannot be re-run.")
}

/// Setup from another computer: the code must match, with the login's brute-force counter (the
/// attempt is taken before the code is compared).
pub(crate) fn check_setup_code(ctx: &AppContext, ip: &str, given: &str) -> Result<(), Response> {
    let attempt = ctx
        .brute_force
        .reserve(ip)
        .map_err(|remaining| lockout("setup_code_locked", format!("Too many wrong setup codes. Try again in {remaining} seconds."), remaining))?;
    let code = match setup_code(&ctx.settings.project_root) {
        Ok(code) => code,
        Err(e) => {
            ctx.brute_force.release(attempt);
            return Err(coded(StatusCode::INTERNAL_SERVER_ERROR, "setup_code_unreadable", format!("Failed to read the setup code: {e}")));
        }
    };
    if constant_time_eq(given.trim().to_uppercase().as_bytes(), code.as_bytes()) {
        ctx.brute_force.release(attempt);
        return Ok(());
    }
    // the reserved attempt is the failure
    ctx.audit.record("SETUP_CODE_REJECTED", &format!("Wrong or missing setup code from {ip}"), ip);
    Err(coded(
        StatusCode::FORBIDDEN,
        "setup_code_invalid",
        format!("Setup code missing or wrong. It is in {SETUP_CODE_FILE} on the server."),
    ))
}

/// Creates the administrator, with two-step verification on, and seals the system: the recovery
/// codes, or None (nothing written) when another setup sealed it first. The seal is the
/// transaction's first write and holds only while no seal and no Administrator exist, so of two
/// setups racing (even in two processes) one writes nothing.
async fn seal(pool: &SqlitePool, who: &Identity, password: &str, rescue_key: &str, totp: &crate::setup_totp::Confirmed) -> Result<Option<Vec<String>>, sqlx::Error> {
    let password_hash = hash(password).await?;
    let rescue_key_hash = hash(rescue_key).await?;
    ensure_name_columns(pool).await?;
    crate::user_language::ensure_column(pool).await?;
    crate::two_factor::ensure_tables(pool).await?;
    let mut tx = pool.begin().await?;
    let sealed_now = sqlx::query(
        "INSERT OR REPLACE INTO system_settings (key, value) SELECT 'system_initialized', 'true' \
         WHERE NOT EXISTS (SELECT 1 FROM system_settings WHERE key = 'system_initialized' AND value = 'true') \
         AND NOT EXISTS (SELECT 1 FROM users WHERE role = 'Administrator')",
    )
    .execute(&mut *tx)
    .await?;
    if sealed_now.rows_affected() == 0 {
        tx.rollback().await?;
        return Ok(None);
    }
    sqlx::query(
        "INSERT OR REPLACE INTO users (username, password, role, scope, assigned_location, allowed_areas, assigned_department, tenant_id, first_name, last_name, language) \
         VALUES (?, ?, 'Administrator', 'Global', '', ?, '', 'default', ?, ?, ?)",
    )
    .bind(&who.username)
    .bind(password_hash)
    .bind(ADMIN_AREAS)
    .bind(&who.first_name)
    .bind(&who.last_name)
    .bind(who.language)
    .execute(&mut *tx)
    .await?;
    let recovery_codes = crate::two_factor::enrol_confirmed(&mut tx, &who.username, &totp.secret, totp.step).await?;
    let timestamp = chrono::Utc::now().format("%Y-%m-%dT%H:%M:%S%.6f+00:00").to_string();
    let settings = vec![
        ("system_initialized", "true".to_string()),
        ("organization_name", who.organization.clone()),
        ("install_kind", who.kind.to_string()),
        // the language chosen at the first step; Settings changes it later (digests: `digest_language`)
        (crate::digests::LANGUAGE_KEY, who.language.to_string()),
        ("recovery_key_hash", rescue_key_hash),
        ("system_init_timestamp", timestamp),
        // new installations log an idle session out after an hour; older ones keep their value (session 19k)
        (crate::sessions::IDLE_TIMEOUT_KEY, NEW_INSTALL_IDLE_MINUTES.to_string()),
    ];
    for (key, value) in settings {
        sqlx::query("INSERT OR REPLACE INTO system_settings (key, value) VALUES (?, ?)")
            .bind(key)
            .bind(value)
            .execute(&mut *tx)
            .await?;
    }
    tx.commit().await?;
    Ok(Some(recovery_codes))
}

/// The user named in the request, and only that one: `(id, username, role)`. Python fell back
/// to the first administrator for any other name, so a typo reset someone else's password: an
/// unknown name is refused now (session 20c).
async fn recovery_target(pool: &SqlitePool, username: &str) -> Result<Option<(i64, String, String)>, sqlx::Error> {
    sqlx::query_as("SELECT id, username, role FROM users WHERE username = ? LIMIT 1")
        .bind(username.trim())
        .fetch_optional(pool)
        .await
}

pub async fn rescue_reset(
    State(ctx): State<AppContext>,
    ConnectInfo(peer): ConnectInfo<SocketAddr>,
    headers: HeaderMap,
    body: Bytes,
) -> Response {
    let body = match parse_body(&body, &RESCUE_FIELDS) {
        Ok(body) => body,
        Err(response) => return response,
    };
    let ip = client_ip(peer.ip(), &headers);
    // the attempt counts before Argon2 runs: parallel guesses cannot pass the limit (M4)
    let attempt = match ctx.brute_force.reserve(&ip) {
        Ok(attempt) => attempt,
        Err(remaining) => {
            return lockout("rescue_locked", format!("Troppi tentativi falliti di recupero credenziali. Riprova tra {remaining} secondi."), remaining);
        }
    };
    let stored = match setting(&ctx.pool, "recovery_key_hash").await {
        Ok(value) => value.filter(|v| !v.is_empty()),
        Err(e) => {
            ctx.brute_force.release(attempt);
            return server_error(e);
        }
    };
    let Some(stored) = stored else {
        ctx.brute_force.release(attempt);
        return coded(StatusCode::BAD_REQUEST, "rescue_not_configured", "Emergency rescue system is not configured on this instance.");
    };
    let username = text(&body, "username");
    // a successful reset replaces the key below, so an older-format key hash is upgraded too
    if !passwords::verify_password_async(text(&body, "rescue_key").trim().to_uppercase(), Some(stored)).await {
        // the reserved attempt is the failure
        ctx.audit.record("RESCUE_KEY_INVALID", &format!("Invalid rescue key attempt for '{username}'"), &ip);
        if attempt.locked_now() {
            let secs = attempt.lockout_secs();
            return lockout("rescue_locked", format!("Troppi tentativi falliti di recupero credenziali. Riprova tra {secs} secondi."), secs);
        }
        return coded(StatusCode::UNAUTHORIZED, "rescue_key_invalid", "Chiave di ripristino di emergenza non valida.");
    }
    // the key was right: whatever happens next, the attempt was not a failure
    ctx.brute_force.release(attempt);
    let target = match recovery_target(&ctx.pool, &username).await {
        Ok(Some(target)) => target,
        // the key stays valid: nothing was changed
        Ok(None) => return coded(StatusCode::NOT_FOUND, "rescue_user_unknown", "Nessun utente con questo nome: nulla è stato modificato."),
        Err(e) => return server_error(e),
    };
    // the rescue key recovers the administration, not any account (security test 2026-11-16, B4);
    // the key stays valid: nothing was changed
    if access_control::role_level(&target.2) < Level::Admin {
        ctx.audit.record("RESCUE_RESET_REFUSED", &format!("Rescue reset refused for '{}': not an administrator", target.1), &ip);
        return coded(StatusCode::FORBIDDEN, "rescue_not_admin", "The rescue key resets administrator accounts only. Nothing was changed.");
    }
    if let Err(response) = crate::password_policy::ensure_strong(&ctx.pool, &text(&body, "new_password"), &target.1).await {
        return response;
    }
    let new_key = new_rescue_key();
    let result = async {
        let password_hash = hash(&text(&body, "new_password")).await?;
        let key_hash = hash(&new_key).await?;
        let mut tx = ctx.pool.begin().await?;
        sqlx::query("UPDATE users SET password = ? WHERE id = ?")
            .bind(password_hash)
            .bind(target.0)
            .execute(&mut *tx)
            .await?;
        sqlx::query("UPDATE system_settings SET value = ? WHERE key = 'recovery_key_hash'")
            .bind(key_hash)
            .execute(&mut *tx)
            .await?;
        tx.commit().await
    }
    .await;
    if let Err(e) = result {
        return server_error(e);
    }
    // whoever held a session of the account loses it with the old password (B4)
    if let Err(e) = crate::sessions::revoke_user(&ctx.pool, &target.1, &target.2, true).await {
        tracing::error!("rescue reset: sessions of '{}' not ended: {e}", target.1);
    }
    // the account it recovers can log in again: a lock made by hand is lifted (B15)
    if let Err(e) = crate::login_defense::unlock_account(&ctx, &target.1, "rescue key", &ip, "password reset with the rescue key").await {
        tracing::error!("rescue reset: lock of '{}' not lifted: {e}", target.1);
    }
    ctx.audit.record("RESCUE_RESET_SUCCESS", &format!("Password reset for '{}' via Rescue Key", target.1), &ip);
    crate::audit_chain::chain(&ctx.pool, &target.1, &ip, "password_changed", &format!("Password reset for '{}' via Rescue Key", target.1)).await;
    Json(json!({
        "success": true,
        "code": "rescue_reset_done",
        "message": format!("Password reimpostata con successo per l'amministratore '{}'.", target.1),
        "username": target.1,
        "new_rescue_key": new_key,
    }))
    .into_response()
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The log reaches backups and SIEMs: it says where the setup code is, never the code.
    #[test]
    fn setup_code_is_not_written_to_the_log() {
        use std::sync::{Arc, Mutex};
        struct Sink(Arc<Mutex<Vec<u8>>>);
        impl std::io::Write for Sink {
            fn write(&mut self, bytes: &[u8]) -> std::io::Result<usize> {
                self.0.lock().unwrap().extend_from_slice(bytes);
                Ok(bytes.len())
            }
            fn flush(&mut self) -> std::io::Result<()> {
                Ok(())
            }
        }
        let root = std::env::temp_dir().join(format!("omnia-setup-code-{}", std::process::id()));
        std::fs::create_dir_all(root.join("data")).unwrap();
        let log = Arc::new(Mutex::new(Vec::new()));
        let sink = log.clone();
        let subscriber = tracing_subscriber::fmt().with_writer(move || Sink(sink.clone())).finish();
        let code = tracing::subscriber::with_default(subscriber, || setup_code(&root).unwrap());
        let log = String::from_utf8(log.lock().unwrap().clone()).unwrap();
        std::fs::remove_dir_all(&root).unwrap();
        assert!(log.contains("setup_code.txt"), "the log says where the code is: {log}");
        assert!(!log.contains(&code), "the setup code reached the log");
    }

    #[test]
    fn rescue_key_format() {
        let key = new_rescue_key();
        assert_eq!(key.len(), "OMNIA-RESCUE-XXXX-XXXX-XXXX-XXXX".len());
        assert!(key.starts_with("OMNIA-RESCUE-") && key == key.to_uppercase());
    }

    fn body(kind: &str, first: &str, last: &str, org: &str, user: &str) -> Value {
        json!({ "language": "it", "install_kind": kind, "first_name": first, "last_name": last, "organization_name": org, "username": user })
    }

    #[test]
    fn identity_fields_refuse_with_fixed_codes() {
        let ok = identity(&body("company", " Anna ", "Rossi", " Acme Srl ", "anna.rossi")).unwrap();
        assert_eq!((ok.kind, ok.first_name.as_str(), ok.organization.as_str()), ("company", "Anna", "Acme Srl"));
        let private = identity(&body("private", "Anna", "Rossi", "ignored", "anna.rossi")).unwrap();
        assert_eq!(private.organization, "Anna Rossi", "a private installation is named after the person");
        let cases = [
            (body("", "Anna", "Rossi", "Acme", "anna"), "install_kind_invalid"),
            (body("Company", "Anna", "Rossi", "Acme", "anna"), "install_kind_invalid"),
            (body("company", " ", "Rossi", "Acme", "anna"), "first_name_invalid"),
            (body("company", &"a".repeat(61), "Rossi", "Acme", "anna"), "first_name_invalid"),
            (body("company", "Anna", "Ro\u{7}ssi", "Acme", "anna"), "last_name_invalid"),
            (body("company", "Anna", "Rossi", "  ", "anna"), "organization_required"),
            (body("company", "Anna", "Rossi", "A", "anna"), "organization_invalid"),
            (body("company", "Anna", "Rossi", "Acme", "Anna.Rossi"), "username_invalid"),
            (body("private", "Anna", "Rossi", "", "an"), "username_invalid"),
            (body("private", "Anna", "Rossi", "", "anna rossi"), "username_invalid"),
        ];
        let mut foreign = body("company", "Anna", "Rossi", "Acme", "anna");
        for bad in ["xx", "IT", "", "it "] {
            foreign["language"] = json!(bad);
            assert_eq!(identity(&foreign).unwrap_err(), "language_invalid", "{bad:?}");
        }
        for (input, code) in cases {
            assert_eq!(identity(&input).unwrap_err(), code, "{input}");
        }
        assert!(identity(&body("private", &"é".repeat(60), "Rossi", "", "anna_r-1.x")).is_ok(), "60 characters, not bytes");
    }
}
