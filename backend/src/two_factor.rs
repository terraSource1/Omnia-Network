// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Salvatore Lombardo (TerraSource)
//! Two-factor authentication: the per-user TOTP secret (sealed with `secret_box`), the
//! single-use recovery codes, the "Admins need 2FA" policy and the short-lived login
//! challenges handed out between the password and the code.
//!
//! Rust-only tables, created on first use: `user_totp(username, secret_enc, enabled,
//! created_at, last_step)` (`last_step` is the last accepted 30 s step: a code of that step or
//! an earlier one is a replay) and `user_totp_recovery(username, code_hash, used_at)`.

use crate::totp;
use crate::util_time::now_iso;
use sha2::{Digest, Sha256};
use sqlx::SqlitePool;
use std::collections::HashMap;
use std::sync::{LazyLock, Mutex};

/// `system_settings` key: whether Admin-level accounts must enrol before using the API.
pub const POLICY_KEY: &str = "admin_2fa_required";
/// Login challenges live this long, bound to the IP that typed the password.
pub const CHALLENGE_TTL_SECS: u64 = 300;
/// Codes one challenge may check before it is dropped (each also counts in `brute_force`).
pub const CHALLENGE_MAX_ATTEMPTS: u32 = 5;
/// Paths an Admin who still has to enrol may use (with logout and the public ones).
pub const ENROLMENT_PATHS: [&str; 5] =
    ["/api/auth/2fa/status", "/api/auth/2fa/setup", "/api/auth/2fa/enable", "/api/auth/session", "/api/auth/session/keepalive"];

pub async fn ensure_tables(pool: &SqlitePool) -> Result<(), sqlx::Error> {
    sqlx::query(
        "CREATE TABLE IF NOT EXISTS user_totp (username TEXT PRIMARY KEY COLLATE NOCASE, secret_enc TEXT NOT NULL, \
         enabled INTEGER NOT NULL DEFAULT 0, created_at TEXT NOT NULL, last_step INTEGER NOT NULL DEFAULT 0)",
    )
    .execute(pool)
    .await?;
    sqlx::query(
        "CREATE TABLE IF NOT EXISTS user_totp_recovery (id INTEGER PRIMARY KEY AUTOINCREMENT, \
         username TEXT NOT NULL COLLATE NOCASE, code_hash TEXT NOT NULL, used_at TEXT)",
    )
    .execute(pool)
    .await?;
    sqlx::query("CREATE INDEX IF NOT EXISTS idx_user_totp_recovery_username ON user_totp_recovery (username)").execute(pool).await?;
    Ok(())
}

// ------------------------------------------------------------------ policy

/// Required by default; off by default only in test runs (`threats::is_test_env`), so the tests
/// that log in as Admin keep working. Tests of the enforcement switch it on explicitly.
pub fn default_admin_required(test_env: bool) -> bool {
    !test_env
}

fn parse_policy(value: Option<&str>, test_env: bool) -> bool {
    match value.map(|v| v.trim().to_ascii_lowercase()).as_deref() {
        Some("true" | "1" | "on") => true,
        Some("false" | "0" | "off") => false,
        _ => default_admin_required(test_env),
    }
}

pub async fn admin_required(pool: &SqlitePool) -> Result<bool, sqlx::Error> {
    let value: Option<String> =
        sqlx::query_scalar("SELECT value FROM system_settings WHERE key = ?").bind(POLICY_KEY).fetch_optional(pool).await?;
    Ok(parse_policy(value.as_deref(), crate::threats::is_test_env()))
}

pub async fn set_admin_required(pool: &SqlitePool, required: bool) -> Result<(), sqlx::Error> {
    sqlx::query("INSERT INTO system_settings (key, value) VALUES (?, ?) ON CONFLICT(key) DO UPDATE SET value = excluded.value")
        .bind(POLICY_KEY)
        .bind(if required { "true" } else { "false" })
        .execute(pool)
        .await
        .map(|_| ())
}

/// Whether the Admin-level `username` must still enrol before using `path`. Fails closed: a
/// database error counts as "not enrolled".
pub async fn enrolment_missing(pool: &SqlitePool, username: &str, path: &str) -> bool {
    if ENROLMENT_PATHS.contains(&path) {
        return false;
    }
    match admin_required(pool).await {
        Ok(false) => false,
        Ok(true) => !is_enabled(pool, username).await.unwrap_or(false),
        Err(e) => {
            tracing::error!("2FA policy lookup failed: {e}");
            true
        }
    }
}

// ------------------------------------------------------------------ secrets and codes

fn seal_secret(secret: &[u8]) -> String {
    crate::secret_box::seal(&totp::base32(secret))
}

fn open_secret(sealed: &str) -> Option<Vec<u8>> {
    match crate::secret_box::open(sealed) {
        Ok(plain) => totp::from_base32(&plain),
        Err(e) => {
            tracing::error!("TOTP secret cannot be opened: {e}");
            None
        }
    }
}

pub async fn is_enabled(pool: &SqlitePool, username: &str) -> Result<bool, sqlx::Error> {
    let enabled: Option<i64> =
        sqlx::query_scalar("SELECT enabled FROM user_totp WHERE username = ?").bind(username).fetch_optional(pool).await?;
    Ok(enabled == Some(1))
}

#[derive(Debug, PartialEq)]
pub struct Status {
    pub enabled: bool,
    pub recovery_codes_left: i64,
}

pub async fn status(pool: &SqlitePool, username: &str) -> Result<Status, sqlx::Error> {
    ensure_tables(pool).await?;
    let enabled = is_enabled(pool, username).await?;
    let left: i64 = sqlx::query_scalar("SELECT COUNT(*) FROM user_totp_recovery WHERE username = ? AND used_at IS NULL")
        .bind(username)
        .fetch_one(pool)
        .await?;
    Ok(Status { enabled, recovery_codes_left: if enabled { left } else { 0 } })
}

/// Starts (or restarts) enrolment with a fresh secret; None when 2FA is already on.
pub async fn start_setup(pool: &SqlitePool, username: &str) -> Result<Option<Vec<u8>>, sqlx::Error> {
    ensure_tables(pool).await?;
    if is_enabled(pool, username).await? {
        return Ok(None);
    }
    let secret = totp::new_secret();
    sqlx::query(
        "INSERT INTO user_totp (username, secret_enc, enabled, created_at, last_step) VALUES (?, ?, 0, ?, 0) \
         ON CONFLICT(username) DO UPDATE SET secret_enc = excluded.secret_enc, enabled = 0, created_at = excluded.created_at, last_step = 0",
    )
    .bind(username)
    .bind(seal_secret(&secret))
    .bind(now_iso())
    .execute(pool)
    .await?;
    Ok(Some(secret))
}

#[derive(Debug, PartialEq)]
pub enum EnableOutcome {
    /// 2FA is on; the recovery codes, shown once.
    Enabled(Vec<String>),
    NoPendingSetup,
    WrongCode,
}

/// Confirms enrolment with a code from the app: 2FA goes on and ten recovery codes replace any old ones.
pub async fn enable(pool: &SqlitePool, username: &str, code: &str, unix_secs: u64) -> Result<EnableOutcome, sqlx::Error> {
    ensure_tables(pool).await?;
    let row: Option<(String,)> =
        sqlx::query_as("SELECT secret_enc FROM user_totp WHERE username = ? AND enabled = 0").bind(username).fetch_optional(pool).await?;
    let Some(secret) = row.and_then(|(sealed,)| open_secret(&sealed)) else {
        return Ok(EnableOutcome::NoPendingSetup);
    };
    let Some(step) = totp::matching_step(&secret, code, unix_secs) else {
        return Ok(EnableOutcome::WrongCode);
    };
    let codes = totp::new_recovery_codes();
    let mut tx = pool.begin().await?;
    sqlx::query("UPDATE user_totp SET enabled = 1, last_step = ? WHERE username = ?").bind(step as i64).bind(username).execute(&mut *tx).await?;
    sqlx::query("DELETE FROM user_totp_recovery WHERE username = ?").bind(username).execute(&mut *tx).await?;
    for code in &codes {
        sqlx::query("INSERT INTO user_totp_recovery (username, code_hash) VALUES (?, ?)")
            .bind(username)
            .bind(totp::recovery_code_hash(code))
            .execute(&mut *tx)
            .await?;
    }
    tx.commit().await?;
    Ok(EnableOutcome::Enabled(codes))
}

/// Writes an enrolment already confirmed with a code of `step` (the first-run setup, session 4j):
/// 2FA on for `username` with `secret`, inside the caller's transaction; returns the ten recovery
/// codes, shown once. The tables must exist (`ensure_tables`) before the transaction begins.
pub async fn enrol_confirmed(conn: &mut sqlx::SqliteConnection, username: &str, secret: &[u8], step: u64) -> Result<Vec<String>, sqlx::Error> {
    sqlx::query(
        "INSERT INTO user_totp (username, secret_enc, enabled, created_at, last_step) VALUES (?, ?, 1, ?, ?) \
         ON CONFLICT(username) DO UPDATE SET secret_enc = excluded.secret_enc, enabled = 1, created_at = excluded.created_at, last_step = excluded.last_step",
    )
    .bind(username)
    .bind(seal_secret(secret))
    .bind(now_iso())
    .bind(step as i64)
    .execute(&mut *conn)
    .await?;
    sqlx::query("DELETE FROM user_totp_recovery WHERE username = ?").bind(username).execute(&mut *conn).await?;
    let codes = totp::new_recovery_codes();
    for code in &codes {
        sqlx::query("INSERT INTO user_totp_recovery (username, code_hash) VALUES (?, ?)")
            .bind(username)
            .bind(totp::recovery_code_hash(code))
            .execute(&mut *conn)
            .await?;
    }
    Ok(codes)
}

#[derive(Debug, PartialEq)]
pub enum CodeCheck {
    Totp,
    RecoveryCode,
    Invalid,
}

/// Checks a TOTP code (refusing a step already used) or a recovery code (used up by the check)
/// of a user with 2FA on.
pub async fn verify_code(pool: &SqlitePool, username: &str, code: &str, unix_secs: u64) -> Result<CodeCheck, sqlx::Error> {
    ensure_tables(pool).await?;
    if totp::looks_like_recovery_code(code) {
        let used = sqlx::query(
            "UPDATE user_totp_recovery SET used_at = ? WHERE id = (SELECT r.id FROM user_totp_recovery r \
             JOIN user_totp t ON t.username = r.username AND t.enabled = 1 \
             WHERE r.username = ? AND r.code_hash = ? AND r.used_at IS NULL LIMIT 1)",
        )
        .bind(now_iso())
        .bind(username)
        .bind(totp::recovery_code_hash(code))
        .execute(pool)
        .await?;
        return Ok(if used.rows_affected() == 1 { CodeCheck::RecoveryCode } else { CodeCheck::Invalid });
    }
    let row: Option<(String,)> = sqlx::query_as("SELECT secret_enc FROM user_totp WHERE username = ? AND enabled = 1")
        .bind(username)
        .fetch_optional(pool)
        .await?;
    let Some((sealed,)) = row else {
        return Ok(CodeCheck::Invalid);
    };
    let Some(step) = open_secret(&sealed).and_then(|secret| totp::matching_step(&secret, code, unix_secs)) else {
        return Ok(CodeCheck::Invalid);
    };
    // the condition makes the check-and-set atomic: two requests with the same code cannot both pass
    let accepted = sqlx::query("UPDATE user_totp SET last_step = ? WHERE username = ? AND enabled = 1 AND last_step < ?")
        .bind(step as i64)
        .bind(username)
        .bind(step as i64)
        .execute(pool)
        .await?;
    Ok(if accepted.rows_affected() == 1 { CodeCheck::Totp } else { CodeCheck::Invalid })
}

/// Switches 2FA off for `username` (secret and recovery codes). Returns whether there was any.
pub async fn remove(pool: &SqlitePool, username: &str) -> Result<bool, sqlx::Error> {
    ensure_tables(pool).await?;
    let mut tx = pool.begin().await?;
    let removed = sqlx::query("DELETE FROM user_totp WHERE username = ?").bind(username).execute(&mut *tx).await?;
    sqlx::query("DELETE FROM user_totp_recovery WHERE username = ?").bind(username).execute(&mut *tx).await?;
    tx.commit().await?;
    Ok(removed.rows_affected() > 0)
}

// ------------------------------------------------------------------ login challenges

struct Challenge {
    username: String,
    role: String,
    ip: String,
    expires_at: u64,
    attempts: u32,
}

static CHALLENGES: LazyLock<Mutex<HashMap<String, Challenge>>> = LazyLock::new(|| Mutex::new(HashMap::new()));

fn challenge_key(token: &str) -> String {
    hex::encode(Sha256::digest(token.as_bytes()))
}

/// Drops every pending challenge (a restored database: they were issued against the old one).
pub fn clear_challenges() {
    CHALLENGES.lock().unwrap_or_else(|e| e.into_inner()).clear();
}

/// A single-use challenge for `username`, who gave the right password from `ip`.
pub fn new_challenge(username: &str, role: &str, ip: &str, unix_secs: u64) -> String {
    use base64::Engine;
    use rand::RngCore;
    let mut bytes = [0u8; 32];
    rand::thread_rng().fill_bytes(&mut bytes);
    let token = base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(bytes);
    let mut map = CHALLENGES.lock().unwrap_or_else(|e| e.into_inner());
    map.retain(|_, c| c.expires_at > unix_secs);
    map.insert(
        challenge_key(&token),
        Challenge { username: username.into(), role: role.into(), ip: ip.into(), expires_at: unix_secs + CHALLENGE_TTL_SECS, attempts: 0 },
    );
    token
}

/// `(username, role)` of a live challenge presented from the IP it was issued to, taking one of
/// its `CHALLENGE_MAX_ATTEMPTS` code checks before the code is checked: requests sent in parallel
/// cannot check more codes than that (security test 2026-11-17, M4). A right code consumes the
/// challenge ([`consume_challenge`]).
pub fn claim_challenge(token: &str, ip: &str, unix_secs: u64) -> Option<(String, String)> {
    let mut map = CHALLENGES.lock().unwrap_or_else(|e| e.into_inner());
    let key = challenge_key(token);
    let c = map.get_mut(&key)?;
    if c.expires_at <= unix_secs || c.attempts >= CHALLENGE_MAX_ATTEMPTS {
        map.remove(&key);
        return None;
    }
    if c.ip != ip {
        return None;
    }
    c.attempts += 1;
    let claimed = (c.username.clone(), c.role.clone());
    if c.attempts >= CHALLENGE_MAX_ATTEMPTS {
        // the last check is taken: nobody else may use the challenge, whatever this code is
        map.remove(&key);
    }
    Some(claimed)
}

/// The challenge was answered: it cannot be used again.
pub fn consume_challenge(token: &str) {
    CHALLENGES.lock().unwrap_or_else(|e| e.into_inner()).remove(&challenge_key(token));
}


#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn policy_defaults_on_except_in_tests() {
        assert!(parse_policy(None, false));
        assert!(!parse_policy(None, true));
        assert!(parse_policy(Some("garbage"), false));
        assert!(parse_policy(Some(" TRUE "), true));
        assert!(!parse_policy(Some("false"), false));
        assert!(!parse_policy(Some("0"), false));
    }

    #[test]
    fn challenges_are_single_use_bound_to_ip_and_expire() {
        let now = 1_000_000;
        let token = new_challenge("anna", "Administrator", "10.0.0.5", now);
        assert_eq!(claim_challenge(&token, "10.0.0.6", now), None, "another IP");
        assert_eq!(claim_challenge(&token, "10.0.0.5", now + 10), Some(("anna".into(), "Administrator".into())));
        consume_challenge(&token);
        assert_eq!(claim_challenge(&token, "10.0.0.5", now + 11), None, "used");

        let token = new_challenge("anna", "Worker", "10.0.0.5", now);
        assert_eq!(claim_challenge(&token, "10.0.0.5", now + CHALLENGE_TTL_SECS), None, "expired");

        // every claim is one code check, the wrong IP's are not counted
        let token = new_challenge("anna", "Worker", "10.0.0.5", now);
        for _ in 0..CHALLENGE_MAX_ATTEMPTS {
            assert!(claim_challenge(&token, "10.0.0.6", now).is_none());
        }
        for _ in 0..CHALLENGE_MAX_ATTEMPTS {
            assert!(claim_challenge(&token, "10.0.0.5", now).is_some());
        }
        assert_eq!(claim_challenge(&token, "10.0.0.5", now), None, "five code checks per challenge");
    }
}
