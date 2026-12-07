// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Salvatore Lombardo (TerraSource)
//! Login sessions stored in the `user_sessions` table, shared with the Python backend
//! (`SessionStore` in `src/core/security.py`). Only the SHA-256 of a token is stored.

use sha2::{Digest, Sha256};
use sqlx::SqlitePool;
use crate::util_time::now_secs as now;

/// `last_active` is rewritten at most this often, so a session may expire up to this much early.
const ACTIVITY_WRITE_INTERVAL_SECS: f64 = 60.0;
/// `system_settings` key: minutes of inactivity after which a session ends; 0 never (an explicit
/// choice of an administrator), [`DEFAULT_IDLE_MINUTES`] when nobody chose.
pub const IDLE_TIMEOUT_KEY: &str = "session_idle_timeout_minutes";
/// The idle timeout of an installation where neither the setup wizard nor an admin wrote one.
pub const DEFAULT_IDLE_MINUTES: i64 = 60;
/// Every session ends this long after the login, whatever the activity (security test 2026-11-16,
/// M1); the session cookie lives as long.
pub const MAX_LIFETIME_SECS: i64 = 12 * 3600;

#[derive(Debug, Clone, PartialEq)]
pub struct Session {
    pub username: String,
    pub role: String,
}

/// What a token is worth.
#[derive(Debug, Clone, PartialEq)]
pub enum Validation {
    Active(Session),
    /// The session was idle longer than the timeout, or is older than [`MAX_LIFETIME_SECS`], and
    /// has been deleted.
    Expired,
    Unknown,
}

pub fn token_hash(token: &str) -> String {
    hex::encode(Sha256::digest(token.as_bytes()))
}

/// Creates a session and returns its token (43 URL-safe characters, like `secrets.token_urlsafe(32)`).
pub async fn create(pool: &SqlitePool, username: &str, role: &str, ip: &str) -> Result<String, sqlx::Error> {
    use base64::Engine;
    use rand::RngCore;
    let mut bytes = [0u8; 32];
    rand::thread_rng().fill_bytes(&mut bytes);
    let token = base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(bytes);
    let now = now();
    sqlx::query("INSERT INTO user_sessions (token_hash, username, role, ip, created_at, last_active) VALUES (?, ?, ?, ?, ?, ?)")
        .bind(token_hash(&token))
        .bind(username)
        .bind(role)
        .bind(ip)
        .bind(now)
        .bind(now)
        .execute(pool)
        .await?;
    Ok(token)
}

pub async fn revoke(pool: &SqlitePool, token: &str) -> Result<(), sqlx::Error> {
    if !token.is_empty() {
        sqlx::query("DELETE FROM user_sessions WHERE token_hash = ?").bind(token_hash(token)).execute(pool).await?;
    }
    Ok(())
}

/// Ends the sessions of `username` (case-insensitive, as the login matches it) that no longer
/// match the account: all of them when `everything` (deleted user, new password), otherwise
/// those opened under a role other than `role`.
pub async fn revoke_user(pool: &SqlitePool, username: &str, role: &str, everything: bool) -> Result<(), sqlx::Error> {
    sqlx::query("DELETE FROM user_sessions WHERE LOWER(username) = LOWER(?) AND (? OR role != ?)")
        .bind(username)
        .bind(everything)
        .bind(role)
        .execute(pool)
        .await?;
    Ok(())
}

/// Ends every session of `username` except the one of `keep_token` (the user changed their own
/// password: the other browsers must log in again, this one stays).
pub async fn revoke_others(pool: &SqlitePool, username: &str, keep_token: &str) -> Result<(), sqlx::Error> {
    sqlx::query("DELETE FROM user_sessions WHERE LOWER(username) = LOWER(?) AND token_hash != ?")
        .bind(username)
        .bind(token_hash(keep_token))
        .execute(pool)
        .await?;
    Ok(())
}

/// No value (or an unreadable one): the default; an explicit 0 (or below) stays "never".
fn parse_idle_minutes(value: Option<String>) -> i64 {
    match value.map(|v| v.trim().parse::<i64>()) {
        Some(Ok(minutes)) => minutes.max(0),
        _ => DEFAULT_IDLE_MINUTES,
    }
}

/// The idle timeout in minutes, 0 when sessions never expire for inactivity.
pub async fn idle_minutes(pool: &SqlitePool) -> Result<i64, sqlx::Error> {
    let value: Option<String> =
        sqlx::query_scalar("SELECT value FROM system_settings WHERE key = ?").bind(IDLE_TIMEOUT_KEY).fetch_optional(pool).await?;
    Ok(parse_idle_minutes(value))
}

pub async fn set_idle_minutes(pool: &SqlitePool, minutes: i64) -> Result<(), sqlx::Error> {
    sqlx::query("INSERT INTO system_settings (key, value) VALUES (?, ?) ON CONFLICT(key) DO UPDATE SET value = excluded.value")
        .bind(IDLE_TIMEOUT_KEY)
        .bind(minutes.to_string())
        .execute(pool)
        .await
        .map(|_| ())
}

/// Returns the session for `token`, deleting it when it was idle past the timeout. `refresh`
/// records the request as activity; background polling passes false so it cannot keep a
/// session alive. The timeout is read in the same (indexed) query as the session.
pub async fn validate(pool: &SqlitePool, token: &str, refresh: bool) -> Result<Validation, sqlx::Error> {
    if token.is_empty() {
        return Ok(Validation::Unknown);
    }
    let hash = token_hash(token);
    let row: Option<(String, String, f64, f64, Option<String>)> = sqlx::query_as(
        "SELECT username, role, created_at, last_active, (SELECT value FROM system_settings WHERE key = ?) FROM user_sessions WHERE token_hash = ?",
    )
    .bind(IDLE_TIMEOUT_KEY)
    .bind(&hash)
    .fetch_optional(pool)
    .await?;
    let Some((username, role, created_at, last_active, idle)) = row else {
        return Ok(Validation::Unknown);
    };
    let now = now();
    let idle_minutes = parse_idle_minutes(idle);
    let too_old = now - created_at > MAX_LIFETIME_SECS as f64;
    if too_old || (idle_minutes > 0 && now - last_active > (idle_minutes * 60) as f64) {
        sqlx::query("DELETE FROM user_sessions WHERE token_hash = ?").bind(&hash).execute(pool).await?;
        return Ok(Validation::Expired);
    }
    if refresh && now - last_active > ACTIVITY_WRITE_INTERVAL_SECS {
        sqlx::query("UPDATE user_sessions SET last_active = ? WHERE token_hash = ?")
            .bind(now)
            .bind(&hash)
            .execute(pool)
            .await?;
    }
    Ok(Validation::Active(Session { username, role }))
}

/// How long a session has left.
#[derive(Debug, Clone, Copy, PartialEq)]
pub struct Remaining {
    pub idle_minutes: i64,
    /// Seconds before the session ends, by inactivity or by its absolute lifetime.
    pub seconds_left: i64,
    /// Seconds before the absolute end (activity does not move it).
    pub lifetime_left: i64,
}

/// What is left of the session for `token` (None: no such session). `touch` records activity
/// now, whatever the write interval.
pub async fn remaining(pool: &SqlitePool, token: &str, touch: bool) -> Result<Option<Remaining>, sqlx::Error> {
    let hash = token_hash(token);
    let now = now();
    if touch {
        sqlx::query("UPDATE user_sessions SET last_active = ? WHERE token_hash = ?").bind(now).bind(&hash).execute(pool).await?;
    }
    let row: Option<(f64, f64)> =
        sqlx::query_as("SELECT created_at, last_active FROM user_sessions WHERE token_hash = ?").bind(&hash).fetch_optional(pool).await?;
    let Some((created_at, last_active)) = row else {
        return Ok(None);
    };
    let minutes = idle_minutes(pool).await?;
    let lifetime_left = (MAX_LIFETIME_SECS as f64 - (now - created_at)).max(0.0) as i64;
    let idle_left = (minutes > 0).then(|| ((minutes * 60) as f64 - (now - last_active)).max(0.0) as i64);
    let seconds_left = idle_left.map_or(lifetime_left, |idle| idle.min(lifetime_left));
    Ok(Some(Remaining { idle_minutes: minutes, seconds_left, lifetime_left }))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn hash_matches_python_sha256_hexdigest() {
        // hashlib.sha256(b"abc").hexdigest()
        assert_eq!(token_hash("abc"), "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad");
    }

    async fn pool() -> SqlitePool {
        let pool = sqlx::sqlite::SqlitePoolOptions::new().max_connections(1).connect("sqlite::memory:").await.unwrap();
        sqlx::query("CREATE TABLE user_sessions (token_hash TEXT PRIMARY KEY, username TEXT NOT NULL, role TEXT NOT NULL, ip TEXT DEFAULT '', created_at REAL NOT NULL, last_active REAL NOT NULL)")
            .execute(&pool).await.unwrap();
        sqlx::query("CREATE TABLE system_settings (key TEXT PRIMARY KEY, value TEXT NOT NULL)").execute(&pool).await.unwrap();
        pool
    }

    async fn idle_secs(pool: &SqlitePool) -> f64 {
        sqlx::query_scalar("SELECT ? - last_active FROM user_sessions").bind(now()).fetch_one(pool).await.unwrap()
    }

    #[tokio::test]
    async fn an_explicit_never_keeps_an_idle_session_until_its_lifetime_ends() {
        let pool = pool().await;
        set_idle_minutes(&pool, 0).await.unwrap();
        let token = create(&pool, "u", "Worker", "").await.unwrap();
        sqlx::query("UPDATE user_sessions SET last_active = last_active - 11 * 3600").execute(&pool).await.unwrap();
        let session = validate(&pool, &token, true).await.unwrap();
        assert_eq!(session, Validation::Active(Session { username: "u".into(), role: "Worker".into() }));
        assert!(idle_secs(&pool).await < 5.0, "the activity time is refreshed");
        assert_eq!(validate(&pool, "unknown", true).await.unwrap(), Validation::Unknown);
        let left = remaining(&pool, &token, false).await.unwrap().unwrap();
        assert_eq!(left.idle_minutes, 0);
        assert!(left.seconds_left == left.lifetime_left && (43190..=43200).contains(&left.lifetime_left), "{left:?}");
        sqlx::query("UPDATE user_sessions SET created_at = created_at - 12 * 3600").execute(&pool).await.unwrap();
        assert_eq!(validate(&pool, &token, true).await.unwrap(), Validation::Expired, "12 h after the login it ends anyway");
    }

    #[tokio::test]
    async fn without_a_setting_sessions_end_after_an_hour_idle() {
        let pool = pool().await;
        let token = create(&pool, "u", "Worker", "").await.unwrap();
        assert_eq!(idle_minutes(&pool).await.unwrap(), DEFAULT_IDLE_MINUTES);
        sqlx::query("UPDATE user_sessions SET last_active = last_active - 59 * 60").execute(&pool).await.unwrap();
        assert!(matches!(validate(&pool, &token, false).await.unwrap(), Validation::Active(_)));
        sqlx::query("UPDATE user_sessions SET last_active = last_active - 2 * 60").execute(&pool).await.unwrap();
        assert_eq!(validate(&pool, &token, false).await.unwrap(), Validation::Expired);
    }

    #[tokio::test]
    async fn idle_sessions_expire_after_the_timeout() {
        let pool = pool().await;
        set_idle_minutes(&pool, 30).await.unwrap();
        let token = create(&pool, "u", "Worker", "").await.unwrap();
        sqlx::query("UPDATE user_sessions SET last_active = last_active - 29 * 60").execute(&pool).await.unwrap();
        assert!(matches!(validate(&pool, &token, true).await.unwrap(), Validation::Active(_)));
        sqlx::query("UPDATE user_sessions SET last_active = last_active - 31 * 60").execute(&pool).await.unwrap();
        assert_eq!(validate(&pool, &token, true).await.unwrap(), Validation::Expired);
        assert_eq!(validate(&pool, &token, true).await.unwrap(), Validation::Unknown, "the expired session is deleted");
    }

    #[tokio::test]
    async fn background_requests_do_not_refresh_activity() {
        let pool = pool().await;
        set_idle_minutes(&pool, 10).await.unwrap();
        let token = create(&pool, "u", "Worker", "").await.unwrap();
        sqlx::query("UPDATE user_sessions SET last_active = last_active - 300").execute(&pool).await.unwrap();
        assert!(matches!(validate(&pool, &token, false).await.unwrap(), Validation::Active(_)));
        assert!(idle_secs(&pool).await >= 299.0, "background polling leaves the activity time alone");
        let left = remaining(&pool, &token, false).await.unwrap().unwrap();
        assert_eq!(left.idle_minutes, 10);
        assert!((295..=300).contains(&left.seconds_left), "{left:?}");
        let touched = remaining(&pool, &token, true).await.unwrap().unwrap();
        assert_eq!((touched.idle_minutes, touched.seconds_left), (10, 600), "keepalive restarts the clock");
    }

    #[test]
    fn missing_or_unreadable_timeouts_mean_the_default() {
        assert_eq!(parse_idle_minutes(None), DEFAULT_IDLE_MINUTES);
        assert_eq!(parse_idle_minutes(Some("abc".into())), DEFAULT_IDLE_MINUTES);
        assert_eq!(parse_idle_minutes(Some("0".into())), 0, "an explicit never is kept");
        assert_eq!(parse_idle_minutes(Some("-5".into())), 0);
        assert_eq!(parse_idle_minutes(Some(" 15 ".into())), 15);
    }
}
