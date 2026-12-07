// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Salvatore Lombardo (TerraSource)
//! Invitations of colleagues (session 4j): an Administrator names the account and its role, Omnia
//! hands out a link with a random token, and the colleague picks their own password and enrols
//! two-step verification. The Administrator never sees the password.
//!
//! The token (32 random bytes, base64url) is never stored: only its SHA-256, looked up by hash and
//! compared again in constant time. An invite is valid once and for `TTL_SECS` (48 h), can be
//! revoked, and renewing it replaces the token (the old link stops working).
//!
//! Rust-only table, created on first use: `user_invites(id, token_hash, username, role, scope,
//! assigned_location, assigned_department, created_by, created_at, expires_at, used_at,
//! revoked_at, totp_secret_enc, used_ip, old_token_hash)`; times in Unix seconds; `totp_secret_enc` is the two-step
//! secret the colleague is enrolling, sealed with `secret_box` until the account exists (the same
//! secret on every reload of the page, so a QR code already scanned keeps working); `used_ip` is the
//! address the invite was accepted from (whoever opens the link first gets the account, so the
//! Administrator sees where it was used); `old_token_hash` is the hash of the link a renewal replaced,
//! so the colleague opening the old link is told it was replaced instead of being counted as a guess.

use crate::{passwords, secret_box, totp};
use base64::Engine;
use sha2::{Digest, Sha256};
use sqlx::SqlitePool;

/// An invite is valid this long after it was created or renewed.
pub const TTL_SECS: i64 = 48 * 3600;
/// Random bytes of a token (256 bits).
const TOKEN_BYTES: usize = 32;
/// Invites waiting at most at once (a runaway script cannot fill the table).
pub const MAX_PENDING: i64 = 200;
/// Used, revoked or expired invites are deleted this long after they expired.
const KEEP_FINISHED_SECS: i64 = 30 * 24 * 3600;
/// The longest account name an invite takes.
pub const USERNAME_MAX: usize = 64;

pub async fn ensure_table(pool: &SqlitePool) -> Result<(), sqlx::Error> {
    sqlx::query(
        "CREATE TABLE IF NOT EXISTS user_invites (id INTEGER PRIMARY KEY AUTOINCREMENT, token_hash TEXT NOT NULL UNIQUE, \
         username TEXT NOT NULL COLLATE NOCASE, role TEXT NOT NULL, scope TEXT NOT NULL, assigned_location TEXT NOT NULL DEFAULT '', \
         assigned_department TEXT NOT NULL DEFAULT 'Tutti', created_by TEXT NOT NULL DEFAULT '', created_at INTEGER NOT NULL, \
         expires_at INTEGER NOT NULL, used_at INTEGER, revoked_at INTEGER, totp_secret_enc TEXT, used_ip TEXT, old_token_hash TEXT)",
    )
    .execute(pool)
    .await?;
    // tables of the first 4j builds lack the later columns
    for column in ["used_ip", "old_token_hash"] {
        let present: i64 =
            sqlx::query_scalar("SELECT COUNT(*) FROM pragma_table_info('user_invites') WHERE name = ?").bind(column).fetch_one(pool).await?;
        if present == 0 {
            sqlx::query(&format!("ALTER TABLE user_invites ADD COLUMN {column} TEXT")).execute(pool).await?;
        }
    }
    Ok(())
}

/// A fresh token: what goes in the link, never into the database.
pub fn new_token() -> String {
    use rand::RngCore;
    let mut bytes = [0u8; TOKEN_BYTES];
    rand::thread_rng().fill_bytes(&mut bytes);
    base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(bytes)
}

/// The stored form of a token: SHA-256 hex (the token has 256 random bits, no stretching needed).
pub fn token_hash(token: &str) -> String {
    hex::encode(Sha256::digest(token.trim().as_bytes()))
}

/// An account name an invite may carry: 1..=64 ASCII characters among `A-Z a-z 0-9 . _ - @`, like
/// the setup's names (it appears in links, logs and the authenticator app; no look-alike letters).
pub fn valid_username(name: &str) -> bool {
    (1..=USERNAME_MAX).contains(&name.len()) && name.bytes().all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'-' | b'@'))
}

/// What the Administrator decided for the new account.
#[derive(Debug, Clone)]
pub struct NewInvite {
    pub username: String,
    pub role: String,
    pub scope: String,
    pub assigned_location: String,
    pub assigned_department: String,
}

#[derive(Debug, Clone, PartialEq)]
pub struct Invite {
    pub id: i64,
    pub username: String,
    pub role: String,
    pub scope: String,
    pub assigned_location: String,
    pub assigned_department: String,
    pub created_by: String,
    pub created_at: i64,
    pub expires_at: i64,
    /// When and from which address the invite was accepted (None while it waits).
    pub used_at: Option<i64>,
    pub used_ip: Option<String>,
}

type InviteRow = (i64, String, String, String, String, String, String, i64, i64, Option<i64>, Option<String>);

fn invite(row: InviteRow) -> Invite {
    let (id, username, role, scope, assigned_location, assigned_department, created_by, created_at, expires_at, used_at, used_ip) = row;
    Invite { id, username, role, scope, assigned_location, assigned_department, created_by, created_at, expires_at, used_at, used_ip }
}

const INVITE_COLUMNS: &str = "id, username, role, scope, assigned_location, assigned_department, created_by, created_at, expires_at, used_at, used_ip";

#[derive(Debug, PartialEq)]
pub enum CreateError {
    /// An account already answers to the name (in any case).
    UserExists,
    /// A valid invite for the name is waiting already.
    PendingExists,
    TooManyPending,
}

/// A created (or renewed) invite: the token is in memory only, for the link.
#[derive(Debug)]
pub struct Created {
    pub id: i64,
    pub token: String,
    pub expires_at: i64,
}

pub async fn create(pool: &SqlitePool, new: &NewInvite, created_by: &str, now: i64) -> Result<Result<Created, CreateError>, sqlx::Error> {
    ensure_table(pool).await?;
    sqlx::query("DELETE FROM user_invites WHERE expires_at < ?").bind(now - KEEP_FINISHED_SECS).execute(pool).await?;
    let mut tx = pool.begin().await?;
    let exists: Option<i64> =
        sqlx::query_scalar("SELECT 1 FROM users WHERE LOWER(username) = LOWER(?) LIMIT 1").bind(&new.username).fetch_optional(&mut *tx).await?;
    if exists.is_some() {
        return Ok(Err(CreateError::UserExists));
    }
    let pending: i64 = sqlx::query_scalar("SELECT COUNT(*) FROM user_invites WHERE used_at IS NULL AND revoked_at IS NULL AND expires_at > ?")
        .bind(now)
        .fetch_one(&mut *tx)
        .await?;
    if pending >= MAX_PENDING {
        return Ok(Err(CreateError::TooManyPending));
    }
    let same: Option<i64> = sqlx::query_scalar(
        "SELECT 1 FROM user_invites WHERE LOWER(username) = LOWER(?) AND used_at IS NULL AND revoked_at IS NULL AND expires_at > ? LIMIT 1",
    )
    .bind(&new.username)
    .bind(now)
    .fetch_optional(&mut *tx)
    .await?;
    if same.is_some() {
        return Ok(Err(CreateError::PendingExists));
    }
    let token = new_token();
    let expires_at = now + TTL_SECS;
    let id = sqlx::query(
        "INSERT INTO user_invites (token_hash, username, role, scope, assigned_location, assigned_department, created_by, created_at, expires_at) \
         VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)",
    )
    .bind(token_hash(&token))
    .bind(&new.username)
    .bind(&new.role)
    .bind(&new.scope)
    .bind(&new.assigned_location)
    .bind(&new.assigned_department)
    .bind(created_by)
    .bind(now)
    .bind(expires_at)
    .execute(&mut *tx)
    .await?
    .last_insert_rowid();
    tx.commit().await?;
    Ok(Ok(Created { id, token, expires_at }))
}

/// The invites still waiting (expired ones too, so they can be renewed) and those used in the last
/// 30 days (with when and from where), newest first; revoked ones are left out.
pub async fn list(pool: &SqlitePool, now: i64) -> Result<Vec<Invite>, sqlx::Error> {
    ensure_table(pool).await?;
    let sql = format!(
        "SELECT {INVITE_COLUMNS} FROM user_invites WHERE revoked_at IS NULL AND (used_at IS NULL OR used_at > ?) ORDER BY id DESC LIMIT {}",
        2 * MAX_PENDING
    );
    Ok(sqlx::query_as::<_, InviteRow>(&sql).bind(now - KEEP_FINISHED_SECS).fetch_all(pool).await?.into_iter().map(invite).collect())
}

/// Revokes a waiting invite: its link stops working at once. The invite's account name, or None
/// when no waiting invite has that id.
pub async fn revoke(pool: &SqlitePool, id: i64, now: i64) -> Result<Option<String>, sqlx::Error> {
    ensure_table(pool).await?;
    sqlx::query_scalar("UPDATE user_invites SET revoked_at = ?, totp_secret_enc = NULL WHERE id = ? AND used_at IS NULL AND revoked_at IS NULL RETURNING username")
        .bind(now)
        .bind(id)
        .fetch_optional(pool)
        .await
}

/// A new token and 48 h more for a waiting invite (expired included); the old link stops working.
/// The invite's account name and the new token, or None when no waiting invite has that id.
pub async fn renew(pool: &SqlitePool, id: i64, now: i64) -> Result<Option<(String, Created)>, sqlx::Error> {
    ensure_table(pool).await?;
    let token = new_token();
    let expires_at = now + TTL_SECS;
    let username: Option<String> = sqlx::query_scalar(
        "UPDATE user_invites SET old_token_hash = token_hash, token_hash = ?, expires_at = ?, totp_secret_enc = NULL \
         WHERE id = ? AND used_at IS NULL AND revoked_at IS NULL RETURNING username",
    )
    .bind(token_hash(&token))
    .bind(expires_at)
    .bind(id)
    .fetch_optional(pool)
    .await?;
    Ok(username.map(|name| (name, Created { id, token, expires_at })))
}

/// What a token is worth.
#[derive(Debug, PartialEq)]
pub enum Lookup {
    Valid(Invite),
    Used,
    Revoked,
    Expired,
    /// The link of an invite renewed since: a real link, not a guess.
    Replaced,
    /// No invite has this token (never had, or renewed more than once since).
    Unknown,
}

impl Lookup {
    /// The fixed refusal id the page translates (None for a valid invite).
    pub fn refusal(&self) -> Option<&'static str> {
        match self {
            Lookup::Valid(_) => None,
            Lookup::Used => Some("invite_used"),
            Lookup::Revoked => Some("invite_revoked"),
            Lookup::Expired => Some("invite_expired"),
            Lookup::Replaced => Some("invite_replaced"),
            Lookup::Unknown => Some("invite_invalid"),
        }
    }
}

pub async fn lookup(pool: &SqlitePool, token: &str, now: i64) -> Result<Lookup, sqlx::Error> {
    ensure_table(pool).await?;
    let hash = token_hash(token);
    let sql = format!("SELECT {INVITE_COLUMNS}, token_hash, revoked_at FROM user_invites WHERE token_hash = ?");
    let row: Option<(i64, String, String, String, String, String, String, i64, i64, Option<i64>, Option<String>, String, Option<i64>)> =
        sqlx::query_as(&sql).bind(&hash).fetch_optional(pool).await?;
    let Some((id, username, role, scope, location, department, by, created, expires, used, used_ip, stored, revoked)) = row else {
        let replaced: Option<String> =
            sqlx::query_scalar("SELECT old_token_hash FROM user_invites WHERE old_token_hash = ? LIMIT 1").bind(&hash).fetch_optional(pool).await?;
        let replaced = replaced.is_some_and(|old| passwords::constant_time_eq(old.as_bytes(), hash.as_bytes()));
        return Ok(if replaced { Lookup::Replaced } else { Lookup::Unknown });
    };
    // the index found it; the hashes are compared again without an early exit
    if !passwords::constant_time_eq(stored.as_bytes(), hash.as_bytes()) {
        return Ok(Lookup::Unknown);
    }
    Ok(match (used, revoked) {
        (Some(_), _) => Lookup::Used,
        (None, Some(_)) => Lookup::Revoked,
        _ if expires <= now => Lookup::Expired,
        _ => Lookup::Valid(invite((id, username, role, scope, location, department, by, created, expires, used, used_ip))),
    })
}

/// The two-step secret the colleague enrols for a valid invite: the one already kept with it when
/// there is one (a reload or a second tab shows the same QR code, so an app that scanned it keeps
/// working), else a fresh one, sealed with the invite until the account exists. Renewing the
/// invite drops it.
pub async fn start_two_factor(pool: &SqlitePool, id: i64) -> Result<Vec<u8>, sqlx::Error> {
    if let Some(secret) = pending_secret(pool, id).await? {
        return Ok(secret);
    }
    let secret = totp::new_secret();
    // two tabs at once: only the first secret is written, both show it
    let written = sqlx::query(
        "UPDATE user_invites SET totp_secret_enc = ? WHERE id = ? AND used_at IS NULL AND revoked_at IS NULL AND totp_secret_enc IS NULL",
    )
    .bind(secret_box::seal(&totp::base32(&secret)))
    .bind(id)
    .execute(pool)
    .await?
    .rows_affected();
    if written == 1 {
        return Ok(secret);
    }
    match pending_secret(pool, id).await? {
        Some(kept) => Ok(kept),
        None => {
            // a sealed secret that no longer opens (the key changed): replaced by the fresh one
            sqlx::query("UPDATE user_invites SET totp_secret_enc = ? WHERE id = ? AND used_at IS NULL AND revoked_at IS NULL")
                .bind(secret_box::seal(&totp::base32(&secret)))
                .bind(id)
                .execute(pool)
                .await?;
            Ok(secret)
        }
    }
}

#[derive(Debug, PartialEq)]
pub enum AcceptOutcome {
    /// The account exists with its password and two-step verification on; the recovery codes, shown once.
    Accepted(Vec<String>),
    /// The two-step enrolment was not started for this invite.
    NoPendingSetup,
    WrongCode,
    /// Someone used, revoked or renewed the invite meanwhile.
    NoLongerValid,
    /// An account answers to the name already (created another way after the invite).
    UserExists,
}

async fn pending_secret(pool: &SqlitePool, id: i64) -> Result<Option<Vec<u8>>, sqlx::Error> {
    let sealed: Option<Option<String>> = sqlx::query_scalar("SELECT totp_secret_enc FROM user_invites WHERE id = ?").bind(id).fetch_optional(pool).await?;
    Ok(sealed.flatten().and_then(|s| match secret_box::open(&s) {
        Ok(plain) => totp::from_base32(&plain),
        Err(e) => {
            tracing::error!("invite two-step secret cannot be opened: {e}");
            None
        }
    }))
}

/// A two-step code that matched the enrolling secret of an invite: only `verify_code` makes one,
/// so the password is hashed (the slow part) only after the code was right.
pub struct VerifiedCode {
    secret: Vec<u8>,
    step: u64,
}

/// Checks `code` against the secret the colleague is enrolling: `NoPendingSetup` or `WrongCode`
/// when it does not match.
pub async fn verify_code(pool: &SqlitePool, invite: &Invite, code: &str, now: i64) -> Result<Result<VerifiedCode, AcceptOutcome>, sqlx::Error> {
    let Some(secret) = pending_secret(pool, invite.id).await? else {
        return Ok(Err(AcceptOutcome::NoPendingSetup));
    };
    Ok(match totp::matching_step(&secret, code, now.max(0) as u64) {
        Some(step) => Ok(VerifiedCode { secret, step }),
        None => Err(AcceptOutcome::WrongCode),
    })
}

/// Turns a valid invite into an account, after `verify_code`: in one transaction marks the invite
/// used from `ip` (only if it still is valid under the same token), creates the user with
/// `password_hash` and switches two-step verification on with fresh recovery codes.
pub async fn accept(
    pool: &SqlitePool,
    invite: &Invite,
    token: &str,
    verified: &VerifiedCode,
    password_hash: &str,
    ip: &str,
    now: i64,
) -> Result<AcceptOutcome, sqlx::Error> {
    crate::two_factor::ensure_tables(pool).await?;
    let (secret, step) = (&verified.secret, verified.step);
    let mut tx = pool.begin().await?;
    let marked = sqlx::query(
        "UPDATE user_invites SET used_at = ?, used_ip = ?, totp_secret_enc = NULL WHERE id = ? AND token_hash = ? AND used_at IS NULL AND revoked_at IS NULL AND expires_at > ?",
    )
    .bind(now)
    .bind(ip)
    .bind(invite.id)
    .bind(token_hash(token))
    .bind(now)
    .execute(&mut *tx)
    .await?
    .rows_affected();
    if marked != 1 {
        return Ok(AcceptOutcome::NoLongerValid);
    }
    let inserted = sqlx::query(
        "INSERT INTO users (username, password, role, scope, assigned_location, assigned_department, allowed_areas) \
         SELECT ?, ?, ?, ?, ?, ?, '[]' WHERE NOT EXISTS (SELECT 1 FROM users WHERE LOWER(username) = LOWER(?))",
    )
    .bind(&invite.username)
    .bind(password_hash)
    .bind(&invite.role)
    .bind(&invite.scope)
    .bind(&invite.assigned_location)
    .bind(&invite.assigned_department)
    .bind(&invite.username)
    .execute(&mut *tx)
    .await?
    .rows_affected();
    if inserted == 0 {
        return Ok(AcceptOutcome::UserExists);
    }
    // nothing a deleted account of the same name left behind is inherited (s20o B3)
    crate::settings_routes::clear_name_leftovers(&mut tx, &invite.username, 1).await?;
    sqlx::query("INSERT INTO user_totp (username, secret_enc, enabled, created_at, last_step) VALUES (?, ?, 1, ?, ?)")
        .bind(&invite.username)
        .bind(secret_box::seal(&totp::base32(secret)))
        .bind(crate::util_time::now_iso())
        .bind(step as i64)
        .execute(&mut *tx)
        .await?;
    let codes = totp::new_recovery_codes();
    for code in &codes {
        sqlx::query("INSERT INTO user_totp_recovery (username, code_hash) VALUES (?, ?)")
            .bind(&invite.username)
            .bind(totp::recovery_code_hash(code))
            .execute(&mut *tx)
            .await?;
    }
    tx.commit().await?;
    Ok(AcceptOutcome::Accepted(codes))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn tokens_are_random_and_only_their_hash_is_kept() {
        let (a, b) = (new_token(), new_token());
        assert_ne!(a, b);
        assert_eq!(a.len(), 43, "32 bytes in base64url without padding");
        assert!(a.chars().all(|c| c.is_ascii_alphanumeric() || c == '-' || c == '_'));
        let hash = token_hash(&a);
        assert_eq!(hash.len(), 64);
        assert!(!hash.contains(&a));
        assert_eq!(hash, token_hash(&format!(" {a}\n")));
    }

    #[test]
    fn account_names_stay_plain() {
        for good in ["giulia", "g.esempio", "mario_rossi-2", "anna@casa", "Giulia.R"] {
            assert!(valid_username(good), "{good}");
        }
        let long = "a".repeat(USERNAME_MAX + 1);
        // ASCII only, like the setup: no accents, no look-alike Cyrillic or Greek letters
        for bad in ["", "a b", "x/y", "<script>", long.as_str(), "tab\t", "Jürgen", "аdmin", "ΑΒΓ", "名前"] {
            assert!(!valid_username(bad), "{bad}");
        }
    }
}
