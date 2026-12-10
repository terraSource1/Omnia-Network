// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Salvatore Lombardo (TerraSource)
//! Password hashing. New hashes are Argon2id with the OWASP parameters (19 MiB, t=2, p=1).
//! The hash formats written before are still verified, so that a successful login can upgrade
//! them: salted PBKDF2-HMAC-SHA256 (`src/core/security.py`), bcrypt and bare SHA-256 hex. A
//! password stored in clear by a very old version never verifies: it is hashed once at startup
//! (`hash_plaintext_at_startup`, threat model 2026-12-10, T-015).
//!
//! An Argon2id hash costs ~19 MiB and tens of milliseconds: request handlers use the async
//! wrappers, which run the work on the blocking pool, at most `PARALLEL_HASHES` at a time.

use argon2::password_hash::{PasswordHash, PasswordHasher, PasswordVerifier, SaltString};
use argon2::{Algorithm, Argon2, Params, Version};
use rand::RngCore;
use sha2::{Digest, Sha256};
use tokio::sync::Semaphore;

const PREFIX: &str = "pbkdf2_sha256$";
const ITERATIONS: u32 = 100_000;
const ARGON2_PREFIX: &str = "$argon2id$";
const BCRYPT_PREFIXES: [&str; 3] = ["$2a$", "$2b$", "$2y$"];
/// OWASP Password Storage Cheat Sheet: m=19456 KiB, t=2, p=1.
const ARGON2_MEMORY_KIB: u32 = 19_456;
const ARGON2_ITERATIONS: u32 = 2;
const ARGON2_LANES: u32 = 1;
/// Hashes computed at once: bounds the memory (4 x 19 MiB) on a 2 GB machine.
const PARALLEL_HASHES: usize = 4;
static HASH_SLOTS: Semaphore = Semaphore::const_new(PARALLEL_HASHES);
/// An Argon2id hash with the current parameters whose password nobody knows (random output):
/// a login for a user that does not exist is verified against it, so it costs the same time.
const DUMMY_HASH: &str =
    "$argon2id$v=19$m=19456,t=2,p=1$b21uaWEtZHVtbXktc2FsdA$UXrg4BNIi2oKUOOg4j97UEzCLPXFbM4m5f8oCYRqTnQ";

fn argon2() -> Argon2<'static> {
    let params = Params::new(ARGON2_MEMORY_KIB, ARGON2_ITERATIONS, ARGON2_LANES, None).expect("valid Argon2 parameters");
    Argon2::new(Algorithm::Argon2id, Version::V0x13, params)
}

fn pbkdf2_hex(password: &str, salt: &str) -> String {
    let mut key = [0u8; 32];
    // A 32-byte output is always a valid length for HMAC-SHA256
    pbkdf2::pbkdf2::<hmac::Hmac<Sha256>>(password.as_bytes(), salt.as_bytes(), ITERATIONS, &mut key)
        .expect("valid PBKDF2 output length");
    hex::encode(key)
}

pub fn constant_time_eq(a: &[u8], b: &[u8]) -> bool {
    a.len() == b.len() && a.iter().zip(b).fold(0u8, |acc, (x, y)| acc | (x ^ y)) == 0
}

/// Argon2id in the PHC string format: `$argon2id$v=19$m=19456,t=2,p=1$<salt>$<hash>`.
/// Blocking (tens of milliseconds): request handlers use `hash_password_async`.
pub fn hash_password(password: &str) -> String {
    if password.is_empty() {
        return String::new();
    }
    let mut salt_bytes = [0u8; 16];
    rand::thread_rng().fill_bytes(&mut salt_bytes);
    let salt = SaltString::encode_b64(&salt_bytes).expect("16 bytes are a valid salt");
    argon2()
        .hash_password(password.as_bytes(), &salt)
        .expect("Argon2 hashing with valid parameters")
        .to_string()
}

/// `pbkdf2_sha256$<32 hex salt>$<64 hex key>`: the format written before Argon2id; the salt
/// is used as text, as in Python. Kept for tests that build an account of an older install.
pub fn hash_password_pbkdf2(password: &str) -> String {
    let mut salt_bytes = [0u8; 16];
    rand::thread_rng().fill_bytes(&mut salt_bytes);
    let salt = hex::encode(salt_bytes);
    let key = pbkdf2_hex(password, &salt);
    format!("{PREFIX}{salt}${key}")
}

/// True for an Argon2id hash with the current parameters; any other stored value is re-hashed
/// after a successful verification.
pub fn is_current_format(stored: &str) -> bool {
    stored.starts_with(ARGON2_PREFIX)
        && PasswordHash::new(stored).is_ok_and(|h| {
            Params::try_from(&h).is_ok_and(|p| {
                p.m_cost() == ARGON2_MEMORY_KIB && p.t_cost() == ARGON2_ITERATIONS && p.p_cost() == ARGON2_LANES
            })
        })
}

pub fn verify_password(raw: &str, stored: &str) -> bool {
    if raw.is_empty() || stored.is_empty() {
        return false;
    }
    if stored.starts_with(ARGON2_PREFIX) {
        return PasswordHash::new(stored).is_ok_and(|h| argon2().verify_password(raw.as_bytes(), &h).is_ok());
    }
    if BCRYPT_PREFIXES.iter().any(|p| stored.starts_with(p)) {
        return bcrypt::verify(raw, stored).unwrap_or(false);
    }
    if stored.starts_with(PREFIX) {
        let parts: Vec<&str> = stored.split('$').collect();
        let [_, salt, expected] = parts.as_slice() else {
            return false;
        };
        return constant_time_eq(pbkdf2_hex(raw, salt).as_bytes(), expected.as_bytes());
    }
    if is_sha256_hex(stored) {
        let computed = hex::encode(Sha256::digest(raw.as_bytes()));
        return constant_time_eq(computed.as_bytes(), stored.to_ascii_lowercase().as_bytes());
    }
    // a password stored in clear: never accepted (T-015), hashed at startup instead
    false
}

fn is_sha256_hex(stored: &str) -> bool {
    stored.len() == 64 && stored.chars().all(|c| c.is_ascii_hexdigit())
}

/// Whether a stored value is a password hash of a known format, current or older; anything
/// else is a password an old version stored in clear.
pub fn is_hash(stored: &str) -> bool {
    stored.starts_with(ARGON2_PREFIX) || BCRYPT_PREFIXES.iter().any(|p| stored.starts_with(p)) || stored.starts_with(PREFIX) || is_sha256_hex(stored)
}

/// A stored value that locks an account rather than holding a password (`*`, `!`, `!!`, a leading
/// `!` or `*`, or one character that is not a letter or digit, as in `/etc/shadow`): hashing it
/// would turn the lock into a password anyone could guess.
pub fn is_lock_marker(stored: &str) -> bool {
    let mut chars = stored.chars();
    match (chars.next(), chars.next()) {
        (Some('!' | '*'), _) => true,
        (Some(only), None) => !only.is_alphanumeric(),
        _ => false,
    }
}

/// Hashes with Argon2id, once, every account password an old version stored in clear (they no
/// longer verify as they are). The value hashed is the stored one, so each account keeps its
/// password. Lock markers ([`is_lock_marker`]) are left as they are: the account stays locked.
/// Logs how many were converted and which account ids hold a lock marker, never a name or a
/// value. Returns the count converted.
pub async fn hash_plaintext_at_startup(pool: &sqlx::SqlitePool) -> u64 {
    let rows: Vec<(i64, String)> = match sqlx::query_as("SELECT rowid, password FROM users").fetch_all(pool).await {
        Ok(rows) => rows,
        Err(e) => {
            tracing::warn!("stored passwords not checked for clear text: {e}");
            return 0;
        }
    };
    let (locked, rows): (Vec<_>, Vec<_>) = rows.into_iter().filter(|(_, p)| !p.is_empty() && !is_hash(p)).partition(|(_, p)| is_lock_marker(p));
    if !locked.is_empty() {
        let ids: Vec<String> = locked.iter().map(|(rowid, _)| rowid.to_string()).collect();
        tracing::warn!("{} account(s) hold a lock marker instead of a password and stay locked (ids {})", locked.len(), ids.join(", "));
    }
    let mut converted = 0;
    for (rowid, stored) in rows {
        let Some(hash) = hash_password_async(stored.clone()).await else { continue };
        // the old value in the WHERE clause: a password changed meanwhile is never overwritten
        match sqlx::query("UPDATE users SET password = ? WHERE rowid = ? AND password = ?").bind(hash).bind(rowid).bind(&stored).execute(pool).await {
            Ok(done) => converted += done.rows_affected(),
            Err(e) => tracing::warn!("a password stored in clear could not be hashed: {e}"),
        }
    }
    if converted > 0 {
        tracing::warn!("{converted} account password(s) stored in clear by an older version hashed with Argon2id");
    }
    converted
}

/// The work of one real Argon2id verification, always false: for a user that does not exist.
fn dummy_verification(raw: &str) -> bool {
    let raw = if raw.is_empty() { "-" } else { raw };
    let _ = verify_password(raw, DUMMY_HASH);
    false
}

async fn on_blocking_pool<T: Send + 'static>(work: impl FnOnce() -> T + Send + 'static) -> Option<T> {
    // the semaphore is static and never closed
    let _slot = HASH_SLOTS.acquire().await.ok()?;
    match tokio::task::spawn_blocking(work).await {
        Ok(value) => Some(value),
        Err(e) => {
            tracing::error!("password hashing task failed: {e}");
            None
        }
    }
}

/// `hash_password` on the blocking pool, at most `PARALLEL_HASHES` at a time. `None` only if
/// the hashing task failed.
pub async fn hash_password_async(password: String) -> Option<String> {
    on_blocking_pool(move || hash_password(&password)).await
}

/// `verify_password` on the blocking pool. A missing hash (the user does not exist) is checked
/// against a dummy Argon2id hash instead: the same time, and always false.
pub async fn verify_password_async(raw: String, stored: Option<String>) -> bool {
    on_blocking_pool(move || match stored {
        Some(hash) => verify_password(&raw, &hash),
        None => dummy_verification(&raw),
    })
    .await
    .unwrap_or(false)
}

/// True when `raw` matches any of the stored hashes, verified on the blocking pool.
pub async fn verify_any_async(raw: String, stored: Vec<String>) -> bool {
    on_blocking_pool(move || stored.iter().any(|h| verify_password(&raw, h))).await.unwrap_or(false)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn lock_markers_are_never_taken_for_passwords() {
        for lock in ["*", "!", "!!", "!locked", "*LK*", "!$argon2id$x", "-", "#", " "] {
            assert!(is_lock_marker(lock), "{lock:?}");
        }
        for password in ["a", "7", "Clear-Pass-1", "password!", "a*", "é"] {
            assert!(!is_lock_marker(password), "{password:?}");
        }
    }

    // Produced by src.core.security.hash_password("Omnia-Test-1")
    const PYTHON_HASH: &str =
        "pbkdf2_sha256$0123456789abcdef0123456789abcdef$d85191e46fae06d4cfdd82db09552a69c8fcaab7f078825cd7cfb0a755f48f48";

    #[test]
    fn python_hash_is_accepted_but_not_current() {
        assert!(verify_password("Omnia-Test-1", PYTHON_HASH));
        assert!(!verify_password("Omnia-Test-2", PYTHON_HASH));
        assert!(!is_current_format(PYTHON_HASH));
    }

    #[test]
    fn hash_is_argon2id_with_owasp_parameters_and_a_fresh_salt() {
        let a = hash_password("s3cret!");
        let b = hash_password("s3cret!");
        assert!(a.starts_with("$argon2id$v=19$m=19456,t=2,p=1$") && a != b, "{a}");
        assert!(is_current_format(&a));
        assert!(verify_password("s3cret!", &a));
        assert!(!verify_password("s3cret?", &a));
        assert_eq!(hash_password(""), "");
    }

    #[test]
    fn weaker_argon2_parameters_are_not_current() {
        let weak = Argon2::new(Algorithm::Argon2id, Version::V0x13, Params::new(8, 1, 1, None).unwrap())
            .hash_password(b"pw", &SaltString::encode_b64(b"0123456789abcdef").unwrap())
            .unwrap()
            .to_string();
        assert!(verify_password("pw", &weak));
        assert!(!is_current_format(&weak));
    }

    #[test]
    fn legacy_formats_are_accepted() {
        let sha = hex::encode(Sha256::digest(b"old-pass"));
        assert!(verify_password("old-pass", &sha));
        assert!(verify_password("old-pass", &sha.to_uppercase()));
        assert!(is_hash(&sha) && !is_current_format(&sha), "verified, then upgraded at the login");
        let pbkdf2 = hash_password_pbkdf2("older");
        assert!(pbkdf2.starts_with(PREFIX) && verify_password("older", &pbkdf2));
        let bcrypt_hash = bcrypt::hash("bcrypted", 4).unwrap();
        assert!(verify_password("bcrypted", &bcrypt_hash) && !verify_password("other", &bcrypt_hash));
    }

    #[test]
    fn a_password_stored_in_clear_never_verifies() {
        // T-015: the stored value used to be compared as the password itself
        assert!(!verify_password("plain", "plain"));
        assert!(!verify_password("plain", "plainx"));
        assert!(!verify_password("", "plain"));
        assert!(!is_hash("plain") && !is_hash("$argon2i$v=19$x") && !is_hash(&"a".repeat(63)));
        assert!(is_hash(&hash_password("x")) && is_hash(&hash_password_pbkdf2("x")) && is_hash(&"A".repeat(64)));
        assert!(is_hash(&bcrypt::hash("x", 4).unwrap()));
    }

    #[test]
    fn malformed_hashes_are_rejected() {
        assert!(!verify_password("x", "pbkdf2_sha256$only-two"));
        assert!(!verify_password("x", "pbkdf2_sha256$a$b$c"));
        assert!(!verify_password("Omnia-Test-1", &PYTHON_HASH.replace("d851", "0000")));
        assert!(!verify_password("x", "$argon2id$garbage"));
    }

    #[test]
    fn dummy_hash_is_a_current_argon2id_hash() {
        assert!(is_current_format(DUMMY_HASH));
        assert!(!dummy_verification("anything"));
    }

    #[tokio::test]
    async fn async_wrappers_hash_and_verify() {
        let hash = hash_password_async("pw-async".into()).await.unwrap();
        assert!(verify_password_async("pw-async".into(), Some(hash.clone())).await);
        assert!(!verify_password_async("pw-async".into(), None).await);
        assert!(verify_any_async("pw-async".into(), vec!["x".into(), hash]).await);
    }

    /// Security test 2026-11-17, M6: a request handler that verifies or hashes a password on its
    /// own thread escapes the `HASH_SLOTS` semaphore (a burst then costs 19 MiB per request). Only
    /// this file and the `reset-admin` command (no requests) may call the blocking functions.
    #[test]
    fn no_request_code_hashes_outside_the_semaphore() {
        fn files(dir: &std::path::Path, out: &mut Vec<std::path::PathBuf>) {
            for entry in std::fs::read_dir(dir).unwrap().flatten() {
                let path = entry.path();
                if path.is_dir() {
                    files(&path, out);
                } else if path.extension().is_some_and(|e| e == "rs") {
                    out.push(path);
                }
            }
        }
        let src = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("src");
        let mut all = Vec::new();
        files(&src, &mut all);
        let mut offenders = Vec::new();
        for path in all {
            let name = path.file_name().unwrap().to_string_lossy().to_string();
            if name == "passwords.rs" || name == "reset_admin.rs" {
                continue;
            }
            let text = std::fs::read_to_string(&path).unwrap();
            let code = text.split("#[cfg(test)]").next().unwrap_or("");
            for call in ["verify_password(", "hash_password(", "verify_any("] {
                for (at, _) in code.match_indices(call) {
                    let before = &code[..at];
                    if before.ends_with("fn ") || before.ends_with('_') || before.ends_with(|c: char| c.is_alphanumeric()) {
                        continue;
                    }
                    offenders.push(format!("{}: {call}", path.display()));
                }
            }
        }
        assert!(offenders.is_empty(), "blocking password hashing on a request path: {offenders:?}");
    }
}
