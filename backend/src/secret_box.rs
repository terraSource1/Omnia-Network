// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Salvatore Lombardo (TerraSource)
//! Secrets at rest: SMTP password, alert channel tokens, TOTP secrets, Agent Shield vault archives
//! (`seal_bytes`).
//!
//! `seal` encrypts with XChaCha20-Poly1305 (random 24-byte nonce) and returns
//! `sb1:` + base64(nonce || ciphertext+tag); `open` reverses it. The `sb1:` prefix versions the
//! format and tells sealed values from the plaintext ones written before this module existed
//! (`open_or_plain` accepts both while the startup migration has not run yet).
//!
//! The 32-byte key comes from `OMNIA_SECRET_KEY` (base64, environment or `.env`) or, when unset,
//! from `keys/secret.key` next to the database (`data/keys/secret.key` by default), created on
//! first start with owner-only permissions where the OS supports them. The key file never goes
//! into a backup or export bundle: losing it means re-entering the secrets
//! (see `backend/deploy/README-secrets.md`).

use crate::config::Settings;
use crate::key_protect;
use base64::engine::general_purpose::STANDARD as B64;
use base64::Engine;
use chacha20poly1305::aead::{Aead, AeadCore, AeadInPlace, KeyInit, OsRng};
use chacha20poly1305::{Key, XChaCha20Poly1305, XNonce};
use std::path::{Path, PathBuf};
use std::sync::OnceLock;

/// Version prefix of every sealed value.
pub const PREFIX: &str = "sb1:";
/// Environment (or `.env`) variable holding the base64 key; it wins over the key file.
pub const KEY_ENV: &str = "OMNIA_SECRET_KEY";
/// Folder (next to the database) holding the key file; backups and exports skip it.
pub const KEY_DIR: &str = "keys";
pub const KEY_FILE: &str = "secret.key";
const KEY_LEN: usize = 32;
const NONCE_LEN: usize = 24;

static KEY: OnceLock<Key> = OnceLock::new();

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SecretBoxError {
    /// Not an `sb1:` value.
    NotSealed,
    /// Bad base64 or too short.
    Malformed,
    /// Wrong key or tampered value.
    Decrypt,
    /// Decrypted bytes are not UTF-8.
    NotUtf8,
}

impl std::fmt::Display for SecretBoxError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let text = match self {
            Self::NotSealed => "value is not sealed",
            Self::Malformed => "sealed value is malformed",
            Self::Decrypt => "sealed value cannot be decrypted (wrong key or tampered)",
            Self::NotUtf8 => "sealed value is not UTF-8 text",
        };
        f.write_str(text)
    }
}

impl std::error::Error for SecretBoxError {}

/// Path of the key file for these settings: `keys/secret.key` beside the database.
pub fn key_file_path(settings: &Settings) -> PathBuf {
    settings.db_path.parent().unwrap_or(Path::new(".")).join(KEY_DIR).join(KEY_FILE)
}

/// Loads (or creates) the key for these settings. Only the first successful call sets the
/// process-wide key; the server calls it while building its context so a missing or broken key
/// stops the start instead of failing later inside a request.
pub fn init(settings: &Settings) -> Result<(), String> {
    if KEY.get().is_some() {
        return Ok(());
    }
    let key = load_key(settings)?;
    let _ = KEY.set(key);
    Ok(())
}

fn key() -> &'static Key {
    KEY.get_or_init(|| load_key(&Settings::load()).unwrap_or_else(|e| panic!("secret_box key unavailable: {e}")))
}

fn load_key(settings: &Settings) -> Result<Key, String> {
    let from_env = std::env::var(KEY_ENV).ok().or_else(|| {
        dotenvy::from_path_iter(settings.project_root.join(".env"))
            .ok()
            .and_then(|mut entries| entries.find_map(|e| e.ok().filter(|(k, _)| k == KEY_ENV).map(|(_, v)| v)))
    });
    match from_env.map(|v| v.trim().to_string()).filter(|v| !v.is_empty()) {
        Some(encoded) => decode_key(&encoded).map_err(|e| format!("{KEY_ENV}: {e}")),
        None => load_or_create_key_file(&key_file_path(settings)),
    }
}

fn decode_key(encoded: &str) -> Result<Key, String> {
    let bytes = B64.decode(encoded.trim()).map_err(|_| "not valid base64".to_string())?;
    if bytes.len() != KEY_LEN {
        return Err(format!("must be {KEY_LEN} bytes, got {}", bytes.len()));
    }
    Ok(*Key::from_slice(&bytes))
}

/// Reads the base64 key file, creating it with a fresh random key when it does not exist.
/// On Windows the file is sealed with DPAPI (`key_protect`); a plain file still loads.
pub fn load_or_create_key_file(path: &Path) -> Result<Key, String> {
    if let Ok(stored) = std::fs::read(path) {
        return decode_stored(path, &stored);
    }
    if let Some(dir) = path.parent() {
        std::fs::create_dir_all(dir).map_err(|e| format!("{}: {e}", dir.display()))?;
        if let Err(e) = key_protect::restrict_dir(dir) {
            tracing::warn!("secret_box: {e}");
        }
    }
    let key = XChaCha20Poly1305::generate_key(&mut OsRng);
    let stored = key_protect::wrap(B64.encode(key.as_slice()).as_bytes())?;
    let mut options = std::fs::OpenOptions::new();
    options.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.mode(0o600);
    }
    match options.open(path) {
        Ok(mut file) => {
            use std::io::Write;
            file.write_all(&stored).map_err(|e| format!("{}: {e}", path.display()))?;
            file.sync_all().map_err(|e| format!("{}: {e}", path.display()))?;
            #[cfg(not(unix))]
            key_protect::restrict_file(path)?;
            tracing::info!("secret_box: created a new key file at {}", path.display());
            Ok(key)
        }
        // another process created it in the meantime: use theirs
        Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => {
            let stored = std::fs::read(path).map_err(|e| format!("{}: {e}", path.display()))?;
            decode_stored(path, &stored)
        }
        Err(e) => Err(format!("{}: {e}", path.display())),
    }
}

/// The key of a stored key file (base64 text, DPAPI-sealed on Windows).
fn decode_stored(path: &Path, stored: &[u8]) -> Result<Key, String> {
    #[cfg(windows)]
    if !key_protect::is_dpapi(stored) {
        tracing::warn!("secret_box: {} is not sealed with DPAPI (copied from another system?): access limited to its owner and Administrators", path.display());
        key_protect::restrict_file(path)?;
    }
    let plain = key_protect::unwrap(stored).map_err(|e| format!("{}: {e}", path.display()))?;
    let text = String::from_utf8(plain).map_err(|_| format!("{}: not valid base64", path.display()))?;
    decode_key(&text).map_err(|e| format!("{}: {e}", path.display()))
}

/// True when the value carries the `sb1:` prefix.
pub fn is_sealed(value: &str) -> bool {
    value.starts_with(PREFIX)
}

/// Encrypts `plain` with the process key.
pub fn seal(plain: &str) -> String {
    seal_with(key(), plain)
}

/// Decrypts an `sb1:` value with the process key.
pub fn open(sealed: &str) -> Result<String, SecretBoxError> {
    open_with(key(), sealed)
}

/// Migration-friendly read: sealed values are decrypted, plaintext (pre-migration) values are
/// returned as they are. An undecryptable sealed value is an error, never handed out raw.
pub fn open_or_plain(value: &str) -> Result<String, SecretBoxError> {
    if is_sealed(value) {
        open(value)
    } else {
        Ok(value.to_string())
    }
}

/// Seals a value unless it is empty or already sealed (idempotent, used by the migrations).
pub fn seal_if_plain(value: &str) -> String {
    if value.is_empty() || is_sealed(value) {
        value.to_string()
    } else {
        seal(value)
    }
}

/// Encrypts a binary blob (Agent Shield vault archives) with the process key: `sb1b` +
/// nonce (24 bytes) + ciphertext + tag. The buffer is encrypted in place, so a large archive is
/// held in memory once, not twice.
pub fn seal_bytes(plain: Vec<u8>) -> Vec<u8> {
    seal_bytes_with(key(), plain)
}

/// Decrypts a `seal_bytes` blob in place.
pub fn open_bytes(sealed: Vec<u8>) -> Result<Vec<u8>, SecretBoxError> {
    open_bytes_with(key(), sealed)
}

/// Format prefix of a sealed binary blob.
pub const BYTES_PREFIX: &[u8; 4] = b"sb1b";
const TAG_LEN: usize = 16;

fn seal_bytes_with(key: &Key, mut buffer: Vec<u8>) -> Vec<u8> {
    let cipher = XChaCha20Poly1305::new(key);
    let nonce = XChaCha20Poly1305::generate_nonce(&mut OsRng);
    let header_len = BYTES_PREFIX.len() + NONCE_LEN;
    buffer.reserve_exact(header_len + TAG_LEN);
    // encryption of an in-memory buffer cannot fail with this AEAD
    cipher.encrypt_in_place(&nonce, b"", &mut buffer).expect("XChaCha20-Poly1305 encryption");
    buffer.extend_from_slice(BYTES_PREFIX);
    buffer.extend_from_slice(nonce.as_slice());
    buffer.rotate_right(header_len);
    buffer
}

fn open_bytes_with(key: &Key, mut buffer: Vec<u8>) -> Result<Vec<u8>, SecretBoxError> {
    let header_len = BYTES_PREFIX.len() + NONCE_LEN;
    if !buffer.starts_with(BYTES_PREFIX) {
        return Err(SecretBoxError::NotSealed);
    }
    if buffer.len() < header_len + TAG_LEN {
        return Err(SecretBoxError::Malformed);
    }
    let nonce = *XNonce::from_slice(&buffer[BYTES_PREFIX.len()..header_len]);
    buffer.drain(..header_len);
    XChaCha20Poly1305::new(key).decrypt_in_place(&nonce, b"", &mut buffer).map_err(|_| SecretBoxError::Decrypt)?;
    Ok(buffer)
}

fn seal_with(key: &Key, plain: &str) -> String {
    let cipher = XChaCha20Poly1305::new(key);
    let nonce = XChaCha20Poly1305::generate_nonce(&mut OsRng);
    // encryption of an in-memory buffer cannot fail with this AEAD
    let ciphertext = cipher.encrypt(&nonce, plain.as_bytes()).expect("XChaCha20-Poly1305 encryption");
    let mut out = Vec::with_capacity(NONCE_LEN + ciphertext.len());
    out.extend_from_slice(nonce.as_slice());
    out.extend_from_slice(&ciphertext);
    format!("{PREFIX}{}", B64.encode(out))
}

fn open_with(key: &Key, sealed: &str) -> Result<String, SecretBoxError> {
    let body = sealed.strip_prefix(PREFIX).ok_or(SecretBoxError::NotSealed)?;
    let bytes = B64.decode(body.trim()).map_err(|_| SecretBoxError::Malformed)?;
    if bytes.len() < NONCE_LEN + 16 {
        return Err(SecretBoxError::Malformed);
    }
    let (nonce, ciphertext) = bytes.split_at(NONCE_LEN);
    let plain = XChaCha20Poly1305::new(key)
        .decrypt(XNonce::from_slice(nonce), ciphertext)
        .map_err(|_| SecretBoxError::Decrypt)?;
    String::from_utf8(plain).map_err(|_| SecretBoxError::NotUtf8)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn test_key(byte: u8) -> Key {
        *Key::from_slice(&[byte; KEY_LEN])
    }

    fn temp_dir(tag: &str) -> PathBuf {
        let dir = std::env::temp_dir().join(format!("omnia-secret-box-{tag}-{}-{}", std::process::id(), rand::random::<u32>()));
        std::fs::create_dir_all(&dir).unwrap();
        dir
    }

    #[test]
    fn round_trip_and_prefix() {
        let key = test_key(7);
        let sealed = seal_with(&key, "smtp-pässword");
        assert!(sealed.starts_with(PREFIX));
        assert!(!sealed.contains("smtp"));
        assert_eq!(open_with(&key, &sealed).unwrap(), "smtp-pässword");
    }

    #[test]
    fn bytes_round_trip_and_reject_tampering() {
        let key = test_key(8);
        let plain: Vec<u8> = (0..70_000u32).map(|i| (i % 251) as u8).collect();
        let sealed = seal_bytes_with(&key, plain.clone());
        assert!(sealed.starts_with(BYTES_PREFIX));
        assert_eq!(sealed.len(), plain.len() + 4 + NONCE_LEN + TAG_LEN);
        assert_ne!(&sealed[4 + NONCE_LEN..4 + NONCE_LEN + 64], &plain[..64]);
        assert_eq!(open_bytes_with(&key, sealed.clone()).unwrap(), plain);
        assert_eq!(open_bytes_with(&test_key(9), sealed.clone()), Err(SecretBoxError::Decrypt));
        let mut tampered = sealed;
        tampered[100] ^= 1;
        assert_eq!(open_bytes_with(&key, tampered), Err(SecretBoxError::Decrypt));
        assert_eq!(open_bytes_with(&key, b"PK\x03\x04".to_vec()), Err(SecretBoxError::NotSealed));
        assert_eq!(open_bytes_with(&key, b"sb1bshort".to_vec()), Err(SecretBoxError::Malformed));
        assert_eq!(open_bytes_with(&key, seal_bytes_with(&key, Vec::new())).unwrap(), Vec::<u8>::new());
    }

    #[test]
    fn empty_string_round_trips() {
        let key = test_key(1);
        assert_eq!(open_with(&key, &seal_with(&key, "")).unwrap(), "");
    }

    #[test]
    fn random_nonce_gives_different_ciphertexts() {
        let key = test_key(2);
        assert_ne!(seal_with(&key, "same"), seal_with(&key, "same"));
    }

    #[test]
    fn wrong_key_and_tampering_are_rejected() {
        let sealed = seal_with(&test_key(3), "token");
        assert_eq!(open_with(&test_key(4), &sealed), Err(SecretBoxError::Decrypt));
        let mut bytes = B64.decode(&sealed[PREFIX.len()..]).unwrap();
        let last = bytes.len() - 1;
        bytes[last] ^= 1;
        let tampered = format!("{PREFIX}{}", B64.encode(bytes));
        assert_eq!(open_with(&test_key(3), &tampered), Err(SecretBoxError::Decrypt));
    }

    #[test]
    fn malformed_and_plain_values() {
        let key = test_key(5);
        assert_eq!(open_with(&key, "plain"), Err(SecretBoxError::NotSealed));
        assert_eq!(open_with(&key, "sb1:!!!"), Err(SecretBoxError::Malformed));
        assert_eq!(open_with(&key, "sb1:AAAA"), Err(SecretBoxError::Malformed));
        assert!(!is_sealed("hunter2"));
    }

    #[test]
    fn key_file_is_created_once_and_reused() {
        let dir = temp_dir("create");
        let path = dir.join(KEY_DIR).join(KEY_FILE);
        let first = load_or_create_key_file(&path).unwrap();
        let second = load_or_create_key_file(&path).unwrap();
        assert_eq!(first, second);
        let sealed = seal_with(&first, "x");
        assert_eq!(open_with(&second, &sealed).unwrap(), "x");
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mode = std::fs::metadata(&path).unwrap().permissions().mode() & 0o777;
            assert_eq!(mode, 0o600);
        }
        std::fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn an_existing_plain_key_file_loads_unchanged() {
        let dir = temp_dir("plain");
        let path = dir.join(KEY_FILE);
        std::fs::write(&path, B64.encode([4u8; 32])).unwrap();
        assert_eq!(load_or_create_key_file(&path).unwrap(), test_key(4));
        assert_eq!(std::fs::read_to_string(&path).unwrap(), B64.encode([4u8; 32]));
        std::fs::remove_dir_all(dir).unwrap();
    }

    #[cfg(windows)]
    #[test]
    fn windows_key_file_is_sealed_with_dpapi() {
        let dir = temp_dir("dpapi");
        let path = dir.join(KEY_DIR).join(KEY_FILE);
        let key = load_or_create_key_file(&path).unwrap();
        let stored = std::fs::read(&path).unwrap();
        assert!(crate::key_protect::is_dpapi(&stored));
        assert!(!String::from_utf8_lossy(&stored).contains(&B64.encode(key.as_slice())));
        assert_eq!(load_or_create_key_file(&path).unwrap(), key);
        std::fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn broken_key_file_is_an_error_not_a_new_key() {
        let dir = temp_dir("broken");
        let path = dir.join(KEY_FILE);
        std::fs::write(&path, "too-short").unwrap();
        assert!(load_or_create_key_file(&path).is_err());
        assert_eq!(std::fs::read_to_string(&path).unwrap(), "too-short");
        std::fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn env_key_must_be_32_bytes() {
        assert!(decode_key(&B64.encode([9u8; 32])).is_ok());
        assert!(decode_key(&B64.encode([9u8; 16])).is_err());
        assert!(decode_key("not base64 !").is_err());
    }
}
