// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Salvatore Lombardo (TerraSource)
//! Packs encrypted for one installation (user decision 2026-11-11, optional per pack).
//!
//! Each installation has an X25519 key pair, created the first time it is asked for. The private
//! half is sealed with `secret_box` in the database (table `pack_installation_key`), so Omnia's own
//! backups carry it; it is never answered, logged or sent. The Admin sends only the public half
//! (and its fingerprint) to TerraSource.
//!
//! An encrypted pack is a plain `OMNIAPK1` pack wrapped in this envelope:
//!
//! ```text
//! "OMNIAPKE"        8 bytes, magic
//! u8                format version (1)
//! fingerprint       16 bytes: SHA-256(recipient public key)[..16]
//! ephemeral key     32 bytes: X25519 public key of a key pair made for this pack only
//! nonce             12 bytes
//! ciphertext        ChaCha20-Poly1305(plain pack) + 16-byte tag; the 69 bytes above are the AAD
//! ```
//!
//! Key: HKDF-SHA256(salt = ephemeral public || recipient public, ikm = X25519(ephemeral secret,
//! recipient public), info = `omnia-pack-encryption-v1`), 32 bytes. The release signature covers
//! the whole envelope, so a forged or changed file is refused before anything is decrypted.

use super::PackError;
use base64::engine::general_purpose::STANDARD;
use base64::Engine;
use chacha20poly1305::aead::{AeadInPlace, KeyInit};
use chacha20poly1305::{ChaCha20Poly1305, Key, Nonce, Tag};
use curve25519_dalek::montgomery::MontgomeryPoint;
use hmac::{Hmac, Mac};
use rand::RngCore;
use sha2::{Digest, Sha256};
use sqlx::SqlitePool;

pub const MAGIC: &[u8; 8] = b"OMNIAPKE";
pub const FORMAT_VERSION: u8 = 1;
pub const HKDF_INFO: &[u8] = b"omnia-pack-encryption-v1";
const FINGERPRINT_BYTES: usize = 16;
const HEADER_BYTES: usize = 8 + 1 + FINGERPRINT_BYTES + 32 + 12;
const TAG_BYTES: usize = 16;
/// Hex characters of the fingerprint shown to the Admin.
pub const SHOWN_FINGERPRINT_CHARS: usize = 16;

pub fn is_envelope(bytes: &[u8]) -> bool {
    bytes.starts_with(MAGIC)
}

/// The X25519 public key of a secret (RFC 7748, clamped scalar).
pub fn public_of(secret: &[u8; 32]) -> [u8; 32] {
    MontgomeryPoint::mul_base_clamped(*secret).to_bytes()
}

fn shared_secret(secret: &[u8; 32], public: &[u8; 32]) -> Option<[u8; 32]> {
    let shared = MontgomeryPoint(*public).mul_clamped(*secret).to_bytes();
    // a low-order public key gives the all-zero secret: refuse it (RFC 7748, section 6.1)
    (shared != [0u8; 32]).then_some(shared)
}

/// HKDF-SHA256 (RFC 5869) with one 32-byte output block.
pub fn hkdf_sha256(salt: &[u8], ikm: &[u8], info: &[u8]) -> [u8; 32] {
    let mut extract = <Hmac<Sha256> as Mac>::new_from_slice(salt).expect("HMAC takes any key length");
    extract.update(ikm);
    let prk = extract.finalize().into_bytes();
    let mut expand = <Hmac<Sha256> as Mac>::new_from_slice(&prk).expect("HMAC takes any key length");
    expand.update(info);
    expand.update(&[1]);
    expand.finalize().into_bytes().into()
}

fn fingerprint_bytes(public: &[u8; 32]) -> [u8; FINGERPRINT_BYTES] {
    let digest = Sha256::digest(public);
    let mut out = [0u8; FINGERPRINT_BYTES];
    out.copy_from_slice(&digest[..FINGERPRINT_BYTES]);
    out
}

/// The short fingerprint shown next to the public key (hex).
pub fn fingerprint(public: &[u8; 32]) -> String {
    hex::encode(fingerprint_bytes(public))[..SHOWN_FINGERPRINT_CHARS].to_string()
}

fn cipher_key(ephemeral_public: &[u8; 32], recipient_public: &[u8; 32], shared: &[u8; 32]) -> [u8; 32] {
    let mut salt = [0u8; 64];
    salt[..32].copy_from_slice(ephemeral_public);
    salt[32..].copy_from_slice(recipient_public);
    hkdf_sha256(&salt, shared, HKDF_INFO)
}

/// Wraps a plain pack for the installation whose X25519 public key is `recipient` (release tool).
pub fn seal_for(recipient: &[u8; 32], plain: &[u8]) -> Result<Vec<u8>, PackError> {
    let mut ephemeral = [0u8; 32];
    rand::rngs::OsRng.fill_bytes(&mut ephemeral);
    let mut nonce = [0u8; 12];
    rand::rngs::OsRng.fill_bytes(&mut nonce);
    seal_with(recipient, plain, &ephemeral, &nonce)
}

fn seal_with(recipient: &[u8; 32], plain: &[u8], ephemeral: &[u8; 32], nonce: &[u8; 12]) -> Result<Vec<u8>, PackError> {
    let ephemeral_public = public_of(ephemeral);
    let shared = shared_secret(ephemeral, recipient).ok_or(PackError::DecryptFailed)?;
    let key = cipher_key(&ephemeral_public, recipient, &shared);
    let mut out = Vec::with_capacity(HEADER_BYTES + plain.len() + TAG_BYTES);
    out.extend_from_slice(MAGIC);
    out.push(FORMAT_VERSION);
    out.extend_from_slice(&fingerprint_bytes(recipient));
    out.extend_from_slice(&ephemeral_public);
    out.extend_from_slice(nonce);
    let mut body = plain.to_vec();
    let tag = ChaCha20Poly1305::new(Key::from_slice(&key))
        .encrypt_in_place_detached(Nonce::from_slice(nonce), &out, &mut body)
        .map_err(|_| PackError::DecryptFailed)?;
    out.extend_from_slice(&body);
    out.extend_from_slice(&tag);
    Ok(out)
}

/// The recipient fingerprint an envelope names (after the format checks).
fn recipient_of(envelope: &[u8]) -> Result<[u8; FINGERPRINT_BYTES], PackError> {
    if !is_envelope(envelope) || envelope.len() < HEADER_BYTES + TAG_BYTES || envelope[8] != FORMAT_VERSION {
        return Err(PackError::BadPack);
    }
    let mut fp = [0u8; FINGERPRINT_BYTES];
    fp.copy_from_slice(&envelope[9..9 + FINGERPRINT_BYTES]);
    Ok(fp)
}

/// The plain pack inside `envelope`, for the installation with `secret`: `pack_wrong_installation`
/// when the envelope names another installation, `pack_decrypt_failed` when it does not open.
pub fn open_with(secret: &[u8; 32], mut envelope: Vec<u8>) -> Result<Vec<u8>, PackError> {
    let recipient = public_of(secret);
    if recipient_of(&envelope)? != fingerprint_bytes(&recipient) {
        return Err(PackError::WrongInstallation);
    }
    let mut ephemeral_public = [0u8; 32];
    ephemeral_public.copy_from_slice(&envelope[25..57]);
    let nonce: [u8; 12] = envelope[57..HEADER_BYTES].try_into().map_err(|_| PackError::BadPack)?;
    let shared = shared_secret(secret, &ephemeral_public).ok_or(PackError::DecryptFailed)?;
    let key = cipher_key(&ephemeral_public, &recipient, &shared);
    let tag_at = envelope.len() - TAG_BYTES;
    let tag = Tag::clone_from_slice(&envelope[tag_at..]);
    let header: [u8; HEADER_BYTES] = envelope[..HEADER_BYTES].try_into().map_err(|_| PackError::BadPack)?;
    envelope.truncate(tag_at);
    // decrypted in place: the capped file is held once
    let mut body = envelope.split_off(HEADER_BYTES);
    drop(envelope);
    ChaCha20Poly1305::new(Key::from_slice(&key))
        .decrypt_in_place_detached(Nonce::from_slice(&nonce), &header, &mut body, &tag)
        .map_err(|_| PackError::DecryptFailed)?;
    Ok(body)
}

// ---- the installation key ---------------------------------------------------------------------

async fn ensure_schema(pool: &SqlitePool) -> Result<(), sqlx::Error> {
    sqlx::query(
        "CREATE TABLE IF NOT EXISTS pack_installation_key (id INTEGER PRIMARY KEY CHECK (id = 1), \
         public_key TEXT NOT NULL, sealed_private TEXT NOT NULL, created_at TEXT NOT NULL)",
    )
    .execute(pool)
    .await
    .map(|_| ())
}

fn decode_key(b64: &str) -> Option<[u8; 32]> {
    STANDARD.decode(b64.trim()).ok()?.try_into().ok()
}

/// This installation's public key, created (with its sealed private half) on first use.
pub async fn installation_public_key(pool: &SqlitePool) -> Result<[u8; 32], sqlx::Error> {
    ensure_schema(pool).await?;
    if let Some((public,)) = sqlx::query_as::<_, (String,)>("SELECT public_key FROM pack_installation_key WHERE id = 1").fetch_optional(pool).await? {
        if let Some(key) = decode_key(&public) {
            return Ok(key);
        }
    }
    let mut secret = [0u8; 32];
    rand::rngs::OsRng.fill_bytes(&mut secret);
    let public = public_of(&secret);
    let sealed = crate::secret_box::seal(&STANDARD.encode(secret));
    secret.fill(0);
    let now = chrono::Utc::now().to_rfc3339_opts(chrono::SecondsFormat::Secs, true);
    // a concurrent first call keeps the row that won
    sqlx::query("INSERT OR IGNORE INTO pack_installation_key (id, public_key, sealed_private, created_at) VALUES (1, ?, ?, ?)")
        .bind(STANDARD.encode(public))
        .bind(&sealed)
        .bind(&now)
        .execute(pool)
        .await?;
    let (stored,): (String,) = sqlx::query_as("SELECT public_key FROM pack_installation_key WHERE id = 1").fetch_one(pool).await?;
    decode_key(&stored).ok_or_else(|| sqlx::Error::Protocol("stored installation key is not valid".into()))
}

/// The plain pack inside an envelope addressed to this installation. Without a key yet, every
/// envelope is for another installation.
pub async fn open_for_installation(pool: &SqlitePool, envelope: Vec<u8>) -> Result<Vec<u8>, PackError> {
    recipient_of(&envelope)?;
    ensure_schema(pool).await.map_err(|_| PackError::Storage)?;
    let row: Option<(String,)> =
        sqlx::query_as("SELECT sealed_private FROM pack_installation_key WHERE id = 1").fetch_optional(pool).await.map_err(|_| PackError::Storage)?;
    let Some((sealed,)) = row else { return Err(PackError::WrongInstallation) };
    let Some(mut secret) = crate::secret_box::open(&sealed).ok().and_then(|b64| decode_key(&b64)) else {
        tracing::warn!("Packs: the installation key could not be unsealed (secret key changed?)");
        return Err(PackError::DecryptFailed);
    };
    let result = open_with(&secret, envelope);
    secret.fill(0);
    result
}

#[cfg(test)]
mod tests {
    use super::*;

    fn unhex<const N: usize>(text: &str) -> [u8; N] {
        hex::decode(text).unwrap().try_into().unwrap()
    }

    #[test]
    fn x25519_matches_rfc_7748() {
        // section 6.1: Alice and Bob
        let alice: [u8; 32] = unhex("77076d0a7318a57d3c16c17251b26645df4c2f87ebc0992ab177fba51db92c2a");
        let bob: [u8; 32] = unhex("5dab087e624a8a4b79e17f8b83800ee66f3bb1292618b6fd1c2f8b27ff88e0eb");
        assert_eq!(hex::encode(public_of(&alice)), "8520f0098930a754748b7ddcb43ef75a0dbf3a0d26381af4eba4a98eaa9b4e6a");
        assert_eq!(hex::encode(public_of(&bob)), "de9edb7d7b7dc1b4d35b61c2ece435373f8343c85b78674dadfc7e146f882b4f");
        let shared = shared_secret(&alice, &public_of(&bob)).unwrap();
        assert_eq!(hex::encode(shared), "4a5d9d5ba4ce2de1728e3bf480350f25e07e21c947d19e3376f09b3c1e161742");
        assert_eq!(shared_secret(&bob, &public_of(&alice)), Some(shared));
        assert_eq!(shared_secret(&alice, &[0u8; 32]), None, "low-order point refused");
    }

    #[test]
    fn hkdf_matches_rfc_5869_case_1() {
        let ikm = [0x0bu8; 22];
        let salt: [u8; 13] = unhex("000102030405060708090a0b0c");
        let info: [u8; 10] = unhex("f0f1f2f3f4f5f6f7f8f9");
        // the first 32 bytes of the 42-byte OKM of test case 1
        assert_eq!(hex::encode(hkdf_sha256(&salt, &ikm, &info)), "3cb25f25faacd57a90434f64d0362f2a2d2d0a90cf1a5a4c5db02d56ecc4c5bf");
    }

    #[test]
    fn envelope_opens_only_for_its_installation() {
        let mine = [3u8; 32];
        let other = [4u8; 32];
        let plain = b"OMNIAPK1 pretend pack".to_vec();
        let envelope = seal_for(&public_of(&mine), &plain).unwrap();
        assert!(is_envelope(&envelope));
        assert!(!envelope.windows(plain.len()).any(|w| w == plain.as_slice()), "the pack is not readable inside");
        assert_eq!(open_with(&mine, envelope.clone()).unwrap(), plain);
        assert_eq!(open_with(&other, envelope.clone()).unwrap_err(), PackError::WrongInstallation);
        // any changed byte (header as AAD, body or tag) fails the decryption
        for at in [8 + 1 + 16 + 5, 60, envelope.len() - 20, envelope.len() - 1] {
            let mut changed = envelope.clone();
            changed[at] ^= 1;
            assert_eq!(open_with(&mine, changed).unwrap_err(), PackError::DecryptFailed, "byte {at}");
        }
        let mut version = envelope;
        version[8] = 2;
        assert_eq!(open_with(&mine, version).unwrap_err(), PackError::BadPack);
        assert_eq!(fingerprint(&public_of(&mine)).len(), SHOWN_FINGERPRINT_CHARS);
    }
}
