// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Salvatore Lombardo (TerraSource)
//! The signed rule bundle from `GET /api/endpoint/rules`: `{"bundle": base64, "signature": base64}`.
//! The signature (Ed25519, Omnia's key) is checked over the decoded bundle bytes with the public
//! key from the agent's own configuration, never with a key sent alongside. Any failure rejects
//! the bundle and the agent keeps the last good one.

use base64::Engine;
use ed25519_dalek::{Signature, VerifyingKey};
use serde::{Deserialize, Serialize};
use std::collections::HashSet;
use std::path::Path;

pub const BUNDLE_FILE: &str = "rules.bundle.json";
/// A bundle larger than this is refused (bytes, decoded).
pub const MAX_BUNDLE_BYTES: usize = 24 * 1024 * 1024;
pub const MAX_HASHES: usize = 200_000;
pub const MAX_RULE_FILES: usize = 2000;

/// What the server sends (and what the agent stores on disk, unchanged).
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct Envelope {
    pub bundle: String,
    pub signature: String,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct RuleFile {
    pub name: String,
    pub text: String,
}

/// The verified content.
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
pub struct Bundle {
    pub format: u32,
    pub version: String,
    pub created_at: f64,
    #[serde(default)]
    pub yara: Vec<RuleFile>,
    /// Lower-case hex SHA-256 of known malware.
    #[serde(default)]
    pub sha256: Vec<String>,
}

#[derive(Debug, PartialEq)]
pub enum BundleError {
    Encoding,
    TooLarge,
    BadKey,
    BadSignature,
    BadContent,
}

/// Checks the signature, then parses. Nothing in the bundle is trusted before the check.
pub fn verify(envelope: &Envelope, public_key_hex: &str) -> Result<Bundle, BundleError> {
    let b64 = base64::engine::general_purpose::STANDARD;
    if envelope.bundle.len() > MAX_BUNDLE_BYTES * 4 / 3 + 4 {
        return Err(BundleError::TooLarge);
    }
    let bytes = b64.decode(envelope.bundle.trim()).map_err(|_| BundleError::Encoding)?;
    let signature = b64.decode(envelope.signature.trim()).map_err(|_| BundleError::Encoding)?;
    let key: [u8; 32] = hex::decode(public_key_hex.trim()).ok().and_then(|k| k.try_into().ok()).ok_or(BundleError::BadKey)?;
    let key = VerifyingKey::from_bytes(&key).map_err(|_| BundleError::BadKey)?;
    let signature: [u8; 64] = signature.try_into().map_err(|_| BundleError::BadSignature)?;
    key.verify_strict(&bytes, &Signature::from_bytes(&signature)).map_err(|_| BundleError::BadSignature)?;
    let bundle: Bundle = serde_json::from_slice(&bytes).map_err(|_| BundleError::BadContent)?;
    if bundle.format != 1 || bundle.yara.len() > MAX_RULE_FILES || bundle.sha256.len() > MAX_HASHES {
        return Err(BundleError::BadContent);
    }
    Ok(bundle)
}

/// The hash list as a set of raw digests (invalid lines are skipped).
pub fn hash_set(bundle: &Bundle) -> HashSet<[u8; 32]> {
    bundle.sha256.iter().filter_map(|h| hex::decode(h).ok()).filter_map(|v| <[u8; 32]>::try_from(v).ok()).collect()
}

/// Loads the stored bundle and checks it again (the file on disk could have been changed).
pub fn load_verified(dir: &Path, public_key_hex: &str) -> Option<Bundle> {
    let text = std::fs::read_to_string(dir.join(BUNDLE_FILE)).ok()?;
    let envelope: Envelope = serde_json::from_str(&text).ok()?;
    verify(&envelope, public_key_hex).ok()
}

/// A file checked by `verify-file` (the agent executable itself) may be this large at most.
pub const MAX_SIGNED_FILE_BYTES: u64 = 256 * 1024 * 1024;
pub const SIG_HEADER: &str = "omnia-ed25519-signature v1";

/// Checks a detached `.sig` (written by `omnia_backend_rust sign`) over `bytes` with the trusted
/// key: the header, the key named in the file, its SHA-256 and the Ed25519 signature must all
/// match. Only the trusted key decides; the key written in the `.sig` is just compared to it.
pub fn verify_detached(bytes: &[u8], sig_text: &str, public_key_hex: &str) -> Result<(), String> {
    if sig_text.len() > 4096 || sig_text.lines().next().map(str::trim) != Some(SIG_HEADER) {
        return Err("not an Omnia signature file".into());
    }
    let field = |name: &str| sig_text.lines().find_map(|l| l.strip_prefix(name).map(str::trim));
    if !field("public_key:").is_some_and(|k| k.eq_ignore_ascii_case(public_key_hex.trim())) {
        return Err("signed with another key: NOT trusted".into());
    }
    let digest = hex::encode(<sha2::Sha256 as sha2::Digest>::digest(bytes));
    if !field("sha256:").is_some_and(|h| h.eq_ignore_ascii_case(&digest)) {
        return Err("the file's SHA-256 differs from the signed one".into());
    }
    let key: [u8; 32] = hex::decode(public_key_hex.trim()).ok().and_then(|k| k.try_into().ok()).ok_or("public key must be 64 hex characters")?;
    let key = VerifyingKey::from_bytes(&key).map_err(|_| "public key not valid")?;
    let signature: [u8; 64] = field("signature:")
        .and_then(|s| base64::engine::general_purpose::STANDARD.decode(s).ok())
        .and_then(|s| s.try_into().ok())
        .ok_or("signature missing")?;
    key.verify_strict(bytes, &Signature::from_bytes(&signature)).map_err(|_| "signature NOT valid".to_string())
}

/// Stores an envelope that verified.
pub fn store(dir: &Path, envelope: &Envelope) -> Result<(), String> {
    let text = serde_json::to_string(envelope).map_err(|e| e.to_string())?;
    crate::config::write_private(&dir.join(BUNDLE_FILE), text.as_bytes())
}

#[cfg(test)]
pub mod tests {
    use super::*;
    use ed25519_dalek::{Signer, SigningKey};

    pub fn signed(key: &SigningKey, bundle: &Bundle) -> Envelope {
        let bytes = serde_json::to_vec(bundle).unwrap();
        let b64 = base64::engine::general_purpose::STANDARD;
        Envelope { bundle: b64.encode(&bytes), signature: b64.encode(key.sign(&bytes).to_bytes()) }
    }

    pub fn sample() -> Bundle {
        Bundle {
            format: 1,
            version: "v1".into(),
            created_at: 1.0,
            yara: vec![RuleFile { name: "t.yara".into(), text: "rule t { strings: $a = \"OMNIA-TEST\" condition: $a }".into() }],
            sha256: vec!["00".repeat(32), "not-hex".into()],
        }
    }

    #[test]
    fn a_bundle_is_used_only_with_a_valid_signature_of_the_configured_key() {
        let key = SigningKey::from_bytes(&[1u8; 32]);
        let public = hex::encode(key.verifying_key().to_bytes());
        let envelope = signed(&key, &sample());
        let bundle = verify(&envelope, &public).unwrap();
        assert_eq!(bundle.version, "v1");
        assert_eq!(hash_set(&bundle).len(), 1);

        let other = SigningKey::from_bytes(&[2u8; 32]);
        assert_eq!(verify(&signed(&other, &sample()), &public), Err(BundleError::BadSignature), "another key");
        let mut tampered = envelope.clone();
        let b64 = base64::engine::general_purpose::STANDARD;
        let mut bytes = b64.decode(&tampered.bundle).unwrap();
        let last = bytes.len() - 2;
        bytes[last] ^= 1;
        tampered.bundle = b64.encode(bytes);
        assert_eq!(verify(&tampered, &public), Err(BundleError::BadSignature), "changed content");
        assert_eq!(verify(&Envelope { signature: "!!".into(), ..envelope.clone() }, &public), Err(BundleError::Encoding));
        assert_eq!(verify(&envelope, "abc"), Err(BundleError::BadKey));
    }

    #[test]
    fn a_detached_signature_is_checked_against_the_trusted_key_only() {
        let key = SigningKey::from_bytes(&[4u8; 32]);
        let public = hex::encode(key.verifying_key().to_bytes());
        let file = b"MZ pretend executable".to_vec();
        let sig_for = |key: &SigningKey, bytes: &[u8]| {
            let b64 = base64::engine::general_purpose::STANDARD;
            format!(
                "{SIG_HEADER}\npublic_key: {}\nsha256: {}\nsignature: {}\n",
                hex::encode(key.verifying_key().to_bytes()),
                hex::encode(<sha2::Sha256 as sha2::Digest>::digest(bytes)),
                b64.encode(key.sign(bytes).to_bytes())
            )
        };
        let sig = sig_for(&key, &file);
        assert_eq!(verify_detached(&file, &sig, &public), Ok(()));
        let mut changed = file.clone();
        changed[0] ^= 1;
        assert!(verify_detached(&changed, &sig, &public).is_err(), "changed file");
        let other = SigningKey::from_bytes(&[5u8; 32]);
        assert!(verify_detached(&file, &sig_for(&other, &file), &public).is_err(), "another key, even if it names itself");
        assert!(verify_detached(&file, "garbage", &public).is_err());
    }

    #[test]
    fn the_stored_bundle_is_checked_again_on_load() {
        let dir = std::env::temp_dir().join(format!("omnia-agent-bundle-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let key = SigningKey::from_bytes(&[3u8; 32]);
        let public = hex::encode(key.verifying_key().to_bytes());
        store(&dir, &signed(&key, &sample())).unwrap();
        assert!(load_verified(&dir, &public).is_some());
        let text = std::fs::read_to_string(dir.join(BUNDLE_FILE)).unwrap().replace("\"signature\":\"", "\"signature\":\"AA");
        std::fs::write(dir.join(BUNDLE_FILE), text).unwrap();
        assert!(load_verified(&dir, &public).is_none());
        let _ = std::fs::remove_dir_all(&dir);
    }
}
