// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Salvatore Lombardo (TerraSource)
//! Ed25519 signatures of Omnia releases. The private key never leaves the maintainer's machine
//! (`~/.config/omnia-release/`, see docs/RELEASING.md); only the public keys are in the program.
//! Every manifest, rules bundle and pack is verified with them before anything is used.
//!
//! Two public keys: the release key and a reserve key. A signature by either is accepted, so if the
//! release key is lost or copied, releases signed with the reserve key still install everywhere
//! (docs/SECURITY_RESPONSE.md, section 7). The reserve slot stays empty until the maintainer
//! generates the reserve pair (`backend/tools/release_keys.sh`); an empty slot accepts nothing.

use base64::engine::general_purpose::STANDARD;
use base64::Engine;
use ed25519_dalek::{Signature, VerifyingKey};

/// Public half of the Omnia release key (raw 32 bytes, base64).
pub const RELEASE_PUBLIC_KEY_B64: &str = "HLE2yy1l79Q+MMYLflFGvQbRYmK8E5RMVnk9jalwLbc=";

/// Public half of the reserve release key (raw 32 bytes, base64), or empty while the maintainer has
/// not generated it. Paste the `.pub.b64` line `backend/tools/release_keys.sh` prints here.
pub const RELEASE_RESERVE_PUBLIC_KEY_B64: &str = "uvi+Ed1FJ/D2SXfa0imfcF4Fqsb21/IAfbGrVLDE8WA=";

/// The release public keys a signature may come from: the release key, then the reserve key when
/// its slot is filled.
pub fn release_public_keys() -> Vec<&'static str> {
    [RELEASE_PUBLIC_KEY_B64, RELEASE_RESERVE_PUBLIC_KEY_B64].into_iter().filter(|k| !k.trim().is_empty()).collect()
}

/// Largest signature file read (a base64 Ed25519 signature is 88 characters).
pub const MAX_SIGNATURE_BYTES: usize = 256;

/// True when `signature_b64` is a valid signature of `message` by the Omnia release key or by the
/// reserve key.
pub fn verify(message: &[u8], signature_b64: &str) -> bool {
    verify_with_any_key(&release_public_keys(), message, signature_b64)
}

/// True when `signature_b64` verifies with one of `keys`; empty keys are skipped, never matched.
pub fn verify_with_any_key(keys: &[&str], message: &[u8], signature_b64: &str) -> bool {
    keys.iter().filter(|k| !k.trim().is_empty()).any(|k| verify_with_key(k, message, signature_b64))
}

/// Same check with another public key (tests and the release tool's self-check).
pub fn verify_with_key(public_b64: &str, message: &[u8], signature_b64: &str) -> bool {
    let Ok(public) = STANDARD.decode(public_b64.trim()) else { return false };
    let Ok(public) = <[u8; 32]>::try_from(public.as_slice()) else { return false };
    let Ok(key) = VerifyingKey::from_bytes(&public) else { return false };
    let Ok(signature) = STANDARD.decode(signature_b64.trim()) else { return false };
    let Ok(signature) = <[u8; 64]>::try_from(signature.as_slice()) else { return false };
    key.verify_strict(message, &Signature::from_bytes(&signature)).is_ok()
}

static TEST_PUBLIC_KEY: std::sync::Mutex<Option<String>> = std::sync::Mutex::new(None);

/// Makes release signatures verify with a TEST public key instead of the Omnia release key (unit
/// and integration tests only). There is no route, setting or environment variable for it, and it
/// is ignored outside the test environment (`threats::is_test_env`), so a release build always
/// verifies with `RELEASE_PUBLIC_KEY_B64` (or the reserve key). Shared by the app check (A) and the rules bundle (C).
#[doc(hidden)]
pub fn use_test_public_key(public_b64: &str) {
    *TEST_PUBLIC_KEY.lock().unwrap_or_else(|e| e.into_inner()) = Some(public_b64.to_string());
}

/// True when `signature_b64` is a valid release signature of `message` (the Omnia release key or the
/// reserve key; the test key of [`use_test_public_key`] in tests).
pub fn verify_release_signature(message: &[u8], signature_b64: &str) -> bool {
    if cfg!(test) || crate::threats::is_test_env() {
        if let Some(key) = TEST_PUBLIC_KEY.lock().unwrap_or_else(|e| e.into_inner()).clone() {
            return verify_with_key(&key, message, signature_b64);
        }
    }
    verify(message, signature_b64)
}

/// Domain of customisation pack signatures (session 19g): a pack is signed as this prefix followed
/// by the pack file, while manifests and rules bundles are signed as their bare bytes. A manifest is
/// JSON (`{`) and a rules bundle starts with `OMNIARB1`, so no signature of one can verify as a pack
/// signature, and a pack signature never verifies over a manifest or bundle.
pub const PACK_SIGNATURE_DOMAIN: &[u8] = b"omnia-pack-v1\n";

/// The message a pack signature covers: [`PACK_SIGNATURE_DOMAIN`] + the pack file bytes.
pub fn pack_signed_message(pack: &[u8]) -> Vec<u8> {
    let mut message = Vec::with_capacity(PACK_SIGNATURE_DOMAIN.len() + pack.len());
    message.extend_from_slice(PACK_SIGNATURE_DOMAIN);
    message.extend_from_slice(pack);
    message
}

/// True when `signature_b64` is a release signature of the pack file `pack` in the pack domain
/// (the release key; the test key of [`use_test_public_key`] in tests).
pub fn verify_pack_signature(pack: &[u8], signature_b64: &str) -> bool {
    verify_release_signature(&pack_signed_message(pack), signature_b64)
}

/// Domain of agent binary signatures (threat T-014): an agent binary is signed as this prefix,
/// the version, a newline, the platform id, a newline and the exact bytes of the binary
/// (`omnia_backend_rust sign --agent <file> --version <v> --platform <p>`). The agent checks it
/// with the same release keys (`agent/omnia-agent/src/release.rs`, built from this file) against
/// the version and platform of the signed manifest, so a genuine binary cannot be offered as
/// another version or for another platform.
pub const AGENT_BINARY_SIGNATURE_DOMAIN: &[u8] = b"omnia-agent-binary-v2\n";

/// The message an agent binary signature covers: [`AGENT_BINARY_SIGNATURE_DOMAIN`], version,
/// platform, binary.
pub fn agent_binary_signed_message(version: &str, platform: &str, binary: &[u8]) -> Vec<u8> {
    let mut message = Vec::with_capacity(AGENT_BINARY_SIGNATURE_DOMAIN.len() + version.len() + platform.len() + 2 + binary.len());
    message.extend_from_slice(AGENT_BINARY_SIGNATURE_DOMAIN);
    message.extend_from_slice(version.as_bytes());
    message.push(b'\n');
    message.extend_from_slice(platform.as_bytes());
    message.push(b'\n');
    message.extend_from_slice(binary);
    message
}

/// A version or platform id that can be part of a signed message: short, one line, no spaces.
pub fn is_agent_signature_label(text: &str) -> bool {
    !text.is_empty() && text.len() <= 64 && text.bytes().all(|b| b.is_ascii_graphic())
}

/// True when `signature_b64` is a release signature of the agent binary `binary` as `version` for
/// `platform` (the release or reserve key; the test key of [`use_test_public_key`] in tests).
pub fn verify_agent_binary_signature(version: &str, platform: &str, binary: &[u8], signature_b64: &str) -> bool {
    signature_b64.len() <= MAX_SIGNATURE_BYTES
        && is_agent_signature_label(version)
        && is_agent_signature_label(platform)
        && verify_release_signature(&agent_binary_signed_message(version, platform, binary), signature_b64)
}

#[cfg(test)]
mod tests {
    use super::*;
    use ed25519_dalek::{Signer, SigningKey};

    /// Signed with the real release key by `openssl pkeyutl -sign -rawin` (2026-11-10): proves the
    /// embedded public key and the release tool's signatures match.
    const KEY_CHECK_MESSAGE: &[u8] = b"omnia-release-key-check-v1";
    const KEY_CHECK_SIGNATURE: &str = "5phELwOmQgcsA5RwJYy48m39M5TpPMYlD/1ppjEvGeEUywqtMuLE88mJgsE6l0bEFJx8iGSLbag6Xmc9eeyMBA==";

    #[test]
    fn real_release_key_signature_verifies() {
        assert!(verify(KEY_CHECK_MESSAGE, KEY_CHECK_SIGNATURE));
        assert!(!verify(b"omnia-release-key-check-v2", KEY_CHECK_SIGNATURE));
    }

    #[test]
    fn foreign_or_broken_signatures_fail() {
        let other = SigningKey::from_bytes(&[7u8; 32]);
        let foreign = STANDARD.encode(other.sign(KEY_CHECK_MESSAGE).to_bytes());
        assert!(!verify(KEY_CHECK_MESSAGE, &foreign));
        let other_public = STANDARD.encode(other.verifying_key().to_bytes());
        assert!(verify_with_key(&other_public, KEY_CHECK_MESSAGE, &foreign));
        assert!(!verify(KEY_CHECK_MESSAGE, ""));
        assert!(!verify(KEY_CHECK_MESSAGE, "not base64!"));
        assert!(!verify(KEY_CHECK_MESSAGE, &STANDARD.encode([0u8; 63])));
    }

    #[test]
    fn either_key_verifies_and_neither_does_not() {
        let primary = SigningKey::from_bytes(&[21u8; 32]);
        let reserve = SigningKey::from_bytes(&[22u8; 32]);
        let stranger = SigningKey::from_bytes(&[23u8; 32]);
        let public = |k: &SigningKey| STANDARD.encode(k.verifying_key().to_bytes());
        let (primary_b64, reserve_b64) = (public(&primary), public(&reserve));
        let keys = [primary_b64.as_str(), reserve_b64.as_str()];
        let message = b"omnia manifest";
        let sign = |k: &SigningKey| STANDARD.encode(k.sign(message).to_bytes());
        assert!(verify_with_any_key(&keys, message, &sign(&primary)), "release key");
        assert!(verify_with_any_key(&keys, message, &sign(&reserve)), "reserve key");
        assert!(!verify_with_any_key(&keys, message, &sign(&stranger)), "neither key");
        assert!(!verify_with_any_key(&keys, b"other message", &sign(&reserve)), "reserve key, other message");
        assert!(!verify_with_any_key(&[], message, &sign(&primary)), "no key accepts nothing");
    }

    #[test]
    fn an_empty_reserve_slot_accepts_nothing() {
        let primary = SigningKey::from_bytes(&[24u8; 32]);
        let primary_b64 = STANDARD.encode(primary.verifying_key().to_bytes());
        let keys = [primary_b64.as_str(), "", "  "];
        let message = b"omnia rules bundle";
        assert!(verify_with_any_key(&keys, message, &STANDARD.encode(primary.sign(message).to_bytes())));
        for signature in ["", "  ", "not base64!", &STANDARD.encode([0u8; 64])] {
            assert!(!verify_with_any_key(&keys, message, signature), "{signature:?}");
            assert!(!verify_with_any_key(&["", " "], message, signature), "{signature:?}");
        }
        // the real release key still verifies through the two-key path
        assert!(verify_with_any_key(&[RELEASE_PUBLIC_KEY_B64, ""], KEY_CHECK_MESSAGE, KEY_CHECK_SIGNATURE));
    }

    #[test]
    fn the_embedded_keys_are_well_formed() {
        assert_eq!(release_public_keys().first(), Some(&RELEASE_PUBLIC_KEY_B64));
        for key in release_public_keys() {
            let raw = STANDARD.decode(key).expect("a release public key is base64");
            assert_eq!(raw.len(), 32, "{key}");
            assert!(VerifyingKey::from_bytes(&raw.try_into().unwrap()).is_ok(), "{key}");
        }
        let reserve = RELEASE_RESERVE_PUBLIC_KEY_B64.trim();
        assert!(reserve.is_empty() || reserve != RELEASE_PUBLIC_KEY_B64, "the reserve key must be a different key");
        assert_eq!(release_public_keys().len(), if reserve.is_empty() { 1 } else { 2 });
    }

    #[test]
    fn pack_signatures_and_release_signatures_never_cross() {
        let key = SigningKey::from_bytes(&[42u8; 32]);
        use_test_public_key(&STANDARD.encode(key.verifying_key().to_bytes()));
        let file = br#"{"schema":1,"version":"1.2.0"}"#;
        // a manifest (or rules bundle) signature: the bare bytes
        let plain = STANDARD.encode(key.sign(file).to_bytes());
        assert!(verify_release_signature(file, &plain));
        assert!(!verify_pack_signature(file, &plain), "a manifest signature passed as a pack signature");
        // a pack signature: the domain-separated message
        let pack = STANDARD.encode(key.sign(&pack_signed_message(file)).to_bytes());
        assert!(verify_pack_signature(file, &pack));
        assert!(!verify_release_signature(file, &pack), "a pack signature passed as a manifest signature");
        assert!(pack_signed_message(b"x").starts_with(b"omnia-pack-v1\n"));
    }

    #[test]
    fn agent_binary_signatures_never_cross_with_other_release_signatures() {
        let key = SigningKey::from_bytes(&[42u8; 32]);
        use_test_public_key(&STANDARD.encode(key.verifying_key().to_bytes()));
        let binary = b"\x7fELF omnia-agent";
        let (v, p) = ("0.4.0", "linux-x86_64");
        let agent = STANDARD.encode(key.sign(&agent_binary_signed_message(v, p, binary)).to_bytes());
        assert!(verify_agent_binary_signature(v, p, binary, &agent));
        assert!(!verify_agent_binary_signature(v, p, b"\x7fELF omnia-agenT", &agent), "tampered binary");
        assert!(!verify_agent_binary_signature("0.3.0", p, binary, &agent), "another version");
        assert!(!verify_agent_binary_signature(v, "windows-x86_64", binary, &agent), "another platform");
        assert!(!verify_agent_binary_signature("0.4.0\nlinux-x86_64", "", binary, &agent), "fields are never shifted");
        assert!(!verify_release_signature(binary, &agent), "an agent signature passed as a manifest signature");
        assert!(!verify_pack_signature(binary, &agent), "an agent signature passed as a pack signature");
        let plain = STANDARD.encode(key.sign(binary).to_bytes());
        let pack = STANDARD.encode(key.sign(&pack_signed_message(binary)).to_bytes());
        assert!(!verify_agent_binary_signature(v, p, binary, &plain) && !verify_agent_binary_signature(v, p, binary, &pack));
        assert!(!verify_agent_binary_signature(v, p, binary, &format!("{agent}{}", " ".repeat(MAX_SIGNATURE_BYTES))), "oversized");
    }
}
