// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Salvatore Lombardo (TerraSource)
//! Release signatures of agent binaries (threat T-014). The key that signs configurations and
//! rule bundles lives on the Omnia server (`data/keys`), so a compromised server could sign code.
//! Agent binaries are therefore also signed offline with the Omnia release key, the same key as
//! server updates and rules bundles (docs/RELEASING.md); its public halves (release key and
//! reserve key) are compiled in from `backend/src/updates/signing.rs` by `build.rs`.
//!
//! A release signature is a base64 Ed25519 signature of [`AGENT_SIGNATURE_DOMAIN`], the version, a
//! newline, the platform id, a newline and the exact bytes of the binary (`omnia_backend_rust sign
//! --agent <file> --version <v> --platform <p>` writes it). The domain keeps it apart from
//! manifests, rules bundles and packs signed by the same key; the version and platform keep a
//! genuine binary from being offered as another version (an older one, say) or for another platform.
//!
//! Policy: `require_release_signature` (default false in 0.3.0; 0.4.0 makes it the default).
//! While false, a binary signed only by the server key is still installed, with a warning sent to
//! Omnia (`not_release_signed`). The agent writes [`REQUIRED_FILE`] in its data folder, and from
//! then on requires a release signature (a ratchet no later configuration can turn off), when:
//! - a signed central configuration sets it to true, or
//! - it installs its first release-signed update (trust on first release signature): a server
//!   that turns hostile later can no longer fall back to binaries signed with its own key only.

use base64::engine::general_purpose::STANDARD;
use base64::Engine;
use ed25519_dalek::{Signature, VerifyingKey};
use std::path::Path;

include!(concat!(env!("OUT_DIR"), "/release_keys.rs"));

/// The domain of agent binary signatures: the signed message is this prefix + the binary.
/// v2 (0.3.0): the version and platform come before the binary.
pub const AGENT_SIGNATURE_DOMAIN: &[u8] = b"omnia-agent-binary-v2\n";
/// In the data folder: a release signature is required for every agent update. Never removed by the agent.
pub const REQUIRED_FILE: &str = "release_signature_required";
/// Key of the central configuration settings: `{"updates": {"require_release_signature": true}}`.
pub const SETTINGS_SECTION: &str = "updates";
pub const SETTINGS_KEY: &str = "require_release_signature";
/// A base64 Ed25519 signature is 88 characters; anything much longer is refused unread.
pub const MAX_SIGNATURE_CHARS: usize = 256;

/// The release public keys a signature may come from: the release key, then the reserve key when filled.
pub fn release_public_keys() -> Vec<&'static str> {
    [RELEASE_PUBLIC_KEY_B64, RELEASE_RESERVE_PUBLIC_KEY_B64].into_iter().filter(|k| !k.trim().is_empty()).collect()
}

/// The message a release signature of an agent binary covers: domain, version, platform, binary.
pub fn signed_message(version: &str, platform: &str, binary: &[u8]) -> Vec<u8> {
    let mut message = Vec::with_capacity(AGENT_SIGNATURE_DOMAIN.len() + version.len() + platform.len() + 2 + binary.len());
    message.extend_from_slice(AGENT_SIGNATURE_DOMAIN);
    message.extend_from_slice(version.as_bytes());
    message.push(b'\n');
    message.extend_from_slice(platform.as_bytes());
    message.push(b'\n');
    message.extend_from_slice(binary);
    message
}

/// A version or platform id that can be part of a signed message: short, one line, no spaces.
fn is_label(text: &str) -> bool {
    !text.is_empty() && text.len() <= 64 && text.bytes().all(|b| b.is_ascii_graphic())
}

/// True when `signature_b64` is a release signature of `binary` as `version` for `platform` by one
/// of `keys` (base64 public keys).
pub fn verify_with_keys(keys: &[&str], version: &str, platform: &str, binary: &[u8], signature_b64: &str) -> bool {
    if signature_b64.len() > MAX_SIGNATURE_CHARS || !is_label(version) || !is_label(platform) {
        return false;
    }
    let Ok(signature) = STANDARD.decode(signature_b64.trim()) else { return false };
    let Ok(signature) = <[u8; 64]>::try_from(signature.as_slice()) else { return false };
    let signature = Signature::from_bytes(&signature);
    let message = signed_message(version, platform, binary);
    keys.iter().filter(|k| !k.trim().is_empty()).any(|k| {
        let Ok(public) = STANDARD.decode(k.trim()) else { return false };
        let Ok(public) = <[u8; 32]>::try_from(public.as_slice()) else { return false };
        VerifyingKey::from_bytes(&public).is_ok_and(|key| key.verify_strict(&message, &signature).is_ok())
    })
}

/// True when `signature_b64` is a release signature of `binary` as `version` for `platform` by the
/// Omnia release or reserve key.
pub fn verify(version: &str, platform: &str, binary: &[u8], signature_b64: &str) -> bool {
    verify_with_keys(&release_public_keys(), version, platform, binary, signature_b64)
}

/// Whether this agent requires a release signature for its updates (the ratchet is set).
pub fn is_required(dir: &Path) -> bool {
    dir.join(REQUIRED_FILE).exists()
}

/// `settings.updates.require_release_signature` is `true` (anything else, false included, is no request).
pub fn requested_by(settings: &serde_json::Value) -> bool {
    settings.get(SETTINGS_SECTION).and_then(|s| s.get(SETTINGS_KEY)).and_then(serde_json::Value::as_bool) == Some(true)
}

/// Applies the settings of a verified central configuration: `true` sets the ratchet, nothing ever
/// clears it. Ok(true) when it was set just now.
pub fn ratchet(dir: &Path, settings: &serde_json::Value) -> Result<bool, String> {
    if !requested_by(settings) || is_required(dir) {
        return Ok(false);
    }
    crate::config::write_private(&dir.join(REQUIRED_FILE), b"release signature required for agent updates (set by Omnia's signed configuration; never cleared by the agent)\n")?;
    Ok(true)
}

/// Trust on first release signature: after installing a release-signed update the agent requires
/// release signatures from then on. Ok(true) when it was set just now.
pub fn ratchet_after_release_signed_update(dir: &Path) -> Result<bool, String> {
    if is_required(dir) {
        return Ok(false);
    }
    crate::config::write_private(&dir.join(REQUIRED_FILE), b"release signature required for agent updates (set after the first release-signed update; never cleared by the agent)\n")?;
    Ok(true)
}

#[cfg(test)]
mod tests {
    use super::*;
    use ed25519_dalek::{Signer, SigningKey};

    fn public(key: &SigningKey) -> String {
        STANDARD.encode(key.verifying_key().to_bytes())
    }

    fn sign(key: &SigningKey, binary: &[u8]) -> String {
        STANDARD.encode(key.sign(&signed_message(V, P, binary)).to_bytes())
    }

    const V: &str = "0.4.0";
    const P: &str = "linux-x86_64";

    #[test]
    fn the_embedded_keys_are_the_servers_and_well_formed() {
        let signing_rs = include_str!("../../../backend/src/updates/signing.rs");
        assert!(signing_rs.contains(&format!("pub const RELEASE_PUBLIC_KEY_B64: &str = \"{RELEASE_PUBLIC_KEY_B64}\";")));
        assert!(signing_rs.contains(&format!("pub const RELEASE_RESERVE_PUBLIC_KEY_B64: &str = \"{RELEASE_RESERVE_PUBLIC_KEY_B64}\";")));
        // the same domain as the server and the signing tool
        assert_eq!(AGENT_SIGNATURE_DOMAIN, b"omnia-agent-binary-v2\n");
        assert!(signing_rs.contains(r#"pub const AGENT_BINARY_SIGNATURE_DOMAIN: &[u8] = b"omnia-agent-binary-v2\n";"#));
        assert_eq!(release_public_keys().first(), Some(&RELEASE_PUBLIC_KEY_B64));
        for key in release_public_keys() {
            let raw: [u8; 32] = STANDARD.decode(key).unwrap().try_into().unwrap();
            assert!(VerifyingKey::from_bytes(&raw).is_ok(), "{key}");
        }
    }

    #[test]
    fn either_key_verifies_and_tampering_or_another_domain_does_not() {
        let (release, reserve, stranger) = (SigningKey::from_bytes(&[31u8; 32]), SigningKey::from_bytes(&[32u8; 32]), SigningKey::from_bytes(&[33u8; 32]));
        let (release_b64, reserve_b64) = (public(&release), public(&reserve));
        let keys = [release_b64.as_str(), reserve_b64.as_str()];
        let binary = b"\x7fELF omnia-agent 0.4.0";
        assert!(verify_with_keys(&keys, V, P, binary, &sign(&release, binary)));
        assert!(verify_with_keys(&keys, V, P, binary, &sign(&reserve, binary)));
        assert!(!verify_with_keys(&keys, V, P, binary, &sign(&stranger, binary)));
        let mut tampered = binary.to_vec();
        tampered[5] ^= 1;
        assert!(!verify_with_keys(&keys, V, P, &tampered, &sign(&release, binary)));
        // a plain signature of the same bytes (a manifest-style signature) is not an agent signature
        assert!(!verify_with_keys(&keys, V, P, binary, &STANDARD.encode(release.sign(binary).to_bytes())));
        for bad in ["", "not base64!", &STANDARD.encode([0u8; 64]), &"A".repeat(MAX_SIGNATURE_CHARS + 4)] {
            assert!(!verify_with_keys(&keys, V, P, binary, bad), "{bad:.20}");
        }
        assert!(!verify_with_keys(&["", "  "], V, P, binary, &sign(&release, binary)), "an empty slot accepts nothing");
        assert!(!verify(V, P, binary, &sign(&release, binary)), "a test key is not the Omnia release key");
        // the signature covers the version and the platform it was made for
        let good = sign(&release, binary);
        assert!(!verify_with_keys(&keys, "0.3.0", P, binary, &good), "another version");
        assert!(!verify_with_keys(&keys, V, "windows-x86_64", binary, &good), "another platform");
        assert!(!verify_with_keys(&keys, "0.4.0\nlinux-x86_64", "", binary, &good), "fields are never shifted");
        // a v1 signature (domain + binary only) is not accepted
        let v1 = STANDARD.encode(release.sign(&[b"omnia-agent-binary-v1\n".as_slice(), binary].concat()).to_bytes());
        assert!(!verify_with_keys(&keys, V, P, binary, &v1));
    }

    #[test]
    fn the_ratchet_is_set_by_true_only_and_never_cleared() {
        let dir = std::env::temp_dir().join(format!("omnia-agent-release-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        crate::config::create_private_dir(&dir).unwrap();
        assert!(!is_required(&dir));
        for no in [serde_json::json!({}), serde_json::json!({ "updates": { SETTINGS_KEY: false } }), serde_json::json!({ "updates": { SETTINGS_KEY: "true" } }), serde_json::json!({ SETTINGS_KEY: true })] {
            assert_eq!(ratchet(&dir, &no), Ok(false), "{no}");
            assert!(!is_required(&dir), "{no}");
        }
        let on = serde_json::json!({ "updates": { SETTINGS_KEY: true } });
        assert_eq!(ratchet(&dir, &on), Ok(true));
        assert!(is_required(&dir));
        assert_eq!(ratchet(&dir, &on), Ok(false), "already set");
        assert_eq!(ratchet(&dir, &serde_json::json!({ "updates": { SETTINGS_KEY: false } })), Ok(false));
        assert!(is_required(&dir), "a later configuration never turns it off");
        let _ = std::fs::remove_dir_all(&dir);
        // trust on first release signature
        crate::config::create_private_dir(&dir).unwrap();
        assert_eq!(ratchet_after_release_signed_update(&dir), Ok(true));
        assert!(is_required(&dir));
        assert_eq!(ratchet_after_release_signed_update(&dir), Ok(false), "already set");
        let _ = std::fs::remove_dir_all(&dir);
    }
}
