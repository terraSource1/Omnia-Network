// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Salvatore Lombardo (TerraSource)
//! Part C: the signed YARA rules bundle (`omnia-rules-<version>.bundle`): format, verification,
//! install into `data/rules/`, and what the malware engine loads (the verified bundle when present,
//! else the built-in `backend/rules/yara/`). Session 19g: the same install from a file the Admin
//! imports (`import`, `routes`).
//!
//! On disk: `data/rules/current.bundle` + `current.bundle.sig` (the release signature, checked at
//! every load), and the one before as `previous.bundle` + `.sig`. The bundle stays masked on disk
//! and is decoded only in memory, one file at a time (`format`).

pub mod format;
pub mod import;
mod install;
pub mod routes;
pub mod tar;

pub use format::{for_each_entry, pack_dir, read_header, unpack, BundleError, Header};
pub use install::{install_from_release, BUNDLE_SIGNATURE_MAX_BYTES};

use crate::context::AppContext;
use crate::updates::manifest::SIGNATURE_SUFFIX;
use serde_json::{json, Value};
use std::path::{Path, PathBuf};
use std::sync::Mutex;
use std::time::SystemTime;

/// Installed bundles, relative to the project root.
pub const RULES_DATA_DIR: &str = "data/rules";
pub const CURRENT_BUNDLE: &str = "current.bundle";
pub const PREVIOUS_BUNDLE: &str = "previous.bundle";

pub use crate::updates::signing::{use_test_public_key, verify_release_signature};

pub fn current_path(root: &Path) -> PathBuf {
    root.join(RULES_DATA_DIR).join(CURRENT_BUNDLE)
}

pub fn signature_path(bundle: &Path) -> PathBuf {
    let mut name = bundle.as_os_str().to_os_string();
    name.push(SIGNATURE_SUFFIX);
    PathBuf::from(name)
}

/// The installed bundle, read whole and verified.
pub struct Installed {
    pub bytes: Vec<u8>,
    pub header: Header,
    /// When it was put in place (file time, RFC 3339 UTC).
    pub installed_at: Option<String>,
}

fn rfc3339(time: SystemTime) -> String {
    chrono::DateTime::<chrono::Utc>::from(time).to_rfc3339_opts(chrono::SecondsFormat::Secs, true)
}

/// The installed bundle of `root` after its signature verified: `Ok(None)` when none is installed,
/// an error when one is there but must not be used (the engine then loads the built-in rules).
pub fn load_installed(root: &Path) -> Result<Option<Installed>, BundleError> {
    let path = current_path(root);
    let meta = match std::fs::metadata(&path) {
        Ok(meta) => meta,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        Err(_) => return Err(BundleError::Io),
    };
    if !meta.is_file() {
        return Err(BundleError::Io);
    }
    if meta.len() > format::MAX_BUNDLE_BYTES {
        return Err(BundleError::TooLarge);
    }
    let signature = read_signature(&signature_path(&path)).ok_or(BundleError::Signature)?;
    let bytes = std::fs::read(&path).map_err(|_| BundleError::Io)?;
    if !verify_release_signature(&bytes, &signature) {
        return Err(BundleError::Signature);
    }
    let (header, _) = read_header(&bytes)?;
    Ok(Some(Installed { bytes, header, installed_at: meta.modified().ok().map(rfc3339) }))
}

fn read_signature(path: &Path) -> Option<String> {
    let meta = std::fs::metadata(path).ok()?;
    if !meta.is_file() || meta.len() > BUNDLE_SIGNATURE_MAX_BYTES as u64 {
        return None;
    }
    std::fs::read_to_string(path).ok()
}

type Stamp = Vec<Option<(u64, SystemTime)>>;

fn stamp(root: &Path) -> Stamp {
    let bundle = current_path(root);
    [signature_path(&bundle), bundle].iter().map(|p| std::fs::metadata(p).ok().and_then(|m| Some((m.len(), m.modified().ok()?)))).collect()
}

/// The last status answered per root, kept while the files are unchanged (no 64 MB re-read and
/// signature check on every status call).
static STATUS_CACHE: Mutex<Vec<(PathBuf, Stamp, Value)>> = Mutex::new(Vec::new());

fn builtin_status() -> Value {
    json!({ "version": null, "installed_at": null, "source": "builtin", "verified": false })
}

/// The rules in use (blocking: reads and verifies the bundle when it changed).
pub fn status_of(root: &Path) -> Value {
    let now = stamp(root);
    let mut cache = STATUS_CACHE.lock().unwrap_or_else(|e| e.into_inner());
    if let Some((_, _, value)) = cache.iter().find(|(r, s, _)| r == root && *s == now) {
        return value.clone();
    }
    let value = match load_installed(root) {
        Ok(Some(installed)) => {
            json!({ "version": installed.header.version, "installed_at": installed.installed_at, "source": "bundle", "verified": true })
        }
        Ok(None) => builtin_status(),
        Err(e) => {
            tracing::warn!("Rules bundle: the installed bundle is not used ({e}); built-in rules in use.");
            builtin_status()
        }
    };
    cache.retain(|(r, _, _)| r != root);
    cache.push((root.to_path_buf(), now, value.clone()));
    value
}

/// `{"version","installed_at","source":"bundle|builtin","verified"}` for A's status route:
/// `source` is what the malware engine loads; `verified` is true only for a bundle whose release
/// signature verified (built-in rules come with the installed program and have no version).
pub async fn rules_status(ctx: &AppContext) -> Value {
    let root = ctx.settings.project_root.clone();
    tokio::task::spawn_blocking(move || status_of(&root)).await.unwrap_or_else(|_| builtin_status())
}

#[cfg(test)]
pub(crate) mod test_support {
    use base64::engine::general_purpose::STANDARD;
    use base64::Engine;
    use ed25519_dalek::{Signer, SigningKey};

    /// The one test key of the unit tests (the key switch is process wide).
    pub fn key() -> SigningKey {
        let key = SigningKey::from_bytes(&[42u8; 32]);
        super::use_test_public_key(&STANDARD.encode(key.verifying_key().to_bytes()));
        key
    }

    pub fn sign(message: &[u8]) -> String {
        STANDARD.encode(key().sign(message).to_bytes())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use base64::Engine;
    use ed25519_dalek::Signer;

    fn root(name: &str) -> PathBuf {
        let root = std::env::temp_dir().join(format!("omnia_rules_bundle_{name}_{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&root);
        std::fs::create_dir_all(root.join(RULES_DATA_DIR)).unwrap();
        root
    }

    fn bundle() -> Vec<u8> {
        let rule = b"rule T { strings: $a = \"OMNIA-MOD-UNIT\" condition: $a }".to_vec();
        format::encode("2026.12", &[("omnia/t.yar".to_string(), rule)]).unwrap()
    }

    #[test]
    fn installed_bundle_needs_a_good_signature() {
        let root = root("load");
        assert!(load_installed(&root).unwrap().is_none());
        assert_eq!(status_of(&root)["source"], "builtin");
        let bytes = bundle();
        let path = current_path(&root);
        std::fs::write(&path, &bytes).unwrap();
        assert_eq!(load_installed(&root).err(), Some(BundleError::Signature));
        std::fs::write(signature_path(&path), test_support::sign(&bytes)).unwrap();
        let installed = load_installed(&root).unwrap().unwrap();
        assert_eq!(installed.header.version, "2026.12");
        assert!(installed.installed_at.is_some());
        let status = status_of(&root);
        assert_eq!((status["source"].as_str(), status["verified"].as_bool(), status["version"].as_str()), (Some("bundle"), Some(true), Some("2026.12")));
        // one changed byte (same size): the signature no longer matches
        let mut tampered = bytes;
        let last = tampered.len() - 1;
        tampered[last] ^= 1;
        std::thread::sleep(std::time::Duration::from_millis(20));
        std::fs::write(&path, &tampered).unwrap();
        assert_eq!(load_installed(&root).err(), Some(BundleError::Signature));
        let status = status_of(&root);
        assert_eq!((status["source"].as_str(), status["verified"].as_bool()), (Some("builtin"), Some(false)));
        std::fs::remove_dir_all(&root).unwrap();
    }

    #[test]
    fn only_the_test_key_verifies_while_it_is_set() {
        let other = ed25519_dalek::SigningKey::from_bytes(&[1u8; 32]);
        let foreign = base64::engine::general_purpose::STANDARD.encode(other.sign(b"x").to_bytes());
        test_support::key();
        assert!(!verify_release_signature(b"x", &foreign));
        assert!(verify_release_signature(b"x", &test_support::sign(b"x")));
        assert!(!verify_release_signature(b"y", &test_support::sign(b"x")));
    }
}
