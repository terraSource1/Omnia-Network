// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Salvatore Lombardo (TerraSource)
//! Omnia's Ed25519 signing key (session 8): signs the rule bundle the endpoint agents download and
//! the agent executables (`omnia_backend_rust sign <file>`). Agents and installers check the
//! signature with the public key before using anything.
//!
//! The private key is a 32-byte seed in `data/keys/omnia_signing_ed25519.key` (mode 0600), created
//! on first use, never committed (`data/` is outside Git) and never put in a backup bundle. A key
//! file readable by group or others is refused.
//!
//! Run `omnia_backend_rust sign` as the user the service runs as (e.g. `sudo -u omnia ...`): run
//! as root on a fresh install it would create a key the service cannot read.

use ed25519_dalek::{Signature, Signer, SigningKey, VerifyingKey};
use rand::RngCore;
use sha2::{Digest, Sha256};
use std::path::{Path, PathBuf};
use std::sync::Mutex;

pub const KEYS_DIR: &str = "data/keys";
pub const KEY_FILE: &str = "omnia_signing_ed25519.key";
/// First line of a `.sig` file.
pub const SIG_HEADER: &str = "omnia-ed25519-signature v1";
/// Files signed by the subcommand at most (an agent executable is a few MB).
pub const MAX_SIGNED_FILE_BYTES: u64 = 256 * 1024 * 1024;

pub fn key_path(project_root: &Path) -> PathBuf {
    project_root.join(KEYS_DIR).join(KEY_FILE)
}

static CREATE_LOCK: Mutex<()> = Mutex::new(());

/// The signing key, created (0600, folder 0700) when missing. A key file of the wrong size is an
/// error, never silently replaced: agents trust the old public key.
pub fn load_or_create(project_root: &Path) -> Result<SigningKey, String> {
    let _guard = CREATE_LOCK.lock().unwrap_or_else(|p| p.into_inner());
    let path = key_path(project_root);
    match std::fs::read(&path) {
        Ok(bytes) => key_from(&path, &bytes),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => create(&path),
        Err(e) => Err(format!("{} not readable: {e}", path.display())),
    }
}

fn key_from(path: &Path, stored: &[u8]) -> Result<SigningKey, String> {
    check_private(path, stored)?;
    let bytes = crate::key_protect::unwrap(stored).map_err(|e| format!("{}: {e}", path.display()))?;
    let seed: [u8; 32] = bytes.as_slice().try_into().map_err(|_| format!("{} is not a 32-byte Ed25519 key", path.display()))?;
    Ok(SigningKey::from_bytes(&seed))
}

/// A key file that group or others can read or write is refused: anyone who could read it can
/// sign rules and agent executables. Fix: `chmod 600` the file (`chmod 700` its folder).
#[cfg(unix)]
fn check_private(path: &Path, _stored: &[u8]) -> Result<(), String> {
    use std::os::unix::fs::PermissionsExt;
    let mode = std::fs::metadata(path).map_err(|e| format!("{} not readable: {e}", path.display()))?.permissions().mode();
    if mode & 0o077 != 0 {
        return Err(format!("{} is accessible to other users (mode {:o}): run `chmod 600` on it", path.display(), mode & 0o777));
    }
    Ok(())
}

/// Windows: the key is sealed with DPAPI for the account that created it. A plain key file
/// (copied from another system) is accepted once its ACL is limited to owner, SYSTEM and Administrators.
#[cfg(windows)]
fn check_private(path: &Path, stored: &[u8]) -> Result<(), String> {
    if !crate::key_protect::is_dpapi(stored) {
        tracing::warn!("{} is not sealed with DPAPI: access limited to its owner and Administrators", path.display());
        crate::key_protect::restrict_file(path)?;
    }
    Ok(())
}

#[cfg(not(any(unix, windows)))]
fn check_private(_: &Path, _: &[u8]) -> Result<(), String> {
    Ok(())
}

/// Writes the new seed to a temporary file (0600), flushes it to disk and links it into place,
/// so a power loss never leaves an empty or partial key behind. The link fails when another
/// process (the server, the `sign` subcommand) created the key meanwhile: that key is used, never
/// replaced.
fn create(path: &Path) -> Result<SigningKey, String> {
    let dir = path.parent().ok_or("no key folder")?;
    std::fs::create_dir_all(dir).map_err(|e| format!("{} not created: {e}", dir.display()))?;
    let mut seed = [0u8; 32];
    rand::rngs::OsRng.fill_bytes(&mut seed);
    let tmp = path.with_extension(format!("key.{}.tmp", std::process::id()));
    // a temporary file left by an interrupted earlier run of this process id holds no key in use
    let _ = std::fs::remove_file(&tmp);
    let written = write_synced(dir, &tmp, &seed);
    let linked = written.and_then(|()| match std::fs::hard_link(&tmp, path) {
        Ok(()) => Ok(true),
        Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => Ok(false),
        Err(e) => Err(format!("{} not written: {e}", path.display())),
    });
    let _ = std::fs::remove_file(&tmp);
    if !linked? {
        let bytes = std::fs::read(path).map_err(|e| format!("{} not readable: {e}", path.display()))?;
        return key_from(path, &bytes);
    }
    sync_dir(dir);
    tracing::info!("Omnia signing key created at {}", path.display());
    Ok(SigningKey::from_bytes(&seed))
}

#[cfg(unix)]
fn write_synced(dir: &Path, tmp: &Path, seed: &[u8; 32]) -> Result<(), String> {
    use std::io::Write;
    use std::os::unix::fs::{OpenOptionsExt, PermissionsExt};
    std::fs::set_permissions(dir, std::fs::Permissions::from_mode(0o700)).map_err(|e| format!("{} not made private: {e}", dir.display()))?;
    let mut file = std::fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(tmp)
        .map_err(|e| format!("{} not created: {e}", tmp.display()))?;
    file.write_all(seed).map_err(|e| format!("{} not written: {e}", tmp.display()))?;
    file.sync_all().map_err(|e| format!("{} not written: {e}", tmp.display()))
}

/// Windows: folder and file limited to owner, SYSTEM and Administrators; the seed is sealed with DPAPI.
#[cfg(not(unix))]
fn write_synced(dir: &Path, tmp: &Path, seed: &[u8; 32]) -> Result<(), String> {
    use std::io::Write;
    crate::key_protect::restrict_dir(dir)?;
    let stored = crate::key_protect::wrap(seed)?;
    let mut file = std::fs::OpenOptions::new().write(true).create_new(true).open(tmp).map_err(|e| format!("{} not created: {e}", tmp.display()))?;
    crate::key_protect::restrict_file(tmp)?;
    file.write_all(&stored).map_err(|e| format!("{} not written: {e}", tmp.display()))?;
    file.sync_all().map_err(|e| format!("{} not written: {e}", tmp.display()))
}

/// Makes the rename itself durable (best effort: not every file system supports it).
fn sync_dir(dir: &Path) {
    #[cfg(unix)]
    if let Ok(handle) = std::fs::File::open(dir) {
        let _ = handle.sync_all();
    }
    #[cfg(not(unix))]
    let _ = dir;
}

pub fn public_key_hex(key: &SigningKey) -> String {
    hex::encode(key.verifying_key().to_bytes())
}

/// A short id of a public key (first 8 bytes of its SHA-256), shown to compare keys by eye.
pub fn key_id(public: &[u8; 32]) -> String {
    hex::encode(&Sha256::digest(public)[..8])
}

pub fn sign(key: &SigningKey, message: &[u8]) -> [u8; 64] {
    key.sign(message).to_bytes()
}

/// Checks `signature` over `message` with a hex public key.
pub fn verify(public_hex: &str, message: &[u8], signature: &[u8]) -> bool {
    let Ok(public) = hex::decode(public_hex.trim()) else { return false };
    let Ok(public): Result<[u8; 32], _> = public.as_slice().try_into() else { return false };
    let Ok(key) = VerifyingKey::from_bytes(&public) else { return false };
    let Ok(signature): Result<[u8; 64], _> = signature.try_into() else { return false };
    key.verify_strict(message, &Signature::from_bytes(&signature)).is_ok()
}

/// The text of a `.sig` file: header, public key, SHA-256 of the file, base64 signature.
pub fn sig_file_text(key: &SigningKey, file_bytes: &[u8]) -> String {
    use base64::Engine;
    let signature = base64::engine::general_purpose::STANDARD.encode(sign(key, file_bytes));
    format!(
        "{SIG_HEADER}\npublic_key: {}\nsha256: {}\nsignature: {signature}\n",
        public_key_hex(key),
        hex::encode(Sha256::digest(file_bytes))
    )
}

/// Checks a `.sig` text against the file bytes and the trusted public key.
pub fn verify_sig_file(trusted_public_hex: &str, file_bytes: &[u8], sig_text: &str) -> bool {
    use base64::Engine;
    let mut lines = sig_text.lines();
    if lines.next().map(str::trim) != Some(SIG_HEADER) {
        return false;
    }
    let field = |name: &str| sig_text.lines().find_map(|l| l.strip_prefix(name).map(str::trim));
    if field("public_key:").is_none_or(|k| !k.eq_ignore_ascii_case(trusted_public_hex.trim())) {
        return false;
    }
    let Some(signature) = field("signature:").and_then(|s| base64::engine::general_purpose::STANDARD.decode(s).ok()) else { return false };
    verify(trusted_public_hex, file_bytes, &signature)
}

const USAGE: &str = "usage: omnia_backend_rust sign <file>            writes <file>.sig with Omnia's Ed25519 key\n       omnia_backend_rust sign --verify <file>   checks <file>.sig against this server's key\n       omnia_backend_rust sign --public-key      prints the public key (hex)\n       omnia_backend_rust sign --agent <file> --version <x.y.z> --platform <id> [--key <pem>]   release signature of an agent binary (<file>.release-sig, offline release key)\n       omnia_backend_rust sign --pack <file> [--key <pem>]    signs a customisation pack with the release key";

/// `omnia_backend_rust sign ...`: Some(exit code) when the subcommand was asked for.
pub fn run_if_requested() -> Option<i32> {
    let args: Vec<String> = std::env::args().skip(1).collect();
    if args.first().map(String::as_str) != Some("sign") {
        return None;
    }
    // a customisation pack: the release key in the pack domain, never the agent key of data/keys/
    if args.get(1).map(String::as_str) == Some("--pack") {
        return Some(crate::packs::cli::sign_command(&args[2..]));
    }
    // an agent binary: the release key in the agent domain (threat T-014), never the key of data/keys/
    if args.get(1).map(String::as_str) == Some("--agent") {
        return Some(crate::packs::cli::sign_agent_command(&args[2..]));
    }
    let root = crate::config::Settings::load().project_root;
    Some(match run(&root, &args[1..]) {
        Ok(message) => {
            println!("{message}");
            0
        }
        Err(message) => {
            eprintln!("{message}");
            1
        }
    })
}

pub fn run(root: &Path, args: &[String]) -> Result<String, String> {
    let key = load_or_create(root)?;
    match args {
        [flag] if flag == "--public-key" => Ok(public_key_hex(&key)),
        [flag, file] if flag == "--verify" => {
            let bytes = read_capped(Path::new(file))?;
            let sig = std::fs::read_to_string(format!("{file}.sig")).map_err(|e| format!("{file}.sig not readable: {e}"))?;
            if verify_sig_file(&public_key_hex(&key), &bytes, &sig) {
                Ok(format!("{file}: signature valid (key {})", key_id(&key.verifying_key().to_bytes())))
            } else {
                Err(format!("{file}: signature NOT valid"))
            }
        }
        [file] if !file.starts_with("--") => {
            let bytes = read_capped(Path::new(file))?;
            let out = format!("{file}.sig");
            std::fs::write(&out, sig_file_text(&key, &bytes)).map_err(|e| format!("{out} not written: {e}"))?;
            // the installer compares these with the file before running it (install_agent.ps1)
            Ok(format!(
                "{out} written (key {})\nsha256: {}\npublic_key: {}",
                key_id(&key.verifying_key().to_bytes()),
                hex::encode(Sha256::digest(&bytes)),
                public_key_hex(&key)
            ))
        }
        _ => Err(USAGE.to_string()),
    }
}

fn read_capped(path: &Path) -> Result<Vec<u8>, String> {
    let size = std::fs::metadata(path).map_err(|e| format!("{} not readable: {e}", path.display()))?.len();
    if size > MAX_SIGNED_FILE_BYTES {
        return Err(format!("{} is larger than {MAX_SIGNED_FILE_BYTES} bytes", path.display()));
    }
    std::fs::read(path).map_err(|e| format!("{} not readable: {e}", path.display()))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn temp_root(name: &str) -> PathBuf {
        let root = std::env::temp_dir().join(format!("omnia-signing-{name}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&root);
        std::fs::create_dir_all(&root).unwrap();
        root
    }

    #[test]
    fn the_key_is_created_once_private_and_reused() {
        let root = temp_root("key");
        let a = load_or_create(&root).unwrap();
        let b = load_or_create(&root).unwrap();
        assert_eq!(a.to_bytes(), b.to_bytes());
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            assert_eq!(std::fs::metadata(key_path(&root)).unwrap().permissions().mode() & 0o777, 0o600);
        }
        let leftovers: Vec<_> = std::fs::read_dir(root.join(KEYS_DIR)).unwrap().flatten().map(|e| e.file_name()).collect();
        assert_eq!(leftovers, vec![std::ffi::OsString::from(KEY_FILE)], "no temporary file is left behind");
        std::fs::write(key_path(&root), b"short").unwrap();
        assert!(load_or_create(&root).is_err(), "a damaged key is never replaced silently");
        let _ = std::fs::remove_dir_all(&root);
    }

    #[cfg(windows)]
    #[test]
    fn windows_stores_the_seed_sealed_with_dpapi() {
        let root = temp_root("dpapi");
        let key = load_or_create(&root).unwrap();
        let stored = std::fs::read(key_path(&root)).unwrap();
        assert!(crate::key_protect::is_dpapi(&stored));
        assert!(!stored.windows(32).any(|w| w == key.to_bytes()));
        // a plain seed copied from Linux still loads
        std::fs::write(key_path(&root), [3u8; 32]).unwrap();
        assert_eq!(load_or_create(&root).unwrap().to_bytes(), [3u8; 32]);
        let _ = std::fs::remove_dir_all(&root);
    }

    #[cfg(unix)]
    #[test]
    fn a_key_readable_by_others_is_refused() {
        use std::os::unix::fs::PermissionsExt;
        let root = temp_root("mode");
        let key = load_or_create(&root).unwrap();
        assert_eq!(std::fs::metadata(root.join(KEYS_DIR)).unwrap().permissions().mode() & 0o777, 0o700);
        std::fs::set_permissions(key_path(&root), std::fs::Permissions::from_mode(0o644)).unwrap();
        let refused = load_or_create(&root).unwrap_err();
        assert!(refused.contains("chmod 600"), "{refused}");
        std::fs::set_permissions(key_path(&root), std::fs::Permissions::from_mode(0o600)).unwrap();
        assert_eq!(load_or_create(&root).unwrap().to_bytes(), key.to_bytes(), "the same key once fixed");
        let _ = std::fs::remove_dir_all(&root);
    }

    #[test]
    fn signatures_verify_and_reject_tampering() {
        let root = temp_root("sig");
        let key = load_or_create(&root).unwrap();
        let public = public_key_hex(&key);
        let sig = sign(&key, b"bundle");
        assert!(verify(&public, b"bundle", &sig));
        assert!(!verify(&public, b"bundlE", &sig));
        assert!(!verify(&"00".repeat(32), b"bundle", &sig));
        assert!(!verify("zz", b"bundle", &sig));
        let text = sig_file_text(&key, b"MZ agent");
        assert!(verify_sig_file(&public, b"MZ agent", &text));
        assert!(!verify_sig_file(&public, b"MZ agenT", &text));
        let other = SigningKey::from_bytes(&[7u8; 32]);
        assert!(!verify_sig_file(&public_key_hex(&other), b"MZ agent", &text), "another key is not trusted");
        let _ = std::fs::remove_dir_all(&root);
    }

    #[test]
    fn the_subcommand_signs_and_verifies_a_file() {
        let root = temp_root("cmd");
        let exe = root.join("omnia-agent.exe");
        std::fs::write(&exe, b"MZ\x90\x00fake agent").unwrap();
        let file = exe.to_string_lossy().into_owned();
        assert!(run(&root, &[file.clone()]).unwrap().contains(".sig written"));
        assert!(run(&root, &["--verify".into(), file.clone()]).is_ok());
        std::fs::write(&exe, b"MZ\x90\x00tampered").unwrap();
        assert!(run(&root, &["--verify".into(), file]).is_err());
        assert_eq!(run(&root, &["--public-key".into()]).unwrap().len(), 64);
        assert!(run(&root, &[]).is_err());
        let _ = std::fs::remove_dir_all(&root);
    }
}
