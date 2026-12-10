// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Salvatore Lombardo (TerraSource)
//! The TerraSource side (docs/CUSTOM_PACKS.md):
//!
//! - `omnia_backend_rust pack build <dir> --id <id> --version <v> --label <text> --out <file>
//!   [--encrypt-to <public key>]`: checks every file of `<dir>` with the checks of an import and
//!   writes the pack (encrypted for one installation with `--encrypt-to`);
//! - `omnia_backend_rust sign --pack <file> [--key <pem>]`: signs it with the release key in the
//!   pack domain, writes `<file>.sig` and the one file to import, `<name>.omnia-pack` (a tar of the
//!   pack and its signature; `<name>` is `<file>` without a `.pack` ending).
//! - `omnia_backend_rust sign --agent <file> --version <x.y.z> --platform <id> [--key <pem>]`: signs
//!   an agent binary with the release key in the agent domain, bound to its version and platform
//!   (threat T-014, `updates::signing::agent_binary_signed_message`) and writes `<file>.release-sig`
//!   (one base64 line), for `agent_dist.sh --release-sig`.
//!
//! The release key is read only by `sign --pack` and `sign --agent`, from `--key`, else `OMNIA_RELEASE_KEY`, else
//! the default path of docs/RELEASING.md; it must be owner-only and match one of the program's
//! release public keys (the release key or the reserve key). A password-protected key (PKCS#8
//! `ENCRYPTED PRIVATE KEY`, as `backend/tools/release_keys.sh` writes it) is opened by `openssl`,
//! which asks the password at the terminal; with `OMNIA_RELEASE_PASS_STDIN=1` the password is the
//! first line of standard input instead (scripts, tests). It is never a command-line argument.

use super::{envelope, format, transport, validate};
use base64::engine::general_purpose::STANDARD;
use base64::Engine;
use ed25519_dalek::{Signer, SigningKey};
use std::path::{Path, PathBuf};

const PACK_USAGE: &str = "usage: omnia_backend_rust pack build <dir> --id <id> --version <x.y.z> --label <text> --out <file> [--encrypt-to <base64 public key>]";
const SIGN_USAGE: &str = "usage: omnia_backend_rust sign --pack <file.pack> [--key <release key .pem>]";
const SIGN_AGENT_USAGE: &str = "usage: omnia_backend_rust sign --agent <omnia-agent binary> --version <x.y.z> --platform <linux-x86_64|windows-x86_64> [--key <release key .pem>]";
/// Written next to an agent binary by `sign --agent`.
pub const AGENT_RELEASE_SIG_SUFFIX: &str = ".release-sig";
/// DER prefix of a PKCS#8 Ed25519 private key (RFC 8410), as `openssl genpkey -algorithm ed25519` writes it.
const PKCS8_ED25519_PREFIX: [u8; 16] = [0x30, 0x2e, 0x02, 0x01, 0x00, 0x30, 0x05, 0x06, 0x03, 0x2b, 0x65, 0x70, 0x04, 0x22, 0x04, 0x20];
const RELEASE_KEY_ENV: &str = "OMNIA_RELEASE_KEY";
/// `1`: the password of a protected release key is the first line of standard input.
const PASSWORD_STDIN_ENV: &str = "OMNIA_RELEASE_PASS_STDIN";
const ENCRYPTED_PEM_HEADER: &str = "-----BEGIN ENCRYPTED PRIVATE KEY-----";

/// `pack ...` on the command line: the exit code, `None` for any other command.
pub fn run_if_requested() -> Option<i32> {
    let args: Vec<String> = std::env::args().skip(1).collect();
    if args.first().map(String::as_str) != Some("pack") {
        return None;
    }
    let root = crate::config::Settings::load().project_root;
    Some(report(build_command(&root, &args[1..])))
}

fn report(result: Result<String, String>) -> i32 {
    match result {
        Ok(message) => {
            println!("{message}");
            0
        }
        Err(message) => {
            eprintln!("{message}");
            1
        }
    }
}

/// Options `--name value` after the positional arguments.
fn options<'a>(args: &'a [String], names: &[&str]) -> Result<(Vec<&'a str>, Vec<(&'a str, &'a str)>), String> {
    let (mut positional, mut named) = (Vec::new(), Vec::new());
    let mut it = args.iter();
    while let Some(arg) = it.next() {
        if let Some(name) = arg.strip_prefix("--") {
            if !names.contains(&name) || named.iter().any(|(n, _)| *n == name) {
                return Err(format!("unknown or repeated option --{name}"));
            }
            let value = it.next().ok_or(format!("--{name} needs a value"))?;
            named.push((name, value.as_str()));
        } else {
            positional.push(arg.as_str());
        }
    }
    Ok((positional, named))
}

fn named<'a>(named: &[(&str, &'a str)], name: &str) -> Option<&'a str> {
    named.iter().find(|(n, _)| *n == name).map(|(_, v)| *v)
}

fn build_command(root: &Path, args: &[String]) -> Result<String, String> {
    let Some(("build", rest)) = args.split_first().map(|(first, rest)| (first.as_str(), rest)) else { return Err(PACK_USAGE.into()) };
    let (positional, opts) = options(rest, &["id", "version", "label", "out", "encrypt-to"])?;
    let ([dir], Some(id), Some(version), Some(label), Some(out)) =
        (positional.as_slice(), named(&opts, "id"), named(&opts, "version"), named(&opts, "label"), named(&opts, "out"))
    else {
        return Err(PACK_USAGE.into());
    };
    let recipient = named(&opts, "encrypt-to").map(parse_public_key).transpose()?;
    let pack = build(root, Path::new(dir), id, version, label, recipient.as_ref())?;
    std::fs::write(out, &pack).map_err(|e| format!("{out} not written: {e}"))?;
    let how = match &recipient {
        Some(key) => format!("encrypted for the installation {}", envelope::fingerprint(key)),
        None => "not encrypted".to_string(),
    };
    Ok(format!("{out} written ({} bytes, {how}); sign it with: omnia_backend_rust sign --pack {out}", pack.len()))
}

fn parse_public_key(text: &str) -> Result<[u8; 32], String> {
    STANDARD.decode(text.trim()).ok().and_then(|b| b.try_into().ok()).ok_or_else(|| "--encrypt-to needs the base64 public key the installation shows".to_string())
}

/// The files of a pack folder, sorted; hidden files are skipped, anything a pack may not hold is an error.
fn collect(dir: &Path) -> Result<Vec<(String, Vec<u8>)>, String> {
    let mut entries = Vec::new();
    let mut stack = vec![(dir.to_path_buf(), String::new())];
    while let Some((folder, prefix)) = stack.pop() {
        for entry in std::fs::read_dir(&folder).map_err(|e| format!("{}: {e}", folder.display()))? {
            let entry = entry.map_err(|e| e.to_string())?;
            let name = entry.file_name().to_string_lossy().into_owned();
            if name.starts_with('.') {
                continue;
            }
            let rel = if prefix.is_empty() { name } else { format!("{prefix}/{name}") };
            let kind = entry.file_type().map_err(|e| e.to_string())?;
            if kind.is_dir() {
                stack.push((entry.path(), rel));
            } else if kind.is_file() && format::entry_kind(&rel).is_some() {
                entries.push((rel.clone(), std::fs::read(entry.path()).map_err(|e| format!("{rel}: {e}"))?));
            } else {
                return Err(format!("{rel}: a pack holds only data of the allowed kinds (docs/CUSTOM_PACKS.md)"));
            }
        }
    }
    entries.sort_by(|a, b| a.0.as_bytes().cmp(b.0.as_bytes()));
    Ok(entries)
}

/// The pack of a folder, with the checks of an import (encrypted when `recipient` is given).
pub fn build(root: &Path, dir: &Path, id: &str, version: &str, label: &str, recipient: Option<&[u8; 32]>) -> Result<Vec<u8>, String> {
    let entries = collect(dir)?;
    validate::validate_entries(root, &entries).map_err(|e| format!("pack refused: {e}"))?;
    let created_at = chrono::Utc::now().to_rfc3339_opts(chrono::SecondsFormat::Secs, true);
    let pack = format::encode(id, version, &created_at, label, &entries).map_err(|e| format!("pack refused: {e}"))?;
    match recipient {
        Some(key) => envelope::seal_for(key, &pack).map_err(|e| format!("not encrypted: {e}")),
        None => Ok(pack),
    }
}

// ---- sign --pack ------------------------------------------------------------------------------

/// `sign --pack ...` (the `sign` subcommand of `endpoint_signing`): the exit code.
pub fn sign_command(args: &[String]) -> i32 {
    report(sign_args(args))
}

fn default_key_path() -> Option<PathBuf> {
    std::env::var_os(RELEASE_KEY_ENV).map(PathBuf::from).or_else(|| std::env::var_os("HOME").map(|h| PathBuf::from(h).join(".config/omnia-release/omnia-release-ed25519.pem")))
}

fn sign_args(args: &[String]) -> Result<String, String> {
    let (file, key, release_public, _) = release_key_args(args, SIGN_USAGE, &[])?;
    sign_pack_file(&key, release_public, Path::new(file))
}

/// `sign --agent ...`: the exit code.
pub fn sign_agent_command(args: &[String]) -> i32 {
    report(sign_agent_args(args))
}

fn sign_agent_args(args: &[String]) -> Result<String, String> {
    let (version, platform) = agent_target(args)?;
    let (file, key, release_public, _) = release_key_args(args, SIGN_AGENT_USAGE, &["version", "platform"])?;
    sign_agent_binary_file(&key, release_public, Path::new(file), version, platform)
}

/// `--version` (x.y.z) and `--platform` (a platform Omnia serves) of `sign --agent`, checked
/// before the release key is opened.
fn agent_target(args: &[String]) -> Result<(&str, &str), String> {
    let (_, opts) = options(args, &["key", "version", "platform"])?;
    let (Some(version), Some(platform)) = (named(&opts, "version"), named(&opts, "platform")) else { return Err(SIGN_AGENT_USAGE.into()) };
    if crate::agent_update::parse_version(version).is_none() || version.trim() != version {
        return Err(format!("--version {version}: not a version x.y.z"));
    }
    if crate::agent_install::platform(platform).is_none() {
        return Err(format!("--platform {platform}: not a platform Omnia serves (linux-x86_64, windows-x86_64)"));
    }
    Ok((version, platform))
}

/// The one file argument, the release key (`--key`, `OMNIA_RELEASE_KEY` or the default path), the
/// embedded public key it belongs to (the release key or the reserve key) and the other options
/// (`extra` names them).
fn release_key_args<'a>(args: &'a [String], usage: &str, extra: &[&str]) -> Result<(&'a str, SigningKey, &'static str, Vec<(&'a str, &'a str)>), String> {
    let names: Vec<&str> = std::iter::once("key").chain(extra.iter().copied()).collect();
    let (positional, opts) = options(args, &names)?;
    let [file] = positional.as_slice() else { return Err(usage.into()) };
    let key_path = named(&opts, "key").map(PathBuf::from).or_else(default_key_path).ok_or(usage.to_string())?;
    let password = if std::env::var(PASSWORD_STDIN_ENV).as_deref() == Ok("1") { Some(password_from_stdin()?) } else { None };
    let key = read_release_key_with(&key_path, password.as_deref())?;
    let public = STANDARD.encode(key.verifying_key().to_bytes());
    let keys = crate::updates::signing::release_public_keys();
    let release_public = keys.iter().copied().find(|k| *k == public).unwrap_or(crate::updates::signing::RELEASE_PUBLIC_KEY_B64);
    Ok((*file, key, release_public, opts))
}

/// Signs the agent binary `file` as `version` for `platform` in the agent domain with `key`, which
/// must be the key of `expected_public_b64`; writes `<file>.release-sig` (one base64 line).
pub fn sign_agent_binary_file(key: &SigningKey, expected_public_b64: &str, file: &Path, version: &str, platform: &str) -> Result<String, String> {
    use crate::updates::signing::{agent_binary_signed_message, verify_with_key};
    if STANDARD.encode(key.verifying_key().to_bytes()) != expected_public_b64.trim() {
        return Err("this key does not match the release public key of the program: agents would refuse the binary".into());
    }
    let size = std::fs::metadata(file).map_err(|e| format!("{}: {e}", file.display()))?.len();
    if size > crate::endpoint_signing::MAX_SIGNED_FILE_BYTES {
        return Err(format!("{} is larger than {} bytes", file.display(), crate::endpoint_signing::MAX_SIGNED_FILE_BYTES));
    }
    let binary = std::fs::read(file).map_err(|e| format!("{}: {e}", file.display()))?;
    if !crate::updates::signing::is_agent_signature_label(version) || !crate::updates::signing::is_agent_signature_label(platform) {
        return Err("the version and the platform must be one word each".into());
    }
    let message = agent_binary_signed_message(version, platform, &binary);
    let signature = STANDARD.encode(key.sign(&message).to_bytes());
    if !verify_with_key(expected_public_b64, &message, &signature) {
        return Err("the signature does not verify".into());
    }
    let sig_path = PathBuf::from(format!("{}{AGENT_RELEASE_SIG_SUFFIX}", file.display()));
    std::fs::write(&sig_path, format!("{signature}\n")).map_err(|e| format!("{}: {e}", sig_path.display()))?;
    let sha = hex::encode(<sha2::Sha256 as sha2::Digest>::digest(&binary));
    let flag = if platform.starts_with("windows") { "--windows" } else { "--linux" };
    Ok(format!(
        "{} written for version {version} on {platform} (sha256 {sha}); place it with: backend/deploy/agent_dist.sh {flag} {} --release-sig {} --sign --version {version}",
        sig_path.display(),
        file.display(),
        sig_path.display()
    ))
}

fn password_from_stdin() -> Result<String, String> {
    let mut line = String::new();
    std::io::stdin().read_line(&mut line).map_err(|e| format!("cannot read the password from standard input: {e}"))?;
    Ok(line.trim_end_matches(['\r', '\n']).to_string())
}

/// The Ed25519 key of an owner-only PKCS#8 PEM file; a protected key asks its password at the
/// terminal (through `openssl`).
pub fn read_release_key(path: &Path) -> Result<SigningKey, String> {
    read_release_key_with(path, None)
}

/// [`read_release_key`] with the password of a protected key given (`None`: asked at the terminal).
pub fn read_release_key_with(path: &Path, password: Option<&str>) -> Result<SigningKey, String> {
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let mode = std::fs::metadata(path).map_err(|e| format!("{}: {e}", path.display()))?.permissions().mode();
        if mode & 0o077 != 0 {
            return Err(format!("{} is readable by group or others; run: chmod 600 '{}'", path.display(), path.display()));
        }
    }
    let text = std::fs::read_to_string(path).map_err(|e| format!("{}: {e}", path.display()))?;
    let mut der = if text.trim_start().starts_with(ENCRYPTED_PEM_HEADER) {
        decrypt_with_openssl(path, password)?
    } else {
        let body: String = text.lines().filter(|l| !l.starts_with("-----")).collect();
        STANDARD.decode(body.trim()).map_err(|_| format!("{} is not a PEM key", path.display()))?
    };
    let key = if der.len() == 48 && der[..16] == PKCS8_ED25519_PREFIX {
        let seed: [u8; 32] = der[16..].try_into().map_err(|_| "bad key".to_string())?;
        Ok(SigningKey::from_bytes(&seed))
    } else {
        Err(format!("{} is not an Ed25519 private key", path.display()))
    };
    der.fill(0);
    key
}

/// The unencrypted PKCS#8 DER of a protected key, from `openssl pkey` (OpenSSL 3). The password
/// goes to openssl through a pipe (`-passin stdin`), or openssl asks it at the terminal itself;
/// the key itself only ever travels through openssl's standard output into memory.
fn decrypt_with_openssl(path: &Path, password: Option<&str>) -> Result<Vec<u8>, String> {
    use std::io::Write;
    use std::process::{Command, Stdio};
    let mut command = Command::new("openssl");
    command.arg("pkey").arg("-in").arg(path).args(["-outform", "DER"]).stdout(Stdio::piped());
    if password.is_some() {
        command.args(["-passin", "stdin"]).stdin(Stdio::piped()).stderr(Stdio::piped());
    } else {
        // openssl prompts on the terminal without echo
        eprintln!("{} is password-protected: openssl asks the password", path.display());
        command.stdin(Stdio::inherit()).stderr(Stdio::inherit());
    }
    let mut child = command.spawn().map_err(|e| format!("{} is password-protected and openssl cannot run: {e}", path.display()))?;
    if let (Some(password), Some(mut stdin)) = (password, child.stdin.take()) {
        stdin.write_all(format!("{password}\n").as_bytes()).map_err(|e| format!("openssl: {e}"))?;
    }
    let output = child.wait_with_output().map_err(|e| format!("openssl: {e}"))?;
    if !output.status.success() {
        return Err(format!("{} could not be opened: wrong password, or not a key openssl reads", path.display()));
    }
    Ok(output.stdout)
}

/// Signs `file` in the pack domain with `key`, which must be the key of `expected_public_b64`;
/// writes `<file>.sig` and the file to import, `<name>.omnia-pack`.
pub fn sign_pack_file(key: &SigningKey, expected_public_b64: &str, file: &Path) -> Result<String, String> {
    if STANDARD.encode(key.verifying_key().to_bytes()) != expected_public_b64.trim() {
        return Err("this key does not match the release public key of the program: installations would refuse the pack".into());
    }
    let name = file.file_name().and_then(|n| n.to_str()).ok_or("the pack file needs a plain name")?;
    if name.ends_with(transport::IMPORT_SUFFIX) {
        return Err(format!("{name}: {} is the name of the signed file to import; name the built pack <name>.pack", transport::IMPORT_SUFFIX));
    }
    let import_name = format!("{}{}", name.strip_suffix(".pack").unwrap_or(name), transport::IMPORT_SUFFIX);
    let size = std::fs::metadata(file).map_err(|e| format!("{}: {e}", file.display()))?.len();
    if size > format::MAX_PACK_BYTES {
        return Err(format!("{} is larger than {} bytes", file.display(), format::MAX_PACK_BYTES));
    }
    let pack = std::fs::read(file).map_err(|e| format!("{}: {e}", file.display()))?;
    if !format::is_plain_pack(&pack) && !envelope::is_envelope(&pack) {
        return Err(format!("{} is not a pack (build it with `pack build`)", file.display()));
    }
    let signature = STANDARD.encode(key.sign(&crate::updates::signing::pack_signed_message(&pack)).to_bytes());
    if !crate::updates::signing::verify_with_key(expected_public_b64, &crate::updates::signing::pack_signed_message(&pack), &signature) {
        return Err("the signature does not verify".into());
    }
    let sig_path = PathBuf::from(format!("{}{}", file.display(), transport::SIGNATURE_SUFFIX));
    std::fs::write(&sig_path, &signature).map_err(|e| format!("{}: {e}", sig_path.display()))?;
    let tar = transport::bundle(&[(transport::PACK_ENTRY, &pack), (transport::SIGNATURE_ENTRY, signature.as_bytes())]).map_err(|e| e.to_string())?;
    let tar_path = file.with_file_name(import_name);
    std::fs::write(&tar_path, tar).map_err(|e| format!("{}: {e}", tar_path.display()))?;
    Ok(format!("{} and {} written; import {} on the installation", sig_path.display(), tar_path.display(), tar_path.display()))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn pkcs8_pem_keys_are_read_and_checked() {
        let dir = std::env::temp_dir().join(format!("omnia_pack_cli_{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let seed = [9u8; 32];
        let mut der = PKCS8_ED25519_PREFIX.to_vec();
        der.extend_from_slice(&seed);
        let pem = format!("-----BEGIN PRIVATE KEY-----\n{}\n-----END PRIVATE KEY-----\n", STANDARD.encode(&der));
        let path = dir.join("test-key.pem");
        std::fs::write(&path, pem).unwrap();
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o644)).unwrap();
            assert!(read_release_key(&path).unwrap_err().contains("chmod 600"));
            std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o600)).unwrap();
        }
        let key = read_release_key(&path).unwrap();
        assert_eq!(key.to_bytes(), seed);
        // the pack file and the key check
        let pack_path = dir.join("acme-1.0.0.pack");
        let pack = format::encode("acme", "1.0.0", "2026-11-11T10:00:00Z", "ACME", &[("settings.json".into(), br#"{"company_name":"ACME"}"#.to_vec())]).unwrap();
        std::fs::write(&pack_path, &pack).unwrap();
        let public = STANDARD.encode(key.verifying_key().to_bytes());
        assert!(sign_pack_file(&key, crate::updates::signing::RELEASE_PUBLIC_KEY_B64, &pack_path).unwrap_err().contains("does not match"));
        sign_pack_file(&key, &public, &pack_path).unwrap();
        let tar = std::fs::read(dir.join("acme-1.0.0.omnia-pack")).unwrap();
        let (inside, signature) = transport::unbundle(&tar).unwrap();
        assert_eq!(inside, pack);
        assert!(crate::updates::signing::verify_with_key(&public, &crate::updates::signing::pack_signed_message(&pack), &signature));
        assert!(!crate::updates::signing::verify_with_key(&public, &pack, &signature), "not a plain signature");
        std::fs::remove_dir_all(&dir).unwrap();
    }

    /// A key protected with `openssl pkcs8 -topk8 -v2 aes-256-cbc` (what release_keys.sh writes):
    /// opened with the right password only. Skipped where openssl is missing.
    #[test]
    fn protected_keys_need_their_password() {
        use std::io::Write;
        use std::process::{Command, Stdio};
        if Command::new("openssl").arg("version").output().map(|o| !o.status.success()).unwrap_or(true) {
            eprintln!("openssl not installed: protected key test skipped");
            return;
        }
        let dir = std::env::temp_dir().join(format!("omnia_pack_cli_protected_{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let seed = [5u8; 32];
        let mut der = PKCS8_ED25519_PREFIX.to_vec();
        der.extend_from_slice(&seed);
        let plain = dir.join("plain.pem");
        std::fs::write(&plain, format!("-----BEGIN PRIVATE KEY-----\n{}\n-----END PRIVATE KEY-----\n", STANDARD.encode(&der))).unwrap();
        let protected = dir.join("protected.pem");
        let mut child = Command::new("openssl")
            .args(["pkcs8", "-topk8", "-v2", "aes-256-cbc", "-passout", "stdin", "-in"])
            .arg(&plain)
            .arg("-out")
            .arg(&protected)
            .stdin(Stdio::piped())
            .spawn()
            .unwrap();
        child.stdin.take().unwrap().write_all(b"correct horse battery\n").unwrap();
        assert!(child.wait().unwrap().success());
        std::fs::remove_file(&plain).unwrap();
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            std::fs::set_permissions(&protected, std::fs::Permissions::from_mode(0o600)).unwrap();
        }
        let text = std::fs::read_to_string(&protected).unwrap();
        assert!(text.starts_with(ENCRYPTED_PEM_HEADER), "the key file is encrypted");
        assert!(!text.contains(&STANDARD.encode(&der)), "the plain key is not in the file");
        let key = read_release_key_with(&protected, Some("correct horse battery")).unwrap();
        assert_eq!(key.to_bytes(), seed);
        assert!(read_release_key_with(&protected, Some("wrong password")).unwrap_err().contains("wrong password"));
        assert!(read_release_key_with(&protected, Some("")).is_err());
        std::fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn options_are_strict() {
        let args: Vec<String> = ["build", "dir", "--id", "acme", "--id", "x"].iter().map(|s| s.to_string()).collect();
        assert!(build_command(Path::new("."), &args).is_err());
        let args: Vec<String> = ["build", "dir", "--exec", "x"].iter().map(|s| s.to_string()).collect();
        assert!(build_command(Path::new("."), &args).unwrap_err().contains("unknown"));
    }

    #[test]
    fn agent_binaries_get_a_release_signature_in_the_agent_domain() {
        let dir = std::env::temp_dir().join(format!("omnia_agent_sig_cli_{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let key = SigningKey::from_bytes(&[19u8; 32]);
        let public = STANDARD.encode(key.verifying_key().to_bytes());
        let binary = dir.join("omnia-agent");
        std::fs::write(&binary, b"\x7fELF omnia-agent 0.4.0").unwrap();
        assert!(sign_agent_binary_file(&key, crate::updates::signing::RELEASE_PUBLIC_KEY_B64, &binary, "0.4.0", "linux-x86_64").unwrap_err().contains("does not match"));
        assert!(sign_agent_binary_file(&key, &public, &binary, "0.4.0\nx", "linux-x86_64").is_err());
        let done = sign_agent_binary_file(&key, &public, &binary, "0.4.0", "linux-x86_64").unwrap();
        assert!(done.contains("--linux") && done.contains("--version 0.4.0"), "{done}");
        let signature = std::fs::read_to_string(dir.join(format!("omnia-agent{AGENT_RELEASE_SIG_SUFFIX}"))).unwrap();
        assert!(signature.ends_with('\n') && signature.trim().len() == 88, "{signature:?}");
        let bytes = std::fs::read(&binary).unwrap();
        let message = crate::updates::signing::agent_binary_signed_message("0.4.0", "linux-x86_64", &bytes);
        assert!(crate::updates::signing::verify_with_key(&public, &message, &signature));
        assert!(!crate::updates::signing::verify_with_key(&public, &bytes, &signature), "not a plain signature");
        let other_version = crate::updates::signing::agent_binary_signed_message("0.3.0", "linux-x86_64", &bytes);
        assert!(!crate::updates::signing::verify_with_key(&public, &other_version, &signature), "bound to the version");
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn signing_an_agent_needs_a_version_and_a_known_platform() {
        let args = |list: &[&str]| list.iter().map(|s| s.to_string()).collect::<Vec<_>>();
        assert_eq!(agent_target(&args(&["omnia-agent", "--version", "0.4.0", "--platform", "linux-x86_64"])), Ok(("0.4.0", "linux-x86_64")));
        assert_eq!(agent_target(&args(&["omnia-agent.exe", "--platform", "windows-x86_64", "--version", "1.2.3", "--key", "k.pem"])), Ok(("1.2.3", "windows-x86_64")));
        for bad in [&["omnia-agent"][..], &["omnia-agent", "--version", "0.4.0"], &["omnia-agent", "--platform", "linux-x86_64"]] {
            assert_eq!(agent_target(&args(bad)), Err(SIGN_AGENT_USAGE.to_string()), "{bad:?}");
        }
        assert!(agent_target(&args(&["a", "--version", "0.4", "--platform", "linux-x86_64"])).unwrap_err().contains("not a version"));
        assert!(agent_target(&args(&["a", "--version", "0.4.0", "--platform", "macos"])).unwrap_err().contains("not a platform"));
        // the options are checked before any key is read
        assert!(sign_agent_args(&args(&["a", "--version", "x", "--platform", "linux-x86_64", "--key", "/nonexistent.pem"])).unwrap_err().contains("not a version"));
    }
}
