// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Salvatore Lombardo (TerraSource)
//! The central configuration from Omnia (session 20b-conn B): `GET /api/endpoint/config` answers
//! `{"config": base64, "signature": base64}`, signed with Omnia's Ed25519 key like the rule bundle.
//! The signature is checked with the key of the agent's own configuration, then the document:
//! `kind` must be `agent_config`, `token_sha256` the hash of this agent's token (a document of
//! another agent is refused) and `serial` not lower than the one already applied (a replay).
//!
//! The document carries the settings (applied without a restart through
//! [`crate::config::Config::with_remote`]), a renewed token when the Admin asked for one and
//! `uninstall: true` when the Admin asked this agent to remove itself ([`uninstall_plan`]).
//! The last accepted envelope is stored and checked again at start.

use base64::Engine;
use ed25519_dalek::{Signature, VerifyingKey};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::path::{Path, PathBuf};

pub const ROUTE_CONFIG: &str = "/api/endpoint/config";
pub const ROUTE_UNINSTALLED: &str = "/api/endpoint/config/uninstalled";
pub const REMOTE_FILE: &str = "remote_config.json";
/// How often the agent asks for its configuration.
pub const REFRESH_SECS: u64 = 300;
/// A document larger than this is refused (bytes, decoded).
pub const MAX_DOCUMENT_BYTES: usize = 64 * 1024;
const KIND: &str = "agent_config";

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct Envelope {
    pub config: String,
    pub signature: String,
}

#[derive(Debug, Clone, PartialEq, Deserialize)]
pub struct Document {
    pub format: u32,
    pub kind: String,
    pub serial: f64,
    pub token_sha256: String,
    #[serde(default)]
    pub settings: serde_json::Value,
    #[serde(default)]
    pub uninstall: bool,
    #[serde(default)]
    pub new_token: Option<String>,
    /// Active response (contract 034): `{"blocks": [{"ip", "until"}]}`. Absent: nothing changes.
    #[serde(default)]
    pub response: Option<serde_json::Value>,
}

#[derive(Debug, PartialEq)]
pub enum RemoteError {
    Encoding,
    TooLarge,
    BadKey,
    BadSignature,
    BadContent,
    /// Signed for another agent (another token).
    OtherAgent,
    /// A lower serial than the configuration already applied.
    Older,
}

pub fn token_sha256(token: &str) -> String {
    hex::encode(Sha256::digest(token.as_bytes()))
}

/// A token as the server makes them: `oat_` and hex, nothing else.
pub fn is_token(token: &str) -> bool {
    token.len() <= 128 && token.strip_prefix("oat_").is_some_and(|hex| !hex.is_empty() && hex.bytes().all(|b| b.is_ascii_hexdigit()))
}

/// Signature first (nothing in the document is read before), then kind, token binding and serial.
pub fn verify(envelope: &Envelope, public_key_hex: &str, token: &str, applied_serial: Option<f64>) -> Result<Document, RemoteError> {
    let b64 = base64::engine::general_purpose::STANDARD;
    if envelope.config.len() > MAX_DOCUMENT_BYTES * 4 / 3 + 4 {
        return Err(RemoteError::TooLarge);
    }
    let bytes = b64.decode(envelope.config.trim()).map_err(|_| RemoteError::Encoding)?;
    let signature = b64.decode(envelope.signature.trim()).map_err(|_| RemoteError::Encoding)?;
    let key: [u8; 32] = hex::decode(public_key_hex.trim()).ok().and_then(|k| k.try_into().ok()).ok_or(RemoteError::BadKey)?;
    let key = VerifyingKey::from_bytes(&key).map_err(|_| RemoteError::BadKey)?;
    let signature: [u8; 64] = signature.try_into().map_err(|_| RemoteError::BadSignature)?;
    key.verify_strict(&bytes, &Signature::from_bytes(&signature)).map_err(|_| RemoteError::BadSignature)?;
    let doc: Document = serde_json::from_slice(&bytes).map_err(|_| RemoteError::BadContent)?;
    if doc.format != 1 || doc.kind != KIND || !doc.serial.is_finite() || doc.new_token.as_deref().is_some_and(|t| !is_token(t)) {
        return Err(RemoteError::BadContent);
    }
    if !doc.token_sha256.eq_ignore_ascii_case(&token_sha256(token)) {
        return Err(RemoteError::OtherAgent);
    }
    if applied_serial.is_some_and(|applied| doc.serial < applied) {
        return Err(RemoteError::Older);
    }
    Ok(doc)
}

pub fn store(dir: &Path, envelope: &Envelope) -> Result<(), String> {
    let text = serde_json::to_string(envelope).map_err(|e| e.to_string())?;
    crate::config::write_private(&dir.join(REMOTE_FILE), text.as_bytes())
}

/// The stored configuration, checked again (the file could have been changed). A document of an
/// earlier token (renewed since) still counts: its serial and settings stay in force.
pub fn load(dir: &Path, public_key_hex: &str, token: &str) -> Option<Document> {
    let text = std::fs::read_to_string(dir.join(REMOTE_FILE)).ok()?;
    let envelope: Envelope = serde_json::from_str(&text).ok()?;
    match verify(&envelope, public_key_hex, token, None) {
        Ok(doc) => Some(doc),
        Err(RemoteError::OtherAgent) => {
            // signature already checked: a document signed for the token this agent had before a
            // renewal keeps its settings and serial, never an uninstall or a token
            let bytes = base64::engine::general_purpose::STANDARD.decode(envelope.config.trim()).ok()?;
            let doc: Document = serde_json::from_slice(&bytes).ok()?;
            Some(Document { uninstall: false, new_token: None, token_sha256: token_sha256(token), ..doc })
        }
        Err(_) => None,
    }
}

/// Confirmation attempts before an uninstall goes ahead without the server's answer (one per
/// round of 5 s: about five minutes).
pub const UNINSTALL_MAX_TRIES: u32 = 60;

/// The agent's side of the central configuration, kept by the runner.
#[derive(Debug, Clone)]
pub struct State {
    /// The configuration file as loaded (the server's settings are applied on top of it).
    pub local: crate::config::Config,
    /// The token in use (replaced by a renewed one).
    pub token: String,
    /// Where `agent.token` lives (the renewed token is saved there).
    pub config_dir: PathBuf,
    /// The serial of the configuration in force.
    pub serial: Option<f64>,
    pub last_fetch: Option<std::time::Instant>,
    /// The Admin asked this agent to remove itself.
    pub uninstall: bool,
    pub uninstall_tries: u32,
    pub host: Host,
}

impl State {
    /// The stored configuration (checked again) and the effective configuration it gives.
    pub fn load(dir: &Path, local: &crate::config::Config, token: &str) -> (State, crate::config::Config) {
        let doc = load(dir, &local.public_key, token);
        let effective = doc.as_ref().map(|d| local.with_remote(&d.settings)).unwrap_or_else(|| local.clone());
        let state = State {
            local: local.clone(),
            token: token.to_string(),
            config_dir: crate::config::config_dir(),
            serial: doc.as_ref().map(|d| d.serial),
            last_fetch: None,
            uninstall: doc.is_some_and(|d| d.uninstall),
            uninstall_tries: 0,
            host: Host::current(),
        };
        (state, effective)
    }
}

/// What the agent removes when it uninstalls itself, and the helper that removes the service.
#[derive(Debug, Clone, PartialEq)]
pub struct UninstallPlan {
    /// Removed by the agent itself first: after this it can never send again.
    pub files: Vec<PathBuf>,
    /// Removed by the agent itself (whole folders; only Omnia's standard ones).
    pub dirs: Vec<PathBuf>,
    pub helper: Option<Helper>,
}

/// A fixed command that removes the service (and what the agent cannot remove while it runs).
#[derive(Debug, Clone, PartialEq)]
pub struct Helper {
    pub program: String,
    pub args: Vec<String>,
    /// true: run and wait (it returns quickly); false: start detached (it waits for the agent to stop).
    pub wait: bool,
}

/// Where and how the agent runs, read once from the system ([`Host::current`]).
#[derive(Debug, Clone, PartialEq)]
pub struct Host {
    pub os: &'static str,
    pub exe: PathBuf,
    pub config_dir: PathBuf,
    pub data_dir: PathBuf,
    /// `OMNIA_AGENT_DIR` is set (a trial): only the token and configuration files are removed.
    pub custom_dir: bool,
    /// Started by the service manager (systemd, OpenRC, launchd or the Windows SCM).
    pub as_service: bool,
    /// Linux: the service manager is OpenRC (`/etc/init.d/omnia-agent` of the install script), not systemd.
    pub openrc: bool,
}

pub const LINUX_BIN: &str = "/usr/local/bin/omnia-agent";
/// Where the install script puts the program since session 20b-conn C (`LINUX_BIN` links to it).
pub const LINUX_LIB_DIR: &str = "/usr/local/lib/omnia-agent";
pub const LINUX_PACKAGE_BIN: &str = "/usr/bin/omnia-agent";
/// The standard configuration and data folders on Linux (`config::config_dir`, `config::data_dir`).
pub const LINUX_CONFIG_DIR: &str = "/etc/omnia-agent";
pub const LINUX_DATA_DIR: &str = "/var/lib/omnia-agent";
pub const LINUX_UNIT: &str = "/etc/systemd/system/omnia-agent.service";
/// The OpenRC service script of the install script (Alpine and other systems without systemd).
pub const LINUX_OPENRC_SCRIPT: &str = "/etc/init.d/omnia-agent";
/// Exported by that OpenRC script to the agent it starts: `OMNIA_AGENT_INIT=openrc`.
pub const OPENRC_ENV: &str = "OMNIA_AGENT_INIT";
pub const MACOS_BIN: &str = "/usr/local/bin/omnia-agent";
pub const MACOS_PLIST: &str = "/Library/LaunchDaemons/org.omnia-network.agent.plist";
pub const MACOS_LABEL: &str = "org.omnia-network.agent";
pub const WINDOWS_SERVICE: &str = "OmniaAgent";
/// The Event Log source the installer registers (`OmniaAgent` in the Application log).
pub const WINDOWS_EVENT_SOURCE_KEY: &str = r"HKLM\SYSTEM\CurrentControlSet\Services\EventLog\Application\OmniaAgent";
/// What the installer and agent updates put in the program folder, removed by a remote uninstall.
pub const WINDOWS_PROGRAM_FILES: [&str; 6] = [
    "omnia-agent.exe",
    "omnia-agent.exe.sig",
    "omnia-agent.new.exe",
    "omnia-agent.previous.exe",
    "omnia-agent.failed.exe",
    "uninstall.ps1",
];

impl Host {
    pub fn current() -> Host {
        // supervise-daemon passes the script's exports and RC_SVCNAME on to the agent
        let openrc = cfg!(target_os = "linux")
            && (std::env::var(OPENRC_ENV).is_ok_and(|v| v == "openrc") || std::env::var("RC_SVCNAME").is_ok_and(|v| v == "omnia-agent"));
        let as_service = if cfg!(target_os = "macos") {
            std::env::var("XPC_SERVICE_NAME").is_ok_and(|v| v == MACOS_LABEL)
        } else if cfg!(windows) {
            std::env::args().nth(1).as_deref() == Some("service")
        } else {
            std::env::var_os("INVOCATION_ID").is_some() || openrc
        };
        Host {
            os: std::env::consts::OS,
            exe: std::env::current_exe().unwrap_or_default(),
            config_dir: crate::config::config_dir(),
            data_dir: crate::config::data_dir(),
            custom_dir: std::env::var_os("OMNIA_AGENT_DIR").is_some(),
            as_service,
            openrc,
        }
    }
}

/// A Windows path safe inside a fixed `cmd.exe` line: letters, digits and `\ : . - _ ( )` and space.
fn cmd_safe(path: &Path) -> Option<String> {
    let text = path.to_str()?;
    text.chars().all(|c| c.is_ascii_alphanumeric() || " \\:.-_()".contains(c)).then(|| text.to_string())
}

/// The steps of an uninstall (pure: tested on every OS). Only fixed commands and Omnia's own
/// paths; nothing comes from the server.
pub fn uninstall_plan(host: &Host) -> UninstallPlan {
    let mut files: Vec<PathBuf> = [crate::config::TOKEN_FILE, crate::config::CONFIG_FILE, crate::config::CA_FILE].iter().map(|f| host.config_dir.join(f)).collect();
    files.push(host.data_dir.join(REMOTE_FILE));
    files.push(host.data_dir.join(crate::response::STATE_FILE));
    files.push(host.data_dir.join(crate::response::LIST_FILE));
    let mut dirs = Vec::new();
    if !host.custom_dir {
        dirs.push(host.data_dir.clone());
        if host.config_dir != host.data_dir {
            dirs.push(host.config_dir.clone());
        }
    }
    let exe = host.exe.to_string_lossy().into_owned();
    // the service's sandbox mounts its two folders (ReadWritePaths): the agent empties them but
    // cannot remove them, the helper does once the service is stopped (collaudo 2026-11-17, D3)
    let standard_dirs = !host.custom_dir && host.config_dir == Path::new(LINUX_CONFIG_DIR) && host.data_dir == Path::new(LINUX_DATA_DIR);
    let remove_dirs = if standard_dirs { format!("; rm -rf {LINUX_DATA_DIR} {LINUX_CONFIG_DIR}") } else { String::new() };
    let helper = match (host.os, host.as_service) {
        (_, false) => None,
        ("linux", true) if host.openrc => {
            // OpenRC (supervise-daemon): a detached shell stops and removes the service once the
            // agent has exited; the RC_ variables are dropped so rc-service runs as from a terminal
            let mut script = String::from("unset RC_SVCNAME RC_SERVICE; sleep 2; rc-service omnia-agent stop; rc-update del omnia-agent default; nft delete table inet omnia_agent >/dev/null 2>&1");
            if exe == LINUX_BIN || exe == format!("{LINUX_LIB_DIR}/omnia-agent") {
                script.push_str(&format!("; rm -f {LINUX_BIN} {LINUX_BIN}.sig {LINUX_OPENRC_SCRIPT}; rm -rf {LINUX_LIB_DIR}"));
            }
            script.push_str(&remove_dirs);
            Some(Helper { program: "sh".into(), args: vec!["-c".into(), script], wait: false })
        }
        ("linux", true) => {
            // the service is sandboxed (ProtectSystem=strict): a transient unit outside it removes the unit and binary
            // the active-response table (contract 034): Omnia's own, the other firewall tables stay
            let mut script = String::from("sleep 2; systemctl disable --now omnia-agent.service; nft delete table inet omnia_agent >/dev/null 2>&1");
            if exe == LINUX_BIN || exe == format!("{LINUX_LIB_DIR}/omnia-agent") {
                script.push_str(&format!("; rm -f {LINUX_BIN} {LINUX_BIN}.sig {LINUX_UNIT}; rm -rf {LINUX_LIB_DIR}; systemctl daemon-reload"));
            }
            script.push_str(&remove_dirs);
            let args = ["--unit=omnia-agent-uninstall", "--collect", "--quiet", "/bin/sh", "-c", &script];
            Some(Helper { program: "systemd-run".into(), args: args.iter().map(|a| a.to_string()).collect(), wait: true })
        }
        ("macos", true) => {
            files.push(PathBuf::from(MACOS_PLIST));
            if exe == MACOS_BIN {
                files.push(PathBuf::from(MACOS_BIN));
            }
            // waited for: launchd ends the job's leftover processes once the agent exits
            Some(Helper { program: "launchctl".into(), args: vec!["bootout".into(), format!("system/{MACOS_LABEL}")], wait: true })
        }
        ("windows", true) => {
            // the Event Log source too, as uninstall.ps1 step 2 (fixed text)
            let mut line = format!("timeout /t 3 /nobreak >nul & sc.exe stop {WINDOWS_SERVICE} >nul & timeout /t 5 /nobreak >nul & sc.exe delete {WINDOWS_SERVICE} >nul & reg delete \"{WINDOWS_EVENT_SOURCE_KEY}\" /f >nul 2>&1");
            // split on `\` by hand: the plan is also built (and tested) off Windows
            let parts = cmd_safe(&host.exe).and_then(|exe| exe.rsplit_once('\\').map(|(folder, name)| (folder.to_string(), name.to_string())));
            if let Some((folder, _)) = parts.filter(|(folder, name)| name.eq_ignore_ascii_case("omnia-agent.exe") && folder.len() > 3) {
                // only Omnia's fixed file names: the program, its signature, the update leftovers
                // (update.rs `Files`) and the installer's uninstall.ps1; the folder goes only when
                // nothing else is left in it (rmdir without /s never deletes a foreign file)
                let ours: Vec<String> = WINDOWS_PROGRAM_FILES.iter().map(|name| format!("\"{folder}\\{name}\"")).collect();
                line.push_str(&format!(" & del /f /q {} >nul 2>&1 & rmdir \"{folder}\"", ours.join(" ")));
            }
            Some(Helper { program: "cmd.exe".into(), args: vec!["/c".into(), line], wait: false })
        }
        _ => None,
    };
    UninstallPlan { files, dirs, helper }
}

/// Carries out a plan: the files, the folders, then the helper. Returns what failed (the agent
/// stops either way; the manual commands in Omnia finish the job).
pub fn run_plan(plan: &UninstallPlan) -> Vec<String> {
    let mut failed = Vec::new();
    for file in &plan.files {
        if let Err(e) = std::fs::remove_file(file) {
            if e.kind() != std::io::ErrorKind::NotFound {
                failed.push(format!("{}: {e}", file.display()));
            }
        }
    }
    for dir in &plan.dirs {
        if let Err(e) = std::fs::remove_dir_all(dir) {
            if e.kind() != std::io::ErrorKind::NotFound {
                failed.push(format!("{}: {e}", dir.display()));
            }
        }
    }
    if let Some(helper) = &plan.helper {
        if let Err(e) = start_helper(helper) {
            failed.push(format!("{}: {e}", helper.program));
        }
    }
    failed
}

#[cfg(unix)]
fn start_helper(helper: &Helper) -> Result<(), String> {
    let program = crate::exec::find_program(&helper.program).ok_or("not installed")?;
    let args: Vec<&str> = helper.args.iter().map(String::as_str).collect();
    if helper.wait {
        let out = crate::exec::run(&program, &args, crate::exec::TIMEOUT, 4096)?;
        return if out.success { Ok(()) } else { Err("failed".into()) };
    }
    std::process::Command::new(program)
        .args(&args)
        .stdin(std::process::Stdio::null())
        .stdout(std::process::Stdio::null())
        .stderr(std::process::Stdio::null())
        .spawn()
        .map(|_| ())
        .map_err(|e| e.to_string())
}

#[cfg(windows)]
fn start_helper(helper: &Helper) -> Result<(), String> {
    use std::os::windows::process::CommandExt;
    const DETACHED_PROCESS: u32 = 0x0000_0008;
    const CREATE_NO_WINDOW: u32 = 0x0800_0000;
    let system = std::env::var_os("SystemRoot").map(PathBuf::from).unwrap_or_else(|| PathBuf::from(r"C:\Windows"));
    let mut command = std::process::Command::new(system.join("System32").join(&helper.program));
    // cmd.exe parses its own line: passed as written (fixed text and checked paths only)
    for arg in &helper.args {
        command.raw_arg(arg);
    }
    command
        .creation_flags(DETACHED_PROCESS | CREATE_NO_WINDOW)
        .stdin(std::process::Stdio::null())
        .stdout(std::process::Stdio::null())
        .stderr(std::process::Stdio::null())
        .spawn()
        .map(|_| ())
        .map_err(|e| e.to_string())
}

#[cfg(not(any(unix, windows)))]
fn start_helper(_: &Helper) -> Result<(), String> {
    Err("not supported".into())
}

#[cfg(test)]
pub mod tests {
    use super::*;
    use ed25519_dalek::{Signer, SigningKey};
    use serde_json::json;

    pub fn signed(key: &SigningKey, doc: &serde_json::Value) -> Envelope {
        let bytes = serde_json::to_vec(doc).unwrap();
        let b64 = base64::engine::general_purpose::STANDARD;
        Envelope { config: b64.encode(&bytes), signature: b64.encode(key.sign(&bytes).to_bytes()) }
    }

    pub fn doc(token: &str, serial: f64) -> serde_json::Value {
        json!({ "format": 1, "kind": "agent_config", "serial": serial, "issued_at": serial, "token_sha256": token_sha256(token),
            "settings": { "modules": { "fim": false } }, "uninstall": false, "new_token": null })
    }

    #[test]
    fn a_configuration_is_used_only_signed_for_this_agent_and_not_older() {
        let key = SigningKey::from_bytes(&[11u8; 32]);
        let public = hex::encode(key.verifying_key().to_bytes());
        let good = verify(&signed(&key, &doc("oat_aa", 5.0)), &public, "oat_aa", Some(5.0)).unwrap();
        assert_eq!(good.settings["modules"]["fim"], json!(false));
        assert_eq!(verify(&signed(&key, &doc("oat_aa", 5.0)), &public, "oat_bb", None), Err(RemoteError::OtherAgent), "another agent's document");
        assert_eq!(verify(&signed(&key, &doc("oat_aa", 4.0)), &public, "oat_aa", Some(5.0)), Err(RemoteError::Older), "a replayed older one");
        let forged = signed(&SigningKey::from_bytes(&[12u8; 32]), &doc("oat_aa", 9.0));
        assert_eq!(verify(&forged, &public, "oat_aa", None), Err(RemoteError::BadSignature));
        let mut bundle_like = doc("oat_aa", 9.0);
        bundle_like["kind"] = json!("rules");
        assert_eq!(verify(&signed(&key, &bundle_like), &public, "oat_aa", None), Err(RemoteError::BadContent), "never another kind of signed file");
        let mut bad_token = doc("oat_aa", 9.0);
        bad_token["new_token"] = json!("oat_zz; rm -rf /");
        assert_eq!(verify(&signed(&key, &bad_token), &public, "oat_aa", None), Err(RemoteError::BadContent));
        assert_eq!(verify(&Envelope { config: "!".into(), signature: "!".into() }, &public, "oat_aa", None), Err(RemoteError::Encoding));
        assert_eq!(verify(&signed(&key, &doc("oat_aa", 1.0)), "xyz", "oat_aa", None), Err(RemoteError::BadKey));
    }

    #[test]
    fn a_document_with_response_is_read_and_one_without_it_has_none() {
        let key = SigningKey::from_bytes(&[14u8; 32]);
        let public = hex::encode(key.verifying_key().to_bytes());
        let mut with = doc("oat_aa", 4.0);
        with["response"] = json!({ "blocks": [{ "ip": "203.0.113.9", "until": 1797000000 }] });
        let read = verify(&signed(&key, &with), &public, "oat_aa", None).unwrap();
        assert_eq!(read.response.unwrap()["blocks"][0]["ip"], json!("203.0.113.9"));
        let old = verify(&signed(&key, &doc("oat_aa", 5.0)), &public, "oat_aa", None).unwrap();
        assert!(old.response.is_none(), "an older server's document has no response section");
    }

    #[test]
    fn the_stored_configuration_is_checked_again_and_survives_a_token_renewal() {
        let dir = std::env::temp_dir().join(format!("omnia-agent-remote-{}", std::process::id()));
        crate::config::create_private_dir(&dir).unwrap();
        let key = SigningKey::from_bytes(&[13u8; 32]);
        let public = hex::encode(key.verifying_key().to_bytes());
        let mut asked = doc("oat_aa", 7.0);
        asked["uninstall"] = json!(true);
        asked["new_token"] = json!("oat_bb");
        store(&dir, &signed(&key, &asked)).unwrap();
        assert!(load(&dir, &public, "oat_aa").unwrap().uninstall);
        let after = load(&dir, &public, "oat_bb").expect("kept after the renewal");
        assert_eq!((after.serial, after.uninstall, after.new_token), (7.0, false, None), "settings and serial only");
        let text = std::fs::read_to_string(dir.join(REMOTE_FILE)).unwrap().replace("\"signature\":\"", "\"signature\":\"AA");
        std::fs::write(dir.join(REMOTE_FILE), text).unwrap();
        assert!(load(&dir, &public, "oat_aa").is_none(), "a changed file is refused");
        let _ = std::fs::remove_dir_all(&dir);
    }

    fn host(os: &'static str, exe: &str, as_service: bool, custom_dir: bool) -> Host {
        let (config_dir, data_dir) = match os {
            "linux" => ("/etc/omnia-agent", "/var/lib/omnia-agent"),
            "macos" => ("/Library/Application Support/Omnia Agent", "/Library/Application Support/Omnia Agent"),
            _ => (r"C:\ProgramData\Omnia", r"C:\ProgramData\Omnia"),
        };
        Host { os, exe: PathBuf::from(exe), config_dir: PathBuf::from(config_dir), data_dir: PathBuf::from(data_dir), custom_dir, as_service, openrc: false }
    }

    #[test]
    fn the_linux_plan_removes_what_the_installer_put_there_and_spares_a_package() {
        let plan = uninstall_plan(&host("linux", LINUX_BIN, true, false));
        assert!(plan.files.contains(&PathBuf::from("/etc/omnia-agent/agent.token")), "the token goes first");
        assert_eq!(plan.dirs, vec![PathBuf::from("/var/lib/omnia-agent"), PathBuf::from("/etc/omnia-agent")]);
        let helper = plan.helper.unwrap();
        assert_eq!((helper.program.as_str(), helper.wait), ("systemd-run", true));
        let script = helper.args.last().unwrap();
        assert!(script.contains("systemctl disable --now omnia-agent.service") && script.contains(LINUX_UNIT) && script.contains(LINUX_BIN), "{script}");
        // the two sandbox-mounted folders go after the service stopped (D3)
        assert!(script.ends_with("; rm -rf /var/lib/omnia-agent /etc/omnia-agent"), "{script}");
        assert!(script.find("disable --now").unwrap() < script.find("rm -rf /var/lib/omnia-agent").unwrap(), "{script}");
        // the updatable install (session 20b-conn C): the program folder and the link go too
        let lib = uninstall_plan(&host("linux", "/usr/local/lib/omnia-agent/omnia-agent", true, false)).helper.unwrap();
        let script = lib.args.last().unwrap();
        assert!(script.contains(&format!("rm -rf {LINUX_LIB_DIR}")) && script.contains(LINUX_BIN) && script.contains(LINUX_UNIT), "{script}");
        let package = uninstall_plan(&host("linux", LINUX_PACKAGE_BIN, true, false)).helper.unwrap();
        let script = package.args.last().unwrap();
        assert!(!script.contains("rm -f"), "package files are left to apt/dnf: {script}");
        let manual = uninstall_plan(&host("linux", "/home/me/omnia-agent", false, true));
        assert_eq!((manual.dirs.len(), manual.helper), (0, None), "a trial folder is never removed, no service to stop");
        let trial = uninstall_plan(&host("linux", LINUX_BIN, true, true)).helper.unwrap();
        assert!(!trial.args.last().unwrap().contains("/var/lib/omnia-agent"), "a trial folder is never removed: {:?}", trial.args);
    }

    #[test]
    fn the_linux_plan_under_openrc_stops_and_removes_the_init_script() {
        let openrc = |exe: &str| uninstall_plan(&Host { openrc: true, ..host("linux", exe, true, false) });
        let plan = openrc("/usr/local/lib/omnia-agent/omnia-agent");
        assert_eq!(plan.dirs, vec![PathBuf::from("/var/lib/omnia-agent"), PathBuf::from("/etc/omnia-agent")]);
        let helper = plan.helper.unwrap();
        // detached: it outlives the agent, which supervise-daemon stops
        assert_eq!((helper.program.as_str(), helper.wait, helper.args[0].as_str()), ("sh", false, "-c"));
        let script = &helper.args[1];
        assert!(script.contains("rc-service omnia-agent stop") && script.contains("rc-update del omnia-agent default"), "{script}");
        assert!(script.contains(LINUX_OPENRC_SCRIPT) && script.contains(&format!("rm -rf {LINUX_LIB_DIR}")) && script.contains(LINUX_BIN), "{script}");
        assert!(!script.contains("systemctl") && !script.contains(LINUX_UNIT), "{script}");
        assert!(script.ends_with("; rm -rf /var/lib/omnia-agent /etc/omnia-agent"), "{script}");
        // a binary elsewhere is left alone, the service still goes
        let elsewhere = openrc("/opt/omnia-agent").helper.unwrap();
        assert!(!elsewhere.args[1].contains("rm -f") && elsewhere.args[1].contains("rc-update del"), "{:?}", elsewhere.args);
        // not started by OpenRC: nothing to stop
        assert_eq!(uninstall_plan(&Host { openrc: true, ..host("linux", LINUX_BIN, false, false) }).helper, None);
    }

    #[test]
    fn the_linux_plan_removes_the_response_table_and_its_state() {
        let plan = uninstall_plan(&host("linux", LINUX_BIN, true, false));
        assert!(plan.files.contains(&PathBuf::from("/var/lib/omnia-agent/response_state.json")));
        let script = plan.helper.unwrap().args.last().unwrap().clone();
        assert!(script.contains("nft delete table inet omnia_agent") && !script.contains("nft flush") && !script.contains("ruleset"), "{script}");
        let openrc = uninstall_plan(&Host { openrc: true, ..host("linux", LINUX_BIN, true, false) }).helper.unwrap();
        assert!(openrc.args[1].contains("nft delete table inet omnia_agent"), "{:?}", openrc.args);
    }

    #[test]
    fn the_macos_and_windows_plans_use_fixed_commands_and_checked_paths() {
        let mac = uninstall_plan(&host("macos", MACOS_BIN, true, false));
        assert!(mac.files.contains(&PathBuf::from(MACOS_PLIST)) && mac.files.contains(&PathBuf::from(MACOS_BIN)));
        assert_eq!(mac.dirs.len(), 1, "config and data share the folder");
        assert_eq!(mac.helper.unwrap().args, vec!["bootout".to_string(), format!("system/{MACOS_LABEL}")]);
        let win = uninstall_plan(&host("windows", r"C:\Program Files\Omnia\omnia-agent.exe", true, false)).helper.unwrap();
        assert_eq!((win.program.as_str(), win.wait), ("cmd.exe", false));
        let line = &win.args[1];
        assert!(line.contains("sc.exe delete OmniaAgent") && line.contains(r#"del /f /q "C:\Program Files\Omnia\omnia-agent.exe""#) && line.contains(r#"rmdir "C:\Program Files\Omnia""#), "{line}");
        // a Windows test PC: the old uninstall.ps1 kept the folder, the Event Log source stayed
        let current = uninstall_plan(&host("windows", r"C:\Program Files\Omnia Agent\omnia-agent.exe", true, false)).helper.unwrap();
        let line = &current.args[1];
        for file in ["omnia-agent.exe", "omnia-agent.exe.sig", "uninstall.ps1", "omnia-agent.previous.exe", "omnia-agent.new.exe", "omnia-agent.failed.exe"] {
            assert!(line.contains(&format!(r#""C:\Program Files\Omnia Agent\{file}""#)), "{file}: {line}");
        }
        assert!(line.contains(r#"reg delete "HKLM\SYSTEM\CurrentControlSet\Services\EventLog\Application\OmniaAgent" /f"#), "{line}");
        assert!(line.contains(r#"rmdir "C:\Program Files\Omnia Agent""#) && !line.contains("/s") && !line.contains('*'), "never a whole folder or a wildcard: {line}");
        assert!(line.find("sc.exe delete").unwrap() < line.find("del /f").unwrap() && line.find("del /f").unwrap() < line.find("rmdir").unwrap(), "{line}");
        let odd = uninstall_plan(&host("windows", r"C:\Users\x&calc\omnia-agent.exe", true, false)).helper.unwrap();
        assert!(!odd.args[1].contains("del "), "a path with shell characters is never put in the line");
        assert!(odd.args[1].contains("reg delete"), "the event source is fixed text: removed anyway");
        let other = uninstall_plan(&host("windows", r"C:\Tools\something.exe", true, false)).helper.unwrap();
        assert!(!other.args[1].contains("del "), "only omnia-agent.exe is removed");
    }

    #[test]
    fn running_a_plan_removes_the_files_and_folders() {
        let root = std::env::temp_dir().join(format!("omnia-agent-uninstall-{}", std::process::id()));
        let data = root.join("data");
        std::fs::create_dir_all(data.join("queue")).unwrap();
        std::fs::write(root.join("agent.token"), "oat_1").unwrap();
        std::fs::write(data.join("queue").join("1.json"), "{}").unwrap();
        let plan = UninstallPlan { files: vec![root.join("agent.token"), root.join("missing.json")], dirs: vec![data.clone()], helper: None };
        assert!(run_plan(&plan).is_empty());
        assert!(!root.join("agent.token").exists() && !data.exists());
        let _ = std::fs::remove_dir_all(&root);
    }
}
