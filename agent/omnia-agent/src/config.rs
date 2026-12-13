// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Salvatore Lombardo (TerraSource)
//! The agent's configuration file (JSON), written by `omnia-agent enrol` and edited by the Admin.
//! The token lives in its own file next to it, readable by Administrators/SYSTEM (Windows,
//! `C:\ProgramData\Omnia Agent\`) or root (Linux `/etc/omnia-agent/`, macOS
//! `/Library/Application Support/Omnia Agent/`) only. See [`config_dir`] and [`data_dir`].

use serde::{Deserialize, Serialize};
use std::path::{Path, PathBuf};

pub const CONFIG_FILE: &str = "agent.json";
pub const TOKEN_FILE: &str = "agent.token";
/// The private CA roots copied by `enrol --ca-file`, next to the token and as private.
pub const CA_FILE: &str = "ca.pem";
pub const MAX_SCAN_PATHS: usize = 32;
pub const MAX_FIM_PATHS: usize = 256;

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(default)]
pub struct Config {
    /// `https://omnia.example.lan:8000`. Plain http is refused unless `allow_http` is set.
    pub server_url: String,
    /// SHA-256 (hex) of the server's TLS certificate. Set: only that certificate is accepted
    /// (the way to use Omnia's self-signed certificate). Empty: the usual public CA check.
    pub server_cert_sha256: String,
    /// Absolute path of a PEM file of private CA roots (`ca.pem`, written by `enrol --ca-file`).
    /// Set: the server's chain and name are checked against exactly these roots (no system roots).
    /// Together with `server_cert_sha256` both checks must pass.
    pub server_ca_file: String,
    /// Allows `http://` (a test server on the same LAN only: token and results travel in clear).
    pub allow_http: bool,
    /// Hex Ed25519 public key of the Omnia server: bundles signed by another key are refused.
    pub public_key: String,
    /// Folders scanned with YARA and the hash list.
    pub scan_paths: Vec<String>,
    /// Files and folders watched for changes.
    pub fim_paths: Vec<String>,
    /// Windows event ids read from the Security and System logs.
    pub event_ids: Vec<u32>,
    pub scan_interval_minutes: u64,
    pub fim_interval_minutes: u64,
    pub heartbeat_seconds: u64,
    pub software_interval_hours: u64,
    /// Files larger than this are hashed but not YARA-scanned.
    pub max_yara_file_bytes: u64,
    /// Files larger than this are skipped entirely.
    pub max_file_bytes: u64,
    /// Files per scan run at most.
    pub max_files_per_scan: u64,
    /// Pause after each scanned file (keeps CPU low).
    pub pause_ms_per_file: u64,
    /// On-disk queue limits.
    pub queue_max_files: usize,
    pub queue_max_bytes: u64,
    /// What the agent collects (all on by default); the central configuration may switch modules off.
    pub modules: Modules,
    /// Active response: blocking an attacking address on this PC. Local only (never from the server).
    pub response: ResponseConfig,
}

impl Default for Config {
    fn default() -> Self {
        Self {
            server_url: String::new(),
            server_cert_sha256: String::new(),
            server_ca_file: String::new(),
            allow_http: false,
            public_key: String::new(),
            scan_paths: Vec::new(),
            fim_paths: Vec::new(),
            // the ids the server's detection rules know (failed logon, account created, added to
            // admin group, log cleared, service installed). 4624 (successful logon) is not in the
            // default list: a file server logs thousands, all read before the remote ones are kept
            // (eventxml::is_forwarded); an Admin may add it where logons are few
            event_ids: vec![4625, 4720, 4732, 1102, 7045],
            scan_interval_minutes: 360,
            fim_interval_minutes: 15,
            heartbeat_seconds: 60,
            software_interval_hours: 24,
            max_yara_file_bytes: 16 * 1024 * 1024,
            max_file_bytes: 256 * 1024 * 1024,
            max_files_per_scan: 200_000,
            pause_ms_per_file: 2,
            queue_max_files: 2000,
            queue_max_bytes: 32 * 1024 * 1024,
            modules: Modules::default(),
            response: ResponseConfig::default(),
        }
    }
}

// --- active response (contract 034) ---

/// Most addresses the agent blocks at once (the server's limit too).
pub const MAX_RESPONSE_BLOCKS: usize = 256;
/// Most addresses the Admin may list as never blocked.
pub const MAX_NEVER_BLOCK: usize = 64;
/// The methods `response.method` accepts: `off` keeps the feature off even when enabled.
pub const RESPONSE_METHODS: [&str; 4] = ["auto", "nftables", "crowdsec", "off"];

/// `agent.json` section `response`. Off unless `enabled` is true here; the server cannot switch it on.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(default)]
pub struct ResponseConfig {
    pub enabled: bool,
    /// `auto` (CrowdSec when usable, else nftables; Windows Firewall on Windows), `nftables`,
    /// `crowdsec` or `off`.
    pub method: String,
    /// Single addresses that are never blocked, on top of the automatic protections.
    pub never_block: Vec<String>,
    /// Blocks held at once (1 to 256).
    pub max_blocks: usize,
}

impl Default for ResponseConfig {
    fn default() -> Self {
        Self { enabled: false, method: "auto".into(), never_block: Vec::new(), max_blocks: MAX_RESPONSE_BLOCKS }
    }
}

impl ResponseConfig {
    pub fn validate(&self) -> Result<(), String> {
        if !RESPONSE_METHODS.contains(&self.method.as_str()) {
            return Err("response.method must be auto, nftables, crowdsec or off".into());
        }
        if self.max_blocks == 0 || self.max_blocks > MAX_RESPONSE_BLOCKS {
            return Err(format!("response.max_blocks must be between 1 and {MAX_RESPONSE_BLOCKS}"));
        }
        if self.never_block.len() > MAX_NEVER_BLOCK {
            return Err(format!("response.never_block holds at most {MAX_NEVER_BLOCK} addresses"));
        }
        match self.never_block.iter().find(|a| a.trim().parse::<std::net::IpAddr>().is_err()) {
            Some(bad) => Err(format!("response.never_block: not a single IP address: {:?}", bad.chars().take(64).collect::<String>())),
            None => Ok(()),
        }
    }
}

// --- central configuration from Omnia (session 20b-conn B) ---

/// The modules the central configuration switches on or off. Server checks ride with the network
/// message: with `network` off they are not sent either.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct Modules {
    pub inventory: bool,
    pub posture: bool,
    pub network: bool,
    pub fim: bool,
    pub logs: bool,
    pub server_checks: bool,
    pub yara_scan: bool,
}

impl Default for Modules {
    fn default() -> Self {
        Modules { inventory: true, posture: true, network: true, fim: true, logs: true, server_checks: true, yara_scan: true }
    }
}

/// (name, min, max): the intervals the server may set, the same bounds as the server's
/// (`backend/src/endpoint_agent_config.rs`). A value outside them is ignored.
pub const REMOTE_INTERVALS: [(&str, u64, u64); 4] = [
    ("heartbeat_seconds", 30, 600),
    ("scan_interval_minutes", 60, 10_080),
    ("fim_interval_minutes", 5, 1440),
    ("software_interval_hours", 1, 168),
];

impl Config {
    /// This configuration with the server's settings applied: `{"modules": {name: bool},
    /// "intervals": {name: n}}`. Unknown keys, wrong types and values out of bounds are ignored
    /// one by one (the local value stays); paths, server address, keys and limits never change.
    pub fn with_remote(&self, settings: &serde_json::Value) -> Config {
        let mut out = self.clone();
        let modules = settings.get("modules");
        let flag = |name: &str, local: bool| modules.and_then(|m| m.get(name)).and_then(serde_json::Value::as_bool).unwrap_or(local);
        let m = self.modules;
        out.modules = Modules {
            inventory: flag("inventory", m.inventory),
            posture: flag("posture", m.posture),
            network: flag("network", m.network),
            fim: flag("fim", m.fim),
            logs: flag("logs", m.logs),
            server_checks: flag("server_checks", m.server_checks),
            yara_scan: flag("yara_scan", m.yara_scan),
        };
        let intervals = settings.get("intervals");
        for (name, min, max) in REMOTE_INTERVALS {
            let Some(n) = intervals.and_then(|i| i.get(name)).and_then(serde_json::Value::as_u64).filter(|n| (min..=max).contains(n)) else { continue };
            match name {
                "heartbeat_seconds" => out.heartbeat_seconds = n,
                "scan_interval_minutes" => out.scan_interval_minutes = n,
                "fim_interval_minutes" => out.fim_interval_minutes = n,
                _ => out.software_interval_hours = n,
            }
        }
        out
    }
}

impl Config {
    pub fn load(dir: &Path) -> Result<Config, String> {
        let path = dir.join(CONFIG_FILE);
        let text = std::fs::read_to_string(&path).map_err(|e| format!("{} not readable: {e}", path.display()))?;
        let config: Config = serde_json::from_str(&text).map_err(|e| format!("{} is not valid: {e}", path.display()))?;
        config.validate()?;
        Ok(config)
    }

    pub fn save(&self, dir: &Path) -> Result<(), String> {
        create_private_dir(dir)?;
        let text = serde_json::to_string_pretty(self).map_err(|e| e.to_string())?;
        write_private(&dir.join(CONFIG_FILE), text.as_bytes())
    }

    pub fn validate(&self) -> Result<(), String> {
        let url = self.server_url.trim();
        let https = url.starts_with("https://");
        if !(https || (self.allow_http && url.starts_with("http://"))) || url.len() > 512 {
            return Err("server_url must be an https URL (http only with allow_http)".into());
        }
        if !self.server_cert_sha256.is_empty() && normalize_fingerprint(&self.server_cert_sha256).is_none() {
            return Err("server_cert_sha256 must be 64 hex characters".into());
        }
        if !self.server_ca_file.is_empty() && !(self.server_ca_file.len() <= 1024 && Path::new(&self.server_ca_file).is_absolute()) {
            return Err("server_ca_file must be an absolute path".into());
        }
        let key_ok = self.public_key.len() == 64 && self.public_key.bytes().all(|b| b.is_ascii_hexdigit());
        if !key_ok {
            return Err("public_key must be 64 hex characters".into());
        }
        if self.scan_paths.len() > MAX_SCAN_PATHS || self.fim_paths.len() > MAX_FIM_PATHS {
            return Err("too many scan or FIM paths".into());
        }
        if let Some(bad) = self.scan_paths.iter().chain(&self.fim_paths).find(|p| !is_local_absolute(p)) {
            return Err(format!("not a local absolute path: {:?}", bad.chars().take(80).collect::<String>()));
        }
        self.response.validate()
    }

    /// The certificate pin, normalised (None: no pin).
    pub fn cert_pin(&self) -> Option<String> {
        normalize_fingerprint(&self.server_cert_sha256)
    }

    /// The private CA file (None: no private CA).
    pub fn ca_file(&self) -> Option<&Path> {
        (!self.server_ca_file.is_empty()).then(|| Path::new(&self.server_ca_file))
    }

    pub fn base_url(&self) -> &str {
        self.server_url.trim().trim_end_matches('/')
    }
}

/// A fingerprint as typed (with or without colons/spaces), as lower-case hex.
pub fn normalize_fingerprint(raw: &str) -> Option<String> {
    let hex: String = raw.chars().filter(|c| !matches!(c, ':' | ' ' | '-')).collect::<String>().to_ascii_lowercase();
    (hex.len() == 64 && hex.bytes().all(|b| b.is_ascii_hexdigit())).then_some(hex)
}

/// A path the agent may read: local and absolute (`X:\...`). Network shares (`\\server`),
/// device and verbatim paths (`\\?\`, `\\.\`), `..`, alternate data streams (`file:stream`)
/// and relative paths are refused. Server-sent FIM paths go through the same check. Off Windows
/// (tests, Linux trials) an absolute `/...` path is accepted as well.
pub fn is_local_absolute(path: &str) -> bool {
    let b = path.as_bytes();
    if path.len() > 1024 || path.contains('\0') || path.split(['\\', '/']).any(|c| c == "..") {
        return false;
    }
    if b.len() >= 3 && b[0].is_ascii_alphabetic() && b[1] == b':' && b[2] == b'\\' {
        return !path[2..].contains(':');
    }
    cfg!(not(windows)) && b.first() == Some(&b'/') && !path.starts_with("//")
}

/// Where `agent.json` and `agent.token` live: `OMNIA_AGENT_DIR` when set (tests, trials),
/// otherwise `%ProgramData%\Omnia Agent` (Windows, see [`pick_windows_dir`]), `/etc/omnia-agent` (Linux),
/// `/Library/Application Support/Omnia Agent` (macOS).
pub fn config_dir() -> PathBuf {
    if let Some(dir) = std::env::var_os("OMNIA_AGENT_DIR") {
        return PathBuf::from(dir);
    }
    #[cfg(windows)]
    return windows_dir();
    #[cfg(target_os = "macos")]
    return PathBuf::from(MACOS_DIR);
    #[cfg(not(any(windows, target_os = "macos")))]
    PathBuf::from("/etc/omnia-agent")
}

/// Where the agent keeps its working files (queue, rule bundle, FIM snapshot, cursors, log):
/// `OMNIA_AGENT_DIR` when set, otherwise the same folder as [`config_dir`] on Windows and macOS,
/// `/var/lib/omnia-agent` on Linux.
pub fn data_dir() -> PathBuf {
    if let Some(dir) = std::env::var_os("OMNIA_AGENT_DIR") {
        return PathBuf::from(dir);
    }
    #[cfg(windows)]
    return windows_dir();
    #[cfg(target_os = "macos")]
    return PathBuf::from(MACOS_DIR);
    #[cfg(not(any(windows, target_os = "macos")))]
    PathBuf::from("/var/lib/omnia-agent")
}

#[cfg(target_os = "macos")]
const MACOS_DIR: &str = "/Library/Application Support/Omnia Agent";

#[cfg(windows)]
fn windows_dir() -> PathBuf {
    pick_windows_dir(&program_data())
}

#[cfg(windows)]
fn program_data() -> PathBuf {
    std::env::var_os("ProgramData").map(PathBuf::from).unwrap_or_else(|| PathBuf::from(r"C:\ProgramData"))
}

/// The Windows folder below `%ProgramData%` (session 20b-w; the program is in `%ProgramFiles%\Omnia Agent`).
pub const WINDOWS_DIR_NAME: &str = "Omnia Agent";
/// The folder of the agents installed before session 20b-w; an Omnia server on the same PC uses it too.
pub const LEGACY_WINDOWS_DIR_NAME: &str = "Omnia";

/// `<base>\Omnia Agent`, except for an agent enrolled in the old `<base>\Omnia` and updated without
/// re-running the installer: it keeps using the old folder while that holds its token and the new
/// one does not exist (the installer creates the new folder and enrols there).
pub fn pick_windows_dir(base: &Path) -> PathBuf {
    let current = base.join(WINDOWS_DIR_NAME);
    let legacy = base.join(LEGACY_WINDOWS_DIR_NAME);
    if !current.exists() && legacy.join(TOKEN_FILE).is_file() {
        legacy
    } else {
        current
    }
}

/// Creates `dir` (and its parents) if missing; on Unix a new folder is owner-only (0700). On
/// Windows the installer creates it with its ACL first (`win::acl::check_private_dir`).
pub fn create_private_dir(dir: &Path) -> Result<(), String> {
    #[cfg(unix)]
    {
        use std::os::unix::fs::DirBuilderExt;
        std::fs::DirBuilder::new().recursive(true).mode(0o700).create(dir).map_err(|e| format!("{} not created: {e}", dir.display()))
    }
    #[cfg(not(unix))]
    std::fs::create_dir_all(dir).map_err(|e| format!("{} not created: {e}", dir.display()))
}

pub fn load_token(dir: &Path) -> Result<String, String> {
    let path = dir.join(TOKEN_FILE);
    let token = std::fs::read_to_string(&path).map_err(|e| format!("{} not readable: {e}", path.display()))?;
    let token = token.trim().to_string();
    if token.is_empty() || token.len() > 128 {
        return Err("agent token missing".into());
    }
    Ok(token)
}

/// The enrolment line printed when no earlier token was read. A token file that does not exist
/// (a fresh PC) is not an error and gets no detail; any other reason is shown.
pub fn no_earlier_enrolment(dir: &Path) -> String {
    let missing = std::fs::metadata(dir.join(TOKEN_FILE)).is_err_and(|e| e.kind() == std::io::ErrorKind::NotFound);
    match load_token(dir) {
        Err(e) if !missing => format!("no earlier enrolment found on this PC ({e})"),
        _ => "no earlier enrolment found on this PC".to_string(),
    }
}

/// The token of an agent enrolled before on this machine, sent with a new enrolment as proof of
/// the agent it replaces: the one in `dir`, else (Windows, no `OMNIA_AGENT_DIR`) the one in the
/// folder of the agents installed before session 20b-w, removed by the installer only afterwards.
pub fn previous_token(dir: &Path) -> Option<String> {
    load_token(dir).ok().or_else(legacy_windows_token)
}

fn legacy_windows_token() -> Option<String> {
    #[cfg(windows)]
    if std::env::var_os("OMNIA_AGENT_DIR").is_none() {
        return load_token(&program_data().join(LEGACY_WINDOWS_DIR_NAME)).ok();
    }
    None
}

pub fn save_token(dir: &Path, token: &str) -> Result<(), String> {
    write_private(&dir.join(TOKEN_FILE), token.as_bytes())
}

/// Writes a file readable by its owner only on Unix; on Windows the folder's ACL (set by the
/// installer: Administrators and SYSTEM) protects it.
pub fn write_private(path: &Path, bytes: &[u8]) -> Result<(), String> {
    let tmp = path.with_extension("tmp");
    #[cfg(unix)]
    {
        use std::io::Write;
        use std::os::unix::fs::OpenOptionsExt;
        let mut file = std::fs::OpenOptions::new()
            .write(true)
            .create(true)
            .truncate(true)
            .mode(0o600)
            .open(&tmp)
            .map_err(|e| format!("{} not written: {e}", tmp.display()))?;
        file.write_all(bytes).map_err(|e| format!("{} not written: {e}", tmp.display()))?;
    }
    #[cfg(not(unix))]
    std::fs::write(&tmp, bytes).map_err(|e| format!("{} not written: {e}", tmp.display()))?;
    std::fs::rename(&tmp, path).map_err(|e| format!("{} not written: {e}", path.display()))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn config_round_trips_and_is_validated() {
        let dir = std::env::temp_dir().join(format!("omnia-agent-config-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        let config = Config { server_url: "https://omnia.lan:8000/".into(), public_key: "ab".repeat(32), ..Config::default() };
        config.save(&dir).unwrap();
        let loaded = Config::load(&dir).unwrap();
        assert_eq!(loaded, config);
        assert_eq!(loaded.base_url(), "https://omnia.lan:8000");
        assert!(Config { public_key: "xyz".into(), ..config.clone() }.validate().is_err());
        assert!(Config { server_url: "ftp://x".into(), ..config.clone() }.validate().is_err());
        assert!(Config { server_url: "http://omnia.lan:8000".into(), ..config.clone() }.validate().is_err(), "http needs allow_http");
        assert!(Config { server_url: "http://omnia.lan:8000".into(), allow_http: true, ..config.clone() }.validate().is_ok());
        assert!(Config { server_cert_sha256: "12".into(), ..config.clone() }.validate().is_err());
        let pinned = Config { server_cert_sha256: "AB:".repeat(32), ..config.clone() };
        assert_eq!(pinned.cert_pin().as_deref(), Some("ab".repeat(32).as_str()));
        assert!(Config { scan_paths: vec![r"\\server\share".into()], ..config.clone() }.validate().is_err());
        assert!(Config { server_ca_file: "ca.pem".into(), ..config.clone() }.validate().is_err(), "the CA path must be absolute");
        let ca = dir.join(CA_FILE);
        let with_ca = Config { server_ca_file: ca.to_string_lossy().into_owned(), ..config.clone() };
        assert!(with_ca.validate().is_ok());
        assert_eq!(with_ca.ca_file(), Some(ca.as_path()));
        assert_eq!(config.ca_file(), None);
        assert_eq!(previous_token(&dir), None, "a first enrolment has no earlier token");
        assert_eq!(no_earlier_enrolment(&dir), "no earlier enrolment found on this PC", "a missing token file is not an error");
        save_token(&dir, "oat_123\n").unwrap();
        assert_eq!(load_token(&dir).unwrap(), "oat_123");
        assert_eq!(previous_token(&dir).as_deref(), Some("oat_123"), "a re-install sends the earlier agent's token");
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn an_unreadable_earlier_token_is_explained() {
        let dir = std::env::temp_dir().join(format!("omnia-agent-token-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(dir.join(TOKEN_FILE)).unwrap();
        let line = no_earlier_enrolment(&dir);
        assert!(line.starts_with("no earlier enrolment found on this PC (") && line.contains("not readable"), "{line}");
        std::fs::remove_dir(dir.join(TOKEN_FILE)).unwrap();
        std::fs::write(dir.join(TOKEN_FILE), "  \n").unwrap();
        assert_eq!(no_earlier_enrolment(&dir), "no earlier enrolment found on this PC (agent token missing)");
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn server_settings_apply_within_bounds_and_unknown_values_are_ignored() {
        let local = Config { server_url: "https://omnia.lan".into(), public_key: "ab".repeat(32), scan_paths: vec!["/srv".into()], ..Config::default() };
        let remote = serde_json::json!({
            "modules": { "fim": false, "logs": "no", "keylogger": true },
            "intervals": { "heartbeat_seconds": 120, "scan_interval_minutes": 1, "fim_interval_minutes": 99999, "software_interval_hours": 12, "sleep": 3 },
            "scan_paths": ["/"], "server_url": "https://evil",
        });
        let e = local.with_remote(&remote);
        assert!(!e.modules.fim);
        assert!(e.modules.logs, "a wrong type keeps the local value");
        assert_eq!(e.heartbeat_seconds, 120);
        assert_eq!(e.scan_interval_minutes, local.scan_interval_minutes, "below the bounds: ignored");
        assert_eq!(e.fim_interval_minutes, local.fim_interval_minutes, "above the bounds: ignored");
        assert_eq!(e.software_interval_hours, 12);
        assert_eq!((e.scan_paths.clone(), e.server_url.clone()), (local.scan_paths.clone(), local.server_url.clone()), "never paths or the server");
        assert_eq!(local.with_remote(&serde_json::Value::Null), local);
        // an older agent.json without `modules` loads with every module on
        let old: Config = serde_json::from_str(r#"{"server_url":"https://x","public_key":"00"}"#).unwrap();
        assert_eq!(old.modules, Modules::default());
    }

    #[test]
    fn only_local_absolute_paths_are_accepted() {
        for good in [r"C:\Users\Public", r"d:\data\file.txt", r"C:\"] {
            assert!(is_local_absolute(good), "{good}");
        }
        for bad in [
            r"\\server\share",
            r"\\?\C:\Windows",
            r"\\.\PhysicalDrive0",
            r"C:\Users\..\Windows",
            r"C:\x\..",
            r"C:relative",
            r"C:/Windows",
            r"Users\x",
            r"C:\file.txt:hidden",
            "",
            "//server/share",
            "/tmp/../etc",
        ] {
            assert!(!is_local_absolute(bad), "{bad}");
        }
        assert_eq!(is_local_absolute("/tmp/x"), cfg!(not(windows)));
    }

    /// Session 20b-w: new installs use `Omnia Agent`; an agent enrolled in the old `Omnia` folder
    /// keeps it until the installer has made the new one.
    #[test]
    fn the_windows_folder_is_omnia_agent_unless_only_the_old_one_holds_a_token() {
        let base = std::env::temp_dir().join(format!("omnia-agent-windir-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&base);
        std::fs::create_dir_all(&base).unwrap();
        assert_eq!(pick_windows_dir(&base), base.join("Omnia Agent"), "a fresh PC");
        std::fs::create_dir_all(base.join("Omnia")).unwrap();
        assert_eq!(pick_windows_dir(&base), base.join("Omnia Agent"), "an Omnia server folder without an agent token");
        std::fs::write(base.join("Omnia").join(TOKEN_FILE), "t").unwrap();
        assert_eq!(pick_windows_dir(&base), base.join("Omnia"), "an agent updated without the installer");
        std::fs::create_dir_all(base.join("Omnia Agent")).unwrap();
        assert_eq!(pick_windows_dir(&base), base.join("Omnia Agent"), "once installed again");
        let _ = std::fs::remove_dir_all(&base);
    }
}

#[cfg(test)]
mod response_config_tests {
    use super::*;

    #[test]
    fn active_response_is_off_by_default_and_its_values_are_checked() {
        let old: Config = serde_json::from_str(r#"{"server_url":"https://x","public_key":"00"}"#).unwrap();
        assert!(!old.response.enabled, "an agent.json without the section stays off");
        assert_eq!((old.response.method.as_str(), old.response.max_blocks), ("auto", 256));
        let base = ResponseConfig::default();
        assert!(ResponseConfig { method: "iptables".into(), ..base.clone() }.validate().is_err());
        assert!(ResponseConfig { max_blocks: 0, ..base.clone() }.validate().is_err());
        assert!(ResponseConfig { max_blocks: 257, ..base.clone() }.validate().is_err());
        assert!(ResponseConfig { never_block: vec!["10.0.0.0/8".into()], ..base.clone() }.validate().is_err(), "single addresses only");
        assert!(ResponseConfig { never_block: vec!["198.51.100.7".into(), "2001:db8::7".into()], ..base.clone() }.validate().is_ok());
        assert!(ResponseConfig { enabled: true, method: "off".into(), ..base }.validate().is_ok());
    }
}
