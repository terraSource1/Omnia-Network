// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Salvatore Lombardo (TerraSource)
//! The configuration file: `/etc/omnia/omnia.toml`, or the path in `OMNIA_CONFIG`.
//!
//! Keys are the `OMNIA_*` variables without the prefix, in lower case (`gateway_addr` is
//! `OMNIA_GATEWAY_ADDR`). Precedence: environment variable, then this file, then the compiled
//! default. The file is merged into the process environment once at start, before any thread
//! exists, so every reader of a variable sees one value. A missing file is fine; a malformed one
//! is a start-up error, because the operator wrote it and a silent fallback would hide the mistake.
//!
//! Only the operator settings of the table in `docs/CONFIGURATION.md` are read ([`FILE_KEYS`]).
//! Test, development and internal variables ([`REFUSED_KEYS`], `testing`, `iptables`,
//! `ip6tables`, any `test_*`) stop the start: a file must never turn a production server into a
//! test environment or swap its firewall tool. Any other key is ignored with a warning. On Unix the
//! file must be owned by root or the service user and not writable by group or others, or the
//! start stops (it can switch protections off).

use std::path::{Path, PathBuf};

/// Names the config file path.
pub const CONFIG_ENV: &str = "OMNIA_CONFIG";
const PREFIX: &str = "OMNIA_";

/// The keys the file may set: the operator settings of `docs/CONFIGURATION.md` ("All variables"),
/// lower case without `OMNIA_` (a unit test keeps this list and the table in step).
pub const FILE_KEYS: &[&str] = &[
    "gateway_addr", "project_root", "profile", "local_console", "trusted_proxy", "secret_key", "https", "tls_names",
    "http_header_timeout_secs", "http_body_idle_secs", "http_max_conns_per_ip", "backup_upload_max_mb", "source_url",
    "update_repo", "log_format", "updates", "self_update", "threat_feeds", "threat_news", "vuln", "abusech_auth_key",
    "digests", "metrics", "network_monitor", "calendar_scheduler", "anomaly_detector", "startup_tasks", "integrity",
    "rogue_watch", "file_inspect", "shield_expiry", "shield_verify", "shield_watch", "snmp", "snmp_traps", "iot_probes",
    "netconfig", "ssh_inventory", "winrm", "flows", "logs", "syslog", "wazuh", "server_history", "nis2_reminders",
    "supplier_reminders", "endpoint_agents", "auto_backup", "restore_test", "housekeeping", "cloud", "syslog_addr",
    "snmp_trap_addr", "flows_netflow_addr", "flows_sflow_addr", "shield_proxy_port", "serve_static", "upstream", "ufw_log",
];

/// Keys that stop the start: the table marks them test only, development or internal.
pub const REFUSED_KEYS: &[&str] = &[
    "testing", "iptables", "ip6tables", "netsh", "pfctl", "canary_ports", "arp_table_file", "test_loopback_printers",
    "test_webhook_port", "test_netconfig_ssh", "test_check_loopback", "baseline_window_secs", "bless_route_levels",
    "ssh_askpass", "ssh_password", "netconfig_askpass", "shield_token", "shield_url",
];

/// What the start-up found, logged once the logger exists.
#[derive(Debug, Default, Clone)]
pub struct Loaded {
    /// The file that was read, if it exists.
    pub path: Option<PathBuf>,
    /// Variables taken from the file.
    pub applied: Vec<String>,
    /// Variables the file sets but the environment already set (the environment wins).
    pub overridden: Vec<String>,
    /// Keys of the file that are not settings and were ignored.
    pub ignored: Vec<String>,
}

/// How a key of the file is treated.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum KeyKind {
    Setting,
    Refused,
    Unknown,
}

fn key_kind(key: &str) -> KeyKind {
    if REFUSED_KEYS.contains(&key) || key.starts_with("test_") {
        KeyKind::Refused
    } else if FILE_KEYS.contains(&key) {
        KeyKind::Setting
    } else {
        KeyKind::Unknown
    }
}

/// Unix: the file is owned by root or by `euid` (the service user) and not writable by group or
/// others. `Err` names the problem.
#[cfg_attr(not(unix), allow(dead_code))]
fn check_owner_and_mode(uid: u32, mode: u32, euid: u32) -> Result<(), String> {
    if mode & 0o022 != 0 {
        return Err(format!("it is writable by group or others (mode {:o}): run chmod 600 or 644 on it", mode & 0o7777));
    }
    if uid != 0 && uid != euid {
        return Err(format!("it is owned by user {uid}, not by root or the user Omnia runs as ({euid})"));
    }
    Ok(())
}

#[cfg(unix)]
fn check_permissions(path: &Path) -> Result<(), String> {
    use std::os::unix::fs::MetadataExt;
    let meta = std::fs::metadata(path).map_err(|e| format!("cannot read the configuration file {}: {e}", path.display()))?;
    // SAFETY: geteuid has no preconditions and cannot fail
    let euid = unsafe { libc::geteuid() };
    check_owner_and_mode(meta.uid(), meta.mode(), euid).map_err(|why| format!("the configuration file {} is refused: {why}", path.display()))
}

#[cfg(not(unix))]
fn check_permissions(_: &Path) -> Result<(), String> {
    Ok(())
}

/// `/etc/omnia/omnia.toml` (the per-OS data folder on Windows and macOS).
pub fn default_path() -> PathBuf {
    #[cfg(windows)]
    {
        std::env::var_os("ProgramData").map(PathBuf::from).unwrap_or_else(|| PathBuf::from(r"C:\ProgramData")).join("Omnia").join("omnia.toml")
    }
    #[cfg(target_os = "macos")]
    {
        PathBuf::from("/Library/Application Support/Omnia/omnia.toml")
    }
    #[cfg(not(any(windows, target_os = "macos")))]
    {
        PathBuf::from("/etc/omnia/omnia.toml")
    }
}

/// The file's settings as (`OMNIA_NAME`, value), in key order.
pub fn parse(text: &str) -> Result<Vec<(String, String)>, String> {
    let table: toml::Table = text.parse().map_err(|e: toml::de::Error| e.to_string())?;
    let mut out = Vec::new();
    for (key, value) in table {
        let valid_key = !key.is_empty() && key.chars().all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || c == '_');
        if !valid_key {
            return Err(format!("key `{key}` must be lower case letters, digits and `_` (the variable without `{PREFIX}`)"));
        }
        let text = match value {
            toml::Value::String(s) => s,
            toml::Value::Integer(n) => n.to_string(),
            toml::Value::Boolean(b) => (if b { "on" } else { "off" }).to_string(),
            toml::Value::Array(items) => {
                let parts: Option<Vec<String>> = items.iter().map(|i| i.as_str().map(str::to_string).or_else(|| i.as_integer().map(|n| n.to_string()))).collect();
                parts.ok_or_else(|| format!("key `{key}`: a list may hold only strings and integers"))?.join(",")
            }
            _ => return Err(format!("key `{key}`: the value must be a string, number, boolean or list")),
        };
        out.push((format!("{PREFIX}{}", key.to_ascii_uppercase()), text));
    }
    Ok(out)
}

/// Reads the file and puts its settings into the environment where the variable is not set.
/// Call it first thing in `main`, before the runtime starts. Ignored keys are warned about on
/// standard error (the logger does not exist yet).
pub fn load_and_apply() -> Result<Loaded, String> {
    let path = std::env::var_os(CONFIG_ENV).filter(|p| !p.is_empty()).map(PathBuf::from).unwrap_or_else(default_path);
    let loaded = apply_file(&path, |name| std::env::var(name).ok().filter(|v| !v.is_empty()), |name, value| std::env::set_var(name, value))?;
    for key in &loaded.ignored {
        eprintln!("omnia: warning: the configuration file {} sets `{key}`, which is not a setting: ignored (docs/CONFIGURATION.md)", path.display());
    }
    Ok(loaded)
}

fn apply_file(path: &Path, get: impl Fn(&str) -> Option<String>, mut set: impl FnMut(&str, &str)) -> Result<Loaded, String> {
    let text = match std::fs::read_to_string(path) {
        Ok(text) => text,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(Loaded::default()),
        Err(e) => return Err(format!("cannot read the configuration file {}: {e}", path.display())),
    };
    check_permissions(path)?;
    let entries = parse(&text).map_err(|e| format!("the configuration file {} is not valid: {e}", path.display()))?;
    let mut loaded = Loaded { path: Some(path.to_path_buf()), ..Loaded::default() };
    let refused: Vec<String> = entries.iter().map(|(name, _)| name[PREFIX.len()..].to_ascii_lowercase()).filter(|key| key_kind(key) == KeyKind::Refused).collect();
    if !refused.is_empty() {
        return Err(format!("the configuration file {} is refused: `{}` is a test, development or internal variable, never read from the file", path.display(), refused.join("`, `")));
    }
    for (name, value) in entries {
        let key = name[PREFIX.len()..].to_ascii_lowercase();
        if key_kind(&key) == KeyKind::Unknown {
            loaded.ignored.push(key);
            continue;
        }
        if get(&name).is_some() {
            loaded.overridden.push(name);
        } else {
            set(&name, &value);
            loaded.applied.push(name);
        }
    }
    Ok(loaded)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::HashMap;

    fn run(text: &str, env: &[(&str, &str)]) -> (Result<Loaded, String>, HashMap<String, String>) {
        static COUNTER: std::sync::atomic::AtomicUsize = std::sync::atomic::AtomicUsize::new(0);
        let n = COUNTER.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        let dir = std::env::temp_dir().join(format!("omnia-cfg-{}-{n}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let file = dir.join("omnia.toml");
        std::fs::write(&file, text).unwrap();
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            std::fs::set_permissions(&file, std::fs::Permissions::from_mode(0o600)).unwrap();
        }
        let mut state: HashMap<String, String> = env.iter().map(|(k, v)| (k.to_string(), v.to_string())).collect();
        let before = state.clone();
        let mut written = Vec::new();
        let result = apply_file(&file, |n| before.get(n).cloned(), |n, v| written.push((n.to_string(), v.to_string())));
        state.extend(written);
        let _ = std::fs::remove_dir_all(&dir);
        (result, state)
    }

    #[test]
    fn keys_become_prefixed_upper_case_variables() {
        let parsed = parse("gateway_addr = \"127.0.0.1:9000\"\nthreat_feeds = false\nsyslog = true\nhttp_max_conns_per_ip = 12\ntls_names = [\"a.example\", \"b.example\"]\n").unwrap();
        assert_eq!(
            parsed,
            [
                ("OMNIA_GATEWAY_ADDR".to_string(), "127.0.0.1:9000".to_string()),
                ("OMNIA_HTTP_MAX_CONNS_PER_IP".to_string(), "12".to_string()),
                ("OMNIA_SYSLOG".to_string(), "on".to_string()),
                ("OMNIA_THREAT_FEEDS".to_string(), "off".to_string()),
                ("OMNIA_TLS_NAMES".to_string(), "a.example,b.example".to_string()),
            ]
        );
    }

    #[test]
    fn the_environment_beats_the_file_and_the_file_beats_the_default() {
        let (result, state) = run("gateway_addr = \"127.0.0.1:9000\"\nthreat_news = \"off\"\n", &[("OMNIA_GATEWAY_ADDR", "0.0.0.0:8000")]);
        let loaded = result.unwrap();
        assert_eq!(state["OMNIA_GATEWAY_ADDR"], "0.0.0.0:8000");
        assert_eq!(state["OMNIA_THREAT_NEWS"], "off");
        assert_eq!(loaded.applied, ["OMNIA_THREAT_NEWS"]);
        assert_eq!(loaded.overridden, ["OMNIA_GATEWAY_ADDR"]);
    }

    #[test]
    fn a_missing_file_is_fine() {
        let loaded = apply_file(Path::new("/nonexistent/omnia.toml"), |_| None, |_, _| panic!("nothing to set")).unwrap();
        assert!(loaded.path.is_none() && loaded.applied.is_empty());
    }

    #[test]
    fn a_malformed_file_is_a_clear_error() {
        for bad in ["gateway_addr = ", "this is not toml", "[section]\nx = 1", "Gateway-Addr = 1", "x = 1.5"] {
            let (result, _) = run(bad, &[]);
            let message = result.expect_err(bad);
            assert!(message.contains("omnia.toml") && message.contains("not valid"), "{bad:?}: {message}");
        }
    }

    #[test]
    fn test_and_internal_keys_stop_the_start_and_unknown_keys_are_ignored() {
        for bad in ["testing = \"1\"", "iptables = \"/tmp/x\"", "ip6tables = \"/tmp/x\"", "test_webhook_port = 1", "ssh_password = \"x\"", "canary_ports = [1]"] {
            let (result, state) = run(&format!("gateway_addr = \"127.0.0.1:9000\"\n{bad}\n"), &[]);
            let message = result.expect_err(bad);
            assert!(message.contains("omnia.toml") && message.contains("refused") && message.contains("test"), "{bad}: {message}");
            assert!(state.is_empty(), "{bad}: nothing is applied from a refused file");
        }
        let (result, state) = run("threat_news = false\nno_such_setting = 1\nconfig = \"/elsewhere\"\n", &[]);
        let loaded = result.unwrap();
        assert_eq!(loaded.applied, ["OMNIA_THREAT_NEWS"]);
        assert_eq!(loaded.ignored, ["config", "no_such_setting"]);
        assert!(!state.contains_key(&format!("{PREFIX}NO_SUCH_SETTING")) && !state.contains_key(CONFIG_ENV));
    }

    #[test]
    fn only_root_or_the_service_user_may_own_the_file_and_nobody_else_may_write_it() {
        assert!(check_owner_and_mode(0, 0o100600, 990).is_ok());
        assert!(check_owner_and_mode(990, 0o100644, 990).is_ok());
        assert!(check_owner_and_mode(0, 0o100640, 990).is_ok());
        assert!(check_owner_and_mode(0, 0o100664, 990).unwrap_err().contains("writable by group or others"));
        assert!(check_owner_and_mode(990, 0o100602, 990).unwrap_err().contains("writable by group or others"));
        assert!(check_owner_and_mode(1000, 0o100600, 990).unwrap_err().contains("owned by user 1000"));
    }

    #[cfg(unix)]
    #[test]
    fn a_file_others_can_write_is_refused() {
        use std::os::unix::fs::PermissionsExt;
        let dir = std::env::temp_dir().join(format!("omnia-cfg-mode-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let file = dir.join("omnia.toml");
        std::fs::write(&file, "threat_news = false\n").unwrap();
        std::fs::set_permissions(&file, std::fs::Permissions::from_mode(0o666)).unwrap();
        let message = apply_file(&file, |_| None, |_, _| panic!("nothing is applied")).unwrap_err();
        assert!(message.contains("refused") && message.contains("writable"), "{message}");
        std::fs::set_permissions(&file, std::fs::Permissions::from_mode(0o644)).unwrap();
        assert_eq!(apply_file(&file, |_| None, |_, _| {}).unwrap().applied, ["OMNIA_THREAT_NEWS"]);
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// Every variable of the table in docs/CONFIGURATION.md is either a file key, refused, or read
    /// elsewhere only (the file path, the release-signing command).
    #[test]
    fn the_key_lists_match_the_configuration_table() {
        let doc = include_str!("../../docs/CONFIGURATION.md");
        let table = doc.split("## All variables").nth(1).unwrap().split("\n## ").next().unwrap();
        let mut seen = 0;
        for line in table.lines().filter(|l| l.starts_with("| `OMNIA_")) {
            let cells: Vec<&str> = line.split('|').map(str::trim).collect();
            let key = cells[1].trim_matches('`').trim_start_matches(PREFIX).to_ascii_lowercase();
            let effect = cells[4];
            let internal = ["Test only", "Test and development only", "Development tool", "Internal"].iter().any(|m| effect.starts_with(m));
            let elsewhere = key == "config" || effect.starts_with("Release-signing command only");
            let expected = if internal { KeyKind::Refused } else if elsewhere { KeyKind::Unknown } else { KeyKind::Setting };
            assert_eq!(key_kind(&key), expected, "{key}: {effect}");
            seen += 1;
        }
        assert_eq!(seen, FILE_KEYS.len() + REFUSED_KEYS.len() + 3, "a list names a key the table does not have");
    }
}
