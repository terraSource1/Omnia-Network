// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Salvatore Lombardo (TerraSource)
//! Session 20a-net: the facts of the read-only checks of a public server (Linux), sent with the
//! hourly network message (`Network::server_checks`). Shape and rules are the server's
//! `host_inventory::server_checks` (the SSH inventory reads the same facts with its fixed
//! commands), so an agent host and an SSH host give the same "to fix" list:
//! - sshd: `sshd -T` (effective configuration; the agent runs as root), else
//!   `/etc/ssh/sshd_config` and its `Include`s with the OpenSSH defaults for unset keywords;
//! - fail2ban / CrowdSec: `systemctl show` of their units (active or not; `None` without systemd);
//! - automatic security updates: apt `APT::Periodic::Unattended-Upgrade` with unattended-upgrades
//!   installed, or the dnf-automatic timers (`dnf-automatic.timer` only with `apply_updates = yes`);
//! - the package family and the firewall front-end (`ufw`, `firewall-cmd`), for the fix commands.
//!
//! The listening ports are the message's `ports`. Nothing is judged here: the server gives the
//! severity and the command to fix each item. Fixed commands with fixed arguments, files read
//! capped; only fixed words and numbers leave the agent.
#![cfg_attr(not(target_os = "linux"), allow(dead_code))]

use super::status::Unit;
use crate::protocol::{ServerChecks, SshdFacts};

/// `SshdFacts.source`.
pub const SSHD_EFFECTIVE: &str = "sshd_t";
pub const SSHD_FILES: &str = "files";
const ROOT_LOGIN: [&str; 4] = ["yes", "no", "prohibit-password", "forced-commands-only"];
/// `Port` values kept at most (as the server).
const MAX_SSHD_PORTS: usize = 16;
/// Nested `Include`s followed at most (sshd allows 16; real configurations use one).
const MAX_INCLUDE_DEPTH: usize = 4;
/// The units of the checks, asked in one `systemctl show`.
pub const UNITS: [&str; 5] = ["fail2ban.service", "crowdsec.service", "dnf-automatic.timer", "dnf-automatic-install.timer", "dnf5-automatic.timer"];

fn yes_no(value: &str) -> Option<bool> {
    match value.to_ascii_lowercase().as_str() {
        "yes" | "true" | "1" => Some(true),
        "no" | "false" | "0" => Some(false),
        _ => None,
    }
}

/// One config line → (lower-case keyword, first value). `Keyword value`, `Keyword=value`.
fn keyword(line: &str) -> Option<(String, String)> {
    let line = line.trim();
    if line.is_empty() || line.starts_with('#') {
        return None;
    }
    let split = line.find(|c: char| c.is_whitespace() || c == '=')?;
    let rest = line[split..].trim_start_matches(|c: char| c.is_whitespace() || c == '=');
    let value = rest.split_whitespace().next()?.trim_matches('"');
    Some((line[..split].to_ascii_lowercase(), value.to_string()))
}

/// First value wins, as in sshd; `Port` adds up.
#[derive(Default)]
struct Reader {
    password: Option<bool>,
    root: Option<String>,
    pubkey: Option<bool>,
    ports: Vec<u16>,
}

impl Reader {
    fn line(&mut self, key: &str, value: &str) {
        match key {
            "passwordauthentication" if self.password.is_none() => self.password = yes_no(value),
            "permitrootlogin" if self.root.is_none() => {
                let v = value.to_ascii_lowercase();
                let v = if v == "without-password" { "prohibit-password".to_string() } else { v };
                self.root = ROOT_LOGIN.contains(&v.as_str()).then_some(v);
            }
            "pubkeyauthentication" if self.pubkey.is_none() => self.pubkey = yes_no(value),
            "port" if self.ports.len() < MAX_SSHD_PORTS => {
                if let Ok(p) = value.parse::<u16>() {
                    if p > 0 && !self.ports.contains(&p) {
                        self.ports.push(p);
                    }
                }
            }
            _ => {}
        }
    }

    /// A config text: `Include` read in place (through `include`: pattern → file texts), nothing
    /// after the first `Match` is global. False once a `Match` was met.
    fn file(&mut self, text: &str, include: &dyn Fn(&str) -> Vec<String>, depth: usize) -> bool {
        for line in text.lines().take(4000) {
            let Some((key, value)) = keyword(line) else { continue };
            match key.as_str() {
                "match" => return false,
                "include" => {
                    if depth >= MAX_INCLUDE_DEPTH {
                        continue;
                    }
                    let patterns: Vec<String> = line.split_whitespace().skip(1).map(str::to_string).collect();
                    let patterns = if patterns.is_empty() { vec![value] } else { patterns };
                    for pattern in patterns {
                        for included in include(&pattern) {
                            if !self.file(&included, include, depth + 1) {
                                return false;
                            }
                        }
                    }
                }
                _ => self.line(&key, &value),
            }
        }
        true
    }

    fn facts(self, source: &str, defaults: bool) -> SshdFacts {
        let mut ports = self.ports;
        if ports.is_empty() && defaults {
            ports.push(22);
        }
        SshdFacts {
            source: source.into(),
            // OpenSSH defaults when the files do not set them
            password_authentication: self.password.or(defaults.then_some(true)),
            permit_root_login: self.root.or(defaults.then(|| "prohibit-password".to_string())),
            pubkey_authentication: self.pubkey.or(defaults.then_some(true)),
            ports,
        }
    }
}

/// `sshd -T`: every setting, one `keyword value` per line. `None` when it is not that output.
pub fn parse_sshd_t(out: &str) -> Option<SshdFacts> {
    let mut reader = Reader::default();
    for line in out.lines().take(4000) {
        if let Some((key, value)) = keyword(line) {
            reader.line(&key, &value);
        }
    }
    (reader.password.is_some() && reader.pubkey.is_some()).then(|| reader.facts(SSHD_EFFECTIVE, false))
}

/// `/etc/ssh/sshd_config` and its includes, when `sshd -T` cannot run.
pub fn parse_sshd_config(main: &str, include: &dyn Fn(&str) -> Vec<String>) -> SshdFacts {
    let mut reader = Reader::default();
    reader.file(main, include, 0);
    reader.facts(SSHD_FILES, true)
}

fn active(units: &[Unit], id: &str) -> bool {
    units.iter().any(|u| u.id == id && u.active_state == "active")
}

/// fail2ban / CrowdSec: active or not when systemd answered (`units` is `None` when it did not).
pub fn ban_units(units: Option<&[Unit]>) -> (Option<bool>, Option<bool>) {
    match units {
        Some(list) => (Some(active(list, UNITS[0])), Some(active(list, UNITS[1]))),
        None => (None, None),
    }
}

/// `apply_updates` in dnf-automatic's configuration (any `yes` wins). `None` when not set.
pub fn parse_dnf_apply_updates(conf: &str) -> Option<bool> {
    let mut found = None;
    for line in conf.lines() {
        let Some((key, value)) = line.split_once('=') else { continue };
        if key.trim().eq_ignore_ascii_case("apply_updates") && found != Some(true) {
            found = yes_no(value.trim());
        }
    }
    found
}

/// dnf-automatic installs updates by itself: the install timer, or the plain timer with
/// `apply_updates = yes`. `None` without systemd.
pub fn rpm_auto_updates(units: Option<&[Unit]>, apply_updates: Option<bool>) -> Option<bool> {
    let list = units?;
    Some(active(list, UNITS[3]) || ((active(list, UNITS[2]) || active(list, UNITS[4])) && apply_updates == Some(true)))
}

/// The facts of this machine (`None` off Linux).
pub fn collect() -> Option<ServerChecks> {
    #[cfg(target_os = "linux")]
    return Some(linux::collect());
    #[cfg(not(target_os = "linux"))]
    None
}

#[cfg(target_os = "linux")]
mod linux {
    use super::super::cmd::{self, unix_tool};
    use super::super::posture_linux::{apt_conf, parse_apt_periodic};
    use super::super::status::{parse_systemctl_show, systemctl_show};
    use super::*;
    use std::path::{Path, PathBuf};

    const SSH_DIR: &str = "/etc/ssh";
    const MAX_CONFIG_BYTES: u64 = 256 * 1024;
    const MAX_INCLUDED_FILES: usize = 64;
    const DNF_AUTOMATIC: [&str; 2] = ["/etc/dnf/automatic.conf", "/etc/dnf/dnf5-plugins/automatic.conf"];

    fn read_capped(path: &Path) -> Option<String> {
        let meta = std::fs::symlink_metadata(path).ok()?;
        (meta.is_file() && meta.len() <= MAX_CONFIG_BYTES).then(|| std::fs::read_to_string(path).ok()).flatten()
    }

    /// An `Include` pattern → the texts of its files, sorted by name. Relative patterns are under
    /// `/etc/ssh`; a `*` is understood in the file name only.
    fn include(pattern: &str) -> Vec<String> {
        let full = if pattern.starts_with('/') { PathBuf::from(pattern) } else { Path::new(SSH_DIR).join(pattern) };
        let (Some(dir), Some(name)) = (full.parent(), full.file_name().and_then(|n| n.to_str())) else { return Vec::new() };
        let Some((prefix, suffix)) = name.split_once('*') else { return read_capped(&full).into_iter().collect() };
        let Ok(entries) = std::fs::read_dir(dir) else { return Vec::new() };
        let mut files: Vec<PathBuf> = entries
            .flatten()
            .map(|e| e.path())
            .filter(|p| p.file_name().and_then(|n| n.to_str()).is_some_and(|n| n.len() >= prefix.len() + suffix.len() && n.starts_with(prefix) && n.ends_with(suffix)))
            .collect();
        files.sort();
        files.into_iter().take(MAX_INCLUDED_FILES).filter_map(|p| read_capped(&p)).collect()
    }

    fn sshd() -> SshdFacts {
        let Some(program) = unix_tool("sshd") else { return SshdFacts::default() };
        let effective = cmd::run(&program, &["-T"], cmd::TIMEOUT).filter(|o| o.code == Some(0)).and_then(|o| parse_sshd_t(&o.stdout));
        effective
            .or_else(|| read_capped(&Path::new(SSH_DIR).join("sshd_config")).map(|main| parse_sshd_config(&main, &include)))
            .unwrap_or_default()
    }

    pub fn collect() -> ServerChecks {
        let units = systemctl_show(&UNITS).map(|t| parse_systemctl_show(&t));
        let (fail2ban_active, crowdsec_active) = ban_units(units.as_deref());
        let tool = |names: &[&str]| names.iter().any(|n| unix_tool(n).is_some());
        let (family, auto_updates) = if tool(&["apt-get"]) {
            ("deb", Some(tool(&["unattended-upgrade"]) && parse_apt_periodic(&apt_conf()) == Some(true)))
        } else if tool(&["dnf", "dnf5", "yum", "rpm"]) {
            let apply = DNF_AUTOMATIC.iter().filter_map(|p| read_capped(Path::new(p))).filter_map(|t| parse_dnf_apply_updates(&t)).reduce(|a, b| a || b);
            ("rpm", rpm_auto_updates(units.as_deref(), apply))
        } else if tool(&["apk"]) {
            ("apk", None)
        } else {
            ("", None)
        };
        let firewall = if tool(&["ufw"]) {
            "ufw"
        } else if tool(&["firewall-cmd"]) {
            "firewalld"
        } else {
            ""
        };
        ServerChecks { family: family.into(), firewall: firewall.into(), sshd: sshd(), fail2ban_active, crowdsec_active, auto_updates }
    }
}

#[cfg(test)]
#[path = "server_checks_tests.rs"]
mod tests;
