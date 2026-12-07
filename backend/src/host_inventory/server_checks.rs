// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Salvatore Lombardo (TerraSource)
//! Read-only checks of a server on the internet (session 20a-net, part B).
//!
//! Contract: `omnia-agent-notes/session20a-net-spec.md`. This file is the one place that owns the
//! shape of the checks, for both sources:
//! - `ssh`: [`Command::SshdConfig`](super::ssh::Command) and
//!   [`Command::Services`](super::ssh::Command) are read by `collect.rs` and turned into
//!   [`ServerFacts`] by [`facts_from_ssh`];
//! - `agent` (part C): the Omnia agent sends the same [`ServerFacts`] as JSON, same field names
//!   (`family`, `firewall`, `sshd.{source, password_authentication, permit_root_login,
//!   pubkey_authentication, ports}`, `fail2ban_active`, `crowdsec_active`, `auto_updates`), read
//!   with [`facts_from_json`]. A value the agent could not read is `null`, never a guess.
//!
//! Only the facts are stored (`host_server_checks.facts`, JSON). Omnia alone decides what is to
//! fix, how severe it is and the command that fixes it, at read time ([`evaluate`]): the
//! listening ports are the host's stored `host_ports`. Severities: [`Severity`] (`high`,
//! `medium`, `low`); check ids: the `CHECK_*` constants; ids of what could not be checked:
//! the `NOT_CHECKED_*` constants. Omnia shows the fix commands and never runs them.
//!
//! Every fix command is a constant or built only from numbers and fixed words: never from text a
//! server sent (process names, addresses), which goes to `subject` and is escaped by the UI.

use super::parse::{clean, ListeningPort};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use sqlx::{SqliteConnection, SqlitePool};
use std::net::IpAddr;

/// How urgent an item to fix is. Sorted high first.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Severity {
    High,
    Medium,
    Low,
}

/// `PasswordAuthentication yes` (high).
pub const CHECK_SSH_PASSWORD: &str = "ssh_password_authentication";
/// `PermitRootLogin yes` (high) or `prohibit-password` (low).
pub const CHECK_SSH_ROOT_LOGIN: &str = "ssh_permit_root_login";
/// `PubkeyAuthentication no` (medium).
pub const CHECK_SSH_PUBKEY: &str = "ssh_pubkey_authentication";
/// Neither fail2ban nor CrowdSec active (medium).
pub const CHECK_INTRUSION_BAN: &str = "intrusion_ban";
/// No automatic security updates (medium).
pub const CHECK_AUTO_UPDATES: &str = "auto_updates";
/// A port reachable from outside that is not in the expected set (high for databases and
/// remote-admin ports, medium otherwise).
pub const CHECK_EXPOSED_PORT: &str = "exposed_port";

/// The sshd configuration could not be read (e.g. a 600 file on RHEL without root).
pub const NOT_CHECKED_SSHD: &str = "sshd";
/// No systemd: fail2ban / CrowdSec state unknown.
pub const NOT_CHECKED_INTRUSION_BAN: &str = "intrusion_ban";
/// Unknown package manager or not readable.
pub const NOT_CHECKED_AUTO_UPDATES: &str = "auto_updates";

/// `ServerFacts.family`: which package manager the fix commands use.
pub const FAMILY_DEB: &str = "deb";
pub const FAMILY_RPM: &str = "rpm";
pub const FAMILY_APK: &str = "apk";
/// `ServerFacts.firewall`: the firewall front-end found on the server.
pub const FIREWALL_UFW: &str = "ufw";
pub const FIREWALL_FIREWALLD: &str = "firewalld";
/// `SshdFacts.source`.
pub const SSHD_EFFECTIVE: &str = "sshd_t";
pub const SSHD_FILES: &str = "files";

/// Ports expected on a public web server: SSH, HTTP, HTTPS (also HTTP/3 over UDP), WireGuard.
pub const EXPECTED_TCP: [u16; 3] = [22, 80, 443];
pub const EXPECTED_UDP: [u16; 2] = [443, WIREGUARD_PORT];
pub const WIREGUARD_PORT: u16 = 51820;
/// DHCP clients bind these on every server with a dynamic address: not a service.
const CLIENT_UDP: [u16; 2] = [68, 546];
/// Databases, file sharing and remote administration: never meant to face the internet.
const RISKY_PORTS: [u16; 21] = [21, 23, 111, 135, 139, 445, 1433, 1521, 2375, 2376, 3306, 3389, 5432, 5900, 5984, 6379, 9200, 9300, 11211, 27017, 50000];
const MAX_SSHD_PORTS: usize = 16;
const MAX_VALUE_CHARS: usize = 32;
/// Findings about ports listed at most (the rest are cut).
const MAX_PORT_FINDINGS: usize = 100;

/// The sshd settings that matter here. `source` empty: not read, every value `None`.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct SshdFacts {
    /// [`SSHD_EFFECTIVE`] (`sshd -T`), [`SSHD_FILES`] (the configuration files, defaults
    /// applied) or empty.
    pub source: String,
    pub password_authentication: Option<bool>,
    /// `yes`, `no`, `prohibit-password` (also for `without-password`), `forced-commands-only`.
    pub permit_root_login: Option<String>,
    pub pubkey_authentication: Option<bool>,
    /// The `Port` values (default 22).
    pub ports: Vec<u16>,
}

/// What one collection found, the shape shared with the Omnia agent (part C).
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct ServerFacts {
    /// [`FAMILY_DEB`], [`FAMILY_RPM`], [`FAMILY_APK`] or empty (unknown).
    pub family: String,
    /// [`FIREWALL_UFW`], [`FIREWALL_FIREWALLD`] or empty (none found).
    pub firewall: String,
    pub sshd: SshdFacts,
    /// `None`: could not tell (no systemd).
    pub fail2ban_active: Option<bool>,
    pub crowdsec_active: Option<bool>,
    /// unattended-upgrades / dnf-automatic installing updates by itself. `None`: unknown.
    pub auto_updates: Option<bool>,
}

/// One item to fix. `subject`: what was seen (may hold server text: escape it); `fix`: the
/// command to run on the server (empty: no command known for this system).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Finding {
    pub check: String,
    pub severity: Severity,
    pub subject: String,
    pub fix: String,
}

/// The answer for one host.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize)]
pub struct Report {
    pub to_fix: Vec<Finding>,
    pub not_checked: Vec<&'static str>,
}

// ---- reading the SSH outputs ---------------------------------------------------------------------

/// Marks of [`super::ssh::Command::SshdConfig`]'s output when `sshd -T` was not allowed.
const MARK_MAIN: &str = "#omnia-main";
const MARK_DROPIN: &str = "#omnia-dropin";
const MARK_UNREADABLE: &str = "#omnia-unreadable";
const MARK_NO_SYSTEMCTL: &str = "#omnia-no-systemctl";

fn yes_no(value: &str) -> Option<bool> {
    match value.to_ascii_lowercase().as_str() {
        "yes" | "true" | "1" => Some(true),
        "no" | "false" | "0" => Some(false),
        _ => None,
    }
}

fn keyword_value(line: &str) -> Option<(String, &str)> {
    let line = line.trim();
    if line.is_empty() || line.starts_with('#') {
        return None;
    }
    let split = line.find(|c: char| c.is_whitespace() || c == '=')?;
    let (key, rest) = line.split_at(split);
    let value = rest.trim_start_matches(|c: char| c.is_whitespace() || c == '=').split_whitespace().next()?;
    Some((key.to_ascii_lowercase(), value.trim_matches('"')))
}

/// First value wins, as in sshd; `Port` adds up.
#[derive(Default)]
struct SshdReader {
    password: Option<bool>,
    root: Option<String>,
    pubkey: Option<bool>,
    ports: Vec<u16>,
}

impl SshdReader {
    fn line(&mut self, key: &str, value: &str) {
        match key {
            "passwordauthentication" if self.password.is_none() => self.password = yes_no(value),
            "permitrootlogin" if self.root.is_none() => {
                let v = value.to_ascii_lowercase();
                let v = if v == "without-password" { "prohibit-password".to_string() } else { v };
                if ["yes", "no", "prohibit-password", "forced-commands-only"].contains(&v.as_str()) {
                    self.root = Some(v);
                }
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

    /// One file: lines after a `Match` apply only to some clients and are not read.
    fn file(&mut self, lines: &[&str], dropins: &[Vec<&str>], included: &mut bool) {
        for line in lines {
            let Some((key, value)) = keyword_value(line) else { continue };
            match key.as_str() {
                "match" => return,
                "include" if value.contains("sshd_config.d") && !*included => {
                    *included = true;
                    for dropin in dropins {
                        self.file(dropin, &[], &mut true);
                    }
                }
                _ => self.line(&key, value),
            }
        }
    }

    fn facts(self, source: &str, defaults: bool) -> SshdFacts {
        let mut ports = self.ports;
        if ports.is_empty() && defaults {
            ports.push(22);
        }
        SshdFacts {
            source: source.to_string(),
            // OpenSSH defaults when a file does not set them
            password_authentication: self.password.or(defaults.then_some(true)),
            permit_root_login: self.root.or(defaults.then(|| "prohibit-password".to_string())),
            pubkey_authentication: self.pubkey.or(defaults.then_some(true)),
            ports,
        }
    }
}

/// The output of `Command::SshdConfig`: `sshd -T`, or the marked configuration files.
pub fn parse_sshd(text: &str) -> SshdFacts {
    let lines: Vec<&str> = text.lines().take(4000).collect();
    if lines.iter().any(|l| l.trim() == MARK_UNREADABLE) {
        return SshdFacts::default();
    }
    let Some(start) = lines.iter().position(|l| l.trim() == MARK_MAIN) else {
        let mut reader = SshdReader::default();
        for line in &lines {
            if let Some((key, value)) = keyword_value(line) {
                reader.line(&key, value);
            }
        }
        // `sshd -T` prints every setting: an output without them is not one
        return if reader.password.is_some() && reader.pubkey.is_some() { reader.facts(SSHD_EFFECTIVE, false) } else { SshdFacts::default() };
    };
    let mut sections = lines[start + 1..].split(|l| l.trim() == MARK_DROPIN);
    let main: Vec<&str> = sections.next().unwrap_or_default().to_vec();
    let dropins: Vec<Vec<&str>> = sections.map(<[&str]>::to_vec).collect();
    let mut reader = SshdReader::default();
    reader.file(&main, &dropins, &mut false);
    reader.facts(SSHD_FILES, true)
}

/// What `Command::Services` printed.
#[derive(Debug, Default, PartialEq, Eq)]
pub struct Services {
    pub systemd: bool,
    /// unit → (is-active, is-enabled)
    pub units: Vec<(String, String, String)>,
    pub apt_unattended: Option<bool>,
    pub dnf_apply_updates: Option<bool>,
    pub firewall: String,
}

impl Services {
    fn unit(&self, name: &str) -> Option<(&str, &str)> {
        self.units.iter().find(|(u, _, _)| u == name).map(|(_, a, e)| (a.as_str(), e.as_str()))
    }

    fn active(&self, name: &str) -> bool {
        self.unit(name).is_some_and(|(a, _)| a == "active")
    }
}

pub fn parse_services(text: &str) -> Services {
    let mut s = Services { systemd: true, ..Services::default() };
    for line in text.lines().take(64) {
        let line = line.trim();
        if line == MARK_NO_SYSTEMCTL {
            s.systemd = false;
        } else if let Some(rest) = line.strip_prefix("unit ") {
            let mut f = rest.split_whitespace();
            if let Some(unit) = f.next() {
                let active = clean(f.next().unwrap_or(""), MAX_VALUE_CHARS);
                let enabled = clean(f.next().unwrap_or(""), MAX_VALUE_CHARS);
                s.units.push((clean(unit, MAX_VALUE_CHARS * 2), active, enabled));
            }
        } else if let Some(rest) = line.strip_prefix("APT::Periodic::Unattended-Upgrade") {
            let value = rest.trim().trim_end_matches(';').trim().trim_matches('"');
            s.apt_unattended = Some(!value.is_empty() && value != "0");
        } else if let Some((key, value)) = line.split_once('=') {
            if key.trim().eq_ignore_ascii_case("apply_updates") && s.dnf_apply_updates != Some(true) {
                s.dnf_apply_updates = yes_no(value.trim());
            }
        } else if line == "tool ufw" && s.firewall.is_empty() {
            s.firewall = FIREWALL_UFW.into();
        } else if line == "tool firewall-cmd" && s.firewall.is_empty() {
            s.firewall = FIREWALL_FIREWALLD.into();
        }
    }
    s
}

/// The facts of one SSH collection. `family`: the package listing's kind (`dpkg`, `rpm`, `apk`).
pub fn facts_from_ssh(package_kind: &str, sshd: SshdFacts, services: &Services) -> ServerFacts {
    let family = match package_kind {
        "dpkg" => FAMILY_DEB,
        "rpm" => FAMILY_RPM,
        "apk" => FAMILY_APK,
        _ => "",
    };
    let known = |unit: &str| services.systemd.then(|| services.active(unit));
    let auto_updates = match family {
        _ if !services.systemd => None,
        FAMILY_DEB => {
            // the package is installed when its unit is known to systemd
            let installed = services.unit("unattended-upgrades.service").is_some_and(|(_, e)| !e.is_empty() && e != "not-found");
            Some(installed && services.apt_unattended == Some(true))
        }
        FAMILY_RPM => Some(
            services.active("dnf-automatic-install.timer")
                || ((services.active("dnf-automatic.timer") || services.active("dnf5-automatic.timer")) && services.dnf_apply_updates == Some(true)),
        ),
        _ => None,
    };
    ServerFacts {
        family: family.into(),
        firewall: services.firewall.clone(),
        sshd,
        fail2ban_active: known("fail2ban.service"),
        crowdsec_active: known("crowdsec.service"),
        auto_updates,
    }
}

/// Facts sent as JSON (the Omnia agent, part C): unknown values dropped, text cut.
pub fn facts_from_json(value: &Value) -> Option<ServerFacts> {
    let mut facts: ServerFacts = serde_json::from_value(value.clone()).ok()?;
    if ![FAMILY_DEB, FAMILY_RPM, FAMILY_APK].contains(&facts.family.as_str()) {
        facts.family.clear();
    }
    if ![FIREWALL_UFW, FIREWALL_FIREWALLD].contains(&facts.firewall.as_str()) {
        facts.firewall.clear();
    }
    if ![SSHD_EFFECTIVE, SSHD_FILES].contains(&facts.sshd.source.as_str()) {
        facts.sshd = SshdFacts::default();
    }
    if let Some(root) = &facts.sshd.permit_root_login {
        if !["yes", "no", "prohibit-password", "forced-commands-only"].contains(&root.as_str()) {
            facts.sshd.permit_root_login = None;
        }
    }
    facts.sshd.ports.retain(|p| *p > 0);
    facts.sshd.ports.truncate(MAX_SSHD_PORTS);
    Some(facts)
}

// ---- deciding what is to fix ---------------------------------------------------------------------

const SSHD_RELOAD: &str = "sudo sshd -t && (sudo systemctl reload ssh 2>/dev/null || sudo systemctl reload sshd 2>/dev/null || sudo rc-service sshd reload)";

/// The first value in `sshd_config` wins over every later one and every included file.
fn sshd_fix(setting: &str) -> String {
    format!("sudo sed -i '1i {setting}' /etc/ssh/sshd_config && {SSHD_RELOAD}")
}

fn ban_fix(family: &str) -> &'static str {
    match family {
        FAMILY_DEB => "sudo apt-get install -y fail2ban && sudo systemctl enable --now fail2ban",
        FAMILY_RPM => "(sudo dnf install -y fail2ban || (sudo dnf install -y epel-release && sudo dnf install -y fail2ban)) && sudo systemctl enable --now fail2ban",
        _ => "",
    }
}

fn updates_fix(family: &str) -> &'static str {
    match family {
        FAMILY_DEB => {
            "sudo apt-get install -y unattended-upgrades && echo 'unattended-upgrades unattended-upgrades/enable_auto_updates boolean true' | sudo debconf-set-selections && sudo dpkg-reconfigure -f noninteractive unattended-upgrades"
        }
        FAMILY_RPM => "sudo dnf install -y dnf-automatic && sudo systemctl enable --now dnf-automatic-install.timer",
        _ => "",
    }
}

fn port_fix(facts: &ServerFacts, proto: &str, port: u16) -> String {
    let firewall = match facts.firewall.as_str() {
        "" if facts.family == FAMILY_DEB => FIREWALL_UFW,
        "" if facts.family == FAMILY_RPM => FIREWALL_FIREWALLD,
        other => other,
    };
    match firewall {
        FIREWALL_UFW => format!("sudo ufw deny {port}/{proto}"),
        FIREWALL_FIREWALLD => format!("sudo firewall-cmd --permanent --remove-port={port}/{proto} && sudo firewall-cmd --reload"),
        _ => format!("sudo iptables -A INPUT -p {proto} --dport {port} -j DROP"),
    }
}

/// Whether a listening address can be reached from outside: a wildcard or a public address.
/// Loopback, private (RFC 1918, CGNAT), link-local and unique-local addresses are not.
pub fn reachable_from_outside(addr: &str) -> bool {
    let host = addr.split('%').next().unwrap_or("").trim_start_matches('[').trim_end_matches(']');
    if host.is_empty() || host == "*" {
        return true;
    }
    match host.parse::<IpAddr>() {
        Ok(IpAddr::V4(ip)) => {
            let shared = ip.octets()[0] == 100 && (ip.octets()[1] & 0xc0) == 64;
            ip.is_unspecified() || !(ip.is_loopback() || ip.is_private() || ip.is_link_local() || shared)
        }
        Ok(IpAddr::V6(ip)) => match ip.to_ipv4_mapped() {
            Some(v4) => reachable_from_outside(&v4.to_string()),
            None => ip.is_unspecified() || !(ip.is_loopback() || ip.is_unique_local() || ip.is_unicast_link_local()),
        },
        // not an address ss prints: counted as reachable, never as safe
        Err(_) => true,
    }
}

fn exposed_ports(facts: &ServerFacts, ports: &[ListeningPort], ssh_port: Option<u16>, tunnel_ports: &[u16]) -> Vec<Finding> {
    let mut expected_udp: Vec<u16> = EXPECTED_UDP.to_vec();
    expected_udp.extend_from_slice(tunnel_ports);
    let mut expected_tcp: Vec<u16> = EXPECTED_TCP.to_vec();
    expected_tcp.extend(facts.sshd.ports.iter().copied());
    expected_tcp.extend(ssh_port);
    let mut seen: Vec<(&str, u16)> = Vec::new();
    let mut found = Vec::new();
    for p in ports {
        let proto = if p.proto.starts_with("udp") { "udp" } else { "tcp" };
        let expected = if proto == "tcp" { expected_tcp.contains(&p.port) } else { expected_udp.contains(&p.port) || CLIENT_UDP.contains(&p.port) };
        if expected || !reachable_from_outside(&p.addr) || seen.contains(&(proto, p.port)) {
            continue;
        }
        seen.push((proto, p.port));
        let process = p.process.as_deref().map(|name| format!(" ({})", clean(name, MAX_VALUE_CHARS * 2))).unwrap_or_default();
        found.push(Finding {
            check: CHECK_EXPOSED_PORT.into(),
            severity: if RISKY_PORTS.contains(&p.port) { Severity::High } else { Severity::Medium },
            subject: format!("{}/{proto} {}{process}", p.port, clean(&p.addr, 64)),
            fix: port_fix(facts, proto, p.port),
        });
        if found.len() >= MAX_PORT_FINDINGS {
            break;
        }
    }
    found
}

fn finding(check: &str, severity: Severity, subject: &str, fix: impl Into<String>) -> Finding {
    Finding { check: check.into(), severity, subject: subject.into(), fix: fix.into() }
}

/// What is to fix on a host, most severe first. `ports`: its stored listening ports;
/// `ssh_port`: the port Omnia logs in on (always expected).
pub fn evaluate(facts: &ServerFacts, ports: &[ListeningPort], ssh_port: Option<u16>) -> Report {
    evaluate_with_tunnels(facts, ports, ssh_port, &[])
}

/// [`evaluate`] with the UDP ports of the WireGuard tunnels configured in Omnia (session 20a-net
/// part A, `server_tunnels.port`) also expected, next to the default [`WIREGUARD_PORT`].
pub fn evaluate_with_tunnels(facts: &ServerFacts, ports: &[ListeningPort], ssh_port: Option<u16>, tunnel_ports: &[u16]) -> Report {
    let mut report = Report::default();
    let sshd = &facts.sshd;
    if sshd.source.is_empty() {
        report.not_checked.push(NOT_CHECKED_SSHD);
    } else {
        if sshd.password_authentication == Some(true) {
            report.to_fix.push(finding(CHECK_SSH_PASSWORD, Severity::High, "PasswordAuthentication yes", sshd_fix("PasswordAuthentication no")));
        }
        match sshd.permit_root_login.as_deref() {
            Some("yes") => report.to_fix.push(finding(CHECK_SSH_ROOT_LOGIN, Severity::High, "PermitRootLogin yes", sshd_fix("PermitRootLogin no"))),
            Some("prohibit-password") => {
                report.to_fix.push(finding(CHECK_SSH_ROOT_LOGIN, Severity::Low, "PermitRootLogin prohibit-password", sshd_fix("PermitRootLogin no")))
            }
            _ => {}
        }
        if sshd.pubkey_authentication == Some(false) {
            report.to_fix.push(finding(CHECK_SSH_PUBKEY, Severity::Medium, "PubkeyAuthentication no", sshd_fix("PubkeyAuthentication yes")));
        }
    }
    match (facts.fail2ban_active, facts.crowdsec_active) {
        (Some(true), _) | (_, Some(true)) => {}
        (None, None) => report.not_checked.push(NOT_CHECKED_INTRUSION_BAN),
        _ => report.to_fix.push(finding(CHECK_INTRUSION_BAN, Severity::Medium, "fail2ban / CrowdSec", ban_fix(&facts.family))),
    }
    match facts.auto_updates {
        Some(true) => {}
        None => report.not_checked.push(NOT_CHECKED_AUTO_UPDATES),
        Some(false) => report.to_fix.push(finding(CHECK_AUTO_UPDATES, Severity::Medium, "", updates_fix(&facts.family))),
    }
    report.to_fix.extend(exposed_ports(facts, ports, ssh_port, tunnel_ports));
    // stable: same severity keeps the order above
    report.to_fix.sort_by_key(|f| f.severity);
    report
}

/// The UDP ports of the configured WireGuard tunnels (`server_tunnels`, part A), when that table exists.
async fn tunnel_ports(pool: &SqlitePool) -> Result<Vec<u16>, sqlx::Error> {
    let present: Option<i64> = sqlx::query_scalar("SELECT 1 FROM sqlite_master WHERE type = 'table' AND name = 'server_tunnels'").fetch_optional(pool).await?;
    if present.is_none() {
        return Ok(Vec::new());
    }
    let ports: Vec<i64> = sqlx::query_scalar("SELECT DISTINCT port FROM server_tunnels LIMIT 64").fetch_all(pool).await?;
    Ok(ports.into_iter().filter_map(|p| u16::try_from(p).ok()).collect())
}

// ---- storage -------------------------------------------------------------------------------------

/// Stores a host's facts (inside the caller's transaction; `db::ensure_schema` first).
pub async fn store_facts(conn: &mut SqliteConnection, source_kind: &str, source_id: i64, facts: &ServerFacts) -> Result<(), sqlx::Error> {
    let text = serde_json::to_string(facts).map_err(|e| sqlx::Error::Protocol(e.to_string()))?;
    sqlx::query("INSERT OR REPLACE INTO host_server_checks (source_kind, source_id, facts) VALUES (?, ?, ?)")
        .bind(source_kind)
        .bind(source_id)
        .bind(text)
        .execute(&mut *conn)
        .await
        .map(|_| ())
}

/// `{to_fix: [{check, severity, subject, fix}], not_checked: [..]}` of a host, `null` when its
/// checks were never read. Creates no table.
pub async fn report_json(pool: &SqlitePool, source_kind: &str, source_id: i64, ssh_port: Option<u16>) -> Result<Value, sqlx::Error> {
    let present: Option<i64> = sqlx::query_scalar("SELECT 1 FROM sqlite_master WHERE type = 'table' AND name = 'host_server_checks'").fetch_optional(pool).await?;
    if present.is_none() {
        return Ok(Value::Null);
    }
    let stored: Option<String> =
        sqlx::query_scalar("SELECT facts FROM host_server_checks WHERE source_kind = ? AND source_id = ?").bind(source_kind).bind(source_id).fetch_optional(pool).await?;
    let Some(facts) = stored.and_then(|text| serde_json::from_str::<Value>(&text).ok()).and_then(|v| facts_from_json(&v)) else {
        return Ok(Value::Null);
    };
    let rows: Vec<(String, String, i64, Option<String>)> = sqlx::query_as("SELECT proto, addr, port, process FROM host_ports WHERE source_kind = ? AND source_id = ? LIMIT ?")
        .bind(source_kind)
        .bind(source_id)
        .bind(super::Caps::FULL.ports as i64)
        .fetch_all(pool)
        .await?;
    let ports: Vec<ListeningPort> = rows
        .into_iter()
        .filter_map(|(proto, addr, port, process)| Some(ListeningPort { proto, addr, port: u16::try_from(port).ok()?, process, pid: None }))
        .collect();
    let report = evaluate_with_tunnels(&facts, &ports, ssh_port, &tunnel_ports(pool).await?);
    Ok(json!({ "to_fix": report.to_fix, "not_checked": report.not_checked }))
}

#[cfg(test)]
#[path = "server_checks_tests.rs"]
mod tests;
