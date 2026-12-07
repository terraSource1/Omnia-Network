// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Salvatore Lombardo (TerraSource)
//! Automatic service discovery (session 20b-conn, part D): which common services a server runs,
//! read from what Omnia already stores, with the service checks (`service_checks`) an Admin may add
//! with one click. Nothing is ever added by itself and nothing is probed here.
//!
//! Sources:
//! - the listening ports of a server (`host_ports`: SSH inventory and Omnia agent), with the process
//!   name when the reading account could see it;
//! - its installed packages (`host_packages`) and, for an agent, the services of its newest status;
//! - the `Server` header the network scan read from a device's web port (`iot_observations`).
//!
//! Recognition is the fixed table [`RULES`] (port plus process, package or service name), nothing
//! beyond it: a socket whose process is known and not in the rule is not that service; a socket
//! without a process is the service only when one of the rule's packages or services is installed.
//! Docker and WireGuard are also recognised from their package alone (no port to check).
//!
//! For each service a proposal per check: HTTP for web servers, HTTPS plus the certificate expiry
//! on TLS ports, TCP for SSH, mail, RDP, SMB and for databases on a private address. The target is
//! the server's address (wildcard bind) or the bound address; a service bound to loopback or
//! link-local only is local and gets no proposal. A proposal is "already monitored" when a stored
//! check has its port and kind (any kind for a TCP proposal) and a host that names the server.
//! A database (or the Docker API) bound to a public address, or to every address of a server whose
//! address is public, is flagged `exposed` and gets no proposal: the answer is to close it.
//!
//! Routes (read only; adding goes through `POST /api/service-checks`, Admin, audited):
//! - `GET /api/host-inventory/hosts/:kind/:id/services` (Admin, like the host detail);
//! - `GET /api/servers/services` (Admin): every server with services found, and the devices
//!   of the network scan, at most [`MAX_HOSTS`] hosts per source (fewer under the lite profile).
//!
//! Every name, address, process and banner comes from a server: cleaned and capped here, escaped by
//! the pages, never used to decide anything beyond the fixed table.

use crate::context::AppContext;
use crate::host_inventory::extras::names_server;
use crate::host_inventory::parse::{clean, ListeningPort};
use crate::host_inventory::server_checks::reachable_from_outside;
use crate::host_inventory::{Caps, AGENT, SSH};
use crate::service_checks::{self, Policy, StoredCheck};
use axum::extract::{Path, State};
use axum::http::StatusCode;
use axum::response::{IntoResponse, Response};
use axum::Json;
use serde::Serialize;
use serde_json::{json, Value};
use sqlx::SqlitePool;
use std::net::IpAddr;

/// Hosts per source in the list (normal and lite profile).
pub const MAX_HOSTS: i64 = 200;
pub const MAX_HOSTS_LITE: i64 = 50;
/// Process names, banners and server names shown, in characters at most.
const MAX_TEXT_CHARS: usize = 64;
/// Interval of a proposed check: availability every 5 minutes, a certificate every 6 hours.
pub const CHECK_INTERVAL_MINUTES: i64 = 5;
pub const TLS_INTERVAL_MINUTES: i64 = 360;

/// Which checks a recognised service gets.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Plan {
    /// HTTP; HTTPS and the certificate expiry on [`TLS_WEB_PORTS`].
    Web,
    /// TCP port open.
    Tcp,
    /// TCP, plus the certificate expiry on [`TLS_MAIL_PORTS`].
    Mail,
    /// Nothing Omnia can check from outside (Docker, WireGuard over UDP).
    None,
}

/// One service of the fixed table. Names are lowercase; a process is compared without a path and
/// without `.exe`.
#[derive(Debug, PartialEq)]
pub struct Rule {
    pub id: &'static str,
    pub label: &'static str,
    pub category: &'static str,
    pub tcp_ports: &'static [u16],
    pub udp_ports: &'static [u16],
    /// Distinctive process names: the service on any port.
    pub processes: &'static [&'static str],
    /// Generic process names (`svchost`, `System`, Postfix's `master`): only on the rule's ports.
    pub port_processes: &'static [&'static str],
    /// Package and service names; a name also matches with a version (`postgresql-16`,
    /// `MySQL80`) or an instance (`WireGuardTunnel$wg0`, `postgresql@16-main`) after it.
    pub names: &'static [&'static str],
    pub plan: Plan,
    /// Never meant to face the internet: flagged when reachable from outside.
    pub sensitive: bool,
    /// Recognised from a package or service alone, without a listening port.
    pub presence: bool,
}

const WEB_PORTS: &[u16] = &[80, 443, 8080, 8443];
pub const TLS_WEB_PORTS: [u16; 2] = [443, 8443];
pub const TLS_MAIL_PORTS: [u16; 2] = [465, 993];

pub static RULES: [Rule; 14] = [
    Rule { id: "nginx", label: "nginx", category: "web", tcp_ports: WEB_PORTS, udp_ports: &[], processes: &["nginx"], port_processes: &[], names: &["nginx", "nginx-core", "nginx-full", "nginx-light", "nginx-extras"], plan: Plan::Web, sensitive: false, presence: false },
    Rule { id: "apache", label: "Apache httpd", category: "web", tcp_ports: WEB_PORTS, udp_ports: &[], processes: &["apache2", "httpd"], port_processes: &[], names: &["apache2", "httpd", "apache"], plan: Plan::Web, sensitive: false, presence: false },
    Rule { id: "caddy", label: "Caddy", category: "web", tcp_ports: &[80, 443], udp_ports: &[], processes: &["caddy"], port_processes: &[], names: &["caddy"], plan: Plan::Web, sensitive: false, presence: false },
    Rule { id: "mysql", label: "MySQL / MariaDB", category: "database", tcp_ports: &[3306], udp_ports: &[], processes: &["mysqld", "mariadbd"], port_processes: &[], names: &["mysql-server", "mariadb-server", "mysql-community-server", "mariadb", "mysql"], plan: Plan::Tcp, sensitive: true, presence: false },
    Rule { id: "postgresql", label: "PostgreSQL", category: "database", tcp_ports: &[5432], udp_ports: &[], processes: &["postgres", "postmaster"], port_processes: &[], names: &["postgresql", "postgresql-server", "postgresql-x64"], plan: Plan::Tcp, sensitive: true, presence: false },
    Rule { id: "redis", label: "Redis", category: "database", tcp_ports: &[6379], udp_ports: &[], processes: &["redis-server"], port_processes: &["redis"], names: &["redis", "redis-server"], plan: Plan::Tcp, sensitive: true, presence: false },
    Rule { id: "mongodb", label: "MongoDB", category: "database", tcp_ports: &[27017], udp_ports: &[], processes: &["mongod"], port_processes: &[], names: &["mongodb-org-server", "mongodb-server", "mongodb"], plan: Plan::Tcp, sensitive: true, presence: false },
    Rule { id: "docker", label: "Docker", category: "container", tcp_ports: &[2375, 2376], udp_ports: &[], processes: &["dockerd"], port_processes: &[], names: &["docker-ce", "docker.io", "docker-engine", "moby-engine", "docker", "com.docker.service"], plan: Plan::None, sensitive: true, presence: true },
    Rule { id: "ssh", label: "SSH", category: "remote", tcp_ports: &[22], udp_ports: &[], processes: &["sshd"], port_processes: &[], names: &["openssh-server", "sshd"], plan: Plan::Tcp, sensitive: false, presence: false },
    Rule { id: "smtp", label: "SMTP", category: "mail", tcp_ports: &[25, 465, 587], udp_ports: &[], processes: &["postfix", "exim4", "exim", "sendmail", "smtpd"], port_processes: &["master"], names: &["postfix", "exim4", "exim4-daemon-light", "exim4-daemon-heavy", "exim", "sendmail", "opensmtpd"], plan: Plan::Mail, sensitive: false, presence: false },
    Rule { id: "imap", label: "IMAP", category: "mail", tcp_ports: &[143, 993], udp_ports: &[], processes: &["dovecot", "imap-login"], port_processes: &[], names: &["dovecot-imapd", "dovecot-core", "dovecot"], plan: Plan::Mail, sensitive: false, presence: false },
    Rule { id: "rdp", label: "Remote Desktop", category: "remote", tcp_ports: &[3389], udp_ports: &[], processes: &["xrdp"], port_processes: &["svchost"], names: &["xrdp", "termservice"], plan: Plan::Tcp, sensitive: false, presence: false },
    Rule { id: "smb", label: "SMB", category: "files", tcp_ports: &[445], udp_ports: &[], processes: &["smbd"], port_processes: &["system"], names: &["samba", "lanmanserver"], plan: Plan::Tcp, sensitive: false, presence: false },
    Rule { id: "wireguard", label: "WireGuard", category: "vpn", tcp_ports: &[], udp_ports: &[51820], processes: &[], port_processes: &[], names: &["wireguard-tools", "wireguard", "wireguardtunnel"], plan: Plan::None, sensitive: false, presence: true },
];

/// Why a recognised service has no proposal.
pub const NOTE_LOCAL_ONLY: &str = "local_only";
pub const NOTE_NO_ADDRESS: &str = "no_address";
pub const NOTE_EXPOSED: &str = "exposed";
pub const NOTE_NOT_LISTENING: &str = "not_listening";
pub const NOTE_NOT_CHECKABLE: &str = "not_checkable";

// ---------------------------------------------------------------- matching (pure)

/// A process name as the table writes it: no path, no `.exe`, lowercase.
pub fn process_key(raw: &str) -> String {
    let base = raw.trim().rsplit(['/', '\\']).next().unwrap_or("").to_ascii_lowercase();
    base.strip_suffix(".exe").map(str::to_string).unwrap_or(base)
}

/// Whether an installed name is `base`, or `base` followed by a version or an instance.
pub fn name_matches(name: &str, base: &str) -> bool {
    let Some(rest) = name.strip_prefix(base) else { return false };
    let mut chars = rest.chars();
    match chars.next() {
        None => true,
        Some(c) if c.is_ascii_digit() || c == '$' || c == '@' => true,
        Some('-') => chars.next().is_some_and(|c| c.is_ascii_digit()),
        _ => false,
    }
}

/// An installed package or service of a host.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Installed {
    /// Lowercase.
    pub name: String,
    /// `package` or `service`.
    pub origin: &'static str,
}

fn installed_evidence(rule: &Rule, installed: &[Installed]) -> Option<&'static str> {
    installed.iter().find(|i| rule.names.iter().any(|base| name_matches(&i.name, base))).map(|i| i.origin)
}

/// Whether a listening socket is the rule's service, and on what evidence (`process`, `package`,
/// `service`).
pub fn socket_evidence(rule: &Rule, udp: bool, port: u16, process: Option<&str>, installed: &[Installed]) -> Option<&'static str> {
    let on_port = if udp { rule.udp_ports.contains(&port) } else { rule.tcp_ports.contains(&port) };
    match process.map(process_key).filter(|p| !p.is_empty()) {
        Some(p) if rule.processes.contains(&p.as_str()) => Some("process"),
        Some(p) if on_port && rule.port_processes.contains(&p.as_str()) => Some("process"),
        Some(_) => None,
        None if on_port => installed_evidence(rule, installed),
        None => None,
    }
}

/// What Omnia knows of one host, read from the database.
#[derive(Debug, Clone, Default)]
pub struct HostFacts {
    pub name: String,
    /// The address Omnia reaches the host on (SSH address, agent's last address); may be empty.
    pub address: String,
    pub ports: Vec<ListeningPort>,
    pub installed: Vec<Installed>,
}

/// One check an Admin may add: the body of `POST /api/service-checks` and the check that already
/// covers it.
#[derive(Debug, Clone, PartialEq, Serialize)]
pub struct Proposal {
    pub name: String,
    pub kind: &'static str,
    pub host: String,
    pub port: u16,
    #[serde(skip_serializing_if = "String::is_empty")]
    pub path: String,
    pub interval_minutes: i64,
    #[serde(skip)]
    pub monitored_by: Option<i64>,
}

impl Proposal {
    pub fn to_json(&self) -> Value {
        json!({ "check": self, "monitored_by": self.monitored_by })
    }
}

/// A recognised service.
#[derive(Debug, Clone, PartialEq)]
pub struct Found {
    pub rule: &'static Rule,
    /// `tcp` or `udp`; `None` with `port` when recognised from a package only.
    pub proto: Option<&'static str>,
    pub port: Option<u16>,
    pub binds: Vec<String>,
    /// The process name or the banner the service was recognised by.
    pub seen_as: Option<String>,
    pub evidence: &'static str,
    pub exposed: bool,
    pub note: Option<&'static str>,
    pub proposals: Vec<Proposal>,
}

impl Found {
    pub fn to_json(&self) -> Value {
        let monitored = !self.proposals.is_empty() && self.proposals.iter().all(|p| p.monitored_by.is_some());
        json!({
            "service": self.rule.id, "label": self.rule.label, "category": self.rule.category,
            "proto": self.proto, "port": self.port, "binds": self.binds, "seen_as": self.seen_as,
            "evidence": self.evidence, "exposed": self.exposed, "note": self.note, "monitored": monitored,
            "proposals": self.proposals.iter().map(Proposal::to_json).collect::<Vec<_>>(),
        })
    }
}

fn bare(addr: &str) -> &str {
    addr.split('%').next().unwrap_or("").trim().trim_start_matches('[').trim_end_matches(']')
}

fn is_wildcard(addr: &str) -> bool {
    matches!(bare(addr), "" | "*" | "0.0.0.0" | "::")
}

fn ip_of(addr: &str) -> Option<IpAddr> {
    bare(addr).parse::<IpAddr>().ok().map(|ip| ip.to_canonical())
}

/// A public address: an IP that is neither loopback, private, CGNAT, link-local nor a wildcard.
pub fn is_public_ip(addr: &str) -> bool {
    ip_of(addr).is_some_and(|ip| !ip.is_unspecified() && reachable_from_outside(&ip.to_string()))
}

fn checkable(ip: IpAddr) -> bool {
    service_checks::address_allowed(ip, Policy { allow_loopback: false })
}

/// Where a check of a service bound to `binds` goes: the host's address for a wildcard bind, else
/// the first bound address a check may reach. Err: the note why there is none.
pub fn target(binds: &[String], address: &str) -> Result<String, &'static str> {
    if binds.iter().any(|b| is_wildcard(b)) {
        let address = address.trim();
        if address.is_empty() {
            return Err(NOTE_NO_ADDRESS);
        }
        return match ip_of(address) {
            Some(ip) if !checkable(ip) => Err(NOTE_LOCAL_ONLY),
            Some(ip) => Ok(ip.to_string()),
            None => Ok(address.to_ascii_lowercase()),
        };
    }
    binds.iter().filter_map(|b| ip_of(b)).find(|ip| checkable(*ip)).map(|ip| ip.to_string()).ok_or(NOTE_LOCAL_ONLY)
}

/// A sensitive service reachable from the internet: bound to a public address, or to every address
/// of a host whose address is public.
pub fn exposed(rule: &Rule, binds: &[String], address: &str) -> bool {
    rule.sensitive && binds.iter().any(|b| if is_wildcard(b) { is_public_ip(address) } else { is_public_ip(b) })
}

fn check_name(rule: &Rule, server: &str, port: u16, suffix: &str) -> String {
    let server = clean(server, MAX_TEXT_CHARS);
    let name = if server.is_empty() { format!("{} {port}{suffix}", rule.label) } else { format!("{} {server}:{port}{suffix}", rule.label) };
    name.chars().take(service_checks::MAX_NAME_CHARS).collect()
}

/// The checks a service on `port` reached at `host` gets.
pub fn proposals(rule: &Rule, server: &str, host: &str, port: u16) -> Vec<Proposal> {
    let make = |kind: &'static str, suffix: &str, path: &str, interval: i64| Proposal {
        name: check_name(rule, server, port, suffix),
        kind,
        host: host.to_string(),
        port,
        path: path.to_string(),
        interval_minutes: interval,
        monitored_by: None,
    };
    let tls = || make("tls", " TLS", "", TLS_INTERVAL_MINUTES);
    match rule.plan {
        Plan::Web if TLS_WEB_PORTS.contains(&port) => vec![make("https", "", "/", CHECK_INTERVAL_MINUTES), tls()],
        Plan::Web => vec![make("http", "", "/", CHECK_INTERVAL_MINUTES)],
        Plan::Mail if TLS_MAIL_PORTS.contains(&port) => vec![make("tcp", "", "", CHECK_INTERVAL_MINUTES), tls()],
        Plan::Tcp | Plan::Mail => vec![make("tcp", "", "", CHECK_INTERVAL_MINUTES)],
        Plan::None => Vec::new(),
    }
}

fn listening_service(rule: &'static Rule, proto: &'static str, port: u16, binds: Vec<String>, seen_as: Option<String>, evidence: &'static str, host: &HostFacts) -> Found {
    let is_exposed = exposed(rule, &binds, &host.address);
    let (note, list) = if rule.plan == Plan::None {
        (Some(NOTE_NOT_CHECKABLE), Vec::new())
    } else if is_exposed {
        (Some(NOTE_EXPOSED), Vec::new())
    } else {
        match target(&binds, &host.address) {
            // a database is checked on a private address only
            Ok(to) if rule.sensitive && is_public_ip(&to) => (Some(NOTE_EXPOSED), Vec::new()),
            Ok(to) => (None, proposals(rule, &host.name, &to, port)),
            Err(note) => (Some(note), Vec::new()),
        }
    };
    Found { rule, proto: Some(proto), port: Some(port), binds, seen_as, evidence, exposed: is_exposed, note, proposals: list }
}

/// The services of one host, in table order then by port. Sockets of one service on one port
/// (IPv4 and IPv6) are one service with every bound address.
pub fn discover(host: &HostFacts) -> Vec<Found> {
    let mut out: Vec<Found> = Vec::new();
    for rule in RULES.iter() {
        let mut groups: Vec<(&'static str, u16, Vec<String>, Option<String>, &'static str)> = Vec::new();
        for p in &host.ports {
            let udp = p.proto.starts_with("udp");
            let Some(evidence) = socket_evidence(rule, udp, p.port, p.process.as_deref(), &host.installed) else { continue };
            let proto = if udp { "udp" } else { "tcp" };
            let addr = clean(&p.addr, MAX_TEXT_CHARS);
            match groups.iter_mut().find(|g| g.0 == proto && g.1 == p.port) {
                Some(g) if !g.2.contains(&addr) => g.2.push(addr),
                Some(_) => {}
                None => groups.push((proto, p.port, vec![addr], p.process.as_deref().map(|n| clean(n, MAX_TEXT_CHARS)), evidence)),
            }
        }
        groups.sort_by_key(|g| (g.1, g.0));
        if groups.is_empty() && rule.presence {
            if let Some(evidence) = installed_evidence(rule, &host.installed) {
                out.push(Found { rule, proto: None, port: None, binds: Vec::new(), seen_as: None, evidence, exposed: false, note: Some(NOTE_NOT_LISTENING), proposals: Vec::new() });
            }
        }
        for (proto, port, binds, seen_as, evidence) in groups {
            out.push(listening_service(rule, proto, port, binds, seen_as, evidence, host));
        }
    }
    out
}

/// A web server recognised by the `Server` header the network scan read (`nginx/1.24.0`,
/// `Apache/2.4.62 (Debian)`, `Caddy`): the rule of its first word, nothing else.
pub fn banner_rule(banner: &str) -> Option<&'static Rule> {
    let word = banner.trim().split(['/', ' ']).next().unwrap_or("").to_ascii_lowercase();
    let id = match word.as_str() {
        "nginx" => "nginx",
        "apache" => "apache",
        "caddy" => "caddy",
        _ => return None,
    };
    RULES.iter().find(|r| r.id == id)
}

/// The web services of a scanned device: one per open web port.
pub fn discover_banner(ip: &str, banner: &str, open_ports: &[u16]) -> Vec<Found> {
    let Some(rule) = banner_rule(banner) else { return Vec::new() };
    let Some(ip) = ip_of(ip).filter(|ip| checkable(*ip)) else { return Vec::new() };
    let mut ports: Vec<u16> = open_ports.iter().copied().filter(|p| rule.tcp_ports.contains(p)).collect();
    ports.sort_unstable();
    ports.dedup();
    ports
        .into_iter()
        .map(|port| Found {
            rule,
            proto: Some("tcp"),
            port: Some(port),
            binds: Vec::new(),
            seen_as: Some(clean(banner, MAX_TEXT_CHARS)),
            evidence: "banner",
            exposed: false,
            note: None,
            proposals: proposals(rule, &ip.to_string(), &ip.to_string(), port),
        })
        .collect()
}

/// Marks each proposal with the stored check that already covers it: same port, same kind (any
/// kind for a TCP proposal), and a host that names the server or is the proposal's host.
pub fn mark_monitored(found: &mut [Found], checks: &[StoredCheck], terms: &[String]) {
    for service in found.iter_mut() {
        for p in service.proposals.iter_mut() {
            let mut names = terms.to_vec();
            names.push(p.host.clone());
            p.monitored_by = checks
                .iter()
                .find(|c| c.input.port == p.port && (p.kind == "tcp" || c.input.kind.as_str() == p.kind) && names_server(&c.input.host, &names))
                .map(|c| c.id);
        }
    }
}

// ---------------------------------------------------------------- reading

async fn table_exists(pool: &SqlitePool, table: &str) -> Result<bool, sqlx::Error> {
    let found: Option<i64> = sqlx::query_scalar("SELECT 1 FROM sqlite_master WHERE type = 'table' AND name = ?").bind(table).fetch_optional(pool).await?;
    Ok(found.is_some())
}

/// The GLOB patterns that keep only the packages the table may name (the exact match is in Rust).
fn package_globs() -> Vec<String> {
    let mut globs: Vec<String> = RULES.iter().flat_map(|r| r.names.iter().map(|n| format!("{n}*"))).collect();
    globs.sort();
    globs.dedup();
    globs
}

async fn host_facts(pool: &SqlitePool, kind: &str, id: i64, name: String, address: String) -> Result<HostFacts, sqlx::Error> {
    let mut facts = HostFacts { name: clean(&name, MAX_TEXT_CHARS), address: clean(&address, 253), ..HostFacts::default() };
    if table_exists(pool, "host_ports").await? {
        let rows: Vec<(String, String, i64, Option<String>)> =
            sqlx::query_as("SELECT proto, addr, port, process FROM host_ports WHERE source_kind = ? AND source_id = ? LIMIT ?")
                .bind(kind)
                .bind(id)
                .bind(Caps::FULL.ports as i64)
                .fetch_all(pool)
                .await?;
        facts.ports = rows
            .into_iter()
            .filter_map(|(proto, addr, port, process)| Some(ListeningPort { proto, addr, port: u16::try_from(port).ok()?, process, pid: None }))
            .collect();
    }
    if table_exists(pool, "host_packages").await? {
        let globs = package_globs();
        let filter = vec!["lower(name) GLOB ?"; globs.len()].join(" OR ");
        let sql = format!("SELECT DISTINCT lower(name) FROM host_packages WHERE source_kind = ? AND source_id = ? AND ({filter}) LIMIT 200");
        let mut query = sqlx::query_scalar::<_, String>(&sql).bind(kind).bind(id);
        for g in &globs {
            query = query.bind(g.as_str());
        }
        facts.installed.extend(query.fetch_all(pool).await?.into_iter().map(|name| Installed { name, origin: "package" }));
    }
    if kind == AGENT && table_exists(pool, "endpoint_status_samples").await? {
        let services: Option<String> =
            sqlx::query_scalar("SELECT services_json FROM endpoint_status_samples WHERE agent_id = ? ORDER BY ts DESC LIMIT 1").bind(id).fetch_optional(pool).await?;
        let list: Vec<Value> = services.and_then(|s| serde_json::from_str(&s).ok()).unwrap_or_default();
        facts.installed.extend(
            list.iter()
                .filter_map(|s| s["name"].as_str())
                .map(|n| clean(n, MAX_TEXT_CHARS).to_ascii_lowercase())
                .filter(|n| !n.is_empty())
                .map(|name| Installed { name, origin: "service" }),
        );
    }
    Ok(facts)
}

/// The stored host: (name, address). `None`: no such host.
async fn host_row(pool: &SqlitePool, kind: &str, id: i64) -> Result<Option<(String, String)>, sqlx::Error> {
    match kind {
        SSH if table_exists(pool, "ssh_hosts").await? => sqlx::query_as("SELECT name, address FROM ssh_hosts WHERE id = ?").bind(id).fetch_optional(pool).await,
        AGENT if table_exists(pool, "endpoint_agents").await? => {
            sqlx::query_as("SELECT hostname, last_ip FROM endpoint_agents WHERE id = ?").bind(id).fetch_optional(pool).await
        }
        _ => Ok(None),
    }
}

fn host_json(kind: &str, id: Value, name: &str, address: &str, found: &[Found]) -> Value {
    json!({
        "kind": kind, "id": id, "name": name, "address": address,
        "exposed": found.iter().filter(|f| f.exposed).count(),
        "services": found.iter().map(Found::to_json).collect::<Vec<_>>(),
    })
}

/// The answer for one stored host, `None` when there is no such host.
pub async fn host_body(pool: &SqlitePool, kind: &str, id: i64, checks: &[StoredCheck]) -> Result<Option<Value>, sqlx::Error> {
    let Some((name, address)) = host_row(pool, kind, id).await? else { return Ok(None) };
    let facts = host_facts(pool, kind, id, name, address).await?;
    let mut found = discover(&facts);
    let terms = crate::host_inventory::extras::terms_of(pool, kind, id).await?.map(|(_, t)| t).unwrap_or_default();
    mark_monitored(&mut found, checks, &terms);
    Ok(Some(host_json(kind, json!(id), &facts.name, &facts.address, &found)))
}

async fn host_ids(pool: &SqlitePool, kind: &str, max: i64) -> Result<Vec<i64>, sqlx::Error> {
    let sql = match kind {
        SSH if table_exists(pool, "ssh_hosts").await? => "SELECT id FROM ssh_hosts ORDER BY id LIMIT ?",
        AGENT if table_exists(pool, "endpoint_agents").await? => "SELECT id FROM endpoint_agents WHERE revoked = 0 ORDER BY id LIMIT ?",
        _ => return Ok(Vec::new()),
    };
    sqlx::query_scalar(sql).bind(max).fetch_all(pool).await
}

/// The scanned devices whose web server answered with a known `Server` header, except the
/// addresses already listed as servers.
async fn scanned(pool: &SqlitePool, max: i64, known: &[String], checks: &[StoredCheck]) -> Result<Vec<Value>, sqlx::Error> {
    if !table_exists(pool, "iot_observations").await? {
        return Ok(Vec::new());
    }
    let rows: Vec<(String, String, String)> =
        sqlx::query_as("SELECT mac, ip, value FROM iot_observations WHERE source = 'http' AND key = 'server' ORDER BY mac LIMIT ?").bind(max).fetch_all(pool).await?;
    let mut out = Vec::new();
    for (mac, ip, banner) in rows {
        if banner_rule(&banner).is_none() || known.iter().any(|k| k.eq_ignore_ascii_case(ip.trim())) {
            continue;
        }
        let keys: Vec<String> =
            sqlx::query_scalar("SELECT key FROM iot_observations WHERE mac = ? AND source = 'ports' AND value = 'open'").bind(&mac).fetch_all(pool).await?;
        let open: Vec<u16> = keys.iter().filter_map(|k| k.strip_prefix("port.")?.parse().ok()).collect();
        let mut found = discover_banner(&ip, &banner, &open);
        if found.is_empty() {
            continue;
        }
        mark_monitored(&mut found, checks, &[clean(&ip, 64)]);
        out.push(host_json("scan", json!(clean(&mac, 32)), &clean(&ip, 64), &clean(&ip, 64), &found));
    }
    Ok(out)
}

/// Every server (and scanned device) with at least one service found.
pub async fn list_body(pool: &SqlitePool, lite: bool) -> Result<Value, sqlx::Error> {
    let max = if lite { MAX_HOSTS_LITE } else { MAX_HOSTS };
    let checks = service_checks::list(pool).await?;
    let mut hosts: Vec<Value> = Vec::new();
    let mut known: Vec<String> = Vec::new();
    let mut truncated = false;
    for kind in [AGENT, SSH] {
        let ids = host_ids(pool, kind, max + 1).await?;
        truncated |= ids.len() as i64 > max;
        for id in ids.into_iter().take(max as usize) {
            let Some(body) = host_body(pool, kind, id, &checks).await? else { continue };
            known.extend(body["address"].as_str().filter(|a| !a.is_empty()).map(str::to_string));
            if body["services"].as_array().is_some_and(|s| !s.is_empty()) {
                hosts.push(body);
            }
        }
    }
    hosts.extend(scanned(pool, max, &known, &checks).await?);
    Ok(json!({ "hosts": hosts, "truncated": truncated }))
}

// ---------------------------------------------------------------- routes

fn refused(status: StatusCode, code: &str) -> Response {
    (status, Json(json!({ "detail": code, "code": code }))).into_response()
}

fn storage_error(e: sqlx::Error) -> Response {
    tracing::warn!("service discovery: {e}");
    refused(StatusCode::INTERNAL_SERVER_ERROR, "storage")
}

/// `GET /api/host-inventory/hosts/:kind/:id/services`
pub async fn host_services(State(ctx): State<AppContext>, Path((kind, raw_id)): Path<(String, String)>) -> Response {
    let kind = match kind.as_str() {
        SSH => SSH,
        AGENT => AGENT,
        _ => return refused(StatusCode::BAD_REQUEST, "bad_kind"),
    };
    let id = match crate::util_parse::int_path("id", raw_id) {
        Ok(id) => id,
        Err(r) => return r,
    };
    let checks = match service_checks::list(&ctx.pool).await {
        Ok(c) => c,
        Err(e) => return storage_error(e),
    };
    match host_body(&ctx.pool, kind, id, &checks).await {
        Ok(Some(body)) => Json(body).into_response(),
        Ok(None) => refused(StatusCode::NOT_FOUND, "not_found"),
        Err(e) => storage_error(e),
    }
}

/// `GET /api/servers/services`
pub async fn all_services(State(ctx): State<AppContext>) -> Response {
    match list_body(&ctx.pool, ctx.settings.lite).await {
        Ok(body) => Json(body).into_response(),
        Err(e) => storage_error(e),
    }
}

#[cfg(test)]
#[path = "service_discovery_tests.rs"]
mod tests;
