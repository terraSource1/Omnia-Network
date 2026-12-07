// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Salvatore Lombardo (TerraSource)
//! New open port alert (session 20b-srv, part D): the listening ports of a server compared between
//! two readings, from the SSH inventory (`collect`) and from the Omnia agent (`agent`) alike.
//!
//! - Only externally reachable ports count: a socket bound to a loopback address is left out; a
//!   port is `proto/port` with `tcp6`/`udp6` folded into `tcp`/`udp`.
//! - The set of the previous reading is stored per server (`host_port_watch`). The first reading
//!   of a server only stores it: nothing is "new" on a server seen for the first time.
//! - A reading whose port list was cut (`truncated`) or not read is not compared and not stored.
//! - A new port is an event `opened` in `host_port_events` and, unless the same port of the same
//!   server was alerted within `REALERT_SECS`, part of one threat `SERVER_NEW_OPEN_PORT` per
//!   reading (the Threat centre, the open pages, the e-mail and the alert channels as for every
//!   threat; `record_threat` merges it into a threat of the same type still open for that address).
//!   A port that is gone is an event `closed`, never an alert. At most `MAX_EVENTS_PER_HOST` events
//!   are kept per server.
//!
//! - Windows (agents on Windows, session 4f D6): the ports that change at every boot are not
//!   watched: UDP sockets in the dynamic range (49152-65535) and the UDP client sockets of DHCPv6,
//!   mDNS and LLMNR (546, 5353, 5355), and the TCP ports of the dynamic range owned by a Windows
//!   system process (`services.exe`, `lsass.exe`, `wininit.exe`, `svchost.exe`, `spoolsv.exe`,
//!   `System`: RPC endpoints). Another process listening in the dynamic range is compared by its
//!   name: it is new only when the previous reading had no dynamic port of that process (stored as
//!   `tcp/50123@app.exe`). Fixed ports are compared by number as on Linux.
//!
//! Process names come from the server: cleaned, capped, shown escaped.

use super::parse::{clean, ListeningPort, Listing, MAX_FIELD_CHARS};
use crate::context::AppContext;
use crate::server_msg::Msg;
use crate::threats::NewThreat;
use crate::util_time::now_iso;
use sqlx::{SqliteConnection, SqlitePool};
use std::collections::BTreeMap;
use std::net::IpAddr;

pub const THREAT_TYPE: &str = "SERVER_NEW_OPEN_PORT";
/// The same port of the same server is alerted again only after this long.
pub const REALERT_SECS: i64 = 24 * 3600;
pub const MAX_EVENTS_PER_HOST: i64 = 200;
/// Ports named in one threat message; the rest are counted.
const MAX_PORTS_IN_MESSAGE: usize = 10;
/// First port of the Windows dynamic (ephemeral) range.
pub const WINDOWS_DYNAMIC_FIRST: u16 = 49152;
/// UDP client sockets Windows keeps on fixed ports: DHCPv6 client, mDNS, LLMNR.
pub const WINDOWS_UDP_CLIENT_PORTS: [u16; 3] = [546, 5353, 5355];
/// Windows system processes whose dynamic-range TCP ports (RPC endpoints) change at every boot.
pub const WINDOWS_SYSTEM_PROCESSES: [&str; 6] = ["services.exe", "lsass.exe", "wininit.exe", "svchost.exe", "spoolsv.exe", "system"];
pub const OPENED: &str = "opened";
pub const CLOSED: &str = "closed";

/// `(proto, port)` with `proto` `tcp` or `udp`.
pub type PortKey = (String, u16);

/// The server a reading belongs to.
#[derive(Debug, Clone)]
pub struct Server {
    pub kind: &'static str,
    pub id: i64,
    pub name: String,
    /// Its address when it is an IP (the threat's source address), else empty.
    pub ip: String,
    /// A Windows host: the boot-time ports are left out (module comment).
    pub windows: bool,
}

/// What changed between two readings.
#[derive(Debug, Default, Clone, PartialEq)]
pub struct Change {
    /// The first reading of the server: stored as the baseline only, nothing compared.
    pub baseline: bool,
    pub opened: Vec<(PortKey, Option<String>)>,
    pub closed: Vec<PortKey>,
    /// The opened ports that were alerted (not alerted again within `REALERT_SECS`).
    pub alerted: Vec<PortKey>,
}

/// Whether a listening address can be reached from another machine (not loopback).
pub fn externally_reachable(addr: &str) -> bool {
    let a = addr.trim().trim_start_matches('[').trim_end_matches(']');
    let a = a.split('%').next().unwrap_or("");
    if a.eq_ignore_ascii_case("localhost") {
        return false;
    }
    match a.parse::<IpAddr>() {
        Ok(IpAddr::V4(v4)) => !v4.is_loopback(),
        Ok(IpAddr::V6(v6)) => !v6.is_loopback() && !v6.to_ipv4_mapped().is_some_and(|m| m.is_loopback()),
        // `*`, empty or a name: bound to every address or one we cannot tell; counted
        Err(_) => true,
    }
}

fn family(proto: &str) -> Option<&'static str> {
    match proto {
        "tcp" | "tcp6" => Some("tcp"),
        "udp" | "udp6" => Some("udp"),
        _ => None,
    }
}

/// The externally reachable ports of a listing, with the first process name seen for each.
pub fn external_ports(items: &[ListeningPort]) -> BTreeMap<PortKey, Option<String>> {
    let mut out: BTreeMap<PortKey, Option<String>> = BTreeMap::new();
    for p in items {
        let Some(proto) = family(&p.proto) else { continue };
        if p.port == 0 || !externally_reachable(&p.addr) {
            continue;
        }
        let process = p.process.as_deref().map(|n| clean(n, MAX_FIELD_CHARS)).filter(|n| !n.is_empty());
        let entry = out.entry((proto.to_string(), p.port)).or_insert(None);
        if entry.is_none() {
            *entry = process;
        }
    }
    out
}

/// A process name without its folder, lower case.
fn process_base(name: &str) -> String {
    name.trim().rsplit(['\\', '/']).next().unwrap_or("").trim().to_ascii_lowercase()
}

pub fn is_windows_system_process(name: &str) -> bool {
    WINDOWS_SYSTEM_PROCESSES.contains(&process_base(name).as_str())
}

/// A Windows port that changes at every boot and is never watched (module comment).
pub fn windows_transient(proto: &str, port: u16, process: Option<&str>) -> bool {
    match proto {
        "udp" => port >= WINDOWS_DYNAMIC_FIRST || WINDOWS_UDP_CLIENT_PORTS.contains(&port),
        "tcp" => port >= WINDOWS_DYNAMIC_FIRST && process.is_some_and(is_windows_system_process),
        _ => false,
    }
}

/// The watched ports of a listing: the externally reachable ones, without the Windows boot-time
/// ports on a Windows host.
pub fn watched_ports(items: &[ListeningPort], windows: bool) -> BTreeMap<PortKey, Option<String>> {
    let mut ports = external_ports(items);
    if windows {
        ports.retain(|(proto, port), process| !windows_transient(proto, *port, process.as_deref()));
    }
    ports
}

/// A Windows dynamic-range TCP port with its process name: compared by the process.
fn by_process(windows: bool, (proto, port): &PortKey, process: Option<&str>) -> Option<(&'static str, String)> {
    let name = process.map(process_base).filter(|n| !n.is_empty())?;
    (windows && proto == "tcp" && *port >= WINDOWS_DYNAMIC_FIRST).then_some(("tcp", name))
}

/// Whether `key` (with `process`) is still in `other`: the same port, or on Windows a dynamic-range
/// TCP port of the same process.
fn present(other: &BTreeMap<PortKey, Option<String>>, key: &PortKey, process: Option<&str>, windows: bool) -> bool {
    if other.contains_key(key) {
        return true;
    }
    let Some(wanted) = by_process(windows, key, process) else { return false };
    other.iter().any(|(k, p)| by_process(windows, k, p.as_deref()).as_ref() == Some(&wanted))
}

/// The difference of two readings (opened in port order, closed in port order).
pub fn diff(
    previous: &BTreeMap<PortKey, Option<String>>,
    current: &BTreeMap<PortKey, Option<String>>,
    windows: bool,
) -> (Vec<(PortKey, Option<String>)>, Vec<PortKey>) {
    let opened = current.iter().filter(|(k, p)| !present(previous, k, p.as_deref(), windows)).map(|(k, p)| (k.clone(), p.clone())).collect();
    let closed = previous.iter().filter(|(k, p)| !present(current, k, p.as_deref(), windows)).map(|(k, _)| k.clone()).collect();
    (opened, closed)
}

fn key_text((proto, port): &PortKey) -> String {
    format!("{proto}/{port}")
}

/// The stored text of a watched port: `tcp/22`, on Windows `tcp/50123@app.exe` for a dynamic
/// port with its process.
fn stored_text(key: &PortKey, process: Option<&str>, windows: bool) -> String {
    match by_process(windows, key, process) {
        Some((_, name)) => format!("{}@{name}", key_text(key)),
        None => key_text(key),
    }
}

fn parse_key(text: &str) -> Option<(PortKey, Option<String>)> {
    let (proto, rest) = text.split_once('/')?;
    let (port, process) = match rest.split_once('@') {
        Some((port, process)) => (port, Some(process.to_string()).filter(|p| !p.is_empty())),
        None => (rest, None),
    };
    Some(((family(proto)?.to_string(), port.parse().ok().filter(|p| *p > 0)?), process))
}

const SCHEMA: [&str; 3] = [
    "CREATE TABLE IF NOT EXISTS host_port_watch (source_kind TEXT NOT NULL, source_id INTEGER NOT NULL, ports TEXT NOT NULL, \
     updated_at TEXT NOT NULL, PRIMARY KEY (source_kind, source_id))",
    "CREATE TABLE IF NOT EXISTS host_port_events (id INTEGER PRIMARY KEY AUTOINCREMENT, source_kind TEXT NOT NULL, \
     source_id INTEGER NOT NULL, proto TEXT NOT NULL, port INTEGER NOT NULL, event TEXT NOT NULL, process TEXT, at TEXT NOT NULL, \
     alerted INTEGER NOT NULL DEFAULT 0)",
    "CREATE INDEX IF NOT EXISTS idx_host_port_events_host ON host_port_events (source_kind, source_id, id)",
];

pub async fn ensure_tables(pool: &SqlitePool) -> Result<(), sqlx::Error> {
    for statement in SCHEMA {
        sqlx::query(statement).execute(pool).await?;
    }
    Ok(())
}

async fn table_exists(conn: &mut SqliteConnection, name: &str) -> Result<bool, sqlx::Error> {
    let found: Option<i64> = sqlx::query_scalar("SELECT 1 FROM sqlite_master WHERE type = 'table' AND name = ?").bind(name).fetch_optional(&mut *conn).await?;
    Ok(found.is_some())
}

/// Forgets a server's stored set and events (host deleted or moved to another address), inside
/// the caller's transaction. Creates no table.
pub async fn forget(conn: &mut SqliteConnection, kind: &str, id: i64) -> Result<(), sqlx::Error> {
    for table in ["host_port_watch", "host_port_events"] {
        if table_exists(conn, table).await? {
            sqlx::query(&format!("DELETE FROM {table} WHERE source_kind = ? AND source_id = ?")).bind(kind).bind(id).execute(&mut *conn).await?;
        }
    }
    Ok(())
}

/// Compares a reading with the stored set, stores the new set and the events. `None`: the
/// listing was cut, nothing compared or stored.
pub async fn compare_and_store(pool: &SqlitePool, server: &Server, ports: &Listing<ListeningPort>) -> Result<Option<Change>, sqlx::Error> {
    if ports.truncated {
        return Ok(None);
    }
    ensure_tables(pool).await?;
    let current = watched_ports(&ports.items, server.windows);
    let now = now_iso();
    let mut tx = pool.begin().await?;
    let stored: Option<String> = sqlx::query_scalar("SELECT ports FROM host_port_watch WHERE source_kind = ? AND source_id = ?")
        .bind(server.kind)
        .bind(server.id)
        .fetch_optional(&mut *tx)
        .await?;
    let text: Vec<String> = current.iter().map(|(k, p)| stored_text(k, p.as_deref(), server.windows)).collect();
    sqlx::query(
        "INSERT INTO host_port_watch (source_kind, source_id, ports, updated_at) VALUES (?, ?, ?, ?) \
         ON CONFLICT(source_kind, source_id) DO UPDATE SET ports = excluded.ports, updated_at = excluded.updated_at",
    )
    .bind(server.kind)
    .bind(server.id)
    .bind(serde_json::to_string(&text).unwrap_or_else(|_| "[]".into()))
    .bind(&now)
    .execute(&mut *tx)
    .await?;
    let Some(stored) = stored else {
        tx.commit().await?;
        return Ok(Some(Change { baseline: true, ..Change::default() }));
    };
    let previous: BTreeMap<PortKey, Option<String>> = serde_json::from_str::<Vec<String>>(&stored).unwrap_or_default().iter().filter_map(|t| parse_key(t)).collect();
    let (opened, closed) = diff(&previous, &current, server.windows);
    let since = (chrono::Utc::now() - chrono::Duration::seconds(REALERT_SECS)).format("%Y-%m-%dT%H:%M:%SZ").to_string();
    let mut alerted = Vec::new();
    for ((proto, port), process) in &opened {
        let recent: Option<i64> = sqlx::query_scalar(
            "SELECT 1 FROM host_port_events WHERE source_kind = ? AND source_id = ? AND proto = ? AND port = ? AND event = ? AND alerted = 1 AND at >= ? LIMIT 1",
        )
        .bind(server.kind)
        .bind(server.id)
        .bind(proto)
        .bind(i64::from(*port))
        .bind(OPENED)
        .bind(&since)
        .fetch_optional(&mut *tx)
        .await?;
        let alert = recent.is_none();
        insert_event(&mut tx, server, proto, *port, OPENED, process.as_deref(), &now, alert).await?;
        if alert {
            alerted.push((proto.clone(), *port));
        }
    }
    for (proto, port) in &closed {
        insert_event(&mut tx, server, proto, *port, CLOSED, None, &now, false).await?;
    }
    if !opened.is_empty() || !closed.is_empty() {
        sqlx::query(
            "DELETE FROM host_port_events WHERE source_kind = ?1 AND source_id = ?2 AND id NOT IN \
             (SELECT id FROM host_port_events WHERE source_kind = ?1 AND source_id = ?2 ORDER BY id DESC LIMIT ?3)",
        )
        .bind(server.kind)
        .bind(server.id)
        .bind(MAX_EVENTS_PER_HOST)
        .execute(&mut *tx)
        .await?;
    }
    tx.commit().await?;
    Ok(Some(Change { baseline: false, opened, closed, alerted }))
}

#[allow(clippy::too_many_arguments)]
async fn insert_event(conn: &mut SqliteConnection, server: &Server, proto: &str, port: u16, event: &str, process: Option<&str>, at: &str, alerted: bool) -> Result<(), sqlx::Error> {
    sqlx::query("INSERT INTO host_port_events (source_kind, source_id, proto, port, event, process, at, alerted) VALUES (?, ?, ?, ?, ?, ?, ?, ?)")
        .bind(server.kind)
        .bind(server.id)
        .bind(proto)
        .bind(i64::from(port))
        .bind(event)
        .bind(process)
        .bind(at)
        .bind(alerted)
        .execute(&mut *conn)
        .await
        .map(|_| ())
}

/// The threat of the ports alerted in one reading.
pub fn threat(server: &Server, change: &Change) -> Option<NewThreat> {
    if change.alerted.is_empty() {
        return None;
    }
    let named: Vec<String> = change
        .alerted
        .iter()
        .take(MAX_PORTS_IN_MESSAGE)
        .map(|key| {
            let process = change.opened.iter().find(|(k, _)| k == key).and_then(|(_, p)| p.clone());
            match process {
                Some(p) => format!("{} ({p})", key_text(key)),
                None => key_text(key),
            }
        })
        .collect();
    let more = change.alerted.len().saturating_sub(MAX_PORTS_IN_MESSAGE);
    let ports = if more > 0 { format!("{} +{more}", named.join(", ")) } else { named.join(", ") };
    let name = clean(&server.name, MAX_FIELD_CHARS);
    Some(NewThreat {
        threat_type: THREAT_TYPE.into(),
        source_ip: server.ip.clone(),
        details: format!("New open port on server {name}: {ports}"),
        details_msg: Some(Msg::new("server_extras.new_port").with("server", name.as_str()).with("ports", ports.as_str()).with("kind", server.kind).with("id", server.id)),
        severity: "MEDIUM".into(),
        hostname: Some(name),
        // a finding of Omnia's own reading of the server, not an attacker: the safe-list does not apply
        scan_finding: true,
        ..Default::default()
    })
}

/// The address of a server when it is an IP, else empty.
pub fn ip_of(address: &str) -> String {
    let a = address.trim().trim_start_matches('[').trim_end_matches(']');
    a.parse::<IpAddr>().map(|ip| ip.to_string()).unwrap_or_default()
}

/// Compares, stores and alerts; failures are only logged (the reading itself was stored).
pub async fn observe(ctx: &AppContext, server: &Server, ports: &Listing<ListeningPort>) {
    let change = match compare_and_store(&ctx.pool, server, ports).await {
        Ok(Some(change)) => change,
        Ok(None) => return,
        Err(e) => {
            tracing::warn!("port watch {} {}: not compared: {e}", server.kind, server.id);
            return;
        }
    };
    if let Some(threat) = threat(server, &change) {
        tracing::info!("port watch {} {}: {} new open port(s)", server.kind, server.id, change.alerted.len());
        ctx.threats.record_quietly(threat).await;
    }
}

#[cfg(test)]
#[path = "port_watch_tests.rs"]
mod tests;
