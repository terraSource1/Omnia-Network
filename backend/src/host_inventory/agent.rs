// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Salvatore Lombardo (TerraSource)
//! `POST /api/endpoint/network` (part B): an Omnia agent sends its listening ports, its
//! established connections (process name and PID when it can see them) and, on Linux, the
//! packages its own package manager says have a security update waiting. Stored as the latest
//! snapshot of the agent in `host_ports`, `host_connections`, `host_security_updates` and
//! `host_inventory_meta` with `source_kind = "agent"` and `source_id` = the agent id.
//!
//! Authentication, switch and rate limit as every agent ingest route ([`AgentIdentity`], listed in
//! `endpoint_agents::AGENT_ROUTES`). Body at most 1 MiB. Everything in it is attacker data: items
//! that are not objects, with an unknown protocol, a port outside 0..=65535 or an empty name are
//! skipped; strings are cleaned and cut ([`parse::clean`]); lists are cut at the host caps (halved
//! under Lite) and marked truncated. Nothing here decides anything from that data.
//!
//! `security_updates` missing or null keeps the stored list (the agent queries its package
//! manager once a day and sends `null` until it has); an array replaces it. A report older than
//! the stored snapshot (a queued message delivered late) is accepted and not stored. A stored list
//! refreshes the agent's security update count of the vulnerability view
//! (`vuln::host_check::refresh_security_updates`).
//!
//! `server_checks` (session 20a-net, Linux agents): an object of the shape
//! [`super::server_checks::ServerFacts`] replaces the stored checks; missing, null or not an
//! object keeps them. Omnia decides what is to fix from it when it is read.

use super::parse::{clean, Connection, ListeningPort, Listing, OsRelease, SecurityUpdate, MAX_FIELD_CHARS};
use super::server_checks::{self, ServerFacts};
use super::{db, Caps, AGENT};
use crate::auth_routes::detail;
use crate::context::AppContext;
use crate::endpoint_agents::{rate_allows, AgentIdentity};
use crate::py_compat::internal_server_error;
use crate::util_time::now_secs;
use axum::body::Bytes;
use axum::extract::State;
use axum::http::StatusCode;
use axum::response::{IntoResponse, Response};
use axum::Json;
use serde_json::{json, Map, Value};
use sqlx::SqlitePool;

pub const NETWORK_PATH: &str = "/api/endpoint/network";
/// Request bodies at most (also the route's `DefaultBodyLimit`): 2000 connections, 500 ports and
/// 1000 updates fit well within it.
pub const BODY_LIMIT: usize = 1 << 20;
/// The agent sends once an hour; a backlog after a long time offline goes out in bursts.
const PER_MINUTE: u32 = 6;
const PROTOS: [&str; 4] = ["tcp", "tcp6", "udp", "udp6"];
const ADDR_MAX: usize = 64;
const STATE_MAX: usize = 32;
/// A `collected_at` this far in the future is taken as "now".
const CLOCK_SKEW_SECS: f64 = 300.0;

/// A report, cleaned and capped.
#[derive(Debug, Clone, PartialEq)]
pub struct NetworkReport {
    pub os: OsRelease,
    pub ports: Listing<ListeningPort>,
    pub connections: Listing<Connection>,
    /// `None`: not sent this time, the stored list stays.
    pub security_updates: Option<Listing<SecurityUpdate>>,
    /// `None`: not sent this time, the stored checks stay.
    pub server_checks: Option<ServerFacts>,
    /// UNIX seconds, never in the future.
    pub collected_at: f64,
}

fn text(item: &Map<String, Value>, key: &str, max: usize) -> String {
    clean(item.get(key).and_then(Value::as_str).unwrap_or(""), max)
}

fn optional_text(item: &Map<String, Value>, key: &str) -> Option<String> {
    Some(text(item, key, MAX_FIELD_CHARS)).filter(|s| !s.is_empty())
}

fn port(item: &Map<String, Value>, key: &str) -> Option<u16> {
    item.get(key).and_then(Value::as_u64).and_then(|p| u16::try_from(p).ok())
}

/// A PID: a positive integer that fits in 32 bits, else unknown.
fn pid(item: &Map<String, Value>) -> Option<u32> {
    item.get("pid").and_then(Value::as_u64).and_then(|p| u32::try_from(p).ok()).filter(|p| *p > 0)
}

fn proto(item: &Map<String, Value>) -> Option<&'static str> {
    let raw = item.get("proto").and_then(Value::as_str)?.trim().to_ascii_lowercase();
    PROTOS.iter().find(|p| **p == raw).copied()
}

/// Reads the array `key` of `root` with `item`: missing or null is empty, anything but an array is
/// refused; unreadable items are skipped and counted, items past `cap` cut and marked truncated
/// (also when the agent says it cut its own list in `<key>_truncated`).
fn listing<T>(root: &Map<String, Value>, key: &'static str, cap: usize, item: impl Fn(&Map<String, Value>) -> Option<T>) -> Result<Listing<T>, &'static str> {
    let items: &[Value] = match root.get(key) {
        None | Some(Value::Null) => &[],
        Some(Value::Array(items)) => items,
        Some(_) => return Err("lists must be arrays"),
    };
    let mut out = Listing { items: Vec::new(), truncated: root.get(&format!("{key}_truncated")).and_then(Value::as_bool).unwrap_or(false), skipped: 0 };
    for raw in items {
        match raw.as_object().and_then(&item) {
            Some(_) if out.items.len() >= cap => {
                out.truncated = true;
                break;
            }
            Some(parsed) => out.items.push(parsed),
            None => out.skipped += 1,
        }
    }
    Ok(out)
}

fn listening_port(item: &Map<String, Value>) -> Option<ListeningPort> {
    Some(ListeningPort { proto: proto(item)?.to_string(), addr: text(item, "addr", ADDR_MAX), port: port(item, "port")?, process: optional_text(item, "process"), pid: pid(item) })
}

fn connection(item: &Map<String, Value>) -> Option<Connection> {
    Some(Connection {
        proto: proto(item)?.to_string(),
        local_addr: text(item, "local_addr", ADDR_MAX),
        local_port: port(item, "local_port")?,
        remote_addr: text(item, "remote_addr", ADDR_MAX),
        remote_port: port(item, "remote_port")?,
        state: text(item, "state", STATE_MAX),
        process: optional_text(item, "process"),
        pid: pid(item),
    })
}

fn security_update(item: &Map<String, Value>) -> Option<SecurityUpdate> {
    let package = text(item, "package", MAX_FIELD_CHARS);
    (!package.is_empty()).then(|| SecurityUpdate {
        package,
        installed: text(item, "installed", MAX_FIELD_CHARS),
        available: text(item, "available", MAX_FIELD_CHARS),
        origin: text(item, "origin", MAX_FIELD_CHARS),
    })
}

/// `collected_at` from the agent: a finite positive time, "now" when missing or in the future.
fn collected_at(v: Option<&Value>, now: f64) -> f64 {
    match v.and_then(Value::as_f64).filter(|t| t.is_finite() && *t > 0.0) {
        Some(t) if t <= now + CLOCK_SKEW_SECS => t.min(now),
        _ => now,
    }
}

/// The body reduced to the shared types. Refused when it is not an object or a list is not an array.
pub fn parse_report(input: &Value, caps: Caps, now: f64) -> Result<NetworkReport, &'static str> {
    let Some(root) = input.as_object() else { return Err("body must be a JSON object") };
    let os = root.get("os").and_then(Value::as_object).map_or_else(OsRelease::default, |o| OsRelease {
        id: text(o, "id", 64),
        version_id: text(o, "version_id", 64),
        name: text(o, "name", MAX_FIELD_CHARS),
    });
    let security_updates = match root.get("security_updates") {
        None | Some(Value::Null) => None,
        Some(_) => Some(listing(root, "security_updates", caps.security_updates, security_update)?),
    };
    Ok(NetworkReport {
        os,
        ports: listing(root, "ports", caps.ports, listening_port)?,
        connections: listing(root, "connections", caps.connections, connection)?,
        security_updates,
        server_checks: root.get("server_checks").filter(|v| v.is_object()).and_then(server_checks::facts_from_json),
        collected_at: collected_at(root.get("collected_at"), now),
    })
}

/// `2026-11-11T10:00:00Z` (sorts as text, as every date of the inventory tables).
fn iso(secs: f64) -> String {
    chrono::DateTime::from_timestamp(secs as i64, 0).unwrap_or_default().format("%Y-%m-%dT%H:%M:%SZ").to_string()
}

/// The OS of an agent's inventory (`endpoint_inventory`, every 24 h) in the snapshot's fields:
/// id = the OS family, version = the OS version (else the kernel), name = the OS name. `None`
/// without an inventory or an OS name. Windows and macOS send no os-release in their network
/// report, so this is where their snapshot gets its OS (4f item 4).
pub fn os_from_inventory(inventory: &Value) -> Option<OsRelease> {
    let os = &inventory["os"];
    let field = |key: &str, max: usize| clean(os[key].as_str().unwrap_or(""), max);
    let name = field("name", MAX_FIELD_CHARS);
    if name.is_empty() {
        return None;
    }
    let version = Some(field("version", 64)).filter(|v| !v.is_empty()).unwrap_or_else(|| field("kernel", 64));
    Some(OsRelease { id: field("family", 64), version_id: version, name })
}

async fn inventory_os(conn: &mut sqlx::SqliteConnection, agent_id: i64) -> Option<OsRelease> {
    // the inventory table may not exist yet (no agent sent one): no OS from it
    let raw: Option<String> = sqlx::query_scalar("SELECT data_json FROM endpoint_inventory WHERE agent_id = ?").bind(agent_id).fetch_optional(&mut *conn).await.ok().flatten();
    os_from_inventory(&serde_json::from_str(&raw?).ok()?)
}

/// The OS the snapshot keeps: the report's os-release when sent; else the inventory's, unless the
/// stored one is an os-release of another id (a Linux `ubuntu` is never replaced by `linux`).
/// `None`: keep the stored fields.
fn chosen_os(report: &OsRelease, stored_id: Option<&str>, inventory: Option<OsRelease>) -> Option<OsRelease> {
    if !report.id.is_empty() {
        return Some(report.clone());
    }
    let inventory = inventory?;
    stored_id.is_none_or(|id| id.is_empty() || id == inventory.id).then_some(inventory)
}

/// Fills the snapshot's OS from the agent's inventory just stored (the inventory may arrive after
/// the network report), with the rule of [`chosen_os`]. Nothing when there is no snapshot yet.
pub async fn refresh_os_from_inventory(pool: &SqlitePool, agent_id: i64) -> Result<(), sqlx::Error> {
    if !db::schema_present(pool).await? {
        return Ok(());
    }
    let mut conn = pool.acquire().await?;
    let stored: Option<String> = sqlx::query_scalar("SELECT os_id FROM host_inventory_meta WHERE source_kind = ? AND source_id = ?")
        .bind(AGENT)
        .bind(agent_id)
        .fetch_optional(&mut *conn)
        .await?;
    let Some(stored) = stored else { return Ok(()) };
    let Some(os) = chosen_os(&OsRelease::default(), Some(&stored), inventory_os(&mut conn, agent_id).await) else { return Ok(()) };
    sqlx::query("UPDATE host_inventory_meta SET os_id = ?, os_version = ?, os_name = ? WHERE source_kind = ? AND source_id = ?")
        .bind(&os.id)
        .bind(&os.version_id)
        .bind(&os.name)
        .bind(AGENT)
        .bind(agent_id)
        .execute(&mut *conn)
        .await
        .map(|_| ())
}

/// Replaces agent `agent_id`'s snapshot in one transaction; false when a newer one is stored.
pub async fn store(pool: &SqlitePool, agent_id: i64, hostname: &str, report: &NetworkReport) -> Result<bool, sqlx::Error> {
    db::ensure_schema(pool).await?;
    let at = iso(report.collected_at);
    let mut tx = pool.begin().await?;
    let stored: Option<(String, String)> = sqlx::query_as("SELECT collected_at, os_id FROM host_inventory_meta WHERE source_kind = ? AND source_id = ?")
        .bind(AGENT)
        .bind(agent_id)
        .fetch_optional(&mut *tx)
        .await?;
    if stored.as_ref().is_some_and(|(s, _)| *s > at) {
        return Ok(false);
    }
    let inventory = if report.os.id.is_empty() { inventory_os(&mut tx, agent_id).await } else { None };
    let os = chosen_os(&report.os, stored.as_ref().map(|(_, id)| id.as_str()), inventory);
    for table in ["host_ports", "host_connections"] {
        sqlx::query(&format!("DELETE FROM {table} WHERE source_kind = ? AND source_id = ?")).bind(AGENT).bind(agent_id).execute(&mut *tx).await?;
    }
    for p in &report.ports.items {
        sqlx::query("INSERT INTO host_ports (source_kind, source_id, proto, addr, port, process, pid) VALUES (?, ?, ?, ?, ?, ?, ?)")
            .bind(AGENT)
            .bind(agent_id)
            .bind(&p.proto)
            .bind(&p.addr)
            .bind(p.port)
            .bind(&p.process)
            .bind(p.pid)
            .execute(&mut *tx)
            .await?;
    }
    for c in &report.connections.items {
        sqlx::query(
            "INSERT INTO host_connections (source_kind, source_id, proto, local_addr, local_port, remote_addr, remote_port, state, process, pid) \
             VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
        )
        .bind(AGENT)
        .bind(agent_id)
        .bind(&c.proto)
        .bind(&c.local_addr)
        .bind(c.local_port)
        .bind(&c.remote_addr)
        .bind(c.remote_port)
        .bind(&c.state)
        .bind(&c.process)
        .bind(c.pid)
        .execute(&mut *tx)
        .await?;
    }
    if let Some(updates) = &report.security_updates {
        sqlx::query("DELETE FROM host_security_updates WHERE source_kind = ? AND source_id = ?").bind(AGENT).bind(agent_id).execute(&mut *tx).await?;
        for u in &updates.items {
            sqlx::query("INSERT INTO host_security_updates (source_kind, source_id, package, installed, available, origin) VALUES (?, ?, ?, ?, ?, ?)")
                .bind(AGENT)
                .bind(agent_id)
                .bind(&u.package)
                .bind(&u.installed)
                .bind(&u.available)
                .bind(&u.origin)
                .execute(&mut *tx)
                .await?;
        }
    }
    if let Some(facts) = &report.server_checks {
        server_checks::store_facts(&mut tx, AGENT, agent_id, facts).await?;
    }
    // the OS fields from the report or the inventory (`chosen_os`), else kept; the update flag only with a list
    let os_set = os.is_some();
    let os = os.unwrap_or_default();
    sqlx::query(
        "INSERT INTO host_inventory_meta (source_kind, source_id, hostname, os_id, os_version, os_name, collected_at, \
         ports_truncated, connections_truncated, updates_truncated, last_error) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, NULL) \
         ON CONFLICT(source_kind, source_id) DO UPDATE SET hostname = excluded.hostname, \
         os_id = CASE WHEN ? THEN excluded.os_id ELSE os_id END, \
         os_version = CASE WHEN ? THEN excluded.os_version ELSE os_version END, \
         os_name = CASE WHEN ? THEN excluded.os_name ELSE os_name END, \
         collected_at = excluded.collected_at, ports_truncated = excluded.ports_truncated, \
         connections_truncated = excluded.connections_truncated, \
         updates_truncated = CASE WHEN ? THEN excluded.updates_truncated ELSE updates_truncated END, last_error = NULL",
    )
    .bind(AGENT)
    .bind(agent_id)
    .bind(hostname)
    .bind(&os.id)
    .bind(&os.version_id)
    .bind(&os.name)
    .bind(&at)
    .bind(report.ports.truncated)
    .bind(report.connections.truncated)
    .bind(report.security_updates.as_ref().is_some_and(|u| u.truncated))
    .bind(os_set)
    .bind(os_set)
    .bind(os_set)
    .bind(report.security_updates.is_some())
    .execute(&mut *tx)
    .await?;
    tx.commit().await?;
    Ok(true)
}

/// Removes agent `agent_id`'s snapshot (the agent row was deleted). Creates no table.
pub async fn delete_snapshot(pool: &SqlitePool, agent_id: i64) -> Result<(), sqlx::Error> {
    if !db::schema_present(pool).await? {
        return Ok(());
    }
    // a table added later (host_server_checks) exists once the inventory does
    db::ensure_schema(pool).await?;
    for table in ["host_inventory_meta", "host_packages", "host_ports", "host_connections", "host_security_updates", "host_server_checks"] {
        sqlx::query(&format!("DELETE FROM {table} WHERE source_kind = ? AND source_id = ?")).bind(AGENT).bind(agent_id).execute(pool).await?;
    }
    let mut conn = pool.acquire().await?;
    super::port_watch::forget(&mut conn, AGENT, agent_id).await?;
    Ok(())
}

/// `POST /api/endpoint/network` (agent token).
pub async fn post_network(State(ctx): State<AppContext>, agent: AgentIdentity, body: Bytes) -> Response {
    if !rate_allows(agent.agent_id, "network", PER_MINUTE, ctx.settings.lite) {
        return detail(StatusCode::TOO_MANY_REQUESTS, "rate_limited");
    }
    if body.len() > BODY_LIMIT {
        return detail(StatusCode::PAYLOAD_TOO_LARGE, "body_too_large");
    }
    let Ok(input) = serde_json::from_slice::<Value>(&body) else {
        return detail(StatusCode::UNPROCESSABLE_ENTITY, "body must be a JSON object");
    };
    let report = match parse_report(&input, Caps::for_profile(ctx.settings.lite), now_secs()) {
        Ok(r) => r,
        Err(why) => return detail(StatusCode::UNPROCESSABLE_ENTITY, why),
    };
    let stored = store(&ctx.pool, agent.agent_id, &agent.hostname, &report).await;
    // the vulnerability view counts the security updates apart (`vuln_assets.security_updates`);
    // the snapshot is stored either way
    if matches!(stored, Ok(true)) && report.security_updates.is_some() {
        if let Err(e) = crate::vuln::host_check::refresh_security_updates(&ctx.pool, AGENT, agent.agent_id).await {
            tracing::warn!("endpoint agent {}: security update count not refreshed: {e}", agent.agent_id);
        }
    }
    // session 20b-srv: the open ports compared with the previous report (only a report that sent its list)
    if matches!(stored, Ok(true)) && input.get("ports").is_some_and(Value::is_array) {
        let ip: Option<String> = sqlx::query_scalar("SELECT last_ip FROM endpoint_agents WHERE id = ?").bind(agent.agent_id).fetch_optional(&ctx.pool).await.ok().flatten();
        let server = super::port_watch::Server {
            kind: AGENT,
            id: agent.agent_id,
            name: agent.hostname.clone(),
            ip: super::port_watch::ip_of(ip.as_deref().unwrap_or("")),
            windows: agent.os == "windows",
        };
        super::port_watch::observe(&ctx, &server, &report.ports).await;
    }
    match stored {
        Ok(stored) => Json(json!({
            "status": "success",
            "agent_id": agent.agent_id,
            "stored": stored,
            "ports": report.ports.items.len(),
            "connections": report.connections.items.len(),
            "security_updates": report.security_updates.as_ref().map(|u| u.items.len()),
            "truncated": report.ports.truncated || report.connections.truncated || report.security_updates.as_ref().is_some_and(|u| u.truncated),
        }))
        .into_response(),
        Err(e) => {
            tracing::error!("endpoint agent {}: network snapshot not stored: {e}", agent.agent_id);
            internal_server_error()
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const NOW: f64 = 1_800_000_000.0;

    #[test]
    fn a_report_is_cleaned_and_bad_items_are_skipped() {
        let input = json!({
            "os": { "id": "ubuntu", "version_id": "24.04", "name": "Ubuntu 24.04.1 LTS" },
            "ports": [
                { "proto": "TCP", "addr": "0.0.0.0", "port": 22, "process": "sshd", "pid": 812 },
                { "proto": "udp6", "addr": "::", "port": 5353, "process": "", "pid": 0 },
                { "proto": "sctp", "addr": "0.0.0.0", "port": 9 },
                { "proto": "tcp", "addr": "0.0.0.0", "port": 70000 },
                "not an object",
            ],
            "connections": [
                { "proto": "tcp", "local_addr": "10.0.0.5", "local_port": 22, "remote_addr": "10.0.0.9", "remote_port": 50123,
                  "state": "ESTABLISHED", "process": "sshd\u{1b}[31m<b>", "pid": 4242 },
                { "proto": "tcp", "local_addr": "10.0.0.5", "local_port": 22 },
            ],
            "security_updates": [{ "package": "openssl", "installed": "3.0.13-0ubuntu3.4", "available": "3.0.13-0ubuntu3.5", "origin": "Ubuntu:24.04/noble-security" }, { "package": " " }],
            "collected_at": NOW + 10_000.0,
        });
        let r = parse_report(&input, Caps::FULL, NOW).unwrap();
        assert_eq!(r.os.id, "ubuntu");
        assert_eq!(r.ports.items.len(), 2);
        assert_eq!(r.ports.skipped, 3);
        assert_eq!(r.ports.items[0].proto, "tcp");
        assert_eq!((r.ports.items[1].process.as_deref(), r.ports.items[1].pid), (None, None), "an empty name and pid 0 are unknown, never invented");
        assert_eq!(r.connections.items.len(), 1);
        assert_eq!(r.connections.items[0].process.as_deref(), Some("sshd[31m<b>"), "control characters dropped, the rest stored and escaped on display");
        let updates = r.security_updates.unwrap();
        assert_eq!((updates.items.len(), updates.skipped), (1, 1));
        assert_eq!(r.collected_at, NOW, "a time in the future is now");
    }

    #[test]
    fn lists_are_cut_at_the_caps_and_long_text_is_cut() {
        let ports: Vec<Value> = (0..600).map(|i| json!({ "proto": "tcp", "addr": "x".repeat(500), "port": i, "process": "p".repeat(1000) })).collect();
        let r = parse_report(&json!({ "ports": ports, "connections_truncated": true }), Caps::FULL, NOW).unwrap();
        assert_eq!(r.ports.items.len(), 500);
        assert!(r.ports.truncated);
        assert!(r.connections.truncated, "the agent's own cut is kept");
        assert_eq!(r.ports.items[0].addr.chars().count(), ADDR_MAX);
        assert_eq!(r.ports.items[0].process.as_ref().unwrap().chars().count(), MAX_FIELD_CHARS);
        let lite = parse_report(&json!({ "ports": ports }), Caps::for_profile(true), NOW).unwrap();
        assert_eq!(lite.ports.items.len(), 250);
        assert!(r.security_updates.is_none(), "no list sent: the stored one stays");
    }

    #[test]
    fn a_body_that_is_not_an_object_or_a_list_that_is_not_an_array_is_refused() {
        assert!(parse_report(&json!([1, 2]), Caps::FULL, NOW).is_err());
        assert!(parse_report(&json!({ "ports": "22" }), Caps::FULL, NOW).is_err());
        assert!(parse_report(&json!({ "security_updates": {} }), Caps::FULL, NOW).is_err());
        assert!(parse_report(&json!({}), Caps::FULL, NOW).is_ok());
    }

    #[tokio::test]
    async fn server_checks_from_the_agent_are_stored_kept_and_evaluated() {
        let pool = SqlitePool::connect("sqlite::memory:").await.unwrap();
        let checks = json!({ "family": "deb", "firewall": "ufw", "fail2ban_active": false, "crowdsec_active": false, "auto_updates": true,
            "sshd": { "source": "sshd_t", "password_authentication": true, "permit_root_login": "no", "pubkey_authentication": true, "ports": [22] } });
        let first = parse_report(&json!({ "ports": [{ "proto": "tcp", "addr": "0.0.0.0", "port": 6379 }], "server_checks": checks, "collected_at": NOW - 10.0 }), Caps::FULL, NOW).unwrap();
        assert_eq!(first.server_checks.as_ref().map(|c| c.family.as_str()), Some("deb"));
        assert!(store(&pool, 9, "web", &first).await.unwrap());
        // a report without checks (or with a non-object) keeps the stored ones
        let second = parse_report(&json!({ "ports": [{ "proto": "tcp", "addr": "0.0.0.0", "port": 6379 }], "server_checks": "x", "collected_at": NOW }), Caps::FULL, NOW).unwrap();
        assert_eq!(second.server_checks, None);
        assert!(store(&pool, 9, "web", &second).await.unwrap());
        let report = server_checks::report_json(&pool, AGENT, 9, None).await.unwrap();
        let checks: Vec<(&str, &str)> = report["to_fix"].as_array().unwrap().iter().map(|f| (f["check"].as_str().unwrap(), f["severity"].as_str().unwrap())).collect();
        assert_eq!(checks, vec![("ssh_password_authentication", "high"), ("exposed_port", "high"), ("intrusion_ban", "medium")]);
        assert_eq!(report["to_fix"][1]["fix"], "sudo ufw deny 6379/tcp");
        delete_snapshot(&pool, 9).await.unwrap();
        assert_eq!(server_checks::report_json(&pool, AGENT, 9, None).await.unwrap(), Value::Null);
    }

    #[tokio::test]
    async fn the_snapshot_is_replaced_and_an_older_one_is_not_stored() {
        let pool = SqlitePool::connect("sqlite::memory:").await.unwrap();
        let first = parse_report(
            &json!({ "os": { "id": "debian", "version_id": "12" }, "ports": [{ "proto": "tcp", "addr": "0.0.0.0", "port": 22 }, { "proto": "tcp", "addr": "0.0.0.0", "port": 80 }],
                     "security_updates": [{ "package": "openssl" }], "collected_at": NOW - 100.0 }),
            Caps::FULL,
            NOW,
        )
        .unwrap();
        assert!(store(&pool, 7, "srv", &first).await.unwrap());
        let second = parse_report(&json!({ "ports": [{ "proto": "tcp", "addr": "0.0.0.0", "port": 443 }], "collected_at": NOW }), Caps::FULL, NOW).unwrap();
        assert!(store(&pool, 7, "srv", &second).await.unwrap());
        let ports: Vec<(i64,)> = sqlx::query_as("SELECT port FROM host_ports WHERE source_kind = 'agent' AND source_id = 7").fetch_all(&pool).await.unwrap();
        assert_eq!(ports, vec![(443,)]);
        let updates: (i64,) = sqlx::query_as("SELECT COUNT(*) FROM host_security_updates WHERE source_id = 7").fetch_one(&pool).await.unwrap();
        assert_eq!(updates.0, 1, "no list in the second report: the first one stays");
        let os: (String, String) = sqlx::query_as("SELECT os_id, os_version FROM host_inventory_meta WHERE source_id = 7").fetch_one(&pool).await.unwrap();
        assert_eq!(os, ("debian".into(), "12".into()), "no OS in the second report: the first one stays");
        assert!(!store(&pool, 7, "srv", &first).await.unwrap(), "a late, older report is not stored");
        delete_snapshot(&pool, 7).await.unwrap();
        let left: (i64,) = sqlx::query_as("SELECT COUNT(*) FROM host_ports").fetch_one(&pool).await.unwrap();
        assert_eq!(left.0, 0);
    }

    async fn meta_os(pool: &SqlitePool, id: i64) -> (String, String, String) {
        sqlx::query_as("SELECT os_id, os_version, os_name FROM host_inventory_meta WHERE source_kind = 'agent' AND source_id = ?").bind(id).fetch_one(pool).await.unwrap()
    }

    async fn put_inventory(pool: &SqlitePool, id: i64, os: Value) {
        crate::endpoint_inventory::ensure_tables(pool).await.unwrap();
        let inventory = crate::endpoint_inventory::parse_inventory(&json!({ "os": os }), NOW).unwrap();
        sqlx::query("INSERT OR REPLACE INTO endpoint_inventory (agent_id, data_json, updated_at) VALUES (?, ?, ?)").bind(id).bind(inventory.to_string()).bind(NOW).execute(pool).await.unwrap();
    }

    #[tokio::test]
    async fn a_windows_snapshot_takes_its_os_from_the_inventory() {
        let pool = SqlitePool::connect("sqlite::memory:").await.unwrap();
        let ports = json!({ "ports": [{ "proto": "tcp", "addr": "0.0.0.0", "port": 3389 }], "collected_at": NOW - 50.0 });
        // the network report comes first: no OS yet
        assert!(store(&pool, 17, "WIN-EXAMPLE0001", &parse_report(&ports, Caps::FULL, NOW).unwrap()).await.unwrap());
        assert_eq!(meta_os(&pool, 17).await, (String::new(), String::new(), String::new()));
        // the inventory fills it at once
        put_inventory(&pool, 17, json!({ "family": "windows", "name": "Windows Server 2025 Standard Evaluation", "version": "", "kernel": "26100" })).await;
        refresh_os_from_inventory(&pool, 17).await.unwrap();
        assert_eq!(meta_os(&pool, 17).await, ("windows".into(), "26100".into(), "Windows Server 2025 Standard Evaluation".into()));
        // the next report keeps it and follows an upgrade of the inventory
        put_inventory(&pool, 17, json!({ "family": "windows", "name": "Windows Server 2025 Standard", "version": "10.0.26100", "kernel": "26100" })).await;
        let later = json!({ "ports": [], "collected_at": NOW });
        assert!(store(&pool, 17, "WIN-EXAMPLE0001", &parse_report(&later, Caps::FULL, NOW).unwrap()).await.unwrap());
        assert_eq!(meta_os(&pool, 17).await, ("windows".into(), "10.0.26100".into(), "Windows Server 2025 Standard".into()));
        // no inventory, no snapshot: nothing to do
        refresh_os_from_inventory(&pool, 99).await.unwrap();
    }

    #[tokio::test]
    async fn a_linux_os_release_is_never_replaced_by_the_inventory() {
        let pool = SqlitePool::connect("sqlite::memory:").await.unwrap();
        put_inventory(&pool, 5, json!({ "family": "linux", "name": "Ubuntu 24.04.1 LTS", "version": "24.04" })).await;
        let first = json!({ "os": { "id": "ubuntu", "version_id": "24.04", "name": "Ubuntu 24.04.1 LTS" }, "collected_at": NOW - 50.0 });
        assert!(store(&pool, 5, "web", &parse_report(&first, Caps::FULL, NOW).unwrap()).await.unwrap());
        let without_os = json!({ "ports": [], "collected_at": NOW });
        assert!(store(&pool, 5, "web", &parse_report(&without_os, Caps::FULL, NOW).unwrap()).await.unwrap());
        refresh_os_from_inventory(&pool, 5).await.unwrap();
        assert_eq!(meta_os(&pool, 5).await, ("ubuntu".into(), "24.04".into(), "Ubuntu 24.04.1 LTS".into()));
        // a Linux agent whose report never had an os-release gets the inventory's
        let none = json!({ "ports": [], "collected_at": NOW });
        put_inventory(&pool, 6, json!({ "family": "linux", "name": "Debian GNU/Linux 13 (trixie)", "version": "13" })).await;
        assert!(store(&pool, 6, "db", &parse_report(&none, Caps::FULL, NOW).unwrap()).await.unwrap());
        assert_eq!(meta_os(&pool, 6).await, ("linux".into(), "13".into(), "Debian GNU/Linux 13 (trixie)".into()));
    }

    #[test]
    fn the_inventory_os_needs_a_name() {
        assert_eq!(os_from_inventory(&json!({ "os": { "family": "windows", "name": "" } })), None);
        assert_eq!(os_from_inventory(&Value::Null), None);
        let os = os_from_inventory(&json!({ "os": { "family": "macos", "name": "macOS 15.1", "version": "15.1" } })).unwrap();
        assert_eq!((os.id.as_str(), os.version_id.as_str()), ("macos", "15.1"));
        assert_eq!(chosen_os(&OsRelease::default(), Some("ubuntu"), Some(os.clone())), None);
        assert_eq!(chosen_os(&OsRelease::default(), Some(""), Some(os.clone())), Some(os.clone()));
        assert_eq!(chosen_os(&OsRelease::default(), None, None), None);
    }
}
