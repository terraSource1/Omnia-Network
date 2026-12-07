// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Salvatore Lombardo (TerraSource)
//! `GET /api/servers/overview` (Read, session 20b-srv B): one list of every server Omnia knows,
//! whatever reports it:
//! - `node`: this machine (`local`) and the servers of the Python server agent (`server_nodes.rs`);
//! - `agent`: the Omnia agents (not revoked). Linux, and Windows whose OS name says "Server", are
//!   servers; the other agents are PCs, listed only with `?pcs=1`;
//! - `ssh`: the hosts of the SSH inventory read without an agent.
//!
//! Each row: source, id, name, site, ip, os, kind (`server`/`pc`), status (`online`/`offline`/
//! `unknown`, from the last sign of life of its source), the latest CPU/RAM/disk % and load
//! (`metrics_store::latest` on `srv:<source>:<id>` of the last 24 h, `null` when never measured;
//! a node without history yet shows its last push, this machine is read now), the open alerts
//! (active threats naming the server, else of its address; Omnia's own login and self-defence
//! threats never count, see [`alerts_per_row`]) and the link to its detail. Nothing is estimated: a value that
//! was not measured is `null`. At most `MAX_ROWS` rows per source (fewer under the lite profile).

use crate::context::AppContext;
use crate::server_history::{target, ServerSource};
use crate::util_time::now_secs;
use axum::extract::{Query, State};
use axum::response::{IntoResponse, Response};
use axum::Json;
use serde_json::{json, Map, Value};
use sqlx::{Row, SqlitePool};
use std::collections::HashMap;

/// Rows per source at most (normal and lite profile).
pub const MAX_ROWS: i64 = 1000;
pub const MAX_ROWS_LITE: i64 = 250;
/// The metrics a row shows: (answer key, `server_history` metric).
pub const METRICS: [(&str, &str); 4] = [("cpu", "cpu.percent"), ("mem", "mem.percent"), ("disk", "disk.percent"), ("load1", "load.1")];
/// Values older than this are not shown as the latest.
const LATEST_WINDOW_SECS: f64 = 86_400.0;
/// A PC's agent is online while its last contact is younger than this (as the endpoint pages
/// say); a server's agent while it missed fewer than 3 heartbeats (`server_history::silent`, 4f D8).
const AGENT_ONLINE_SECS: f64 = crate::endpoint_inventory::ONLINE_SECS;
/// An SSH host read for performance (every few minutes) is online while its last reading is
/// younger than this (3 missed readings of 5 minutes).
const SSH_PERF_ONLINE_SECS: f64 = 15.0 * 60.0;
/// A /metrics CPU reading of this machine older than this is not shown.
const LOCAL_CPU_MAX_AGE_SECS: f64 = 120.0;
const MAX_ALERT_ADDRESSES: i64 = 10_000;

fn max_rows(lite: bool) -> i64 {
    if lite { MAX_ROWS_LITE } else { MAX_ROWS }
}

/// Server or PC, from the agent's OS family and its OS name.
pub fn agent_kind(family: &str, os_name: &str) -> &'static str {
    let family = family.trim().to_ascii_lowercase();
    if family == "linux" || (family == "windows" && os_name.to_ascii_lowercase().contains("server")) {
        "server"
    } else {
        "pc"
    }
}

/// Online while `last_seen` is younger than `window`; unknown when never seen.
pub fn status_by_age(last_seen: Option<f64>, now: f64, window: f64) -> &'static str {
    match last_seen {
        None => "unknown",
        Some(at) if now - at < window => "online",
        Some(_) => "offline",
    }
}

/// An SSH host: disabled is unknown; with performance readings, online while the last is recent;
/// otherwise from its inventory collections: the last attempt failed is offline, a successful one
/// within two collection intervals is online, never collected is unknown.
pub fn ssh_status(enabled: bool, measured_at: Option<f64>, attempt_at: Option<f64>, failed: bool, interval_secs: f64, now: f64) -> &'static str {
    if !enabled {
        return "unknown";
    }
    if measured_at.is_some() {
        return status_by_age(measured_at, now, SSH_PERF_ONLINE_SECS);
    }
    match attempt_at {
        None => "unknown",
        Some(_) if failed => "offline",
        Some(at) => status_by_age(Some(at), now, 2.0 * interval_secs),
    }
}

fn number(v: Option<f64>) -> Value {
    v.filter(|x| x.is_finite()).map_or(Value::Null, |x| json!((x * 10.0).round() / 10.0))
}

/// The latest stored values of a server (24 h) and the newest minute among them.
async fn latest_metrics(pool: &SqlitePool, source: ServerSource, id: &str, now: f64) -> (Map<String, Value>, Option<f64>) {
    let target = target(source, id);
    let mut out = Map::new();
    let mut newest: Option<f64> = None;
    for (key, metric) in METRICS {
        let found = crate::metrics_store::latest(pool, &target, metric, now - LATEST_WINDOW_SECS).await;
        if let Some((at, _)) = found {
            newest = Some(newest.map_or(at, |n| n.max(at)));
        }
        out.insert(key.into(), number(found.map(|(_, v)| v)));
    }
    (out, newest)
}

fn measured(metrics: &Map<String, Value>) -> bool {
    metrics.values().any(|v| !v.is_null())
}

/// What a node's last push measured (`hardware` of the Python agent), for a node without history.
pub fn push_metrics(telemetry: &Value) -> Map<String, Value> {
    let hw = &telemetry["hardware"];
    let mut out = Map::new();
    out.insert("cpu".into(), number(hw["cpu_overall_pct"].as_f64()));
    out.insert("mem".into(), number(hw["memory"]["percent"].as_f64()));
    out.insert("disk".into(), number(hw["disk"]["percent"].as_f64()));
    out.insert("load1".into(), number(telemetry["load"]["1"].as_f64().or_else(|| hw["load_avg"][0].as_f64())));
    out
}

fn load_average_1() -> Option<f64> {
    let text = std::fs::read_to_string("/proc/loadavg").ok()?;
    text.split_whitespace().next()?.parse().ok()
}

/// This machine, read now: RAM, root disk and load; the CPU of the server page's last reading.
fn local_metrics(now: f64) -> Map<String, Value> {
    let mem = crate::sysmetrics::memory();
    let disk = crate::sysmetrics::disk_usage("/");
    let mut out = Map::new();
    out.insert("cpu".into(), number(crate::server_monitor_routes::recent_local_cpu(now, LOCAL_CPU_MAX_AGE_SECS)));
    out.insert("mem".into(), number((mem.total > 0.0).then_some(mem.percent)));
    out.insert("disk".into(), number(disk.filter(|d| d.total > 0.0).map(|d| d.percent)));
    out.insert("load1".into(), number(load_average_1()));
    out
}

/// Threats about Omnia itself (its logins, its traps, its WAF, its MCP and AI guards): the
/// address is a client of Omnia, never the server that happens to share it (a laptop behind the
/// same NAT as a server, 4f D2), so they are never counted on a server.
pub const SELF_DEFENSE_THREATS: [&str; 6] =
    [crate::login_defense::NEW_IP_THREAT, "BRUTE_FORCE_ATTACK", "MCP_AUTH_LOCKOUT", "CANARY_TRAP_TRIGGERED", "WEB_EXPLOIT_ATTEMPT", "AI_PROMPT_INJECTION_BLOCKED"];

/// Active threats grouped by (source address, host name), Omnia's own threats left out.
async fn open_alerts(pool: &SqlitePool) -> Vec<(String, String, i64)> {
    let excluded = SELF_DEFENSE_THREATS.iter().map(|t| format!("'{t}'")).collect::<Vec<_>>().join(", ");
    let sql = format!(
        "SELECT COALESCE(source_ip, ''), COALESCE(hostname, ''), COUNT(*) FROM Network_Threats WHERE status = 'active' \
         AND threat_type NOT IN ({excluded}) GROUP BY 1, 2 LIMIT {MAX_ALERT_ADDRESSES}"
    );
    sqlx::query_as::<_, (String, String, i64)>(&sql).fetch_all(pool).await.unwrap_or_default()
}

fn same_name(a: &str, b: &str) -> bool {
    let (a, b) = (a.trim(), b.trim());
    !a.is_empty() && a.eq_ignore_ascii_case(b)
}

/// The open alerts of every row, in row order: a threat whose host name is a server's name (or
/// its history target `srv:<source>:<id>`) counts on that server only; the others count on the
/// servers of their source address.
pub fn alerts_per_row(rows: &[(String, String, String)], groups: &[(String, String, i64)]) -> Vec<i64> {
    let mut out = vec![0i64; rows.len()];
    for (ip, host, count) in groups {
        let named: Vec<usize> = rows.iter().enumerate().filter(|(_, (name, target, _))| same_name(host, name) || same_name(host, target)).map(|(i, _)| i).collect();
        let matched: Vec<usize> = if named.is_empty() {
            let ip = ip.trim();
            if ip.is_empty() {
                continue;
            }
            rows.iter().enumerate().filter(|(_, (_, _, row_ip))| row_ip.trim() == ip).map(|(i, _)| i).collect()
        } else {
            named
        };
        for i in matched {
            out[i] += count;
        }
    }
    out
}

struct ServerRow {
    source: ServerSource,
    id: String,
    name: String,
    site: String,
    ip: String,
    os: String,
    kind: &'static str,
    status: &'static str,
    last_seen: Option<f64>,
    metrics: Map<String, Value>,
    measured_at: Option<f64>,
    link: Value,
}

impl ServerRow {
    fn to_json(&self, alerts: i64) -> Value {
        json!({
            "source": self.source.as_str(), "id": self.id, "name": self.name, "site": self.site, "ip": self.ip,
            "os": self.os, "kind": self.kind, "status": self.status, "last_seen": self.last_seen,
            "metrics": self.metrics, "measured_at": self.measured_at,
            "alerts": alerts, "link": self.link,
        })
    }
}

fn text(v: &Value) -> String {
    match v {
        Value::String(s) => s.clone(),
        Value::Null => String::new(),
        other => other.to_string(),
    }
}

async fn node_rows(ctx: &AppContext, now: f64, max: i64) -> Vec<ServerRow> {
    let mut rows = Vec::new();
    for (id, node) in crate::server_monitor_routes::known_nodes(&ctx.pool).await.into_iter().take(max as usize + 1) {
        let local = node["type"] != "remote";
        let last_seen = node["last_seen"].as_f64();
        let (metrics, measured_at, status, os) = if local {
            (local_metrics(now), Some(now), "online", crate::sysmetrics::os_label().to_string())
        } else {
            let telemetry = crate::server_monitor_routes::last_telemetry(&id);
            let (mut metrics, mut at) = latest_metrics(&ctx.pool, ServerSource::Node, &id, now).await;
            if !measured(&metrics) {
                if let Some(t) = &telemetry {
                    metrics = push_metrics(t);
                    at = measured(&metrics).then_some(last_seen).flatten();
                }
            }
            let os = telemetry.as_ref().map(|t| text(&t["server_info"]["os"])).filter(|o| !o.is_empty()).unwrap_or_else(|| text(&node["os"]));
            let online = last_seen.is_some_and(|s| crate::presence::is_online(s, now, crate::presence::Kind::RemoteServer));
            (metrics, at, if online { "online" } else { "offline" }, os)
        };
        rows.push(ServerRow {
            source: ServerSource::Node, link: json!({ "view": "server", "server_id": id }), id,
            name: text(&node["name"]), site: text(&node["site"]), ip: text(&node["ip"]), os, kind: "server", status,
            last_seen: if local { Some(now) } else { last_seen }, metrics, measured_at,
        });
    }
    rows
}

async fn table_present(pool: &SqlitePool, name: &str) -> bool {
    sqlx::query_scalar::<_, i64>("SELECT 1 FROM sqlite_master WHERE type = 'table' AND name = ?").bind(name).fetch_optional(pool).await.ok().flatten().is_some()
}

async fn agent_rows(pool: &SqlitePool, now: f64, max: i64, with_pcs: bool) -> Vec<ServerRow> {
    if !table_present(pool, "endpoint_agents").await {
        return Vec::new();
    }
    let inventory = if table_present(pool, "endpoint_inventory").await { "(SELECT data_json FROM endpoint_inventory i WHERE i.agent_id = a.id)" } else { "NULL" };
    let sql = format!(
        "SELECT a.id, a.hostname, a.os, a.last_seen, a.last_ip, a.health_at IS NOT NULL AS heartbeat, {inventory} AS inventory FROM endpoint_agents a \
         WHERE a.revoked = 0 ORDER BY a.id LIMIT {max}"
    );
    let records = match sqlx::query(&sql).fetch_all(pool).await {
        Ok(r) => r,
        Err(e) => {
            tracing::warn!("servers overview: agents not read: {e}");
            return Vec::new();
        }
    };
    let mut rows = Vec::new();
    for r in records {
        let id: i64 = r.try_get("id").unwrap_or_default();
        let family: String = r.try_get("os").unwrap_or_default();
        let inventory: Value = r.try_get::<Option<String>, _>("inventory").ok().flatten().and_then(|j| serde_json::from_str(&j).ok()).unwrap_or(Value::Null);
        let os_name = text(&inventory["os"]["name"]);
        let kind = agent_kind(&family, &os_name);
        if kind == "pc" && !with_pcs {
            continue;
        }
        let last_seen: Option<f64> = r.try_get("last_seen").ok().flatten();
        let window = if kind == "server" {
            crate::server_history::silent::window(pool, id, r.try_get::<bool, _>("heartbeat").unwrap_or(false)).await
        } else {
            AGENT_ONLINE_SECS
        };
        let (metrics, measured_at) = latest_metrics(pool, ServerSource::Agent, &id.to_string(), now).await;
        rows.push(ServerRow {
            source: ServerSource::Agent, id: id.to_string(), name: r.try_get("hostname").unwrap_or_default(), site: String::new(),
            ip: r.try_get("last_ip").unwrap_or_default(), os: if os_name.is_empty() { family } else { os_name }, kind,
            status: status_by_age(last_seen, now, window), last_seen, metrics, measured_at,
            link: json!({ "view": "endpoint", "agent_id": id }),
        });
    }
    rows
}

fn rfc3339_secs(raw: Option<String>) -> Option<f64> {
    chrono::DateTime::parse_from_rfc3339(raw?.trim()).ok().map(|d| d.timestamp() as f64)
}

async fn ssh_rows(pool: &SqlitePool, now: f64, max: i64) -> Vec<ServerRow> {
    if !table_present(pool, "ssh_hosts").await {
        return Vec::new();
    }
    let os = if table_present(pool, "host_inventory_meta").await {
        "(SELECT os_name FROM host_inventory_meta m WHERE m.source_kind = 'ssh' AND m.source_id = h.id)"
    } else {
        "NULL"
    };
    let sql = format!("SELECT h.id, h.name, h.address, h.enabled, h.last_collected_at, h.last_error, {os} AS os_name FROM ssh_hosts h ORDER BY h.id LIMIT {max}");
    let records = match sqlx::query(&sql).fetch_all(pool).await {
        Ok(r) => r,
        Err(e) => {
            tracing::warn!("servers overview: SSH hosts not read: {e}");
            return Vec::new();
        }
    };
    let interval_secs = crate::host_inventory::collect::interval_minutes(pool).await as f64 * 60.0;
    let mut rows = Vec::new();
    for r in records {
        let id: i64 = r.try_get("id").unwrap_or_default();
        let (metrics, measured_at) = latest_metrics(pool, ServerSource::Ssh, &id.to_string(), now).await;
        let attempt_at = rfc3339_secs(r.try_get("last_collected_at").ok().flatten());
        let failed = r.try_get::<Option<String>, _>("last_error").ok().flatten().is_some_and(|e| !e.is_empty());
        let enabled = r.try_get::<i64, _>("enabled").unwrap_or(1) != 0;
        let last_seen = match (measured_at, attempt_at.filter(|_| !failed)) {
            (Some(a), Some(b)) => Some(a.max(b)),
            (a, b) => a.or(b),
        };
        rows.push(ServerRow {
            source: ServerSource::Ssh, id: id.to_string(), name: r.try_get("name").unwrap_or_default(), site: String::new(),
            ip: r.try_get("address").unwrap_or_default(), os: r.try_get::<Option<String>, _>("os_name").ok().flatten().unwrap_or_default(),
            kind: "server", status: ssh_status(enabled, measured_at, attempt_at, failed, interval_secs, now), last_seen, metrics, measured_at,
            link: json!({ "view": "endpoint", "ssh_host_id": id }),
        });
    }
    rows
}

pub async fn overview(State(ctx): State<AppContext>, Query(params): Query<HashMap<String, String>>) -> Response {
    let now = now_secs();
    let max = max_rows(ctx.settings.lite);
    let with_pcs = params.get("pcs").is_some_and(|v| matches!(v.trim(), "1" | "true"));
    let mut rows = node_rows(&ctx, now, max).await;
    // a laptop or desktop running Omnia is not a server: it is only reported as `host`
    let host_kind = crate::host_kind::detect();
    if !host_kind.counts_as_server() {
        rows.retain(|r| !(r.source == ServerSource::Node && r.id == "local"));
    }
    rows.extend(agent_rows(&ctx.pool, now, max, with_pcs).await);
    rows.extend(ssh_rows(&ctx.pool, now, max).await);
    let keys: Vec<(String, String, String)> = rows.iter().map(|r| (r.name.clone(), target(r.source, &r.id), r.ip.clone())).collect();
    let alerts = alerts_per_row(&keys, &open_alerts(&ctx.pool).await);
    let servers: Vec<Value> = rows.iter().zip(alerts).map(|(r, a)| r.to_json(a)).collect();
    let count = |status: &str| servers.iter().filter(|s| s["status"] == status).count();
    Json(json!({
        "status": "success", "generated_at": now, "servers": servers,
        "summary": { "total": servers.len(), "online": count("online"), "offline": count("offline"), "unknown": count("unknown") },
        "host": { "kind": host_kind.as_str(), "counts_as_server": host_kind.counts_as_server(), "name": crate::platform::hostname() },
    }))
    .into_response()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn linux_and_windows_server_are_servers_the_rest_pcs() {
        assert_eq!(agent_kind("linux", ""), "server");
        assert_eq!(agent_kind("Windows", "Microsoft Windows Server 2022 Standard"), "server");
        assert_eq!(agent_kind("windows", "Microsoft Windows 11 Pro"), "pc");
        assert_eq!(agent_kind("macos", "macOS Server"), "pc");
        assert_eq!(agent_kind("", ""), "pc");
    }

    #[test]
    fn alerts_go_to_the_named_server_then_to_the_address() {
        let row = |name: &str, target: &str, ip: &str| (name.to_string(), target.to_string(), ip.to_string());
        let group = |ip: &str, host: &str, n: i64| (ip.to_string(), host.to_string(), n);
        // a Windows server and a Linux server behind the same NAT address
        let rows = vec![row("WIN-EXAMPLE0001", "srv:agent:17", "192.168.50.253"), row("web-1", "srv:agent:9", "192.168.50.253"), row("db", "srv:ssh:3", "10.0.0.5")];
        let groups = vec![
            group("192.168.50.253", "win-example0001", 2), // names the Windows server: counted there only
            group("", "srv:agent:9", 1),                  // a server history alert: its target
            group("192.168.50.253", "", 1),                // only the address: both servers of that address
            group("10.0.0.5", "printer-2", 4),            // a host name that is no server: the address
            group("", "", 7),                             // neither: nowhere
        ];
        assert_eq!(alerts_per_row(&rows, &groups), vec![3, 2, 4]);
    }

    #[test]
    fn omnias_own_threats_are_not_server_alerts() {
        assert!(SELF_DEFENSE_THREATS.contains(&"ADMIN_LOGIN_NEW_IP"));
        assert!(!SELF_DEFENSE_THREATS.contains(&crate::host_inventory::port_watch::THREAT_TYPE));
    }

    #[tokio::test]
    async fn the_query_leaves_out_omnias_own_threats() {
        let pool = sqlx::sqlite::SqlitePoolOptions::new().max_connections(1).connect("sqlite::memory:").await.unwrap();
        sqlx::query("CREATE TABLE Network_Threats (id INTEGER PRIMARY KEY, threat_type TEXT, source_ip TEXT, hostname TEXT, status TEXT)").execute(&pool).await.unwrap();
        for (kind, status) in [("ADMIN_LOGIN_NEW_IP", "active"), ("BRUTE_FORCE_ATTACK", "active"), ("SERVER_NEW_OPEN_PORT", "active"), ("PORT_SCAN", "resolved")] {
            sqlx::query("INSERT INTO Network_Threats (threat_type, source_ip, hostname, status) VALUES (?, '192.168.50.253', NULL, ?)").bind(kind).bind(status).execute(&pool).await.unwrap();
        }
        assert_eq!(open_alerts(&pool).await, vec![("192.168.50.253".to_string(), String::new(), 1)]);
    }

    #[test]
    fn status_comes_from_the_last_sign_of_life() {
        assert_eq!(status_by_age(None, 1000.0, 60.0), "unknown");
        assert_eq!(status_by_age(Some(950.0), 1000.0, 60.0), "online");
        assert_eq!(status_by_age(Some(940.0), 1000.0, 60.0), "offline", "at exactly the window it is offline");
    }

    #[test]
    fn ssh_hosts_use_their_readings_then_their_collections() {
        let hour = 3600.0;
        let now = 100.0 * hour;
        assert_eq!(ssh_status(false, Some(now), Some(now), false, hour, now), "unknown", "disabled");
        assert_eq!(ssh_status(true, Some(now - 60.0), None, false, hour, now), "online");
        assert_eq!(ssh_status(true, Some(now - 20.0 * 60.0), Some(now - 60.0), false, hour, now), "offline", "the readings stopped");
        assert_eq!(ssh_status(true, None, None, false, hour, now), "unknown", "never collected");
        assert_eq!(ssh_status(true, None, Some(now - 60.0), true, hour, now), "offline", "the last collection failed");
        assert_eq!(ssh_status(true, None, Some(now - 1.5 * hour), false, hour, now), "online");
        assert_eq!(ssh_status(true, None, Some(now - 3.0 * hour), false, hour, now), "offline");
    }

    #[test]
    fn a_push_gives_only_what_it_measured() {
        let m = push_metrics(&json!({ "hardware": { "cpu_overall_pct": 12.345, "memory": { "percent": 40 }, "disk": { "percent": "x" } } }));
        assert_eq!(Value::Object(m), json!({ "cpu": 12.3, "mem": 40.0, "disk": null, "load1": null }));
        assert!(!measured(&push_metrics(&json!({ "cpu": 5 }))));
    }

    #[tokio::test]
    async fn latest_metrics_of_the_last_day_only() {
        let pool = sqlx::sqlite::SqlitePoolOptions::new().max_connections(1).connect("sqlite::memory:").await.unwrap();
        let now = 2_000_000.0;
        let (empty, at) = latest_metrics(&pool, ServerSource::Agent, "7", now).await;
        assert!(!measured(&empty) && at.is_none(), "no table: nothing measured");
        let sample = |metric: &str, value: f64, ts: f64| crate::metrics_store::Sample {
            source: "agent", device_id: None, target: "srv:agent:7".into(), metric: metric.into(), value, ts,
        };
        let old = now - 2.0 * LATEST_WINDOW_SECS;
        crate::metrics_store::record_samples(&pool, &[sample("cpu.percent", 33.0, now - 30.0), sample("mem.percent", 50.0, old)]).await.unwrap();
        let (m, at) = latest_metrics(&pool, ServerSource::Agent, "7", now).await;
        assert_eq!(Value::Object(m), json!({ "cpu": 33.0, "mem": null, "disk": null, "load1": null }));
        assert_eq!(at, Some(((now - 30.0) / 60.0).floor() * 60.0));
    }
}
