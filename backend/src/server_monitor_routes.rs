// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Salvatore Lombardo (TerraSource)
//! Server supervision (`/api/server/nodes`, `/telemetry-push`, `/agent/script`, `/metrics`),
//! ported from src/routers/server_monitor.py. The registry of remote nodes and their last
//! telemetry lives in this process, like Python's module globals, so the four routes move
//! together. Unlike Python there is no built-in fake "server-sede2" node (ADR-005). The remote
//! nodes are also kept in the database (`server_nodes.rs`, session 20b-srv), so they are listed
//! after a restart until they push again; `DELETE /api/server/nodes/:id` forgets one.

use crate::auth_routes::detail;
use crate::context::AppContext;
use crate::presence;
use crate::py_compat::{internal_server_error, isoformat, round};
use crate::sysmetrics;
use axum::body::Bytes;
use axum::extract::{Query, State};
use axum::http::{header, HeaderMap, StatusCode};
use axum::response::{IntoResponse, Response};
use axum::Json;
use serde_json::{json, Map, Value};
use sqlx::sqlite::SqliteConnectOptions;
use sqlx::{ConnectOptions, Connection};
use std::collections::HashMap;
use std::path::{Path, PathBuf};
use std::sync::{LazyLock, Mutex};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

const MAX_HISTORY_POINTS: usize = 60;
const TOP_PROCESSES: usize = 12;
const MB: f64 = 1024.0 * 1024.0;
const GB: f64 = 1024.0 * 1024.0 * 1024.0;
const SSL_TIMEOUT: Duration = Duration::from_secs(2);

use crate::util_time::now_secs as now;

struct Registry {
    nodes: Map<String, Value>,
    telemetry: Map<String, Value>,
    /// CPU history and running statistics of each remote node (the agent sends one sample a push).
    series: HashMap<String, RemoteSeries>,
}

/// What `/metrics` keeps between calls for the local machine, kept per remote node from its pushes.
#[derive(Default)]
struct RemoteSeries {
    history: Vec<Value>,
    stats: HashMap<&'static str, (f64, f64, f64, f64)>,
}

/// The statistics a remote node's `stats` may carry (the local ones); other keys are left as sent.
const REMOTE_SERIES: [&str; 12] = [
    "cpu_usage", "kernel_cpu", "memory_usage", "free_memory", "used_memory", "memory_cache",
    "total_processes", "total_threads", "total_handles", "disk_transfer", "network_transfer", "disk_iops",
];

static REGISTRY: LazyLock<Mutex<Registry>> = LazyLock::new(|| {
    let mut nodes = Map::new();
    // this machine under its own host name; no invented hardware or site name
    nodes.insert("local".into(), json!({
        "id": "local", "name": crate::platform::hostname(), "site": "",
        "type": "local", "last_seen": now(), "status": "online", "ip": "127.0.0.1",
    }));
    Mutex::new(Registry { nodes, telemetry: Map::new(), series: HashMap::new() })
});

fn registry() -> std::sync::MutexGuard<'static, Registry> {
    REGISTRY.lock().unwrap_or_else(|e| e.into_inner())
}

/// The IPs the remote server agents reported (the rogue device watch counts them as known).
pub fn agent_ips() -> Vec<String> {
    registry()
        .nodes
        .values()
        .filter(|n| n["type"] == "remote")
        .filter_map(|n| n["ip"].as_str().map(|ip| ip.trim().to_string()))
        .filter(|ip| ip.parse::<std::net::IpAddr>().is_ok())
        .collect()
}

/// The main disk use the remote server agents last pushed: (IP, percent, seconds since the
/// epoch of the push). Only nodes whose IP and percent are valid (automatic maintenance signals).
pub fn remote_disk_usage() -> Vec<(String, f64, f64)> {
    let reg = registry();
    reg.nodes
        .iter()
        .filter(|(_, n)| n["type"] == "remote")
        .filter_map(|(id, n)| {
            let ip = n["ip"].as_str().map(str::trim).filter(|ip| ip.parse::<std::net::IpAddr>().is_ok())?;
            let percent = reg.telemetry.get(id)?["hardware"]["disk"]["percent"].as_f64().filter(|p| p.is_finite() && (0.0..=100.0).contains(p))?;
            Some((ip.to_string(), percent, n["last_seen"].as_f64().unwrap_or(0.0)))
        })
        .collect()
}

/// Python's truthiness, for `payload.get(key) or default`.
fn or_default(payload: &Map<String, Value>, key: &str, default: &str) -> Value {
    match payload.get(key) {
        Some(v) if crate::py_compat::truthy(v) => v.clone(),
        _ => json!(default),
    }
}

fn key_of(value: &Value) -> String {
    value.as_str().map_or_else(|| value.to_string(), str::to_string)
}

/// Every server node: this machine and the remote ones of this run (their last push) or of an
/// earlier run (the database, `server_nodes.rs`), by id.
pub(crate) async fn known_nodes(pool: &sqlx::SqlitePool) -> Map<String, Value> {
    let stored = crate::server_nodes::list(pool).await;
    let mut nodes = registry().nodes.clone();
    for node in stored {
        if !nodes.contains_key(&node.id) {
            nodes.insert(node.id.clone(), node.to_json());
        }
    }
    nodes
}

/// The last telemetry a remote node pushed in this run, if any.
pub(crate) fn last_telemetry(server_id: &str) -> Option<Value> {
    registry().telemetry.get(server_id).cloned()
}

pub async fn nodes(State(ctx): State<AppContext>) -> Response {
    let t = now();
    let list: Vec<Value> = known_nodes(&ctx.pool)
        .await
        .iter()
        .map(|(id, info)| {
            let remote = info["type"] == "remote";
            let last_seen = info["last_seen"].as_f64().unwrap_or(0.0);
            let online = !remote || presence::is_online(last_seen, t, presence::Kind::RemoteServer);
            json!({
                "id": id, "name": info["name"], "site": info["site"], "type": info["type"],
                "status": if online { "online" } else { "offline" },
                "last_seen_seconds_ago": if remote { json!(round(t - last_seen, 1)) } else { json!(0) },
                "ip": info["ip"],
            })
        })
        .collect();
    Json(json!({ "status": "success", "nodes": list })).into_response()
}

fn refuse(status: StatusCode, code: &str) -> Response {
    (status, Json(json!({ "detail": code, "code": code, "error": code }))).into_response()
}

/// `DELETE /api/server/nodes/:id` (Admin): forgets a remote server, its last telemetry and its
/// history. This machine (`local`) cannot be removed; a server that pushes again comes back.
pub async fn delete_node(State(ctx): State<AppContext>, axum::extract::Path(id): axum::extract::Path<String>) -> Response {
    if id == "local" {
        return refuse(StatusCode::BAD_REQUEST, "local_node");
    }
    let in_memory = {
        let mut reg = registry();
        reg.telemetry.remove(&id);
        reg.series.remove(&id);
        reg.nodes.remove(&id).is_some()
    };
    match crate::server_nodes::delete(&ctx.pool, &id).await {
        Ok(stored) if stored || in_memory => {
            let shown = crate::endpoint_agents::clean_text(&id, crate::server_nodes::MAX_ID);
            crate::audit_chain::record_here(&ctx.pool, "server_node_deleted", &format!("Server node '{shown}' and its history removed")).await;
            Json(json!({ "status": "success", "id": id })).into_response()
        }
        Ok(_) => refuse(StatusCode::NOT_FOUND, "node_not_found"),
        Err(e) => {
            tracing::error!("server node {id} not removed: {e}");
            internal_server_error()
        }
    }
}

/// `Dict[str, Any] = Body(...)`
fn dict_body(body: &Bytes) -> Result<Map<String, Value>, Response> {
    let unprocessable = |errors: Value| (StatusCode::UNPROCESSABLE_ENTITY, Json(json!({ "detail": errors }))).into_response();
    if body.trim_ascii().is_empty() {
        return Err(unprocessable(json!([{ "type": "missing", "loc": ["body"], "msg": "Field required", "input": null }])));
    }
    match crate::validation::json_input(body)? {
        Value::Object(map) => Ok(map),
        other => Err(unprocessable(json!([{ "type": "dict_type", "loc": ["body"], "msg": "Input should be a valid dictionary", "input": other }]))),
    }
}

fn finite(value: &Value) -> Option<f64> {
    value.as_f64().filter(|v| v.is_finite())
}

/// Adds the node's CPU history (when the push has `hardware.cpu_overall_pct`) and turns each known
/// `stats.<name>.current` into current, min, max and average since Omnia started, as for the local
/// machine. A push without them is stored as sent.
fn record_remote(series: &mut RemoteSeries, payload: &mut Map<String, Value>, now_ts: f64) {
    let hardware = payload.get("hardware");
    if let Some(cpu) = hardware.and_then(|h| h.get("cpu_overall_pct")).and_then(finite) {
        let kernel = hardware.and_then(|h| h.get("cpu_kernel_pct")).and_then(finite).unwrap_or(0.0);
        series.history.push(json!({
            "timestamp": chrono::Local::now().format("%H:%M:%S").to_string(), "epoch": now_ts, "cpu": cpu, "kernel": kernel,
        }));
        if series.history.len() > MAX_HISTORY_POINTS {
            let excess = series.history.len() - MAX_HISTORY_POINTS;
            series.history.drain(..excess);
        }
        payload.insert("cpu_history".into(), json!(series.history));
    }
    if let Some(Value::Object(stats)) = payload.get_mut("stats") {
        for (key, item) in stats.iter_mut() {
            let Some(name) = REMOTE_SERIES.iter().find(|n| **n == key.as_str()) else { continue };
            let Some(current) = item.get("current").and_then(finite) else { continue };
            let entry = series.stats.entry(name).or_insert((current, current, 0.0, 0.0));
            *item = running_stat(entry, current);
        }
    }
}

/// Reached only with a server agent token (access_control's agent paths): a per-server token
/// writes only the server it was created for (named by the Admin); the shared `AGENT_TOKEN`
/// only servers already known and not bound to a token of their own (threat model 2026-12-10,
/// T-013, see `server_agent_tokens.rs`). A push that also carries a valid endpoint agent token
/// (`X-Omnia-Agent-Token`, the one of `--report-network`) links the node to that agent's inventory
/// (`server_node.inventory`); without it the node has no link.
pub async fn telemetry_push(State(ctx): State<AppContext>, headers: HeaderMap, body: Bytes) -> Response {
    let mut payload = match dict_body(&body) {
        Ok(p) => p,
        Err(response) => return response,
    };
    let credential = if crate::access_control::has_agent_token(&ctx.settings, &headers) {
        crate::server_agent_tokens::Credential::Shared
    } else {
        match crate::server_agent_tokens::find(&ctx.pool, &crate::access_control::supplied_agent_token(&headers)).await {
            Some(credential) => credential,
            None => return refuse(StatusCode::UNAUTHORIZED, "server_token_required"),
        }
    };
    let server_id = or_default(&payload, "server_id", "remote-server");
    let key = key_of(&server_id);
    // this machine is never written by a push
    if key == "local" {
        return refuse(StatusCode::FORBIDDEN, "local_node");
    }
    if let Err(code) = crate::server_agent_tokens::admit(&ctx.pool, &credential, &key, now()).await {
        let shown = crate::endpoint_agents::clean_text(&key, crate::server_nodes::MAX_ID);
        tracing::warn!("telemetry push for server '{shown}' refused: {code}");
        return refuse(StatusCode::FORBIDDEN, code);
    }
    let inventory_agent = crate::endpoint_agents::active_agent_id(&ctx.pool, &headers).await;
    let site = or_default(&payload, "site_name", "Sede Remota");
    let default_name = format!("Server ({})", key_of(&site));
    let name = or_default(&payload, "server_name", &default_name);
    let ip = or_default(&payload, "ip", "Remote IP");
    let mut node = json!({
        "id": server_id, "name": name, "site": site, "type": "remote", "last_seen": now(), "status": "online", "ip": ip,
    });
    if let Some(id) = inventory_agent {
        node["inventory"] = json!({ "kind": "agent", "id": id });
    }
    if let Err(refused) = remember_node(&ctx, &key, &node, &payload).await {
        return refused;
    }
    // session 20b-srv A: history, thresholds and uptime from the values the node really sent
    crate::server_history::record_node_push(&ctx, &key, &payload).await;
    let mut guard = registry();
    let reg = &mut *guard;
    record_remote(reg.series.entry(key.clone()).or_default(), &mut payload, now());
    reg.nodes.insert(key.clone(), node);
    reg.telemetry.insert(key, Value::Object(payload));
    drop(guard);
    Json(json!({ "status": "success", "server_id": server_id, "message": "Telemetria registrata con successo." })).into_response()
}

/// Keeps the pushing server in the database (`server_nodes.rs`). A new server beyond the cap is
/// refused (429), in memory too; a database error is logged and the push still counts.
async fn remember_node(ctx: &AppContext, key: &str, node: &Value, payload: &Map<String, Value>) -> Result<(), Response> {
    let max = crate::server_nodes::max_nodes(ctx.settings.lite);
    let text = |v: &Value| crate::py_compat::py_str(v);
    let stored = crate::server_nodes::StoredNode {
        id: key.to_string(),
        name: text(&node["name"]),
        site: text(&node["site"]),
        ip: text(&node["ip"]),
        os: payload.get("server_info").and_then(|i| i.get("os")).and_then(Value::as_str).unwrap_or("").to_string(),
        inventory_agent: node["inventory"]["id"].as_i64(),
        first_seen: 0.0,
        last_seen: 0.0,
    };
    let full = || refuse(StatusCode::TOO_MANY_REQUESTS, "too_many_nodes");
    match crate::server_nodes::upsert(&ctx.pool, &stored, now(), max).await {
        Err(crate::server_nodes::Refused::Full) => return Err(full()),
        Err(crate::server_nodes::Refused::Storage(e)) => tracing::warn!("server node {key} not stored: {e}"),
        Ok(()) => {}
    }
    let reg = registry();
    // the remote nodes in memory stay within the same cap (+1: this machine)
    if !reg.nodes.contains_key(key) && reg.nodes.len() as i64 > max {
        return Err(full());
    }
    Ok(())
}

pub async fn agent_script(State(ctx): State<AppContext>) -> Response {
    let candidates = [ctx.settings.project_root.join("backend/tools/omnia_server_agent.py"), PathBuf::from("backend/tools/omnia_server_agent.py")];
    match candidates.iter().find(|p| p.exists()).and_then(|p| std::fs::read_to_string(p).ok()) {
        Some(script) => ([(header::CONTENT_TYPE, "text/x-python; charset=utf-8")], script).into_response(),
        None => detail(StatusCode::NOT_FOUND, "Script agente non trovato."),
    }
}

/// The last telemetry a remote node pushed, with its node record and an offline alarm. A node
/// known only from the database (`stored`, an earlier run) has no telemetry yet.
fn remote_metrics(server_id: &str, stored: Option<Value>) -> Response {
    let reg = registry();
    let Some(node) = reg.nodes.get(server_id).cloned().or(stored) else {
        return detail(StatusCode::NOT_FOUND, format!("Server '{server_id}' non registrato."));
    };
    let offline = !presence::is_online(node["last_seen"].as_f64().unwrap_or(0.0), now(), presence::Kind::RemoteServer);
    // a copy: Python inserts into the stored payload's list, so alarms pile up on each request
    let mut res = reg.telemetry.get(server_id).and_then(Value::as_object).cloned().unwrap_or_default();
    res.insert("status".into(), json!("success"));
    res.insert("active_server_id".into(), json!(server_id));
    res.insert("server_node".into(), node.clone());
    // the same disk, CPU and RAM thresholds as the local machine, on the node's last push (a push
    // without a `hardware` block, as the parity payload, raises none and keeps its alarms as sent)
    let thresholds = res.get("hardware").map(threshold_alarms).unwrap_or_default();
    if !thresholds.is_empty() {
        match res.entry("proactive_alarms").or_insert_with(|| json!([])) {
            Value::Array(alarms) => alarms.extend(thresholds),
            other => *other = Value::Array(thresholds),
        }
    }
    if offline {
        let alarm = json!({
            "type": "SERVER_OFFLINE", "severity": "CRITICAL",
            "title": format!("Connessione {} Interrotta", crate::py_compat::py_str(&node["name"])),
            "message": format!(
                "Il server remoto nella sede '{}' non trasmette dati da oltre {} secondi. Possibile blackout o interruzione di rete.",
                crate::py_compat::py_str(&node["site"]),
                presence::REMOTE_SERVER_OFFLINE_AFTER_SECS
            ),
            "action_recommended": "reconnect_server",
        });
        match res.entry("proactive_alarms").or_insert_with(|| json!([])) {
            Value::Array(alarms) => alarms.insert(0, alarm),
            _ => return internal_server_error(),
        }
    }
    Json(Value::Object(res)).into_response()
}

/// Rates and running statistics kept between calls, like Python's module globals.
#[derive(Default)]
struct Sampler {
    history: Vec<Value>,
    prev_disk: Option<sysmetrics::DiskIo>,
    prev_net: Option<sysmetrics::NetIo>,
    prev_ts: f64,
    stats: HashMap<&'static str, (f64, f64, f64, f64)>,
}

static SAMPLER: LazyLock<Mutex<Sampler>> = LazyLock::new(|| Mutex::new(Sampler::default()));

/// The CPU % of this machine the server page last read (`/metrics`), when younger than `max_age`
/// seconds. The first reading of a run has no earlier one to compare with and is not counted.
pub(crate) fn recent_local_cpu(now_ts: f64, max_age: f64) -> Option<f64> {
    let s = SAMPLER.lock().unwrap_or_else(|e| e.into_inner());
    if s.history.len() < 2 {
        return None;
    }
    let last = s.history.last()?;
    let at = last["epoch"].as_f64()?;
    (now_ts - at <= max_age).then(|| last["cpu"].as_f64()).flatten()
}

/// Python's starting minimum of each running statistic.
fn initial_min(metric: &str) -> f64 {
    match metric {
        "cpu_usage" | "kernel_cpu" | "memory_usage" => 100.0,
        "free_memory" | "used_memory" | "memory_cache" => 9_999_999.0,
        _ => 999_999.0,
    }
}

impl Sampler {
    /// `_update_stat`: current, min, max and average since start, rounded to 2.
    fn update(&mut self, metric: &'static str, value: f64) -> Value {
        running_stat(self.stats.entry(metric).or_insert((initial_min(metric), 0.0, 0.0, 0.0)), value)
    }
}

/// One more sample in (min, max, sum, count): current, min, max and average, rounded to 2.
fn running_stat(entry: &mut (f64, f64, f64, f64), value: f64) -> Value {
    if value < entry.0 {
        entry.0 = value;
    }
    if value > entry.1 {
        entry.1 = value;
    }
    entry.2 += value;
    entry.3 += 1.0;
    json!({ "current": round(value, 2), "min": round(entry.0, 2), "max": round(entry.1, 2), "avg": round(entry.2 / entry.3, 2) })
}

/// A service found by process name (not by command line: a compiler or an editor whose arguments
/// name a daemon is not that daemon).
fn service_status(processes: &[sysmetrics::Process], service: &str, keywords: &[&str]) -> Value {
    service_status_where(processes, service, |p| {
        let name = p.name.to_lowercase();
        keywords.iter().any(|kw| name.contains(kw))
    })
}

fn service_status_where(processes: &[sysmetrics::Process], service: &str, keep: impl Fn(&sysmetrics::Process) -> bool) -> Value {
    let matching: Vec<&sysmetrics::Process> = processes.iter().filter(|p| keep(p)).collect();
    let running = !matching.is_empty();
    json!({
        "service": service,
        "running": running,
        "status": if running { "active (running)" } else { "inactive (stopped)" },
        "pids": matching.iter().take(5).map(|p| p.pid).collect::<Vec<_>>(),
        "pid_count": matching.len(),
        "cpu_percent": round(matching.iter().map(|p| p.cpu_percent).sum(), 1),
        "memory_mb": round(matching.iter().map(|p| p.rss / MB).sum(), 1),
    })
}

/// Python's text for an OS error: "[Errno 111] Connection refused". Windows error codes are
/// not errno values, so there the system's own message is used.
pub(crate) fn os_error_text(e: &std::io::Error) -> String {
    match e.raw_os_error() {
        // SAFETY: strerror returns a NUL-terminated message for any error number.
        #[cfg(unix)]
        Some(code) => format!("[Errno {code}] {}", unsafe { std::ffi::CStr::from_ptr(libc::strerror(code)) }.to_string_lossy()),
        _ if e.kind() == std::io::ErrorKind::TimedOut => "timed out".into(),
        _ => e.to_string(),
    }
}

/// `_verify_ssl_expiry("localhost", 443)`. Python's unverified handshake returns no
/// certificate details, so any listener on 443 reads as "unknown" (ADR-005).
async fn ssl_status() -> Value {
    let attempt = tokio::time::timeout(SSL_TIMEOUT, tokio::net::TcpStream::connect(("localhost", 443))).await;
    let error = match attempt {
        Ok(Ok(_)) => return json!({ "configured": false, "status": "unknown" }),
        Ok(Err(e)) => os_error_text(&e),
        Err(_) => "timed out".to_string(),
    };
    let short: String = error.chars().take(60).collect();
    json!({ "configured": false, "status": "not_active", "message": format!("Servizio HTTPS locale non raggiungibile o protetto ({short}).") })
}

/// `_get_security_events_summary`: what the Server page's security card shows.
/// - `critical_threats_count`: threats still active (`status = 'active'`) of level HIGH or CRITICAL,
///   plus open network alarms; resolved and dismissed threats no longer count. `null` when neither
///   table exists or the count failed (not measured, never a reassuring 0).
/// - `recent_security_events`: the last 5 threats with their `status` (a resolved one is history,
///   not an open threat).
/// - `failed_logins_last_24h`: failed Omnia logins of the last 24 hours (`login_failed` rows of the
///   security audit chain), `null` when that table is missing (not measured).
/// - `brute_force_detected`: an active BRUTE_FORCE_ATTACK threat or an address banned now for failed
///   logins; never inferred from the number of other threats.
async fn security_summary(ctx: &AppContext) -> Value {
    let mut threats: Option<i64> = None;
    let mut recent = Vec::new();
    let mut failed_logins: Option<i64> = None;
    let mut brute_force = false;
    let result: Result<(), sqlx::Error> = async {
        let has = |table: &'static str| async move {
            sqlx::query("SELECT name FROM sqlite_master WHERE type='table' AND name=?").bind(table).fetch_optional(&ctx.pool).await.map(|r| r.is_some())
        };
        if has("Network_Threats").await? {
            threats = Some(sqlx::query_scalar("SELECT COUNT(*) FROM Network_Threats WHERE severity IN ('HIGH', 'CRITICAL') AND status = 'active'").fetch_one(&ctx.pool).await?);
            brute_force = sqlx::query_scalar::<_, i64>("SELECT COUNT(*) FROM Network_Threats WHERE threat_type = 'BRUTE_FORCE_ATTACK' AND status = 'active'").fetch_one(&ctx.pool).await? > 0;
            type Event = (Option<String>, Option<String>, Option<String>, Option<String>, Option<String>, Option<String>);
            let rows: Vec<Event> =
                // the table has no `timestamp` column: its creation time is shown under that name
                sqlx::query_as("SELECT threat_type, source_ip, details, created_at AS timestamp, severity, status FROM Network_Threats ORDER BY id DESC LIMIT 5")
                    .fetch_all(&ctx.pool)
                    .await?;
            recent = rows
                .into_iter()
                .map(|(kind, ip, details, ts, sev, status)| {
                    json!({ "type": kind, "source_ip": ip, "details": details, "timestamp": ts, "severity": sev, "status": status })
                })
                .collect();
        }
        if has("Allarmi_Rete").await? {
            // open alarms: `Risolto` 0 (the table has no `rientrato` column)
            let open: i64 = sqlx::query_scalar("SELECT COUNT(*) FROM Allarmi_Rete WHERE Risolto = 0").fetch_one(&ctx.pool).await?;
            threats = Some(threats.unwrap_or(0) + open);
        }
        if has("security_audit_chain").await? {
            // `at` is RFC 3339 UTC with milliseconds: the same format compares as text
            let since = (chrono::Utc::now() - chrono::Duration::hours(24)).to_rfc3339_opts(chrono::SecondsFormat::Millis, true);
            failed_logins = Some(
                sqlx::query_scalar("SELECT COUNT(*) FROM security_audit_chain WHERE event = 'login_failed' AND at >= ?").bind(since).fetch_one(&ctx.pool).await?,
            );
        }
        if has("login_bans").await? {
            let banned: i64 = sqlx::query_scalar("SELECT COUNT(*) FROM login_bans WHERE reason = ? AND until > ?")
                .bind(crate::login_defense::REASON_FAILED_LOGINS)
                .bind(crate::util_time::now_secs())
                .fetch_one(&ctx.pool)
                .await?;
            brute_force = brute_force || banned > 0;
        }
        Ok(())
    }
    .await;
    if let Err(e) = result {
        tracing::debug!("security summary unavailable: {e}");
        // a count cut short is not a count
        threats = None;
    }
    json!({
        "failed_logins_last_24h": failed_logins,
        "brute_force_detected": brute_force,
        "critical_threats_count": threats,
        "recent_security_events": recent,
    })
}

/// `PRAGMA quick_check` on a backup, opened read-write like Python (no stray -wal/-shm).
async fn quick_check(path: &Path) -> Result<Option<String>, String> {
    let mut conn = SqliteConnectOptions::new().filename(path).connect().await.map_err(|e| match e {
        sqlx::Error::Database(d) => d.message().to_string(),
        other => other.to_string(),
    })?;
    let row: Result<Option<(String,)>, sqlx::Error> = sqlx::query_as("PRAGMA quick_check;").fetch_optional(&mut conn).await;
    let _ = conn.close().await;
    row.map(|r| r.map(|(v,)| v)).map_err(|e| match e {
        sqlx::Error::Database(d) => d.message().to_string(),
        other => other.to_string(),
    })
}

/// The last integrity check: (backup path, its modification time and size, the result). The server
/// page asks every 2 seconds; a backup is checked again only when it is another file or changed.
type CheckedBackup = (PathBuf, SystemTime, u64, Result<Option<String>, String>);
static LAST_CHECK: LazyLock<Mutex<Option<CheckedBackup>>> = LazyLock::new(|| Mutex::new(None));

/// [`quick_check`] once per backup file version (path, modification time, size).
async fn quick_check_cached(path: &Path, modified: SystemTime, size: u64) -> Result<Option<String>, String> {
    let same = |c: &CheckedBackup| c.0 == path && c.1 == modified && c.2 == size;
    if let Some(cached) = LAST_CHECK.lock().unwrap_or_else(|e| e.into_inner()).as_ref().filter(|c| same(c)) {
        return cached.3.clone();
    }
    let result = quick_check(path).await;
    *LAST_CHECK.lock().unwrap_or_else(|e| e.into_inner()) = Some((path.to_path_buf(), modified, size, result.clone()));
    result
}

/// `_get_backup_status`
async fn backup_status(ctx: &AppContext) -> Value {
    let mut dir = crate::system_routes::backup_dir(ctx);
    if !dir.exists() {
        dir = PathBuf::from("backups");
    }
    let mut backups: Vec<(SystemTime, PathBuf)> = std::fs::read_dir(&dir)
        .map(|entries| {
            entries
                .filter_map(Result::ok)
                .filter(|e| e.file_name().to_str().is_some_and(|n| n.starts_with("omnia_") && !n.ends_with(".meta.json")))
                .map(|e| (e.metadata().and_then(|m| m.modified()).unwrap_or(UNIX_EPOCH), e.path()))
                .collect()
        })
        .unwrap_or_default();
    backups.sort_by(|a, b| b.0.cmp(&a.0));
    let Some((modified, latest)) = backups.first().cloned() else {
        return json!({ "has_backups": false, "total_backups": 0, "last_backup": null, "integrity_ok": false, "message": "Nessun backup trovato nel catalogo." });
    };
    let name = latest.file_name().and_then(|n| n.to_str()).unwrap_or_default().to_string();
    let size = std::fs::metadata(&latest).map(|m| m.len()).unwrap_or(0);
    let (mut ok, mut message) = (true, "Database SQLite integro e valido.".to_string());
    if name.ends_with(".db") {
        match quick_check_cached(&latest, modified, size).await {
            Ok(Some(v)) if v == "ok" => {}
            Ok(Some(v)) => (ok, message) = (false, format!("Controllo integrità fallito: ('{v}',)")),
            Ok(None) => (ok, message) = (false, "Controllo integrità fallito: None".to_string()),
            Err(e) => (ok, message) = (false, e),
        }
    }
    json!({
        "has_backups": true,
        "total_backups": backups.len(),
        "last_backup": {
            "filename": name,
            "timestamp": chrono::DateTime::<chrono::Local>::from(modified).format("%Y-%m-%d %H:%M:%S").to_string(),
            "size_mb": round(size as f64 / MB, 2),
            "path": latest.to_string_lossy(),
        },
        "integrity_ok": ok,
        "integrity_message": message,
    })
}

fn alarm(kind: &str, severity: &str, title: &str, message: String, action: &str) -> Value {
    json!({ "type": kind, "severity": severity, "title": title, "message": message, "action_recommended": action })
}

/// Python's f-string of a float (`f"{x}"` is `repr`).
fn pyf(x: f64) -> String {
    crate::py_compat::float_repr(x)
}

/// The disk, CPU and RAM alarms of a `hardware` block (the local one, or a remote node's last push).
/// A value that is missing or not a number raises nothing.
fn threshold_alarms(hardware: &Value) -> Vec<Value> {
    let read = |v: &Value| v.as_f64().filter(|x| x.is_finite());
    let mut alarms = Vec::new();
    if let Some(disk_pct) = read(&hardware["disk"]["percent"]).filter(|p| *p >= 85.0) {
        alarms.push(alarm("DISK_SATURATION", if disk_pct >= 95.0 { "CRITICAL" } else { "WARNING" }, "Saturazione Spazio Disco",
            format!("Il disco principale è occupato all' {}%. Rischio blocco server e corruzione database.", pyf(disk_pct)), "cleanup_disk"));
    }
    if let Some(cpu) = read(&hardware["cpu_overall_pct"]).filter(|c| *c >= 90.0) {
        alarms.push(alarm("CPU_SPIKE", "CRITICAL", "Picco Carico CPU Anomalo",
            format!("Utilizzo CPU fissato a {}%. Possibile processo orfano, loop infinito o attacco DDoS.", pyf(cpu)), "kill_orphan"));
    }
    if let Some(mem_pct) = read(&hardware["memory"]["percent"]).filter(|m| *m >= 92.0) {
        alarms.push(alarm("MEMORY_SATURATION", "CRITICAL", "Saturazione Memoria RAM",
            format!("RAM occupata al {}%. Possibile memory leak in corso.", pyf(mem_pct)), "restart_service"));
    }
    alarms
}

/// The host part of `/metrics`: everything `sysmetrics` samples, in one blocking pass.
fn sample_host() -> Value {
    let now_ts = now();
    let cpu = sysmetrics::cpu_usage();
    let freq = sysmetrics::cpu_frequency_mhz();
    let temperature = sysmetrics::cpu_temperature();
    let mem = sysmetrics::memory();
    let disk = sysmetrics::disk_usage("/");
    let disk_io = sysmetrics::disk_io();
    let net_io = sysmetrics::net_io().unwrap_or_default();
    let interfaces = sysmetrics::interfaces();
    let processes = sysmetrics::processes(mem.total);
    let (logical, physical) = sysmetrics::cpu_counts();
    let boot = sysmetrics::boot_time();

    let mut s = SAMPLER.lock().unwrap_or_else(|e| e.into_inner());
    let elapsed = if s.prev_ts > 0.0 { (now_ts - s.prev_ts).max(0.2) } else { 1.0 };
    s.history.push(json!({
        "timestamp": chrono::Local::now().format("%H:%M:%S").to_string(),
        "epoch": now_ts, "cpu": cpu.overall, "kernel": cpu.kernel,
    }));
    if s.history.len() > MAX_HISTORY_POINTS {
        let excess = s.history.len() - MAX_HISTORY_POINTS;
        s.history.drain(..excess);
    }

    let (mut disk_rate, mut iops) = (0.0, 0.0);
    if let (Some(before), Some(now_io)) = (s.prev_disk, disk_io) {
        let bytes = (now_io.read_bytes + now_io.write_bytes) as f64 - (before.read_bytes + before.write_bytes) as f64;
        let ops = (now_io.read_count + now_io.write_count) as f64 - (before.read_count + before.write_count) as f64;
        disk_rate = (bytes / MB / elapsed).max(0.0);
        iops = (ops / elapsed).max(0.0);
    }
    s.prev_disk = disk_io;
    let mut net_rate = 0.0;
    if let Some(before) = s.prev_net {
        let bytes = (net_io.bytes_sent + net_io.bytes_recv) as f64 - (before.bytes_sent + before.bytes_recv) as f64;
        net_rate = (bytes / MB / elapsed).max(0.0);
    }
    s.prev_net = Some(net_io);
    s.prev_ts = now_ts;

    let total_threads: u64 = processes.iter().map(|p| p.threads).sum();
    let total_handles: u64 = processes.iter().map(|p| p.fds).sum();
    let mut top: Vec<&sysmetrics::Process> = processes.iter().collect();
    let key = |p: &sysmetrics::Process| (round(p.cpu_percent, 1), round(p.memory_percent, 1));
    top.sort_by(|a, b| key(b).partial_cmp(&key(a)).unwrap_or(std::cmp::Ordering::Equal));
    let top: Vec<Value> = top
        .iter()
        .take(TOP_PROCESSES)
        .map(|p| json!({
            "pid": p.pid, "name": p.name, "cpu_percent": round(p.cpu_percent, 1), "memory_percent": round(p.memory_percent, 1),
            "threads": p.threads, "handles": p.fds, "status": p.status, "user": p.user,
        }))
        .collect();

    let uptime = (now_ts - boot) as i64;
    let (days, rem) = (uptime / 86400, uptime % 86400);
    let (hours, rem) = (rem / 3600, rem % 3600);
    let (minutes, seconds) = (rem / 60, rem % 60);
    let services = vec![
        // this process: other Omnia copies or a build of it on the same machine are not this server
        service_status_where(&processes, "Omnia Network Backend (Rust)", |p| p.pid == std::process::id()),
        service_status(&processes, "Web Server (Nginx / Apache / Caddy)", &["nginx", "apache2", "httpd", "caddy"]),
        service_status(&processes, "Database (SQLite / MySQL / MariaDB / PostgreSQL)", &["mysqld", "mysql", "postgres", "mariadb"]),
        service_status(&processes, "SSH Remote Daemon (sshd)", &["sshd"]),
    ];

    let total_mb = round(mem.total / MB, 1);
    let used_mb = round(mem.used / MB, 1);
    let free_mb = round(mem.available / MB, 1);
    let cached_mb = round(mem.cached / MB, 1);
    let disk_pct = disk.as_ref().map_or(0.0, |d| d.percent);
    let stats = json!({
        "cpu_usage": s.update("cpu_usage", cpu.overall),
        "kernel_cpu": s.update("kernel_cpu", cpu.kernel),
        "memory_usage": s.update("memory_usage", mem.percent),
        "free_memory": s.update("free_memory", free_mb),
        "used_memory": s.update("used_memory", used_mb),
        "memory_cache": s.update("memory_cache", cached_mb),
        "total_processes": s.update("total_processes", processes.len() as f64),
        "total_threads": s.update("total_threads", total_threads as f64),
        "total_handles": s.update("total_handles", total_handles as f64),
        "disk_transfer": s.update("disk_transfer", disk_rate),
        "network_transfer": s.update("network_transfer", net_rate),
        "disk_iops": s.update("disk_iops", iops),
    });

    json!({
        "server_info": {
            "hostname": crate::platform::hostname(),
            "os": sysmetrics::os_label(),
            // the Rust backend has no interpreter to report; the frontend does not show it
            "python_version": null,
            "uptime_seconds": uptime,
            "uptime_formatted": format!("{days}d {hours}h {minutes}m {seconds}s"),
            "cpu_count": logical,
            "cpu_physical_count": physical,
            "cpu_frequency_mhz": freq.map_or(0.0, |f| round(f, 1)),
            "cpu_temperature_c": temperature,
        },
        "stats": stats,
        "cpu_history": s.history,
        "hardware": {
            "cpu_overall_pct": cpu.overall,
            "cpu_kernel_pct": cpu.kernel,
            "cpu_cores_pct": cpu.cores,
            "memory": {
                "total_mb": total_mb, "used_mb": used_mb, "free_mb": free_mb, "cached_mb": cached_mb,
                "buffers_mb": round(mem.buffers / MB, 1), "percent": mem.percent, "swap_percent": mem.swap_percent,
            },
            "disk": {
                "total_gb": disk.as_ref().map_or(0.0, |d| round(d.total / GB, 1)),
                "used_gb": disk.as_ref().map_or(0.0, |d| round(d.used / GB, 1)),
                "free_gb": disk.as_ref().map_or(0.0, |d| round(d.free / GB, 1)),
                "percent": disk_pct,
                "transfer_mb_s": round(disk_rate, 2),
                "iops_rate": round(iops, 1),
                // SMART is not read (no smartctl, no root): never an invented "healthy"
                "smart_status": null,
            },
            "network": {
                "transfer_mb_s": round(net_rate, 2),
                "total_sent_mb": round(net_io.bytes_sent as f64 / MB, 1),
                "total_recv_mb": round(net_io.bytes_recv as f64 / MB, 1),
                "packet_drop_in": net_io.dropin, "packet_drop_out": net_io.dropout,
                "packet_err_in": net_io.errin, "packet_err_out": net_io.errout,
                "interfaces": interfaces.iter().map(|i| json!({ "name": i.name, "ip": i.ip, "mac": i.mac, "isup": i.isup, "speed_mbps": i.speed_mbps })).collect::<Vec<_>>(),
            },
        },
        "processes": { "total_count": processes.len(), "total_threads": total_threads, "total_handles": total_handles, "top_consumers": top },
        "services_list": services,
    })
}

pub async fn metrics(State(ctx): State<AppContext>, Query(params): Query<HashMap<String, String>>) -> Response {
    let server_id = params.get("server_id").cloned().unwrap_or_else(|| "local".into());
    if server_id != "local" {
        let in_memory = registry().nodes.contains_key(&server_id);
        let stored = if in_memory { None } else { crate::server_nodes::get(&ctx.pool, &server_id).await.map(|n| n.to_json()) };
        return remote_metrics(&server_id, stored);
    }
    let Ok(mut host) = tokio::task::spawn_blocking(sample_host).await else {
        return internal_server_error();
    };
    let started = std::time::Instant::now();
    let tables: Result<(i64,), sqlx::Error> = sqlx::query_as("SELECT COUNT(*) FROM sqlite_master WHERE type='table'").fetch_one(&ctx.pool).await;
    let (tables_count, latency) = match tables {
        Ok((n,)) => (n, round(started.elapsed().as_secs_f64() * 1000.0, 2)),
        Err(_) => (0, -1.0),
    };
    let security = security_summary(&ctx).await;
    let ssl = ssl_status().await;
    let backup = backup_status(&ctx).await;

    let mut alarms = threshold_alarms(&host["hardware"]);
    if security["brute_force_detected"] == true {
        alarms.push(alarm("SECURITY_BRUTE_FORCE", "HIGH", "Anomalie Registro Accessi (Brute-Force)",
            "Accessi falliti ripetuti: un indirizzo è bloccato o è aperta una minaccia brute-force.".to_string(), "review_security"));
    }

    let host = host.as_object_mut().expect("sample_host builds an object");
    let services = host.remove("services_list").unwrap_or(json!([]));
    let mut out = Map::new();
    out.insert("status".into(), json!("success"));
    out.insert("timestamp".into(), json!(isoformat(chrono::Local::now().naive_local())));
    for key in ["server_info", "stats", "cpu_history", "hardware", "processes"] {
        out.insert(key.into(), host.remove(key).unwrap_or(Value::Null));
    }
    out.insert("services".into(), json!({
        "list": services,
        "database": { "status": "connected", "tables_count": tables_count, "query_latency_ms": latency },
    }));
    out.insert("security".into(), security);
    out.insert("ssl".into(), ssl);
    out.insert("backup".into(), backup);
    out.insert("proactive_alarms".into(), json!(alarms));
    Json(Value::Object(out)).into_response()
}

#[cfg(test)]
mod tests {
    use super::*;

    async fn alarms_of(server_id: &str) -> usize {
        let body = axum::body::to_bytes(remote_metrics(server_id, None).into_body(), 1 << 20).await.unwrap();
        serde_json::from_slice::<Value>(&body).unwrap()["proactive_alarms"].as_array().unwrap().len()
    }

    #[test]
    fn local_node_is_this_machine_without_an_invented_site() {
        let local = registry().nodes["local"].clone();
        assert_eq!(local["name"], crate::platform::hostname());
        assert_eq!(local["site"], "");
    }

    #[tokio::test]
    async fn offline_alarm_does_not_pile_up() {
        {
            let mut reg = registry();
            reg.nodes.insert("stale-node".into(), json!({ "id": "stale-node", "name": "N", "site": "S", "type": "remote", "last_seen": 0.0 }));
            reg.telemetry.insert("stale-node".into(), json!({ "proactive_alarms": [{ "type": "AGENT_ALARM" }] }));
        }
        // Python's list grows by one SERVER_OFFLINE alarm on every request
        assert_eq!(alarms_of("stale-node").await, 2);
        assert_eq!(alarms_of("stale-node").await, 2);
        assert_eq!(registry().telemetry["stale-node"]["proactive_alarms"].as_array().unwrap().len(), 1);
    }

    #[test]
    fn a_remote_node_gets_cpu_history_and_running_statistics() {
        let mut series = RemoteSeries::default();
        for (i, cpu) in [10.0, 30.0, 20.0].into_iter().enumerate() {
            let mut payload = json!({
                "hardware": { "cpu_overall_pct": cpu, "cpu_kernel_pct": 1.5 },
                "stats": { "cpu_usage": { "current": cpu, "min": cpu, "max": cpu, "avg": cpu }, "network_transfer": { "current": "x" }, "other": 7 },
            });
            record_remote(&mut series, payload.as_object_mut().unwrap(), 1000.0 + i as f64);
            if i == 2 {
                assert_eq!(payload["stats"]["cpu_usage"], json!({ "current": 20.0, "min": 10.0, "max": 30.0, "avg": 20.0 }));
                // not a number, or not one of the known statistics: left as sent
                assert_eq!(payload["stats"]["network_transfer"], json!({ "current": "x" }));
                assert_eq!(payload["stats"]["other"], json!(7));
                let history = payload["cpu_history"].as_array().unwrap();
                assert_eq!(history.iter().map(|p| p["cpu"].as_f64().unwrap()).collect::<Vec<_>>(), vec![10.0, 30.0, 20.0]);
                assert_eq!(history[2]["kernel"], json!(1.5));
            }
        }
        for _ in 0..(MAX_HISTORY_POINTS + 5) {
            record_remote(&mut series, json!({ "hardware": { "cpu_overall_pct": 1.0 } }).as_object_mut().unwrap(), 2000.0);
        }
        assert_eq!(series.history.len(), MAX_HISTORY_POINTS);
        // a push without CPU or statistics (an old agent, the parity payload) is stored as sent
        let mut bare = json!({ "server_id": "n", "cpu": 5.5 });
        record_remote(&mut RemoteSeries::default(), bare.as_object_mut().unwrap(), 1.0);
        assert_eq!(bare, json!({ "server_id": "n", "cpu": 5.5 }));
    }

    #[test]
    fn services_are_found_by_process_name_and_omnia_is_this_process() {
        let process = |pid: u32, name: &str, cmdline: &str| sysmetrics::Process {
            pid, name: name.into(), cmdline: cmdline.into(), cpu_percent: 1.0, memory_percent: 0.0, rss: MB, threads: 1, fds: 1,
            status: "running".into(), user: String::new(),
        };
        let list = [process(10, "rustc", "rustc --crate-name omnia_backend_rust sshd"), process(11, "sshd", "sshd: /usr/sbin/sshd -D")];
        assert_eq!(service_status(&list, "SSH", &["sshd"])["pids"], json!([11]), "a command line naming a daemon is not that daemon");
        let own = [process(std::process::id(), "omnia_backend_r", ""), process(12, "omnia_backend_r", "")];
        let omnia = service_status_where(&own, "Omnia", |p| p.pid == std::process::id());
        assert_eq!((omnia["pid_count"].as_u64(), omnia["running"].as_bool()), (Some(1), Some(true)), "another Omnia copy is not this server");
    }

    #[tokio::test]
    async fn a_remote_node_gets_the_local_threshold_alarms() {
        let kinds = |alarms: Vec<Value>| alarms.iter().map(|a| a["type"].as_str().unwrap().to_string()).collect::<Vec<_>>();
        let full = json!({ "disk": { "percent": 96.0 }, "cpu_overall_pct": 95.0, "memory": { "percent": 93.0 } });
        assert_eq!(kinds(threshold_alarms(&full)), ["DISK_SATURATION", "CPU_SPIKE", "MEMORY_SATURATION"]);
        assert_eq!(threshold_alarms(&full)[0]["severity"], "CRITICAL");
        assert!(threshold_alarms(&json!({ "disk": { "percent": "96" }, "cpu_overall_pct": null })).is_empty(), "not numbers: nothing");
        {
            let now_ts = now();
            let mut reg = registry();
            reg.nodes.insert("full-disk-node".into(), json!({ "id": "full-disk-node", "name": "N", "site": "", "type": "remote", "last_seen": now_ts }));
            reg.telemetry.insert("full-disk-node".into(), json!({ "hardware": { "disk": { "percent": 88.0 } }, "proactive_alarms": "not a list" }));
        }
        let body = axum::body::to_bytes(remote_metrics("full-disk-node", None).into_body(), 1 << 20).await.unwrap();
        let alarms = serde_json::from_slice::<Value>(&body).unwrap()["proactive_alarms"].clone();
        assert_eq!(alarms.as_array().map(Vec::len), Some(1));
        assert_eq!((alarms[0]["type"].as_str(), alarms[0]["severity"].as_str()), (Some("DISK_SATURATION"), Some("WARNING")));
    }

    #[tokio::test]
    async fn a_backup_is_checked_once_per_version() {
        let dir = std::env::temp_dir().join(format!("omnia-backup-check-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("omnia_test.db");
        let mut conn = SqliteConnectOptions::new().filename(&path).create_if_missing(true).connect().await.unwrap();
        sqlx::query("CREATE TABLE t (x INTEGER)").execute(&mut conn).await.unwrap();
        conn.close().await.unwrap();
        let version = |p: &Path| {
            let m = std::fs::metadata(p).unwrap();
            (m.modified().unwrap(), m.len())
        };
        let (modified, size) = version(&path);
        assert_eq!(quick_check_cached(&path, modified, size).await, Ok(Some("ok".into())));
        // same file version: not read again (the garbage of the same size is not seen)
        std::fs::write(&path, vec![0u8; size as usize]).unwrap();
        let file = std::fs::OpenOptions::new().write(true).open(&path).unwrap();
        file.set_modified(modified).unwrap();
        drop(file);
        assert_eq!(quick_check_cached(&path, modified, size).await, Ok(Some("ok".into())));
        // a new version is checked again
        let later = modified + Duration::from_secs(5);
        assert_ne!(quick_check_cached(&path, later, size).await, Ok(Some("ok".into())));
        std::fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn running_statistics_like_python() {
        let mut s = Sampler::default();
        s.update("cpu_usage", 10.0);
        let v = s.update("cpu_usage", 20.0);
        assert_eq!(v, json!({ "current": 20.0, "min": 10.0, "max": 20.0, "avg": 15.0 }));
        // errno 111 is ECONNREFUSED on Linux only
        if cfg!(target_os = "linux") {
            assert_eq!(os_error_text(&std::io::Error::from_raw_os_error(111)), "[Errno 111] Connection refused");
        }
    }
}
