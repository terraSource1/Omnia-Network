// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Salvatore Lombardo (TerraSource)
//! Threshold and offline alerts of the servers.
//!
//! Each server has one state per kind (CPU, RAM, disk, offline), run through the same state
//! machine as the metric triggers (`triggers::step`): a condition must hold for the rule's
//! minutes before it fires, only transitions notify (deduplicated) and a new firing within 15
//! minutes of the last notification stays silent (cool-down). A firing is recorded as a threat
//! (`ThreatEngine::record_threat`: the app's threat list and live alert, e-mail and the alert
//! channels by their minimum severity); the recovery marks that threat resolved and sends a
//! "back to normal" message through the same channels (`SERVER_RECOVERED`, its text written by
//! `notifier::server_status` from the `server_history.recovered` message; `details` is the log line). The threats carry no address (the server
//! is named in the host and the text), so the safe-list and the quarantine proposal never apply.
//! Rust-only table `server_alert_state`, created on first use.
//!
//! `Silent` (4f D8, `silent.rs`): a server's Omnia agent stopped contacting Omnia. It follows the
//! offline switch, and a server has at most one of `Offline` and `Silent` firing: whichever fired
//! first stands for the outage, the other is not raised (one dead server, one alert).

use super::thresholds::{self, Rule};
use super::{target, ServerSource};
use crate::context::AppContext;
use crate::server_msg::Msg;
use crate::threats::{is_test_env, NewThreat, ThreatRecord};
use crate::triggers::{self, Event, State};
use sqlx::{Row, SqlitePool};

/// Threat type of a silent server agent.
pub const SILENT_THREAT: &str = "SERVER_AGENT_SILENT";

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Kind {
    Cpu,
    Mem,
    Disk,
    Offline,
    Silent,
}

impl Kind {
    const ALL: [Self; 5] = [Self::Cpu, Self::Mem, Self::Disk, Self::Offline, Self::Silent];

    fn as_str(self) -> &'static str {
        match self {
            Self::Cpu => "cpu",
            Self::Mem => "mem",
            Self::Disk => "disk",
            Self::Offline => "offline",
            Self::Silent => "silent",
        }
    }

    fn parse(raw: &str) -> Option<Self> {
        Self::ALL.into_iter().find(|k| k.as_str() == raw)
    }

    fn metric(self) -> &'static str {
        match self {
            Self::Cpu => "cpu.percent",
            Self::Mem => "mem.percent",
            Self::Disk => "disk.percent",
            Self::Offline | Self::Silent => "",
        }
    }

    fn threat_type(self) -> &'static str {
        match self {
            Self::Cpu => "SERVER_CPU_HIGH",
            Self::Mem => "SERVER_MEMORY_HIGH",
            Self::Disk => "SERVER_DISK_FULL",
            Self::Offline => "SERVER_OFFLINE",
            Self::Silent => SILENT_THREAT,
        }
    }

    /// Never CRITICAL: a CRITICAL threat starts a quarantine proposal, wrong for a busy server.
    fn severity(self) -> &'static str {
        match self {
            Self::Cpu | Self::Mem | Self::Silent => "MEDIUM",
            Self::Disk | Self::Offline => "HIGH",
        }
    }
}

async fn ensure(pool: &SqlitePool) -> Result<(), sqlx::Error> {
    sqlx::query(
        "CREATE TABLE IF NOT EXISTS server_alert_state (source TEXT NOT NULL, server_id TEXT NOT NULL, kind TEXT NOT NULL, \
         firing INTEGER NOT NULL DEFAULT 0, since_ts REAL, notified_at REAL, firing_notified INTEGER NOT NULL DEFAULT 0, \
         last_value REAL, threat_id INTEGER, updated_at REAL, PRIMARY KEY (source, server_id, kind))",
    )
    .execute(pool)
    .await
    .map(|_| ())
}

/// A kind's stored state and the threat of its current firing.
type Stored = (State, Option<i64>);

async fn load(pool: &SqlitePool, source: ServerSource, id: &str) -> Result<Vec<(Kind, Stored)>, sqlx::Error> {
    ensure(pool).await?;
    let rows = sqlx::query("SELECT kind, firing, since_ts, notified_at, firing_notified, threat_id FROM server_alert_state WHERE source = ? AND server_id = ?")
        .bind(source.as_str())
        .bind(id)
        .fetch_all(pool)
        .await?;
    let mut out = Vec::with_capacity(rows.len());
    for r in rows {
        let Some(kind) = Kind::parse(&r.try_get::<String, _>(0)?) else { continue };
        let state = State { firing: r.try_get::<i64, _>(1)? != 0, since: r.try_get(2)?, notified_at: r.try_get(3)?, firing_notified: r.try_get::<i64, _>(4)? != 0 };
        out.push((kind, (state, r.try_get(5)?)));
    }
    Ok(out)
}

fn stored_of(list: &[(Kind, Stored)], kind: Kind) -> Stored {
    list.iter().find(|(k, _)| *k == kind).map_or((State::default(), None), |(_, s)| *s)
}

async fn save(pool: &SqlitePool, source: ServerSource, id: &str, kind: Kind, (state, threat): Stored, value: Option<f64>, now: f64) -> Result<(), sqlx::Error> {
    sqlx::query(
        "INSERT OR REPLACE INTO server_alert_state (source, server_id, kind, firing, since_ts, notified_at, firing_notified, last_value, threat_id, updated_at) \
         VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
    )
    .bind(source.as_str())
    .bind(id)
    .bind(kind.as_str())
    .bind(state.firing)
    .bind(state.since)
    .bind(state.notified_at)
    .bind(state.firing_notified)
    .bind(value)
    .bind(threat)
    .bind(now)
    .execute(pool)
    .await
    .map(|_| ())
}

fn one_decimal(value: f64) -> f64 {
    (value * 10.0).round() / 10.0
}

fn firing_text(kind: Kind, server: &str, value: Option<f64>, rule: Option<Rule>, since: f64) -> (String, Msg) {
    let (v, threshold, minutes) = (one_decimal(value.unwrap_or(0.0)), rule.map_or(0.0, |r| r.percent), rule.map_or(0, |r| r.minutes));
    let what = match kind {
        Kind::Cpu => "CPU",
        Kind::Mem => "RAM",
        Kind::Disk => "disk",
        // its own text (`silent_text`): never built here
        Kind::Silent => return silent_text(server, 0),
        Kind::Offline => {
            let at = chrono::DateTime::from_timestamp(since as i64, 0).map(|t| t.with_timezone(&chrono::Local).format("%Y-%m-%d %H:%M:%S").to_string()).unwrap_or_default();
            return (format!("Server {server}: no reading since {at}, offline."), Msg::new("server_history.threat.offline").with("server", server).with("since", at));
        }
    };
    let text = format!("Server {server}: {what} at {v}% (threshold {threshold}% for {minutes} min).");
    let msg = match kind {
        Kind::Cpu => Msg::new("server_history.threat.cpu"),
        Kind::Mem => Msg::new("server_history.threat.mem"),
        _ => Msg::new("server_history.threat.disk"),
    };
    (text, msg.with("server", server).with("value", v).with("threshold", threshold).with("minutes", minutes))
}

/// The name a person knows the server by: the agent's hostname, the SSH host's name, the node's
/// own id; the internal `srv:<source>:<id>` only when nothing else is known. Agent and SSH names
/// come from the machines: cleaned here, escaped where shown.
async fn shown_name(pool: &SqlitePool, source: ServerSource, id: &str) -> String {
    let sql = match source {
        ServerSource::Agent => "SELECT hostname FROM endpoint_agents WHERE CAST(id AS TEXT) = ?",
        ServerSource::Ssh => "SELECT name FROM ssh_hosts WHERE CAST(id AS TEXT) = ?",
        ServerSource::Node => return crate::device_triage::shown_text(id),
    };
    let name: Option<String> = sqlx::query_scalar(sql).bind(id).fetch_optional(pool).await.ok().flatten();
    name.map(|n| crate::device_triage::shown_text(&n)).filter(|n| !n.is_empty()).unwrap_or_else(|| target(source, id))
}

async fn notify_firing(ctx: &AppContext, source: ServerSource, id: &str, kind: Kind, value: Option<f64>, rule: Option<Rule>, since: f64) -> Option<i64> {
    let server = shown_name(&ctx.pool, source, id).await;
    let (details, msg) = firing_text(kind, &server, value, rule, since);
    let threat = NewThreat {
        threat_type: kind.threat_type().into(),
        details,
        details_msg: Some(msg),
        severity: kind.severity().into(),
        hostname: Some(server.clone()),
        ..Default::default()
    };
    match ctx.threats.record_threat(threat).await {
        Ok(record) => record.id,
        Err(e) => {
            tracing::warn!("server history: {} alert of {server} not recorded: {e}", kind.as_str());
            None
        }
    }
}

async fn resolve_threat(pool: &SqlitePool, threat: Option<i64>) {
    let Some(id) = threat else { return };
    if let Err(e) = sqlx::query("UPDATE Network_Threats SET status = 'resolved', updated_at = CURRENT_TIMESTAMP WHERE id = ? AND status = 'active'").bind(id).execute(pool).await {
        tracing::warn!("server history: threat {id} not marked resolved: {e}");
    }
}

async fn notify_resolved(ctx: &AppContext, server: String, kind: Kind, value: Option<f64>, threat: Option<i64>) {
    resolve_threat(&ctx.pool, threat).await;
    let details = match (kind, value) {
        (Kind::Offline, _) => format!("Server {server}: readings again, back online."),
        (Kind::Silent, _) => format!("Server {server}: in contact with Omnia again, back online."),
        (_, Some(v)) => format!("Server {server}: {} back to normal ({}%).", kind.as_str(), one_decimal(v)),
        (_, None) => format!("Server {server}: {} back to normal.", kind.as_str()),
    };
    tracing::info!("{details}");
    if is_test_env() {
        return;
    }
    // the e-mail and channel text are written from this message in the installation's language
    let mut msg = Msg::new("server_history.recovered").with("kind", kind.as_str()).with("server", server.as_str());
    if let Some(v) = value {
        msg = msg.with("value", one_decimal(v));
    }
    // the firing's severity, so the recovery passes the same channel minimum
    crate::notifier::send_alert(ctx.pool.clone(), ThreatRecord {
        id: None,
        threat_type: "SERVER_RECOVERED".into(),
        source_ip: String::new(),
        source_mac: String::new(),
        hostname: server,
        vendor: String::new(),
        switch_port: None,
        severity: kind.severity().into(),
        details,
        status: "resolved".into(),
        timestamp: chrono::Local::now().format("%Y-%m-%d %H:%M:%S").to_string(),
    }, Some(msg));
}

/// Runs the CPU, RAM and disk rules on one reading.
pub async fn evaluate(ctx: &AppContext, source: ServerSource, id: &str, samples: &[(&str, f64)], now: f64) -> Result<(), sqlx::Error> {
    let config = thresholds::effective(&ctx.pool, source, id).await?;
    let states = load(&ctx.pool, source, id).await?;
    for (kind, rule) in [(Kind::Cpu, config.cpu), (Kind::Mem, config.mem), (Kind::Disk, config.disk)] {
        let (state, threat) = stored_of(&states, kind);
        if !rule.enabled {
            // switched off: forgotten silently, its open threat closed
            if state != State::default() {
                resolve_threat(&ctx.pool, threat).await;
                save(&ctx.pool, source, id, kind, (State::default(), None), None, now).await?;
            }
            continue;
        }
        let value = samples.iter().find(|(n, _)| *n == kind.metric()).map(|(_, v)| *v);
        let condition = value.map(|v| v >= rule.percent);
        let (next, event) = triggers::step(state, condition, now, rule.minutes as f64 * 60.0);
        let threat = match event {
            Event::Firing => notify_firing(ctx, source, id, kind, value, Some(rule), now).await,
            Event::Resolved => {
                notify_resolved(ctx, shown_name(&ctx.pool, source, id).await, kind, value, threat).await;
                None
            }
            Event::None if !next.firing => None,
            Event::None => threat,
        };
        if next != state || event != Event::None {
            save(&ctx.pool, source, id, kind, (next, threat), value, now).await?;
        }
    }
    Ok(())
}

/// The job found the server offline since `since`.
pub async fn offline_fired(ctx: &AppContext, source: ServerSource, id: &str, since: f64, now: f64) -> Result<(), sqlx::Error> {
    if !thresholds::effective(&ctx.pool, source, id).await?.offline {
        return Ok(());
    }
    let states = load(&ctx.pool, source, id).await?;
    if stored_of(&states, Kind::Silent).0.firing {
        // the agent's silence alert already stands for this outage
        return Ok(());
    }
    let (state, threat) = stored_of(&states, Kind::Offline);
    let (next, event) = triggers::step(state, Some(true), now, 0.0);
    let threat = if event == Event::Firing { notify_firing(ctx, source, id, Kind::Offline, None, None, since).await } else { threat };
    save(&ctx.pool, source, id, Kind::Offline, (next, threat), None, now).await
}

/// "Server {host} has not contacted Omnia for {minutes} min".
fn silent_text(host: &str, minutes: i64) -> (String, Msg) {
    (format!("Server {host} has not contacted Omnia for {minutes} min."), Msg::new("server_history.threat.agent_silent").with("host", host).with("minutes", minutes))
}

/// An endpoint agent's server `host` silent for `silent_secs`: one threat at the first call, none
/// while it stays firing (or while its offline alert stands for the outage, or with the offline
/// alert switched off). Returns whether a threat was raised.
pub async fn silent_fired(ctx: &AppContext, agent_id: i64, host: &str, silent_secs: f64, now: f64) -> Result<bool, sqlx::Error> {
    let id = agent_id.to_string();
    let source = ServerSource::Agent;
    let states = load(&ctx.pool, source, &id).await?;
    let (state, threat) = stored_of(&states, Kind::Silent);
    if state.firing || stored_of(&states, Kind::Offline).0.firing || !thresholds::effective(&ctx.pool, source, &id).await?.offline {
        return Ok(false);
    }
    let (next, event) = triggers::step(state, Some(true), now, 0.0);
    let threat = if event == Event::Firing {
        let (details, msg) = silent_text(host, (silent_secs / 60.0).floor() as i64);
        let record = NewThreat {
            threat_type: SILENT_THREAT.into(),
            details,
            details_msg: Some(msg),
            severity: Kind::Silent.severity().into(),
            hostname: Some(host.to_string()),
            ..Default::default()
        };
        match ctx.threats.record_threat(record).await {
            Ok(record) => record.id,
            Err(e) => {
                tracing::warn!("server history: silence alert of agent {agent_id} not recorded: {e}");
                None
            }
        }
    } else {
        threat
    };
    save(&ctx.pool, source, &id, Kind::Silent, (next, threat), Some(silent_secs), now).await?;
    Ok(event == Event::Firing)
}

/// The agent of server `host` is in contact again: its silence alert (if any) is resolved and the
/// "back" message sent. Returns whether it was firing.
pub async fn silent_resolved(ctx: &AppContext, agent_id: i64, host: &str, now: f64) -> Result<bool, sqlx::Error> {
    let id = agent_id.to_string();
    let source = ServerSource::Agent;
    let (state, threat) = stored_of(&load(&ctx.pool, source, &id).await?, Kind::Silent);
    if !state.firing {
        return Ok(false);
    }
    let (next, event) = triggers::step(state, Some(false), now, 0.0);
    if event == Event::Resolved {
        notify_resolved(ctx, host.to_string(), Kind::Silent, None, threat).await;
    }
    save(&ctx.pool, source, &id, Kind::Silent, (next, None), None, now).await?;
    Ok(true)
}

/// A reading arrived from a server marked offline.
pub async fn offline_resolved(ctx: &AppContext, source: ServerSource, id: &str, now: f64) {
    let result = async {
        let (state, threat) = stored_of(&load(&ctx.pool, source, id).await?, Kind::Offline);
        if state == State::default() {
            return Ok(());
        }
        let (next, event) = triggers::step(state, Some(false), now, 0.0);
        if event == Event::Resolved {
            notify_resolved(ctx, shown_name(&ctx.pool, source, id).await, Kind::Offline, None, threat).await;
        }
        save(&ctx.pool, source, id, Kind::Offline, (next, None), None, now).await
    };
    if let Err(e) = result.await {
        tracing::warn!("server history: offline recovery of {} not recorded: {e}", target(source, id));
    }
}

/// How many alerts of a server are firing now (0 when it never had any).
pub async fn open_alerts(pool: &SqlitePool, source: ServerSource, id: &str) -> i64 {
    let exists = sqlx::query_scalar::<_, i64>("SELECT COUNT(*) FROM sqlite_master WHERE type = 'table' AND name = 'server_alert_state'").fetch_one(pool).await.is_ok_and(|n| n > 0);
    if !exists {
        return 0;
    }
    sqlx::query_scalar("SELECT COUNT(*) FROM server_alert_state WHERE source = ? AND server_id = ? AND firing = 1")
        .bind(source.as_str())
        .bind(id)
        .fetch_one(pool)
        .await
        .unwrap_or(0)
}

/// The firing alerts of a server, as kind names (a silent agent is shown as `offline`, the rule
/// it follows).
pub async fn firing_kinds(pool: &SqlitePool, source: ServerSource, id: &str) -> Result<Vec<&'static str>, sqlx::Error> {
    let mut kinds: Vec<&'static str> = Vec::new();
    for (kind, (state, _)) in load(pool, source, id).await? {
        let name = if kind == Kind::Silent { Kind::Offline.as_str() } else { kind.as_str() };
        if state.firing && !kinds.contains(&name) {
            kinds.push(name);
        }
    }
    Ok(kinds)
}

/// Drops a server's alert states, closing their open threats.
pub async fn forget(pool: &SqlitePool, source: ServerSource, id: &str) -> Result<(), sqlx::Error> {
    for (_, (_, threat)) in load(pool, source, id).await? {
        resolve_threat(pool, threat).await;
    }
    sqlx::query("DELETE FROM server_alert_state WHERE source = ? AND server_id = ?").bind(source.as_str()).bind(id).execute(pool).await.map(|_| ())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn texts_name_the_server_and_the_numbers() {
        let rule = Rule { enabled: true, percent: 90.0, minutes: 5 };
        let (text, msg) = firing_text(Kind::Cpu, "srv:node:web-1", Some(95.04), Some(rule), 0.0);
        assert_eq!(text, "Server srv:node:web-1: CPU at 95% (threshold 90% for 5 min).");
        assert_eq!(msg.code, "server_history.threat.cpu");
        assert_eq!(msg.params["value"], 95.0);
        let (text, msg) = silent_text("WIN-EXAMPLE0001", 4);
        assert_eq!(text, "Server WIN-EXAMPLE0001 has not contacted Omnia for 4 min.");
        assert_eq!((msg.code, msg.params["minutes"].as_i64()), ("server_history.threat.agent_silent", Some(4)));
        let (_, msg) = firing_text(Kind::Offline, "srv:ssh:3", None, None, 1_700_000_000.0);
        assert_eq!(msg.code, "server_history.threat.offline");
        assert!(msg.params["since"].as_str().unwrap().starts_with("2023-11-1"));
    }

    #[test]
    fn no_kind_is_critical() {
        assert!(Kind::ALL.iter().all(|k| k.severity() != "CRITICAL"));
        assert!(Kind::ALL.iter().all(|k| Kind::parse(k.as_str()) == Some(*k)));
    }
}
