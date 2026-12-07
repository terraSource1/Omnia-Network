// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Salvatore Lombardo (TerraSource)
//! `shield_attempts`: one row per (source, target, protocol, port, vulnerability), counted, with
//! the time it last alerted and the threat it wrote. Rust-only table, created on first use.

use super::targets::{Target, Targets};
use super::{proto_name, RateLimit, Seen, Sighting, Via, REALERT_AFTER_SECS, THREAT_TYPE};
use crate::context::AppContext;
use crate::server_msg::Msg;
use crate::threats::NewThreat;
use serde_json::{json, Value};
use sqlx::SqlitePool;
use std::collections::{BTreeMap, HashMap};
use std::net::IpAddr;

const RETENTION_DAYS: f64 = 30.0;
const MAX_ROWS: i64 = 5_000;
/// Vulnerabilities named in one alert at most.
const CVES_SHOWN: usize = 5;
pub const LIST_DEFAULT: i64 = 100;
pub const LIST_MAX: i64 = 500;

pub async fn ensure_table(pool: &SqlitePool) -> Result<(), sqlx::Error> {
    sqlx::query(
        "CREATE TABLE IF NOT EXISTS shield_attempts (id INTEGER PRIMARY KEY AUTOINCREMENT, src_ip TEXT NOT NULL, target_ip TEXT NOT NULL, \
         proto TEXT NOT NULL, port INTEGER NOT NULL, cve TEXT NOT NULL, kev INTEGER NOT NULL DEFAULT 0, protection_id INTEGER, \
         asset_kind TEXT NOT NULL DEFAULT '', asset_id INTEGER NOT NULL DEFAULT 0, via TEXT NOT NULL, count INTEGER NOT NULL DEFAULT 0, \
         first_seen REAL NOT NULL, last_seen REAL NOT NULL, alerted_at REAL, threat_id INTEGER, \
         UNIQUE (src_ip, target_ip, proto, port, cve))",
    )
    .execute(pool)
    .await?;
    sqlx::query("CREATE INDEX IF NOT EXISTS idx_shield_attempts_last ON shield_attempts (last_seen)").execute(pool).await?;
    Ok(())
}

/// Adds a sighting to its row; returns (row id, time it last alerted).
async fn upsert(pool: &SqlitePool, s: &Sighting, seen: &Seen, t: &Target) -> Result<(i64, Option<f64>), sqlx::Error> {
    sqlx::query(
        "INSERT INTO shield_attempts (src_ip, target_ip, proto, port, cve, kev, protection_id, asset_kind, asset_id, via, count, first_seen, last_seen) \
         VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?) \
         ON CONFLICT (src_ip, target_ip, proto, port, cve) DO UPDATE SET count = count + excluded.count, last_seen = MAX(last_seen, excluded.last_seen), \
         via = excluded.via, kev = excluded.kev, protection_id = excluded.protection_id, asset_kind = excluded.asset_kind, asset_id = excluded.asset_id",
    )
    .bind(s.src.to_string())
    .bind(s.dst.to_string())
    .bind(proto_name(s.proto))
    .bind(i64::from(s.port))
    .bind(&t.cve)
    .bind(t.kev)
    .bind(t.protection_id)
    .bind(&t.asset_kind)
    .bind(t.asset_id)
    .bind(s.via.id())
    .bind(i64::try_from(seen.count).unwrap_or(i64::MAX))
    .bind(seen.first as f64)
    .bind(seen.last as f64)
    .execute(pool)
    .await?;
    sqlx::query_as("SELECT id, alerted_at FROM shield_attempts WHERE src_ip = ? AND target_ip = ? AND proto = ? AND port = ? AND cve = ?")
        .bind(s.src.to_string())
        .bind(s.dst.to_string())
        .bind(proto_name(s.proto))
        .bind(i64::from(s.port))
        .bind(&t.cve)
        .fetch_one(pool)
        .await
}

fn via_msg(via: Via) -> Msg {
    match via {
        Via::Flow => Msg::new("shield.via_flow"),
        Via::Probe => Msg::new("shield.via_probe"),
        Via::Log => Msg::new("shield.via_log"),
    }
}

/// The threat of one (source, target, protocol, port) for the vulnerabilities it touched.
pub fn threat_for(s: &Sighting, count: u64, hits: &[&Target]) -> NewThreat {
    let mut cves: Vec<&str> = hits.iter().map(|t| t.cve.as_str()).collect();
    cves.sort_unstable();
    cves.dedup();
    let more = cves.len().saturating_sub(CVES_SHOWN);
    let mut shown = cves.iter().take(CVES_SHOWN).copied().collect::<Vec<_>>().join(", ");
    if more > 0 {
        shown.push_str(&format!(" (+{more})"));
    }
    let protected = hits.iter().any(|t| t.protection_id.is_some());
    let proto = proto_name(s.proto);
    let (details, msg) = if protected {
        (
            format!(
                "{} reached {proto}/{} of {}, a device protected for {shown}, from outside the allowed sources ({count} times, {}). Alert only: nothing was blocked.",
                s.src, s.port, s.dst, s.via.id()
            ),
            Msg::new("shield.attempt_protected"),
        )
    } else {
        (
            format!(
                "{} reached {proto}/{} of {}, a device with an exploited vulnerability ({shown}), and is not a registered device ({count} times, {}). Alert only: nothing was blocked.",
                s.src, s.port, s.dst, s.via.id()
            ),
            Msg::new("shield.attempt_kev"),
        )
    };
    let msg = msg
        .with("source", s.src.to_string())
        .with("target", s.dst.to_string())
        .with("proto", proto)
        .with("port", s.port)
        .with("cve", shown)
        .with("count", count)
        .with("via", via_msg(s.via).to_value());
    NewThreat {
        threat_type: THREAT_TYPE.into(),
        source_ip: s.src.to_string(),
        details,
        details_msg: Some(msg),
        // a person looks at it: never CRITICAL, so no quarantine proposal starts by itself
        severity: "HIGH".into(),
        no_cti_escalation: true,
        ..NewThreat::default()
    }
}

/// The sightings of one (source, target, protocol, port) in one pass.
struct Group<'a> {
    sighting: Sighting,
    count: u64,
    hits: Vec<&'a Target>,
    /// Rows due for an alert.
    due: Vec<i64>,
}

/// Stores the sightings outside their targets' allowed sources and writes the alerts that are due.
pub async fn process(ctx: &AppContext, targets: &Targets, rate: &mut RateLimit, sightings: &[(Sighting, Seen)], now: f64) -> Result<(), sqlx::Error> {
    ensure_table(&ctx.pool).await?;
    let mut safe: HashMap<IpAddr, bool> = HashMap::new();
    let mut groups: BTreeMap<(IpAddr, IpAddr, u8, u16), Group> = BTreeMap::new();
    for (s, seen) in sightings {
        let Some(list) = targets.by_key.get(&(s.dst, s.proto, s.port)) else { continue };
        let outside: Vec<&Target> = list.iter().filter(|t| t.is_outside(s.src, &targets.registered)).collect();
        if outside.is_empty() {
            continue;
        }
        let is_safe = match safe.get(&s.src) {
            Some(v) => *v,
            None => {
                let v = ctx.threats.is_safe_target(Some(&s.src.to_string()), None).await.0;
                safe.insert(s.src, v);
                v
            }
        };
        if is_safe {
            continue;
        }
        let group = groups.entry((s.src, s.dst, s.proto, s.port)).or_insert_with(|| Group { sighting: *s, count: 0, hits: Vec::new(), due: Vec::new() });
        group.count = group.count.saturating_add(seen.count);
        for t in outside {
            let (id, alerted_at) = upsert(&ctx.pool, s, seen, t).await?;
            group.hits.push(t);
            if alerted_at.is_none_or(|at| now - at >= REALERT_AFTER_SECS) {
                group.due.push(id);
            }
        }
    }
    for Group { sighting: s, count, hits, due } in groups.into_values() {
        if due.is_empty() {
            continue;
        }
        if !rate.allow(now) {
            tracing::info!("shield watch: alert for {} -> {}:{} held back (rate limit), stored only", s.src, s.dst, s.port);
            continue;
        }
        let record = ctx.threats.record_threat(threat_for(&s, count, &hits)).await?;
        for id in due {
            sqlx::query("UPDATE shield_attempts SET alerted_at = ?, threat_id = ? WHERE id = ?").bind(now).bind(record.id).bind(id).execute(&ctx.pool).await?;
        }
    }
    Ok(())
}

/// Retention and row cap (both halved under Lite).
pub async fn prune(pool: &SqlitePool, lite: bool, now: f64) -> Result<(), sqlx::Error> {
    ensure_table(pool).await?;
    let d = if lite { 2.0 } else { 1.0 };
    sqlx::query("DELETE FROM shield_attempts WHERE last_seen < ?").bind(now - RETENTION_DAYS * 86_400.0 / d).execute(pool).await?;
    let cap = if lite { MAX_ROWS / 2 } else { MAX_ROWS };
    sqlx::query("DELETE FROM shield_attempts WHERE id NOT IN (SELECT id FROM shield_attempts ORDER BY last_seen DESC, id DESC LIMIT ?)").bind(cap).execute(pool).await?;
    Ok(())
}

/// The newest rows the scope reaches (its devices by address).
pub async fn list(pool: &SqlitePool, scope: &crate::scope::Scope, limit: i64) -> Result<Vec<Value>, sqlx::Error> {
    ensure_table(pool).await?;
    let filter = scope.by_ip("a.target_ip");
    let sql = format!(
        "SELECT a.id, a.src_ip, a.target_ip, a.proto, a.port, a.cve, a.kev, a.protection_id, a.asset_kind, a.asset_id, a.via, a.count, \
         a.first_seen, a.last_seen, a.alerted_at, a.threat_id FROM shield_attempts a WHERE 1=1{} ORDER BY a.last_seen DESC, a.id DESC LIMIT ?",
        filter.sql
    );
    let mut query = sqlx::query_as::<_, Row>(&sql);
    for value in &filter.binds {
        query = query.bind(value);
    }
    let rows = query.bind(limit.clamp(1, LIST_MAX)).fetch_all(pool).await?;
    Ok(rows.into_iter().map(Row::json).collect())
}

#[derive(sqlx::FromRow)]
struct Row {
    id: i64,
    src_ip: String,
    target_ip: String,
    proto: String,
    port: i64,
    cve: String,
    kev: bool,
    protection_id: Option<i64>,
    asset_kind: String,
    asset_id: i64,
    via: String,
    count: i64,
    first_seen: f64,
    last_seen: f64,
    alerted_at: Option<f64>,
    threat_id: Option<i64>,
}

impl Row {
    fn json(self) -> Value {
        json!({
            "id": self.id, "source_ip": self.src_ip, "target_ip": self.target_ip, "proto": self.proto, "port": self.port,
            "cve": self.cve, "kev": self.kev, "protection_id": self.protection_id, "protected": self.protection_id.is_some(),
            "asset_kind": self.asset_kind, "asset_id": self.asset_id, "via": self.via, "count": self.count,
            "first_seen": self.first_seen, "last_seen": self.last_seen, "alerted_at": self.alerted_at, "threat_id": self.threat_id,
        })
    }
}
