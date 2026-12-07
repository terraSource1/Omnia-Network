// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Salvatore Lombardo (TerraSource)
//! What happens when a minute ends: the threat-feed check, the hourly pair table, the metric
//! samples and the OT sightings.
//!
//! `flow_pairs_hour` keeps who talked to whom per hour: at most `PAIRS_PER_MINUTE` pairs are
//! written per minute (the largest), at most `ROWS_PER_HOUR` rows per hour (new pairs beyond it
//! are left out, existing ones still add up), `RETENTION_DAYS` days and `MAX_ROWS` rows in all.
//! Every cap is halved under Lite.

use super::aggregate::{MinuteSummary, Pair};
use super::{FlowCollector, PendingSample, ThreatHit};
use crate::context::AppContext;
use crate::server_msg::Msg;
use crate::threats::NewThreat;
use sqlx::SqlitePool;
use std::collections::HashMap;
use std::net::IpAddr;
use std::sync::atomic::{AtomicI64, Ordering};
use std::sync::Arc;

const PAIRS_PER_MINUTE: usize = 200;
const ROWS_PER_HOUR: i64 = 2_000;
const RETENTION_DAYS: i64 = 7;
const MAX_ROWS: i64 = 100_000;
/// Talkers of a minute written as metric samples.
const TALKER_SAMPLES: usize = 10;
pub const THREAT_TYPE: &str = "FLOW_THREAT_FEED";

static LAST_PRUNE_HOUR: AtomicI64 = AtomicI64::new(0);

struct Limits {
    pairs_per_minute: usize,
    rows_per_hour: i64,
    retention_secs: i64,
    max_rows: i64,
}

fn limits(lite: bool) -> Limits {
    let d = if lite { 2 } else { 1 };
    Limits { pairs_per_minute: PAIRS_PER_MINUTE / d as usize, rows_per_hour: ROWS_PER_HOUR / d, retention_secs: RETENTION_DAYS * 86_400 / d, max_rows: MAX_ROWS / d }
}

pub async fn ensure_table(pool: &SqlitePool) -> Result<(), sqlx::Error> {
    sqlx::query(
        "CREATE TABLE IF NOT EXISTS flow_pairs_hour (hour_ts INTEGER NOT NULL, src TEXT NOT NULL, dst TEXT NOT NULL, \
         bytes INTEGER NOT NULL DEFAULT 0, packets INTEGER NOT NULL DEFAULT 0, flows INTEGER NOT NULL DEFAULT 0, \
         PRIMARY KEY (hour_ts, src, dst))",
    )
    .execute(pool)
    .await?;
    Ok(())
}

pub async fn after_minute(ctx: AppContext, collector: Arc<FlowCollector>, summary: MinuteSummary) {
    check_threat_feeds(&ctx, &collector, &summary).await;
    let lite = ctx.settings.lite;
    if let Err(e) = write_pairs(&ctx.pool, &summary, lite).await {
        tracing::warn!("flow pairs not saved: {e}");
    }
    let mut samples = collector.take_samples();
    samples.extend(minute_samples(&summary));
    if let Err(e) = metrics::record(&ctx.pool, &samples).await {
        tracing::warn!("flow samples not saved: {e}");
    }
    if let Err(e) = crate::ot_assets::note_sightings(&ctx.pool, &summary.ot, lite).await {
        tracing::warn!("OT sightings not saved: {e}");
    }
    if let Err(e) = crate::sensitive_networks::gentle::note_flow_servers(&ctx.pool, &summary.dicom_servers).await {
        tracing::warn!("DICOM servers of the flows not saved: {e}");
    }
}

fn is_public(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(v4) => !(v4.is_private() || v4.is_loopback() || v4.is_link_local() || v4.is_unspecified() || v4.is_broadcast() || v4.is_multicast()),
        IpAddr::V6(v6) => !(v6.is_loopback() || v6.is_unspecified() || v6.is_multicast() || (v6.segments()[0] & 0xfe00) == 0xfc00 || (v6.segments()[0] & 0xffc0) == 0xfe80),
    }
}

/// (feed name, threat label) when `ip` is in a downloaded list (or, before any download, the
/// builtin fallback of threat_intel). Private addresses never match.
fn feed_match(ip: IpAddr) -> Option<(String, String)> {
    if !is_public(ip) {
        return None;
    }
    if let IpAddr::V4(v4) = ip {
        match crate::threat_feeds::lookup(v4) {
            Ok(Some(hit)) => return Some((hit.source.name.to_string(), hit.source.threat.to_string())),
            Ok(None) => return None,
            Err(()) => {}
        }
    }
    crate::threat_intel::check_ip(&ip.to_string()).map(|h| (h.feed, h.threat))
}

/// The pairs with an address of the threat feeds, as (local, remote, feed, threat, counters).
pub fn find_hits(pairs: &[Pair], ts: i64, matcher: impl Fn(IpAddr) -> Option<(String, String)>) -> Vec<ThreatHit> {
    let mut seen: HashMap<IpAddr, Option<(String, String)>> = HashMap::new();
    let mut hits: HashMap<(IpAddr, IpAddr), ThreatHit> = HashMap::new();
    for pair in pairs {
        for (remote, local) in [(pair.dst, pair.src), (pair.src, pair.dst)] {
            let matched = seen.entry(remote).or_insert_with(|| matcher(remote)).clone();
            let Some((feed, threat)) = matched else { continue };
            let hit = hits.entry((local, remote)).or_insert_with(|| ThreatHit { ts, local, remote, feed, threat, bytes: 0, flows: 0 });
            hit.bytes = hit.bytes.saturating_add(pair.counters.bytes);
            hit.flows = hit.flows.saturating_add(pair.counters.flows);
        }
    }
    let mut out: Vec<ThreatHit> = hits.into_values().collect();
    out.sort_by(|a, b| (a.local, a.remote).cmp(&(b.local, b.remote)));
    out
}

async fn check_threat_feeds(ctx: &AppContext, collector: &FlowCollector, summary: &MinuteSummary) {
    for hit in find_hits(&summary.all_pairs, summary.ts, feed_match) {
        let fresh = collector.note_threat_hit(hit.clone());
        if !fresh {
            continue;
        }
        let threat = NewThreat {
            threat_type: THREAT_TYPE.into(),
            source_ip: hit.local.to_string(),
            details: format!("Traffic with threat-feed address {} ({}: {}), {} bytes in {} flows", hit.remote, hit.feed, hit.threat, hit.bytes, hit.flows),
            details_msg: Some(
                Msg::new("flows.threat_feed_hit")
                    .with("remote", hit.remote.to_string())
                    .with("feed", hit.feed.clone())
                    .with("threat", hit.threat.clone())
                    .with("bytes", hit.bytes)
                    .with("flows", hit.flows),
            ),
            // a person decides: the entry is shown and alerted, nothing is blocked
            severity: "HIGH".into(),
            ..NewThreat::default()
        };
        ctx.threats.record_quietly(threat).await;
    }
}

async fn write_pairs(pool: &SqlitePool, summary: &MinuteSummary, lite: bool) -> Result<(), sqlx::Error> {
    if summary.all_pairs.is_empty() {
        return Ok(());
    }
    let limits = limits(lite);
    ensure_table(pool).await?;
    let hour = summary.ts - summary.ts.rem_euclid(3600);
    let mut tx = pool.begin().await?;
    let mut rows: i64 = sqlx::query_scalar("SELECT COUNT(*) FROM flow_pairs_hour WHERE hour_ts = ?").bind(hour).fetch_one(&mut *tx).await?;
    for pair in summary.all_pairs.iter().take(limits.pairs_per_minute) {
        let (src, dst) = (pair.src.to_string(), pair.dst.to_string());
        let c = pair.counters;
        let updated = sqlx::query("UPDATE flow_pairs_hour SET bytes = bytes + ?, packets = packets + ?, flows = flows + ? WHERE hour_ts = ? AND src = ? AND dst = ?")
            .bind(c.bytes as i64)
            .bind(c.packets as i64)
            .bind(c.flows as i64)
            .bind(hour)
            .bind(&src)
            .bind(&dst)
            .execute(&mut *tx)
            .await?
            .rows_affected();
        if updated == 0 && rows < limits.rows_per_hour {
            sqlx::query("INSERT INTO flow_pairs_hour (hour_ts, src, dst, bytes, packets, flows) VALUES (?, ?, ?, ?, ?, ?)")
                .bind(hour)
                .bind(&src)
                .bind(&dst)
                .bind(c.bytes as i64)
                .bind(c.packets as i64)
                .bind(c.flows as i64)
                .execute(&mut *tx)
                .await?;
            rows += 1;
        }
    }
    tx.commit().await?;
    if LAST_PRUNE_HOUR.swap(hour, Ordering::Relaxed) != hour {
        prune(pool, summary.ts, &limits).await?;
    }
    Ok(())
}

async fn prune(pool: &SqlitePool, now: i64, limits: &Limits) -> Result<(), sqlx::Error> {
    sqlx::query("DELETE FROM flow_pairs_hour WHERE hour_ts < ?").bind(now - limits.retention_secs).execute(pool).await?;
    sqlx::query("DELETE FROM flow_pairs_hour WHERE rowid IN (SELECT rowid FROM flow_pairs_hour ORDER BY hour_ts DESC, bytes DESC LIMIT -1 OFFSET ?)")
        .bind(limits.max_rows)
        .execute(pool)
        .await?;
    Ok(())
}

/// The minute's totals and its largest talkers as metric samples.
fn minute_samples(summary: &MinuteSummary) -> Vec<PendingSample> {
    let ts = summary.ts as f64;
    let sample = |target: String, metric: &str, value: u64| PendingSample { target, metric: metric.to_string(), value: value as f64, ts };
    let mut out = vec![
        sample("flows".into(), "flows.bytes", summary.total.bytes),
        sample("flows".into(), "flows.packets", summary.total.packets),
        sample("flows".into(), "flows.count", summary.total.flows),
    ];
    for t in summary.talkers.iter().take(TALKER_SAMPLES) {
        // the target key metrics_store uses for an address
        out.push(sample(format!("ip:{}", t.ip), "flow.sent_bytes", t.counters.sent));
        out.push(sample(format!("ip:{}", t.ip), "flow.received_bytes", t.counters.received));
    }
    out
}

/// The hourly pairs of the last `hours`, largest first (at most `limit`).
pub async fn hourly_pairs(pool: &SqlitePool, since: i64, limit: i64) -> Result<Vec<(i64, String, String, i64, i64, i64)>, sqlx::Error> {
    ensure_table(pool).await?;
    sqlx::query_as("SELECT hour_ts, src, dst, bytes, packets, flows FROM flow_pairs_hour WHERE hour_ts >= ? ORDER BY bytes DESC, hour_ts DESC LIMIT ?")
        .bind(since)
        .bind(limit)
        .fetch_all(pool)
        .await
}

/// The minute's samples into the metric history (`metrics_store`, source "flow").
mod metrics {
    use super::PendingSample;
    use crate::metrics_store::{record_samples, Sample};
    use sqlx::SqlitePool;

    pub async fn record(pool: &SqlitePool, samples: &[PendingSample]) -> Result<(), sqlx::Error> {
        if samples.is_empty() {
            return Ok(());
        }
        let samples: Vec<Sample> = samples
            .iter()
            .map(|s| Sample { source: "flow", device_id: None, target: s.target.clone(), metric: s.metric.clone(), value: s.value, ts: s.ts })
            .collect();
        record_samples(pool, &samples).await
    }
}

#[cfg(test)]
mod tests {
    use super::super::aggregate::Counters;
    use super::*;

    fn pair(src: &str, dst: &str, bytes: u64) -> Pair {
        Pair { src: src.parse().unwrap(), dst: dst.parse().unwrap(), counters: Counters { bytes, packets: 1, flows: 1 } }
    }

    #[test]
    fn hits_name_the_local_side_and_add_up() {
        let bad: IpAddr = "203.0.113.66".parse().unwrap();
        let matcher = |ip: IpAddr| (ip == bad).then(|| ("Feed".to_string(), "C2".to_string()));
        let pairs = [pair("10.0.0.5", "203.0.113.66", 100), pair("203.0.113.66", "10.0.0.5", 50), pair("10.0.0.6", "198.51.100.1", 10)];
        let hits = find_hits(&pairs, 60, matcher);
        assert_eq!(hits.len(), 1);
        assert_eq!((hits[0].local.to_string(), hits[0].remote, hits[0].bytes, hits[0].flows), ("10.0.0.5".to_string(), bad, 150, 2));
    }

    #[test]
    fn private_addresses_are_never_feed_matches() {
        for ip in ["10.0.0.1", "192.168.1.1", "127.0.0.1", "fd00::1", "fe80::1", "224.0.0.1"] {
            assert!(!is_public(ip.parse().unwrap()), "{ip}");
        }
        assert!(is_public("8.8.8.8".parse().unwrap()));
    }

    #[tokio::test]
    async fn the_hourly_table_keeps_its_caps() {
        let pool = sqlx::sqlite::SqlitePoolOptions::new().max_connections(1).connect("sqlite::memory:").await.unwrap();
        let mut summary = super::super::aggregate::Minute::new(7200).summary();
        summary.all_pairs = (0..1500).map(|i| pair(&format!("10.0.{}.{}", i / 250, i % 250 + 1), "10.9.9.9", 1500 - i)).collect();
        write_pairs(&pool, &summary, true).await.unwrap();
        let count: i64 = sqlx::query_scalar("SELECT COUNT(*) FROM flow_pairs_hour").fetch_one(&pool).await.unwrap();
        assert_eq!(count, 100, "lite: 100 pairs per minute");
        for minute in 1..=20 {
            summary.ts = 7200 + minute * 60;
            summary.all_pairs.rotate_left(100);
            write_pairs(&pool, &summary, true).await.unwrap();
        }
        let count: i64 = sqlx::query_scalar("SELECT COUNT(*) FROM flow_pairs_hour").fetch_one(&pool).await.unwrap();
        assert_eq!(count, 1000, "lite: 1000 rows per hour");
        // a much later hour prunes the old one (retention)
        summary.ts = 7200 + 10 * 86_400;
        write_pairs(&pool, &summary, true).await.unwrap();
        let old: i64 = sqlx::query_scalar("SELECT COUNT(*) FROM flow_pairs_hour WHERE hour_ts = 7200").fetch_one(&pool).await.unwrap();
        assert_eq!(old, 0);
    }
}
