// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Salvatore Lombardo (TerraSource)
//! Online state and uptime intervals of every server, in the database (survive restarts).
//!
//! `server_history_state` holds one row per server: first and last reading, the usual interval
//! between readings (a moving average) and whether it is online. `server_uptime` holds the
//! online/offline intervals; at most one per server is open (`end_ts` NULL).
//!
//! Rules (`plan`):
//! - the first reading opens an online interval;
//! - a reading within the offline limit (3 usual intervals, at least 3 minutes) extends it;
//! - a reading after a longer silence while still marked online (the job did not run: Omnia was
//!   stopped, or the limit was not reached yet at its last tick) closes the online interval at the
//!   last reading and opens a new one; the silence counts as offline only for the part Omnia was
//!   running (`watch_start`) and only when that part alone is longer than the limit;
//! - the job (`mark_offline`) closes the online interval at the last reading and opens an offline
//!   one from the last reading (or from Omnia's start, when it started later);
//! - the next reading of an offline server closes the offline interval and opens an online one.
//!
//! Tables are Rust-only, created on first use; ended intervals older than a year (half under
//! `OMNIA_PROFILE=lite`) are pruned and the table has a hard row cap.

use super::uptime::Interval;
use super::ServerSource;
use serde_json::{json, Value};
use sqlx::{Row, SqlitePool};

const TABLES: &str = "\
CREATE TABLE IF NOT EXISTS server_history_state (source TEXT NOT NULL, server_id TEXT NOT NULL, first_seen REAL NOT NULL, \
 last_seen REAL NOT NULL, interval_secs REAL, online INTEGER NOT NULL DEFAULT 1, changed_at REAL NOT NULL, PRIMARY KEY (source, server_id));
CREATE TABLE IF NOT EXISTS server_uptime (id INTEGER PRIMARY KEY AUTOINCREMENT, source TEXT NOT NULL, server_id TEXT NOT NULL, \
 online INTEGER NOT NULL, start_ts REAL NOT NULL, end_ts REAL);
CREATE INDEX IF NOT EXISTS idx_server_uptime_server ON server_uptime (source, server_id, start_ts);";

/// Offline after this many usual intervals without a reading...
pub const MISSED_READINGS: f64 = 3.0;
/// ...and never before this.
pub const MIN_OFFLINE_SECS: f64 = 180.0;
/// With one reading only, a second one this late still sets the usual interval.
const MAX_FIRST_GAP_SECS: f64 = 7.0 * 86_400.0;
/// Readings closer than this say nothing about the usual interval: an endpoint agent that was
/// cut off sends its queued readings within milliseconds, and an interval learnt from those put a
/// Rocky 9 agent (status every 5 minutes) offline after 3 minutes on every round (2026-11-16).
const MIN_LEARNED_GAP_SECS: f64 = 1.0;
/// An Omnia agent sends its status every 5 minutes, so its usual interval is never taken as
/// shorter: a restart right after the install taught 102 s and put a Debian 13 agent offline after
/// one missed status instead of three (collaudo 2026-11-17, D2).
const AGENT_STATUS_SECS: f64 = 300.0;
/// Weight of the newest gap in the usual interval.
const INTERVAL_WEIGHT: f64 = 0.2;
const KEEP_DAYS: f64 = 400.0;
const MAX_INTERVAL_ROWS: i64 = 200_000;
const MAX_INTERVALS_READ: i64 = 50_000;
const MAX_SERVERS_LISTED: i64 = 5_000;

pub async fn ensure(pool: &SqlitePool) -> Result<(), sqlx::Error> {
    sqlx::raw_sql(TABLES).execute(pool).await.map(|_| ())
}

async fn table_exists(pool: &SqlitePool, name: &str) -> bool {
    sqlx::query_scalar::<_, i64>("SELECT COUNT(*) FROM sqlite_master WHERE type = 'table' AND name = ?").bind(name).fetch_one(pool).await.is_ok_and(|n| n > 0)
}

/// The offline limit for a usual interval; None (never offline) while the interval is unknown.
pub fn offline_after(interval: Option<f64>) -> Option<f64> {
    // an interval under MIN_LEARNED_GAP_SECS (stored before that rule) counts as unknown and is learnt again
    interval.filter(|i| *i >= MIN_LEARNED_GAP_SECS).map(|i| (MISSED_READINGS * i).max(MIN_OFFLINE_SECS))
}

#[derive(Debug, Clone, Copy, PartialEq)]
pub struct Row0 {
    pub last_seen: f64,
    pub interval: Option<f64>,
    pub online: bool,
}

#[derive(Debug, Clone, Copy, PartialEq)]
pub enum Seen {
    First,
    Continue { interval: Option<f64> },
    /// Silence while marked online: close at the last reading, maybe a closed outage, reopen now.
    Gap { down: Option<(f64, f64)> },
    /// Was offline: back online now.
    Back,
}

/// What a reading at `now` does to a server in state `prev` (see the module comment).
pub fn plan(prev: Option<Row0>, now: f64, watch_start: f64) -> Seen {
    let Some(prev) = prev else { return Seen::First };
    if !prev.online {
        return Seen::Back;
    }
    let gap = now - prev.last_seen;
    if gap < MIN_LEARNED_GAP_SECS {
        return Seen::Continue { interval: prev.interval };
    }
    match offline_after(prev.interval) {
        None if gap <= MAX_FIRST_GAP_SECS => Seen::Continue { interval: Some(gap) },
        None => Seen::Continue { interval: None },
        Some(limit) if gap <= limit => Seen::Continue { interval: prev.interval.map(|i| i * (1.0 - INTERVAL_WEIGHT) + gap * INTERVAL_WEIGHT) },
        Some(limit) => {
            let start = prev.last_seen.max(watch_start);
            Seen::Gap { down: (now - start > limit).then_some((start, now)) }
        }
    }
}

async fn load(pool: &SqlitePool, source: ServerSource, id: &str) -> Result<Option<Row0>, sqlx::Error> {
    let row = sqlx::query("SELECT last_seen, interval_secs, online FROM server_history_state WHERE source = ? AND server_id = ?")
        .bind(source.as_str())
        .bind(id)
        .fetch_optional(pool)
        .await?;
    row.map(|r| Ok(Row0 { last_seen: r.try_get(0)?, interval: r.try_get(1)?, online: r.try_get::<i64, _>(2)? != 0 })).transpose()
}

const CLOSE_OPEN: &str = "UPDATE server_uptime SET end_ts = MAX(start_ts, ?) WHERE source = ? AND server_id = ? AND end_ts IS NULL";
const OPEN: &str = "INSERT INTO server_uptime (source, server_id, online, start_ts, end_ts) VALUES (?, ?, ?, ?, ?)";

/// Marks a reading at `now`; true when the server was offline and is back.
pub async fn seen(pool: &SqlitePool, source: ServerSource, id: &str, now: f64, watch_start: f64) -> Result<bool, sqlx::Error> {
    ensure(pool).await?;
    let prev = load(pool, source, id).await?;
    let step = plan(prev, now, watch_start);
    let (src, mut tx) = (source.as_str(), pool.begin().await?);
    match step {
        Seen::First => {
            sqlx::query("INSERT OR REPLACE INTO server_history_state (source, server_id, first_seen, last_seen, interval_secs, online, changed_at) VALUES (?, ?, ?, ?, NULL, 1, ?)")
                .bind(src).bind(id).bind(now).bind(now).bind(now).execute(&mut *tx).await?;
            sqlx::query(CLOSE_OPEN).bind(now).bind(src).bind(id).execute(&mut *tx).await?;
        }
        Seen::Continue { interval } => {
            let interval = if source == ServerSource::Agent { interval.map(|i| i.max(AGENT_STATUS_SECS)) } else { interval };
            sqlx::query("UPDATE server_history_state SET last_seen = MAX(last_seen, ?), interval_secs = ? WHERE source = ? AND server_id = ?")
                .bind(now).bind(interval).bind(src).bind(id).execute(&mut *tx).await?;
            return tx.commit().await.map(|_| false);
        }
        Seen::Gap { down } => {
            let last_seen = prev.map_or(now, |p| p.last_seen);
            sqlx::query(CLOSE_OPEN).bind(last_seen).bind(src).bind(id).execute(&mut *tx).await?;
            if let Some((start, end)) = down {
                sqlx::query(OPEN).bind(src).bind(id).bind(0).bind(start).bind(end).execute(&mut *tx).await?;
            }
            sqlx::query("UPDATE server_history_state SET last_seen = ?, changed_at = ? WHERE source = ? AND server_id = ?")
                .bind(now).bind(now).bind(src).bind(id).execute(&mut *tx).await?;
        }
        Seen::Back => {
            sqlx::query(CLOSE_OPEN).bind(now).bind(src).bind(id).execute(&mut *tx).await?;
            sqlx::query("UPDATE server_history_state SET last_seen = ?, online = 1, changed_at = ? WHERE source = ? AND server_id = ?")
                .bind(now).bind(now).bind(src).bind(id).execute(&mut *tx).await?;
        }
    }
    sqlx::query(OPEN).bind(src).bind(id).bind(1).bind(now).bind(None::<f64>).execute(&mut *tx).await?;
    tx.commit().await?;
    Ok(step == Seen::Back)
}

/// Marks offline every online server silent for longer than its limit; returns them with the
/// start of the outage. A retired or revoked endpoint agent is silent on purpose and never marked
/// (it raised a SERVER_OFFLINE alert 15 minutes after a re-install retired it, 2026-11-16).
pub async fn mark_offline(pool: &SqlitePool, now: f64, watch_start: f64) -> Result<Vec<(ServerSource, String, f64)>, sqlx::Error> {
    if !table_exists(pool, "server_history_state").await {
        return Ok(Vec::new());
    }
    let rows = sqlx::query("SELECT source, server_id, last_seen, interval_secs FROM server_history_state WHERE online = 1 AND interval_secs IS NOT NULL")
        .fetch_all(pool)
        .await?;
    let retired: std::collections::HashSet<String> = if table_exists(pool, "endpoint_agents").await {
        sqlx::query_scalar::<_, i64>("SELECT id FROM endpoint_agents WHERE revoked = 1").fetch_all(pool).await?.into_iter().map(|id| id.to_string()).collect()
    } else {
        Default::default()
    };
    let mut marked = Vec::new();
    for row in rows {
        let (src, id, last_seen, interval): (String, String, f64, Option<f64>) = (row.try_get(0)?, row.try_get(1)?, row.try_get(2)?, row.try_get(3)?);
        let (Some(source), Some(limit)) = (ServerSource::parse(&src), offline_after(interval)) else { continue };
        if source == ServerSource::Agent && retired.contains(&id) {
            continue;
        }
        let start = last_seen.max(watch_start);
        if now - start <= limit {
            continue;
        }
        let mut tx = pool.begin().await?;
        sqlx::query(CLOSE_OPEN).bind(last_seen).bind(&src).bind(&id).execute(&mut *tx).await?;
        sqlx::query(OPEN).bind(&src).bind(&id).bind(0).bind(start).bind(None::<f64>).execute(&mut *tx).await?;
        sqlx::query("UPDATE server_history_state SET online = 0, changed_at = ? WHERE source = ? AND server_id = ? AND online = 1")
            .bind(start).bind(&src).bind(&id).execute(&mut *tx).await?;
        tx.commit().await?;
        marked.push((source, id, start));
    }
    Ok(marked)
}

/// The intervals of a server that touch `from..to`, oldest first.
pub async fn intervals(pool: &SqlitePool, source: ServerSource, id: &str, from: f64, to: f64) -> Result<Vec<Interval>, sqlx::Error> {
    if !table_exists(pool, "server_uptime").await {
        return Ok(Vec::new());
    }
    let rows = sqlx::query(
        "SELECT online, start_ts, end_ts FROM server_uptime WHERE source = ? AND server_id = ? AND start_ts < ? AND (end_ts IS NULL OR end_ts > ?) \
         ORDER BY start_ts LIMIT ?",
    )
    .bind(source.as_str())
    .bind(id)
    .bind(to)
    .bind(from)
    .bind(MAX_INTERVALS_READ)
    .fetch_all(pool)
    .await?;
    rows.iter().map(|r| Ok(Interval { online: r.try_get::<i64, _>(0)? != 0, start: r.try_get(1)?, end: r.try_get(2)? })).collect()
}

/// Drops ended intervals older than the retention, then the oldest above the row cap.
pub async fn prune(pool: &SqlitePool, now: f64, lite: bool) -> Result<u64, sqlx::Error> {
    if !table_exists(pool, "server_uptime").await {
        return Ok(0);
    }
    let divisor = if lite { 2.0 } else { 1.0 };
    let cap = if lite { MAX_INTERVAL_ROWS / 4 } else { MAX_INTERVAL_ROWS };
    let mut removed = sqlx::query("DELETE FROM server_uptime WHERE end_ts IS NOT NULL AND end_ts < ?").bind(now - KEEP_DAYS / divisor * 86_400.0).execute(pool).await?.rows_affected();
    removed += sqlx::query(
        "DELETE FROM server_uptime WHERE id IN (SELECT id FROM server_uptime WHERE end_ts IS NOT NULL ORDER BY end_ts \
         LIMIT MAX(0, (SELECT COUNT(*) FROM server_uptime) - ?))",
    )
    .bind(cap)
    .execute(pool)
    .await?
    .rows_affected();
    Ok(removed)
}

/// What Omnia knows about a server's presence.
#[derive(Debug, Clone, PartialEq)]
pub struct ServerStatus {
    pub source: ServerSource,
    pub id: String,
    /// The job's verdict: false once the server missed its readings.
    pub online: bool,
    pub first_seen: f64,
    pub last_seen: f64,
    /// Usual time between readings, None after a single reading.
    pub interval_secs: Option<f64>,
    /// When it last went online or offline.
    pub changed_at: f64,
}

impl ServerStatus {
    pub fn offline_after_secs(&self) -> Option<f64> {
        offline_after(self.interval_secs)
    }

    pub fn to_json(&self) -> Value {
        json!({
            "source": self.source.as_str(), "id": self.id, "online": self.online, "first_seen": self.first_seen,
            "last_seen": self.last_seen, "interval_secs": self.interval_secs, "changed_at": self.changed_at,
            "offline_after_secs": self.offline_after_secs(),
        })
    }
}

const STATUS_COLUMNS: &str = "source, server_id, online, first_seen, last_seen, interval_secs, changed_at";

fn status_of(row: &sqlx::sqlite::SqliteRow) -> Option<ServerStatus> {
    Some(ServerStatus {
        source: ServerSource::parse(&row.try_get::<String, _>(0).ok()?)?,
        id: row.try_get(1).ok()?,
        online: row.try_get::<i64, _>(2).ok()? != 0,
        first_seen: row.try_get(3).ok()?,
        last_seen: row.try_get(4).ok()?,
        interval_secs: row.try_get(5).ok()?,
        changed_at: row.try_get(6).ok()?,
    })
}

/// The presence of one server, None when it never sent a reading (or on a database error).
pub async fn status(pool: &SqlitePool, source: ServerSource, id: &str) -> Option<ServerStatus> {
    if !table_exists(pool, "server_history_state").await {
        return None;
    }
    let sql = format!("SELECT {STATUS_COLUMNS} FROM server_history_state WHERE source = ? AND server_id = ?");
    let row = sqlx::query(&sql).bind(source.as_str()).bind(id).fetch_optional(pool).await.ok()??;
    status_of(&row)
}

/// The presence of every server that ever sent a reading (at most 5000).
pub async fn statuses(pool: &SqlitePool) -> Vec<ServerStatus> {
    if !table_exists(pool, "server_history_state").await {
        return Vec::new();
    }
    let sql = format!("SELECT {STATUS_COLUMNS} FROM server_history_state ORDER BY source, server_id LIMIT {MAX_SERVERS_LISTED}");
    sqlx::query(&sql).fetch_all(pool).await.map(|rows| rows.iter().filter_map(status_of).collect()).unwrap_or_default()
}

/// Forgets a server: its samples in every resolution, presence, intervals, thresholds and alert
/// states. Returns the metric rows removed.
pub async fn delete_server(pool: &SqlitePool, source: ServerSource, id: &str) -> Result<u64, sqlx::Error> {
    let key = super::target(source, id);
    let mut removed = 0;
    crate::schema::ensure_metrics_tables(pool).await?;
    for level in crate::metrics_store::LEVELS {
        // table names come from LEVELS, never from input
        removed += sqlx::query(&format!("DELETE FROM {} WHERE target = ?", level.table)).bind(&key).execute(pool).await?.rows_affected();
    }
    ensure(pool).await?;
    for table in ["server_history_state", "server_uptime"] {
        sqlx::query(&format!("DELETE FROM {table} WHERE source = ? AND server_id = ?")).bind(source.as_str()).bind(id).execute(pool).await?;
    }
    super::thresholds::delete_override(pool, source, id).await?;
    super::alerts::forget(pool, source, id).await?;
    Ok(removed)
}

/// Endpoint agents forgotten per pass of [`forget_deleted_agents`].
const MAX_ORPHANS_PER_PASS: i64 = 500;

/// Forgets the history of endpoint agents whose row is gone (deleted before their history went
/// with them, or a delete cut short): samples, presence, intervals, thresholds and alert states.
/// Returns how many agents were forgotten.
pub async fn forget_deleted_agents(pool: &SqlitePool) -> Result<usize, sqlx::Error> {
    if !table_exists(pool, "server_history_state").await || !table_exists(pool, "endpoint_agents").await {
        return Ok(0);
    }
    let agent = ServerSource::Agent.as_str();
    let ids: Vec<String> = sqlx::query_scalar(
        "SELECT server_id FROM server_history_state WHERE source = ? AND server_id NOT IN (SELECT CAST(id AS TEXT) FROM endpoint_agents) \
         UNION SELECT server_id FROM server_uptime WHERE source = ? AND server_id NOT IN (SELECT CAST(id AS TEXT) FROM endpoint_agents) LIMIT ?",
    )
    .bind(agent)
    .bind(agent)
    .bind(MAX_ORPHANS_PER_PASS)
    .fetch_all(pool)
    .await?;
    for id in &ids {
        delete_server(pool, ServerSource::Agent, id).await?;
    }
    Ok(ids.len())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn online(last_seen: f64, interval: Option<f64>) -> Option<Row0> {
        Some(Row0 { last_seen, interval, online: true })
    }

    #[test]
    fn the_limit_is_three_readings_and_at_least_three_minutes() {
        assert_eq!(offline_after(None), None);
        assert_eq!(offline_after(Some(2.0)), Some(180.0));
        assert_eq!(offline_after(Some(300.0)), Some(900.0));
    }

    #[test]
    fn readings_set_and_follow_the_usual_interval() {
        assert_eq!(plan(None, 100.0, 0.0), Seen::First);
        assert_eq!(plan(online(100.0, None), 160.0, 0.0), Seen::Continue { interval: Some(60.0) });
        assert_eq!(plan(online(100.0, Some(60.0)), 200.0, 0.0), Seen::Continue { interval: Some(68.0) });
        assert_eq!(plan(online(100.0, Some(60.0)), 100.0, 0.0), Seen::Continue { interval: Some(60.0) });
        // a second reading a month later says nothing about the interval
        assert_eq!(plan(online(0.0, None), 40.0 * 86_400.0, 0.0), Seen::Continue { interval: None });
    }

    #[test]
    fn a_silence_seen_late_counts_only_while_omnia_was_watching() {
        // Omnia ran all along: the silence is an outage
        assert_eq!(plan(online(1000.0, Some(60.0)), 2000.0, 0.0), Seen::Gap { down: Some((1000.0, 2000.0)) });
        // Omnia started at 1900: only 100 s watched, under the limit: unknown, not an outage
        assert_eq!(plan(online(1000.0, Some(60.0)), 2000.0, 1900.0), Seen::Gap { down: None });
        // Omnia started at 1500: 500 s watched, over the limit
        assert_eq!(plan(online(1000.0, Some(60.0)), 2000.0, 1500.0), Seen::Gap { down: Some((1500.0, 2000.0)) });
    }

    #[test]
    fn a_burst_of_queued_readings_does_not_shrink_the_interval() {
        assert_eq!(plan(online(100.0, Some(300.0)), 100.05, 0.0), Seen::Continue { interval: Some(300.0) });
        assert_eq!(plan(online(100.0, None), 100.05, 0.0), Seen::Continue { interval: None });
        // an interval learnt from such a burst before the rule is unknown: never offline, learnt again
        assert_eq!(offline_after(Some(0.054)), None);
        assert_eq!(plan(online(100.0, Some(0.054)), 400.0, 0.0), Seen::Continue { interval: Some(300.0) });
    }

    #[tokio::test]
    async fn a_retired_agent_is_never_marked_offline() {
        let pool = sqlx::sqlite::SqlitePoolOptions::new().max_connections(1).connect("sqlite::memory:").await.unwrap();
        ensure(&pool).await.unwrap();
        sqlx::raw_sql("CREATE TABLE endpoint_agents (id INTEGER PRIMARY KEY, revoked INTEGER NOT NULL DEFAULT 0); INSERT INTO endpoint_agents (id, revoked) VALUES (9, 1), (10, 0);")
            .execute(&pool)
            .await
            .unwrap();
        for id in ["9", "10"] {
            sqlx::query("INSERT INTO server_history_state (source, server_id, first_seen, last_seen, interval_secs, online, changed_at) VALUES ('agent', ?, 0, 1000, 300, 1, 0)")
                .bind(id)
                .execute(&pool)
                .await
                .unwrap();
        }
        let marked = mark_offline(&pool, 5000.0, 0.0).await.unwrap();
        assert_eq!(marked, vec![(ServerSource::Agent, "10".to_string(), 1000.0)]);
    }

    #[tokio::test]
    async fn an_agent_restarted_after_its_install_keeps_the_five_minute_interval() {
        let pool = sqlx::sqlite::SqlitePoolOptions::new().max_connections(1).connect("sqlite::memory:").await.unwrap();
        ensure(&pool).await.unwrap();
        // install at 1000, restart at 1102: the learnt interval stays 300 s, offline after 900 s
        for (source, id) in [(ServerSource::Agent, "14"), (ServerSource::Ssh, "3")] {
            seen(&pool, source, id, 1000.0, 0.0).await.unwrap();
            seen(&pool, source, id, 1102.0, 0.0).await.unwrap();
        }
        let interval: f64 = sqlx::query_scalar("SELECT interval_secs FROM server_history_state WHERE source = 'agent'").fetch_one(&pool).await.unwrap();
        assert_eq!(interval, AGENT_STATUS_SECS);
        assert_eq!(mark_offline(&pool, 1102.0 + 400.0, 0.0).await.unwrap(), vec![(ServerSource::Ssh, "3".to_string(), 1102.0)], "only the server with the short interval");
        assert!(mark_offline(&pool, 1102.0 + 899.0, 0.0).await.unwrap().is_empty());
        assert_eq!(mark_offline(&pool, 1102.0 + 901.0, 0.0).await.unwrap(), vec![(ServerSource::Agent, "14".to_string(), 1102.0)]);
    }

    #[test]
    fn an_offline_server_comes_back() {
        assert_eq!(plan(Some(Row0 { last_seen: 0.0, interval: Some(60.0), online: false }), 5000.0, 0.0), Seen::Back);
    }
}
