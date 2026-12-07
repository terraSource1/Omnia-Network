// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Salvatore Lombardo (TerraSource)
//! Metric history shared by every monitor (SNMP, flows, service checks, ping, agents).
//!
//! Samples are folded into one row per (target, metric, minute) as they arrive: the minute table
//! keeps sum/min/max/count, so a poller that writes every few seconds still costs one row a
//! minute. The compaction job moves minute rows into hour rows after 24 h, hour rows into day
//! rows after 30 d and drops day rows after a year (half of each under `OMNIA_PROFILE=lite`);
//! each table also has a hard row cap, the oldest buckets go first.
//!
//! Key conventions: `target` names what was measured (`ip:10.0.0.5`, `dev:12`, `check:3`, ...),
//! `metric` what about it (`ping.rtt_ms`, `if.3.in_bps`). Both are written by our own code; a
//! sample whose key is empty, too long or holds control characters is dropped, as is a
//! non-finite value. The tables are Rust-only and created on first use (`schema::ensure_metrics_tables`).

use crate::schema::ensure_metrics_tables;
use sqlx::{Row, SqlitePool};

pub struct Sample {
    /// "snmp" | "flow" | "check" | "ping" | "agent"
    pub source: &'static str,
    pub device_id: Option<i64>,
    /// device/ip/check id key, e.g. "ip:10.0.0.5"
    pub target: String,
    /// e.g. "if.3.in_bps"
    pub metric: String,
    pub value: f64,
    /// Unix seconds.
    pub ts: f64,
}

pub const MAX_KEY_CHARS: usize = 128;
/// Points `series` returns at most, whatever the caller asks.
pub const MAX_POINTS: usize = 2000;
const MAX_METRICS_LISTED: i64 = 500;

/// One resolution level: table name and bucket width in seconds.
#[derive(Clone, Copy)]
pub struct Level {
    pub table: &'static str,
    pub width: i64,
}

pub const MINUTE: Level = Level { table: "metric_samples_min", width: 60 };
pub const HOUR: Level = Level { table: "metric_samples_hour", width: 3600 };
pub const DAY: Level = Level { table: "metric_samples_day", width: 86_400 };
pub const LEVELS: [Level; 3] = [MINUTE, HOUR, DAY];

fn valid_key(key: &str) -> bool {
    !key.is_empty() && key.chars().count() <= MAX_KEY_CHARS && !key.chars().any(char::is_control)
}

fn bucket_of(ts: f64, width: i64) -> i64 {
    (ts.floor() as i64).div_euclid(width) * width
}

/// Writes samples into the minute table, one transaction for the whole batch. Invalid samples
/// are skipped (see the module comment), never an error.
pub async fn record_samples(pool: &SqlitePool, samples: &[Sample]) -> Result<(), sqlx::Error> {
    let valid: Vec<&Sample> = samples
        .iter()
        .filter(|s| valid_key(&s.target) && valid_key(&s.metric) && s.value.is_finite() && s.ts.is_finite() && s.ts > 0.0)
        .collect();
    if valid.is_empty() {
        return Ok(());
    }
    ensure_metrics_tables(pool).await?;
    let mut tx = pool.begin().await?;
    for s in valid {
        sqlx::query(
            "INSERT INTO metric_samples_min (target, metric, bucket, source, device_id, sum, min, max, count) \
             VALUES (?, ?, ?, ?, ?, ?, ?, ?, 1) \
             ON CONFLICT(target, metric, bucket) DO UPDATE SET sum = sum + excluded.sum, \
             min = MIN(min, excluded.min), max = MAX(max, excluded.max), count = count + 1, \
             device_id = COALESCE(excluded.device_id, device_id)",
        )
        .bind(&s.target)
        .bind(&s.metric)
        .bind(bucket_of(s.ts, MINUTE.width))
        .bind(s.source)
        .bind(s.device_id)
        .bind(s.value)
        .bind(s.value)
        .bind(s.value)
        .execute(&mut *tx)
        .await?;
    }
    tx.commit().await
}

/// One aggregated bucket, as `series_detail` returns it.
#[derive(Debug, Clone, Copy, PartialEq)]
pub struct Point {
    pub ts: f64,
    pub avg: f64,
    pub min: f64,
    pub max: f64,
    pub count: i64,
}

async fn raw_points(pool: &SqlitePool, target: &str, metric: &str, from_ts: f64, to_ts: f64) -> Result<Vec<Point>, sqlx::Error> {
    let mut points = Vec::new();
    for level in LEVELS {
        // table names come from LEVELS, never from input
        let sql = format!(
            "SELECT bucket, sum, min, max, count FROM {} WHERE target = ? AND metric = ? AND bucket >= ? AND bucket <= ? ORDER BY bucket",
            level.table
        );
        let rows = sqlx::query(&sql)
            .bind(target)
            .bind(metric)
            .bind(bucket_of(from_ts, level.width))
            .bind(to_ts.floor() as i64)
            .fetch_all(pool)
            .await?;
        for row in rows {
            let count: i64 = row.try_get(4)?;
            if count <= 0 {
                continue;
            }
            let sum: f64 = row.try_get(1)?;
            points.push(Point { ts: row.try_get::<i64, _>(0)? as f64, avg: sum / count as f64, min: row.try_get(2)?, max: row.try_get(3)?, count });
        }
    }
    points.sort_by(|a, b| a.ts.total_cmp(&b.ts));
    Ok(points)
}

/// Merges points into at most `max_points` equal-width time slots (count-weighted average).
pub fn downsample(points: &[Point], from_ts: f64, to_ts: f64, max_points: usize) -> Vec<Point> {
    let max_points = max_points.clamp(1, MAX_POINTS);
    if points.len() <= max_points || to_ts <= from_ts {
        return points.to_vec();
    }
    let width = (to_ts - from_ts) / max_points as f64;
    let mut out: Vec<Point> = Vec::with_capacity(max_points);
    let mut slot_of_last = usize::MAX;
    for p in points {
        let slot = (((p.ts - from_ts) / width).floor().max(0.0) as usize).min(max_points - 1);
        match out.last_mut() {
            Some(last) if slot == slot_of_last => {
                let total = last.count + p.count;
                last.avg = (last.avg * last.count as f64 + p.avg * p.count as f64) / total as f64;
                last.min = last.min.min(p.min);
                last.max = last.max.max(p.max);
                last.count = total;
            }
            _ => {
                out.push(Point { ts: from_ts + slot as f64 * width, ..*p });
                slot_of_last = slot;
            }
        }
    }
    out
}

/// Points with min/max/count, for charts that draw a band. Empty on any error.
pub async fn series_detail(pool: &SqlitePool, target: &str, metric: &str, from_ts: f64, to_ts: f64, max_points: usize) -> Vec<Point> {
    match raw_points(pool, target, metric, from_ts, to_ts).await {
        Ok(points) => downsample(&points, from_ts, to_ts, max_points),
        Err(e) => {
            tracing::debug!("metrics_store: series query failed: {e}");
            Vec::new()
        }
    }
}

/// `(ts, avg)` pairs of `target`/`metric` between `from_ts` and `to_ts`, oldest first, at most
/// `max_points` (capped at `MAX_POINTS`). Empty when nothing is stored or on a database error.
pub async fn series(pool: &SqlitePool, target: &str, metric: &str, from_ts: f64, to_ts: f64, max_points: usize) -> Vec<(f64, f64)> {
    series_detail(pool, target, metric, from_ts, to_ts, max_points).await.into_iter().map(|p| (p.ts, p.avg)).collect()
}

/// Metric names stored for `target`, sorted (at most 500).
pub async fn metrics_of(pool: &SqlitePool, target: &str) -> Vec<String> {
    let sql = format!(
        "SELECT metric FROM {} WHERE target = ?1 UNION SELECT metric FROM {} WHERE target = ?1 \
         UNION SELECT metric FROM {} WHERE target = ?1 ORDER BY metric LIMIT {MAX_METRICS_LISTED}",
        MINUTE.table, HOUR.table, DAY.table
    );
    sqlx::query_scalar(&sql).bind(target).fetch_all(pool).await.unwrap_or_default()
}

/// A target with the source that last wrote it and its device, for the chart picker.
#[derive(Debug, Clone, PartialEq)]
pub struct TargetInfo {
    pub target: String,
    pub source: String,
    pub device_id: Option<i64>,
}

/// Every target stored (at most 500), sorted. The distinct targets are found by jumping along
/// each table's primary key (one index seek per target instead of a scan of every sample: 4.7 s
/// down to 24 ms for 500 targets and 3.2 million samples, session 9). A target's source and device
/// are read from one of its rows in the finest table holding it (one writer per target).
pub async fn targets(pool: &SqlitePool) -> Vec<TargetInfo> {
    let distinct = |t: &str, name: &str| {
        format!(
            "{name}(t) AS (SELECT MIN(target) FROM {t} UNION ALL \
             SELECT (SELECT MIN(target) FROM {t} WHERE target > {name}.t) FROM {name} WHERE {name}.t IS NOT NULL)"
        )
    };
    let pick = |column: &str| {
        let one = |t: &str| format!("(SELECT {column} FROM {t} WHERE target = a.t LIMIT 1)");
        format!("COALESCE({}, {}, {})", one(MINUTE.table), one(HOUR.table), one(DAY.table))
    };
    let sql = format!(
        "WITH RECURSIVE {}, {}, {}, a(t) AS (SELECT t FROM m WHERE t IS NOT NULL UNION SELECT t FROM h WHERE t IS NOT NULL \
         UNION SELECT t FROM d WHERE t IS NOT NULL) \
         SELECT a.t, {}, {} FROM a ORDER BY a.t LIMIT {MAX_METRICS_LISTED}",
        distinct(MINUTE.table, "m"),
        distinct(HOUR.table, "h"),
        distinct(DAY.table, "d"),
        pick("source"),
        pick("device_id"),
    );
    match sqlx::query(&sql).fetch_all(pool).await {
        Ok(rows) => rows
            .iter()
            .map(|r| TargetInfo {
                target: r.try_get(0).unwrap_or_default(),
                source: r.try_get::<Option<String>, _>(1).ok().flatten().unwrap_or_default(),
                device_id: r.try_get(2).ok().flatten(),
            })
            .collect(),
        Err(_) => Vec::new(),
    }
}

/// The latest stored minute of `target`/`metric` at or after `since_ts`: `(bucket, avg)`.
pub async fn latest(pool: &SqlitePool, target: &str, metric: &str, since_ts: f64) -> Option<(f64, f64)> {
    let row = sqlx::query(
        "SELECT bucket, sum, count FROM metric_samples_min WHERE target = ? AND metric = ? AND bucket >= ? ORDER BY bucket DESC LIMIT 1",
    )
    .bind(target)
    .bind(metric)
    .bind(bucket_of(since_ts, MINUTE.width))
    .fetch_optional(pool)
    .await
    .ok()??;
    let count: i64 = row.try_get(2).ok()?;
    (count > 0).then(|| (row.try_get::<i64, _>(0).unwrap_or_default() as f64, row.try_get::<f64, _>(1).unwrap_or_default() / count as f64))
}

#[cfg(test)]
mod tests {
    use super::*;
    use sqlx::sqlite::SqlitePoolOptions;

    pub(crate) async fn memory_pool() -> SqlitePool {
        SqlitePoolOptions::new().max_connections(1).connect("sqlite::memory:").await.unwrap()
    }

    fn sample(target: &str, metric: &str, value: f64, ts: f64) -> Sample {
        Sample { source: "ping", device_id: Some(7), target: target.into(), metric: metric.into(), value, ts }
    }

    #[tokio::test]
    async fn samples_in_one_minute_fold_into_one_row() {
        let pool = memory_pool().await;
        let samples = [sample("ip:10.0.0.5", "ping.rtt_ms", 2.0, 1_000_020.0), sample("ip:10.0.0.5", "ping.rtt_ms", 4.0, 1_000_030.0)];
        record_samples(&pool, &samples).await.unwrap();
        let rows: i64 = sqlx::query_scalar("SELECT COUNT(*) FROM metric_samples_min").fetch_one(&pool).await.unwrap();
        assert_eq!(rows, 1);
        let detail = series_detail(&pool, "ip:10.0.0.5", "ping.rtt_ms", 999_000.0, 1_001_000.0, 100).await;
        assert_eq!(detail, vec![Point { ts: 1_000_020.0, avg: 3.0, min: 2.0, max: 4.0, count: 2 }]);
        assert_eq!(series(&pool, "ip:10.0.0.5", "ping.rtt_ms", 999_000.0, 1_001_000.0, 100).await, vec![(1_000_020.0, 3.0)]);
    }

    #[tokio::test]
    async fn invalid_samples_are_skipped() {
        let pool = memory_pool().await;
        let long = "x".repeat(MAX_KEY_CHARS + 1);
        let samples = [
            sample("", "m", 1.0, 100.0),
            sample("t", &long, 1.0, 100.0),
            sample("t\n", "m", 1.0, 100.0),
            sample("t", "m", f64::NAN, 100.0),
            sample("t", "m", f64::INFINITY, 100.0),
            sample("t", "m", 1.0, -5.0),
        ];
        record_samples(&pool, &samples).await.unwrap();
        // nothing valid: the tables are not even created
        assert!(metrics_of(&pool, "t").await.is_empty());
        record_samples(&pool, &[sample("t", "m", 1.0, 100.0)]).await.unwrap();
        assert_eq!(metrics_of(&pool, "t").await, vec!["m".to_string()]);
    }

    #[tokio::test]
    async fn metrics_and_targets_are_listed() {
        let pool = memory_pool().await;
        record_samples(&pool, &[sample("dev:1", "b", 1.0, 100.0), sample("dev:1", "a", 1.0, 100.0), sample("dev:2", "a", 1.0, 100.0)])
            .await
            .unwrap();
        assert_eq!(metrics_of(&pool, "dev:1").await, vec!["a".to_string(), "b".to_string()]);
        assert!(metrics_of(&pool, "dev:3").await.is_empty());
        let targets = targets(&pool).await;
        assert_eq!(targets.iter().map(|t| t.target.as_str()).collect::<Vec<_>>(), vec!["dev:1", "dev:2"]);
        assert_eq!(targets[0].source, "ping");
        assert_eq!(targets[0].device_id, Some(7));
    }

    #[tokio::test]
    async fn reads_on_an_empty_database_are_empty() {
        let pool = memory_pool().await;
        assert!(series(&pool, "t", "m", 0.0, 1e10, 10).await.is_empty());
        assert!(metrics_of(&pool, "t").await.is_empty());
        assert!(targets(&pool).await.is_empty());
        assert!(latest(&pool, "t", "m", 0.0).await.is_none());
    }

    #[tokio::test]
    async fn series_is_limited_to_max_points() {
        let pool = memory_pool().await;
        let samples: Vec<Sample> = (0..120).map(|i| sample("t", "m", i as f64, 6000.0 + 60.0 * i as f64)).collect();
        record_samples(&pool, &samples).await.unwrap();
        let points = series(&pool, "t", "m", 6000.0, 6000.0 + 60.0 * 120.0, 10).await;
        assert_eq!(points.len(), 10);
        // first slot averages samples 0..11 (12 minutes per slot)
        assert_eq!(points[0], (6000.0, 5.5));
        assert!(points.windows(2).all(|w| w[0].0 < w[1].0));
        assert_eq!(latest(&pool, "t", "m", 0.0).await, Some((6000.0 + 60.0 * 119.0, 119.0)));
    }

    #[test]
    fn downsample_weights_by_count() {
        let points = [
            Point { ts: 0.0, avg: 1.0, min: 1.0, max: 1.0, count: 1 },
            Point { ts: 10.0, avg: 4.0, min: 3.0, max: 5.0, count: 3 },
            Point { ts: 90.0, avg: 9.0, min: 9.0, max: 9.0, count: 1 },
        ];
        let out = downsample(&points, 0.0, 100.0, 2);
        assert_eq!(out, vec![Point { ts: 0.0, avg: 3.25, min: 1.0, max: 5.0, count: 4 }, Point { ts: 50.0, avg: 9.0, min: 9.0, max: 9.0, count: 1 }]);
    }
}
