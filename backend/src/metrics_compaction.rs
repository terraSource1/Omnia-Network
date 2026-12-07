// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Salvatore Lombardo (TerraSource)
//! Compaction of the metric history (`metrics_store`): minute rows older than 24 h are merged
//! into hour rows, hour rows older than 30 d into day rows, day rows older than a year are
//! dropped. Each table has a hard row cap (oldest buckets dropped first). Under
//! `OMNIA_PROFILE=lite` every age and cap is halved. Runs every 10 minutes while the metric
//! jobs are on (`OMNIA_METRICS`), and does nothing until the tables exist.

use crate::metrics_store::{Level, DAY, HOUR, MINUTE};
use sqlx::SqlitePool;
use std::time::Duration;

pub const INTERVAL: Duration = Duration::from_secs(600);
const MINUTE_KEEP_SECS: i64 = 24 * 3600;
const HOUR_KEEP_SECS: i64 = 30 * 86_400;
const DAY_KEEP_SECS: i64 = 365 * 86_400;
const MINUTE_CAP: i64 = 600_000;
const HOUR_CAP: i64 = 400_000;
const DAY_CAP: i64 = 200_000;

/// Ages (seconds) and row caps of one profile.
#[derive(Debug, Clone, Copy, PartialEq)]
pub struct Limits {
    pub minute_keep: i64,
    pub hour_keep: i64,
    pub day_keep: i64,
    pub minute_cap: i64,
    pub hour_cap: i64,
    pub day_cap: i64,
}

impl Limits {
    pub fn for_profile(lite: bool) -> Self {
        let full = Self { minute_keep: MINUTE_KEEP_SECS, hour_keep: HOUR_KEEP_SECS, day_keep: DAY_KEEP_SECS, minute_cap: MINUTE_CAP, hour_cap: HOUR_CAP, day_cap: DAY_CAP };
        if !lite {
            return full;
        }
        Self {
            minute_keep: full.minute_keep / 2,
            hour_keep: full.hour_keep / 2,
            day_keep: full.day_keep / 2,
            minute_cap: full.minute_cap / 2,
            hour_cap: full.hour_cap / 2,
            day_cap: full.day_cap / 2,
        }
    }
}

/// What one pass did, for the log and the tests.
#[derive(Debug, Default, PartialEq)]
pub struct Report {
    pub to_hour: u64,
    pub to_day: u64,
    pub expired: u64,
    pub capped: u64,
}

async fn tables_exist(pool: &SqlitePool) -> bool {
    sqlx::query_scalar::<_, i64>("SELECT COUNT(*) FROM sqlite_master WHERE type = 'table' AND name = ?")
        .bind(MINUTE.table)
        .fetch_one(pool)
        .await
        .is_ok_and(|n| n > 0)
}

/// Merges rows of `from` older than `before` into `to` and deletes them, in one transaction.
async fn roll_up(pool: &SqlitePool, from: Level, to: Level, before: i64) -> Result<u64, sqlx::Error> {
    let cut = before.div_euclid(to.width) * to.width; // only whole buckets of the coarser level move
    let mut tx = pool.begin().await?;
    // table names and widths come from metrics_store's constants, never from input
    let merge = format!(
        "INSERT INTO {to} (target, metric, bucket, source, device_id, sum, min, max, count) \
         SELECT target, metric, (bucket / {w}) * {w}, MAX(source), MAX(device_id), SUM(sum), MIN(min), MAX(max), SUM(count) \
         FROM {from} WHERE bucket < ? GROUP BY target, metric, (bucket / {w}) * {w} \
         ON CONFLICT(target, metric, bucket) DO UPDATE SET sum = sum + excluded.sum, min = MIN(min, excluded.min), \
         max = MAX(max, excluded.max), count = count + excluded.count, device_id = COALESCE(excluded.device_id, device_id)",
        to = to.table,
        from = from.table,
        w = to.width
    );
    sqlx::query(&merge).bind(cut).execute(&mut *tx).await?;
    let moved = sqlx::query(&format!("DELETE FROM {} WHERE bucket < ?", from.table)).bind(cut).execute(&mut *tx).await?.rows_affected();
    tx.commit().await?;
    Ok(moved)
}

/// Keeps at most `cap` rows in `level`'s table, dropping the oldest buckets.
async fn cap_rows(pool: &SqlitePool, level: Level, cap: i64) -> Result<u64, sqlx::Error> {
    let rows: i64 = sqlx::query_scalar(&format!("SELECT COUNT(*) FROM {}", level.table)).fetch_one(pool).await?;
    if rows <= cap {
        return Ok(0);
    }
    let sql = format!(
        "DELETE FROM {t} WHERE bucket <= (SELECT bucket FROM {t} ORDER BY bucket ASC LIMIT 1 OFFSET ?)",
        t = level.table
    );
    Ok(sqlx::query(&sql).bind(rows - cap - 1).execute(pool).await?.rows_affected())
}

/// One compaction pass at `now` (Unix seconds).
pub async fn compact(pool: &SqlitePool, limits: Limits, now: i64) -> Result<Report, sqlx::Error> {
    if !tables_exist(pool).await {
        return Ok(Report::default());
    }
    let mut report = Report {
        to_hour: roll_up(pool, MINUTE, HOUR, now - limits.minute_keep).await?,
        to_day: roll_up(pool, HOUR, DAY, now - limits.hour_keep).await?,
        ..Report::default()
    };
    report.expired = sqlx::query(&format!("DELETE FROM {} WHERE bucket < ?", DAY.table)).bind(now - limits.day_keep).execute(pool).await?.rows_affected();
    for (level, cap) in [(MINUTE, limits.minute_cap), (HOUR, limits.hour_cap), (DAY, limits.day_cap)] {
        report.capped += cap_rows(pool, level, cap).await?;
    }
    Ok(report)
}

/// The background loop.
pub async fn run(pool: SqlitePool, lite: bool) {
    let limits = Limits::for_profile(lite);
    let mut ticker = tokio::time::interval(INTERVAL);
    loop {
        ticker.tick().await;
        match compact(&pool, limits, crate::util_time::now_secs() as i64).await {
            Ok(r) if r == Report::default() => {}
            Ok(r) => tracing::debug!("metrics compaction: {} to hour, {} to day, {} expired, {} over the cap", r.to_hour, r.to_day, r.expired, r.capped),
            Err(e) => tracing::warn!("metrics compaction failed: {e}"),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::metrics_store::{record_samples, series_detail, Sample};
    use sqlx::sqlite::SqlitePoolOptions;

    async fn pool() -> SqlitePool {
        SqlitePoolOptions::new().max_connections(1).connect("sqlite::memory:").await.unwrap()
    }

    fn sample(value: f64, ts: f64) -> Sample {
        Sample { source: "check", device_id: None, target: "check:1".into(), metric: "http.latency_ms".into(), value, ts }
    }

    async fn rows(pool: &SqlitePool, table: &str) -> i64 {
        sqlx::query_scalar(&format!("SELECT COUNT(*) FROM {table}")).fetch_one(pool).await.unwrap()
    }

    #[tokio::test]
    async fn nothing_to_do_without_tables() {
        let pool = pool().await;
        assert_eq!(compact(&pool, Limits::for_profile(false), 1_000_000).await.unwrap(), Report::default());
    }

    #[tokio::test]
    async fn minutes_roll_into_hours_then_days_keeping_the_aggregates() {
        let pool = pool().await;
        let day0 = 100 * 86_400;
        // 3 minutes in hour 0 of day0, one in hour 1
        let samples = [sample(1.0, day0 as f64), sample(5.0, (day0 + 60) as f64), sample(3.0, (day0 + 120) as f64), sample(10.0, (day0 + 3600) as f64)];
        record_samples(&pool, &samples).await.unwrap();
        let limits = Limits::for_profile(false);
        let now = day0 + 2 * 86_400;
        let report = compact(&pool, limits, now).await.unwrap();
        assert_eq!(report.to_hour, 4);
        assert_eq!((rows(&pool, "metric_samples_min").await, rows(&pool, "metric_samples_hour").await), (0, 2));
        let points = series_detail(&pool, "check:1", "http.latency_ms", day0 as f64, now as f64, 100).await;
        assert_eq!(points.len(), 2);
        assert_eq!((points[0].avg, points[0].min, points[0].max, points[0].count), (3.0, 1.0, 5.0, 3));

        let later = day0 + 40 * 86_400;
        let report = compact(&pool, limits, later).await.unwrap();
        assert_eq!(report.to_day, 2);
        let points = series_detail(&pool, "check:1", "http.latency_ms", day0 as f64, later as f64, 100).await;
        assert_eq!(points.len(), 1);
        assert_eq!((points[0].ts, points[0].avg, points[0].min, points[0].max, points[0].count), (day0 as f64, 4.75, 1.0, 10.0, 4));

        let report = compact(&pool, limits, day0 + 400 * 86_400).await.unwrap();
        assert_eq!(report.expired, 1);
        assert_eq!(rows(&pool, "metric_samples_day").await, 0);
    }

    #[tokio::test]
    async fn recent_minutes_stay() {
        let pool = pool().await;
        let now = 50 * 86_400;
        record_samples(&pool, &[sample(1.0, (now - 600) as f64)]).await.unwrap();
        compact(&pool, Limits::for_profile(false), now).await.unwrap();
        assert_eq!(rows(&pool, "metric_samples_min").await, 1);
    }

    #[tokio::test]
    async fn row_cap_drops_the_oldest() {
        let pool = pool().await;
        let now = 50 * 86_400;
        let samples: Vec<Sample> = (0..10).map(|i| sample(i as f64, (now - 6000 + 60 * i) as f64)).collect();
        record_samples(&pool, &samples).await.unwrap();
        let limits = Limits { minute_cap: 4, ..Limits::for_profile(false) };
        let report = compact(&pool, limits, now).await.unwrap();
        assert_eq!(report.capped, 6);
        let left: Vec<f64> = series_detail(&pool, "check:1", "http.latency_ms", 0.0, now as f64, 100).await.iter().map(|p| p.avg).collect();
        assert_eq!(left, vec![6.0, 7.0, 8.0, 9.0]);
    }

    #[test]
    fn lite_halves_everything() {
        let (full, lite) = (Limits::for_profile(false), Limits::for_profile(true));
        assert_eq!(lite.minute_keep * 2, full.minute_keep);
        assert_eq!(lite.day_cap * 2, full.day_cap);
        assert_eq!(full.hour_keep, 30 * 86_400);
    }
}
