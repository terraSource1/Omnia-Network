// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Salvatore Lombardo (TerraSource)
//! Disk-full forecast (session 20b-srv, part C): a straight line fitted (least squares) to the
//! used % of one partition over the last 7 days of its server history (`disk.<mount>.percent`
//! under `srv:<source>:<id>`, see `server_history`), and the days until it reaches 100 %.
//!
//! Only with enough history: at least [`MIN_POINTS`] points spread over at least
//! [`MIN_SPAN_SECS`]. A flat or shrinking disk has no date; neither has one that would fill up
//! later than [`MAX_DAYS`] (a year of guessing is not a forecast). Pure maths here, one read of
//! the history in [`for_server`].

use crate::server_history::{target, ServerSource};
use serde_json::{json, Value};
use sqlx::SqlitePool;

pub const WINDOW_SECS: f64 = 7.0 * 86_400.0;
pub const MIN_POINTS: usize = 12;
pub const MIN_SPAN_SECS: f64 = 86_400.0;
pub const MAX_DAYS: f64 = 365.0;
/// A slope below this (percentage points per day) is a stable disk.
pub const STABLE_PER_DAY: f64 = 0.01;
/// Points read per partition (the history is downsampled to this).
const MAX_SERIES_POINTS: usize = 500;
/// Partitions forecast per server at most.
pub const MAX_PARTITIONS: usize = 16;

#[derive(Debug, Clone, PartialEq)]
pub struct Forecast {
    /// The fitted used % now (at the newest point), 0-100.
    pub percent_now: f64,
    /// Percentage points per day (negative: the disk is emptying).
    pub per_day: f64,
    /// Days until 100 %, when it is growing and will fill within [`MAX_DAYS`].
    pub days_to_full: Option<f64>,
    pub points: usize,
}

/// The forecast of `points` (`(unix seconds, used %)`, any order), `None` without enough history.
pub fn forecast(points: &[(f64, f64)]) -> Option<Forecast> {
    let pts: Vec<(f64, f64)> = points.iter().copied().filter(|(t, v)| t.is_finite() && v.is_finite()).collect();
    if pts.len() < MIN_POINTS {
        return None;
    }
    let first = pts.iter().map(|p| p.0).fold(f64::INFINITY, f64::min);
    let last = pts.iter().map(|p| p.0).fold(f64::NEG_INFINITY, f64::max);
    if last - first < MIN_SPAN_SECS {
        return None;
    }
    // least squares on days since the first point (keeps the numbers small)
    let n = pts.len() as f64;
    let xs: Vec<f64> = pts.iter().map(|p| (p.0 - first) / 86_400.0).collect();
    let mean_x = xs.iter().sum::<f64>() / n;
    let mean_y = pts.iter().map(|p| p.1).sum::<f64>() / n;
    let sxx: f64 = xs.iter().map(|x| (x - mean_x).powi(2)).sum();
    let sxy: f64 = xs.iter().zip(&pts).map(|(x, p)| (x - mean_x) * (p.1 - mean_y)).sum();
    if sxx <= 0.0 {
        return None;
    }
    let per_day = sxy / sxx;
    let percent_now = (mean_y + per_day * ((last - first) / 86_400.0 - mean_x)).clamp(0.0, 100.0);
    let days_to_full = if percent_now >= 100.0 {
        Some(0.0)
    } else if per_day >= STABLE_PER_DAY {
        Some((100.0 - percent_now) / per_day).filter(|d| *d <= MAX_DAYS)
    } else {
        None
    };
    let r = |x: f64, k: f64| (x * k).round() / k;
    Some(Forecast { percent_now: r(percent_now, 10.0), per_day: r(per_day, 100.0), days_to_full: days_to_full.map(|d| r(d, 10.0)), points: pts.len() })
}

/// The mount of a per-partition metric (`disk.<mount>.percent`); `None` for `disk.percent` and
/// every other metric.
pub fn mount_of(metric: &str) -> Option<&str> {
    metric.strip_prefix("disk.")?.strip_suffix(".percent").filter(|m| !m.is_empty())
}

/// The forecast of every partition of a server with history, as JSON rows
/// `{mount, percent_now, per_day, days_to_full, points}` (`percent_now` etc. null without enough
/// history), sorted by mount, at most [`MAX_PARTITIONS`].
pub async fn for_server(pool: &SqlitePool, source: ServerSource, id: &str, now: f64) -> Vec<Value> {
    let tgt = target(source, id);
    let metrics = crate::metrics_store::metrics_of(pool, &tgt).await;
    let mut out = Vec::new();
    for metric in metrics.iter().filter(|m| mount_of(m).is_some()).take(MAX_PARTITIONS) {
        let series = crate::metrics_store::series(pool, &tgt, metric, now - WINDOW_SECS, now, MAX_SERIES_POINTS).await;
        let mount = mount_of(metric).unwrap_or_default();
        out.push(match forecast(&series) {
            Some(f) => json!({ "mount": mount, "percent_now": f.percent_now, "per_day": f.per_day, "days_to_full": f.days_to_full, "points": f.points }),
            None => json!({ "mount": mount, "percent_now": null, "per_day": null, "days_to_full": null, "points": series.len() }),
        });
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    const DAY: f64 = 86_400.0;

    /// One point every 6 hours over `days`, starting at `start` % and growing `per_day`.
    fn line(days: f64, start: f64, per_day: f64) -> Vec<(f64, f64)> {
        let steps = (days * 4.0) as usize;
        (0..=steps).map(|i| (1_700_000_000.0 + i as f64 * DAY / 4.0, start + per_day * i as f64 / 4.0)).collect()
    }

    #[test]
    fn a_growing_disk_has_a_date() {
        // 50 % a week ago, +2 points a day: 64 % now, full in 18 days
        let f = forecast(&line(7.0, 50.0, 2.0)).unwrap();
        assert_eq!(f.percent_now, 64.0);
        assert_eq!(f.per_day, 2.0);
        assert_eq!(f.days_to_full, Some(18.0));
        assert_eq!(f.points, 29);
    }

    #[test]
    fn noise_does_not_hide_the_trend() {
        let pts: Vec<(f64, f64)> = line(7.0, 70.0, 1.0).into_iter().enumerate().map(|(i, (t, v))| (t, v + if i % 2 == 0 { 0.5 } else { -0.5 })).collect();
        let f = forecast(&pts).unwrap();
        assert!((f.per_day - 1.0).abs() < 0.05, "{f:?}");
        let days = f.days_to_full.unwrap();
        assert!((22.0..24.5).contains(&days), "{f:?}");
    }

    #[test]
    fn flat_shrinking_and_slow_disks_have_no_date() {
        assert_eq!(forecast(&line(7.0, 40.0, 0.0)).unwrap().days_to_full, None);
        let shrinking = forecast(&line(7.0, 80.0, -1.0)).unwrap();
        assert_eq!((shrinking.days_to_full, shrinking.per_day), (None, -1.0));
        // +0.1 a day from 50 %: 500 days, more than a year away
        assert_eq!(forecast(&line(7.0, 50.0, 0.1)).unwrap().days_to_full, None);
    }

    #[test]
    fn a_full_disk_is_full_now() {
        let f = forecast(&line(3.0, 98.0, 1.0)).unwrap();
        assert_eq!((f.percent_now, f.days_to_full), (100.0, Some(0.0)));
    }

    #[test]
    fn too_little_history_gives_no_forecast() {
        assert_eq!(forecast(&line(7.0, 50.0, 2.0)[..MIN_POINTS - 1]), None, "too few points");
        let hour: Vec<(f64, f64)> = (0..60).map(|i| (1_700_000_000.0 + i as f64 * 60.0, 50.0 + i as f64)).collect();
        assert_eq!(forecast(&hour), None, "an hour is not enough");
        let same_time: Vec<(f64, f64)> = (0..20).map(|i| (1_700_000_000.0, i as f64)).collect();
        assert_eq!(forecast(&same_time), None);
        let mut bad = line(7.0, 50.0, 2.0);
        bad.iter_mut().skip(3).for_each(|p| p.1 = f64::NAN);
        assert_eq!(forecast(&bad), None, "non-finite values are dropped first");
    }

    #[test]
    fn mounts_come_from_partition_metrics_only() {
        assert_eq!(mount_of("disk./.percent"), Some("/"));
        assert_eq!(mount_of("disk./var/lib.percent"), Some("/var/lib"));
        assert_eq!(mount_of("disk.C:\\.percent"), Some("C:\\"));
        assert_eq!(mount_of("disk.percent"), None);
        assert_eq!(mount_of("disk.read_bps"), None);
        assert_eq!(mount_of("cpu.percent"), None);
    }
}
