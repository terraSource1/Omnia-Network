// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Salvatore Lombardo (TerraSource)
//! The background loop of the Autopilot digests (morning summary, weekly report): every 60 s it
//! checks whether a job is due in server local time and runs it at most once per day. A run missed
//! while the server was down happens at a later tick of the same day, never on the next day.
//! `OMNIA_DIGESTS=off` stops every digest loop (tests use it).
//!
//! The day of the last run is kept in `system_settings` (`digest_last_run_<name>`), so a restart
//! after the hour does not send the same digest twice.

use crate::context::AppContext;
use crate::util_parse::switch_env;
use chrono::{Datelike, Local, NaiveDate, NaiveDateTime, Timelike};
use std::future::Future;
use std::pin::Pin;
use std::time::Duration;

pub const ENABLE_ENV: &str = "OMNIA_DIGESTS";
pub const TICK: Duration = Duration::from_secs(60);
const DATE_FORMAT: &str = "%Y-%m-%d";

/// When a job fires, in server local time. `weekday` is ISO (1 = Monday).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Schedule {
    Daily { hour: u32 },
    Weekly { weekday: u32, hour: u32 },
}

pub type RunFuture = Pin<Box<dyn Future<Output = Result<Option<i64>, String>> + Send>>;

/// One digest job: where its schedule lives in `system_settings` and what it runs.
pub struct DigestJob {
    /// Fixed id used in logs and in the last-run key: `morning`, `weekly`.
    pub name: &'static str,
    /// `(key, default)` of the ISO weekday (1–7); `None` for a daily job.
    pub weekday_setting: Option<(&'static str, u32)>,
    /// `(key, default)` of the hour (0–23).
    pub hour_setting: (&'static str, u32),
    /// The job itself. `Ok(None)` means the activity is off: the day is not marked as done, so
    /// switching it on later that day still produces the digest.
    pub run: fn(AppContext) -> RunFuture,
}

/// Whether this process runs the digest loops (`OMNIA_DIGESTS`, on by default).
pub fn enabled() -> bool {
    switch_env(ENABLE_ENV, true)
}

/// Whether a job with `schedule` should run at local time `now`, given the local day it last ran.
/// Due from the scheduled hour until midnight of the scheduled day, once.
pub fn due(now: NaiveDateTime, schedule: Schedule, last_run: Option<NaiveDate>) -> bool {
    let (weekday, hour) = match schedule {
        Schedule::Daily { hour } => (None, hour),
        Schedule::Weekly { weekday, hour } => (Some(weekday), hour),
    };
    if weekday.is_some_and(|d| d != now.weekday().number_from_monday()) {
        return false;
    }
    now.hour() >= hour && last_run != Some(now.date())
}

/// An integer setting in `min..=max`; missing, unreadable or out of range gives `default`.
pub async fn int_setting(ctx: &AppContext, key: &str, default: u32, min: u32, max: u32) -> u32 {
    let raw: Option<(String,)> = sqlx::query_as("SELECT value FROM system_settings WHERE key = ?")
        .bind(key)
        .fetch_optional(&ctx.pool)
        .await
        .unwrap_or(None);
    raw.and_then(|(v,)| v.trim().parse::<u32>().ok()).filter(|v| (min..=max).contains(v)).unwrap_or(default)
}

/// The job's schedule as currently configured.
pub async fn schedule_of(ctx: &AppContext, job: &DigestJob) -> Schedule {
    let (hour_key, hour_default) = job.hour_setting;
    let hour = int_setting(ctx, hour_key, hour_default, 0, 23).await;
    match job.weekday_setting {
        Some((key, default)) => Schedule::Weekly { weekday: int_setting(ctx, key, default, 1, 7).await, hour },
        None => Schedule::Daily { hour },
    }
}

fn last_run_key(job: &DigestJob) -> String {
    format!("digest_last_run_{}", job.name)
}

async fn last_run(ctx: &AppContext, job: &DigestJob) -> Option<NaiveDate> {
    let raw: Option<(String,)> =
        sqlx::query_as("SELECT value FROM system_settings WHERE key = ?").bind(last_run_key(job)).fetch_optional(&ctx.pool).await.ok()?;
    raw.and_then(|(v,)| NaiveDate::parse_from_str(v.trim(), DATE_FORMAT).ok())
}

async fn mark_run(ctx: &AppContext, job: &DigestJob, day: NaiveDate) -> Result<(), sqlx::Error> {
    sqlx::query("INSERT INTO system_settings (key, value) VALUES (?, ?) ON CONFLICT(key) DO UPDATE SET value = excluded.value")
        .bind(last_run_key(job))
        .bind(day.format(DATE_FORMAT).to_string())
        .execute(&ctx.pool)
        .await
        .map(|_| ())
}

/// One tick: runs the job if it is due at `now`. A failed run still marks the day, so a broken
/// database or mail server does not retry (and log) every minute; the next day runs again.
pub async fn tick(ctx: &AppContext, job: &DigestJob, now: NaiveDateTime) {
    let schedule = schedule_of(ctx, job).await;
    if !due(now, schedule, last_run(ctx, job).await) {
        return;
    }
    let outcome = (job.run)(ctx.clone()).await;
    match &outcome {
        Ok(None) => return,
        Ok(Some(id)) => tracing::info!("Digest {}: written (id {id}).", job.name),
        Err(e) => tracing::warn!("Digest {}: run failed: {e}", job.name),
    }
    if let Err(e) = mark_run(ctx, job, now.date()).await {
        tracing::warn!("Digest {}: could not save the last run day: {e}", job.name);
    }
}

/// Starts the loop of `job` unless `OMNIA_DIGESTS=off`.
pub fn spawn(ctx: AppContext, job: &'static DigestJob) {
    if !enabled() {
        tracing::info!("Digest loop {} off ({ENABLE_ENV}=off).", job.name);
        return;
    }
    tokio::spawn(async move {
        tracing::info!("Digest loop {} started (every {}s).", job.name, TICK.as_secs());
        loop {
            tick(&ctx, job, Local::now().naive_local()).await;
            tokio::time::sleep(TICK).await;
        }
    });
}

#[cfg(test)]
mod tests {
    use super::*;

    fn at(day: &str, hour: u32, minute: u32) -> NaiveDateTime {
        NaiveDate::parse_from_str(day, DATE_FORMAT).unwrap().and_hms_opt(hour, minute, 0).unwrap()
    }

    fn date(day: &str) -> Option<NaiveDate> {
        NaiveDate::parse_from_str(day, DATE_FORMAT).ok()
    }

    #[test]
    fn daily_fires_at_the_hour_once_per_day() {
        let seven = Schedule::Daily { hour: 7 };
        assert!(!due(at("2026-11-02", 6, 59), seven, date("2026-11-01")));
        assert!(due(at("2026-11-02", 7, 0), seven, date("2026-11-01")));
        assert!(!due(at("2026-11-02", 7, 1), seven, date("2026-11-02")));
        assert!(due(at("2026-11-02", 7, 0), seven, None));
    }

    #[test]
    fn a_missed_hour_runs_later_the_same_day_but_not_the_next() {
        let seven = Schedule::Daily { hour: 7 };
        // server down from 6:00 to 15:30
        assert!(due(at("2026-11-02", 15, 30), seven, date("2026-11-01")));
        assert!(due(at("2026-11-02", 23, 59), seven, date("2026-11-01")));
        // next day before the hour: yesterday's missed run does not happen now
        assert!(!due(at("2026-11-03", 0, 5), seven, date("2026-11-01")));
    }

    #[test]
    fn midnight_hour_and_last_hour() {
        assert!(due(at("2026-11-02", 0, 0), Schedule::Daily { hour: 0 }, date("2026-11-01")));
        assert!(!due(at("2026-11-02", 22, 59), Schedule::Daily { hour: 23 }, None));
        assert!(due(at("2026-11-02", 23, 0), Schedule::Daily { hour: 23 }, None));
    }

    #[test]
    fn weekly_fires_only_on_its_weekday() {
        // 2026-11-02 is a Monday
        let monday_eight = Schedule::Weekly { weekday: 1, hour: 8 };
        assert!(due(at("2026-11-02", 8, 0), monday_eight, date("2026-10-26")));
        assert!(!due(at("2026-11-02", 7, 59), monday_eight, date("2026-10-26")));
        assert!(!due(at("2026-11-03", 9, 0), monday_eight, date("2026-10-26")));
        assert!(!due(at("2026-11-02", 9, 0), monday_eight, date("2026-11-02")));
        assert!(due(at("2026-11-08", 8, 0), Schedule::Weekly { weekday: 7, hour: 8 }, None));
    }

    #[test]
    fn the_switch_turns_the_loops_off() {
        assert!(crate::util_parse::switch_is_on(None));
        assert!(crate::util_parse::switch_is_on(Some("on")));
        for off in ["off", " OFF ", "false", "0", "no"] {
            assert!(!crate::util_parse::switch_is_on(Some(off)), "{off}");
        }
    }
}
