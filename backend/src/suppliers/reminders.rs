// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Salvatore Lombardo (TerraSource)
//! Reminders before a supplier's next review, through the existing alert channels (e-mail,
//! webhook, Telegram, each with its own minimum severity): one `REMINDER_DAYS` before the date
//! (severity MEDIUM) and one when the date has passed (HIGH). Each is sent once per review date;
//! a new date starts over; at most `MAX_PER_PASS` per pass. The message names the supplier and the date, never its contact.
//!
//! The job checks every `CHECK_EVERY`; it never creates the table (no register, nothing to do).
//! `OMNIA_SUPPLIER_REMINDERS=off` keeps it from starting (tests, smoke server).

use super::store;
use crate::context::AppContext;
use chrono::NaiveDate;
use std::time::Duration;

pub const ENABLE_ENV: &str = "OMNIA_SUPPLIER_REMINDERS";
pub const REMINDER_DAYS: i64 = 30;
const FIRST_CHECK: Duration = Duration::from_secs(300);
const CHECK_EVERY: Duration = Duration::from_secs(6 * 3600);
pub const EVENT: &str = "SUPPLIER_REVIEW_DUE";
/// Reminders sent in one pass at most (the channels drop more than 20 alerts a minute); the
/// rest go at the next pass.
pub const MAX_PER_PASS: usize = 10;

/// Stage 1: review within `REMINDER_DAYS`; stage 2: review date passed.
pub const UPCOMING: i64 = 1;
pub const OVERDUE: i64 = 2;

/// The reminder to send now, if any: the stage reached that was not yet sent for this date.
pub fn due_stage(next_review: Option<NaiveDate>, today: NaiveDate, reminded_for: Option<&str>, reminded_stage: i64) -> Option<i64> {
    let next = next_review?;
    let days_left = (next - today).num_days();
    let stage = if days_left < 0 {
        OVERDUE
    } else if days_left <= REMINDER_DAYS {
        UPCOMING
    } else {
        return None;
    };
    let sent = if reminded_for == Some(next.format("%Y-%m-%d").to_string().as_str()) { reminded_stage } else { 0 };
    (stage > sent).then_some(stage)
}

/// One pass: sends what is due and records it. Returns how many reminders went out.
pub async fn check_once(ctx: &AppContext, today: NaiveDate) -> Result<usize, sqlx::Error> {
    if !store::table_exists(&ctx.pool).await? {
        return Ok(0);
    }
    let mut sent = 0;
    for s in store::list(&ctx.pool).await? {
        if sent >= MAX_PER_PASS {
            break;
        }
        let Some(stage) = due_stage(s.draft.next_review, today, s.reminded_for.as_deref(), s.reminded_stage) else { continue };
        let Some(next) = s.draft.next_review else { continue };
        let date = next.format("%Y-%m-%d").to_string();
        let (severity, details) = if stage == OVERDUE {
            ("HIGH", format!("Supplier review overdue since {date}: {} (risk {})", s.draft.name, s.level(today)))
        } else {
            ("MEDIUM", format!("Supplier review due on {date}: {} (risk {})", s.draft.name, s.level(today)))
        };
        let record = crate::threats::ThreatRecord {
            id: None,
            threat_type: EVENT.into(),
            source_ip: String::new(),
            source_mac: String::new(),
            hostname: String::new(),
            vendor: String::new(),
            switch_port: None,
            severity: severity.into(),
            details,
            status: "open".into(),
            timestamp: crate::util_time::now_iso(),
        };
        crate::notifier::send_threat_alert(ctx.pool.clone(), record);
        store::mark_reminded(&ctx.pool, s.id, &date, stage).await?;
        sent += 1;
    }
    Ok(sent)
}

pub fn enabled() -> bool {
    crate::util_parse::switch_is_on(std::env::var(ENABLE_ENV).ok().as_deref())
}

/// Starts the job unless `OMNIA_SUPPLIER_REMINDERS=off`.
pub fn spawn(ctx: AppContext) {
    if !enabled() {
        tracing::info!("Supplier review reminders off ({ENABLE_ENV}=off)");
        return;
    }
    tokio::spawn(async move {
        tokio::time::sleep(FIRST_CHECK).await;
        loop {
            let today = chrono::Local::now().date_naive();
            match check_once(&ctx, today).await {
                Ok(0) => {}
                Ok(n) => tracing::info!("Supplier review reminders sent: {n}"),
                Err(e) => tracing::warn!("supplier review reminders not checked: {e}"),
            }
            tokio::time::sleep(CHECK_EVERY).await;
        }
    });
}

#[cfg(test)]
mod tests {
    use super::*;

    fn day(s: &str) -> NaiveDate {
        NaiveDate::parse_from_str(s, "%Y-%m-%d").unwrap()
    }

    #[test]
    fn each_reminder_goes_once_per_review_date() {
        let today = day("2026-11-05");
        assert_eq!(due_stage(None, today, None, 0), None);
        assert_eq!(due_stage(Some(day("2026-12-31")), today, None, 0), None);
        assert_eq!(due_stage(Some(day("2026-12-05")), today, None, 0), Some(UPCOMING));
        assert_eq!(due_stage(Some(day("2026-12-05")), today, Some("2026-12-05"), UPCOMING), None);
        assert_eq!(due_stage(Some(day("2026-11-04")), today, Some("2026-11-04"), UPCOMING), Some(OVERDUE));
        assert_eq!(due_stage(Some(day("2026-11-04")), today, Some("2026-11-04"), OVERDUE), None);
        // a new review date starts over
        assert_eq!(due_stage(Some(day("2026-11-20")), today, Some("2026-11-04"), OVERDUE), Some(UPCOMING));
        // the review day itself is still "upcoming"
        assert_eq!(due_stage(Some(today), today, None, 0), Some(UPCOMING));
    }
}
