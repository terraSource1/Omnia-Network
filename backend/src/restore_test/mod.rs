// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Salvatore Lombardo (TerraSource)
//! Scheduled backup restore test (session 8b, NIS2 art. 21 "business continuity, such as backup
//! management"). Once a week, at the day and hour an Admin sets, the newest backup is restored into
//! a separate temporary copy — never over the live database — and checked: `PRAGMA
//! integrity_check`, the Omnia schema (`backup_restore::check_schema`) and a row count of every
//! table. The result goes to the `restore_tests` table, to the ACN pack (`compliance::evidence`)
//! and to the backup card of Settings → System; a test that does not pass alerts through the
//! existing channels (e-mail, webhook, Telegram).
//!
//! Limits: the copy is refused when the free disk space is below twice the database size; it is
//! written next to the database (never to a RAM-backed temp folder) and deleted afterwards; SQLite's
//! page cache on the copy is capped; at most `MAX_TABLES` tables are counted; `MAX_ROWS` results are
//! kept. Off until an Admin enables it; `OMNIA_RESTORE_TEST=off` stops the weekly job (tests).
//!
//! - `check`: the restore into the temporary copy and its checks
//! - `store`: the `restore_tests` table
//! - `routes`: `/api/system/backup/restore-test*` (Admin)

pub mod check;
pub mod routes;
pub mod store;

#[cfg(test)]
mod tests;

use crate::context::AppContext;
use crate::digest_schedule::{self, DigestJob, RunFuture};
use crate::util_parse::switch_is_on;

pub const ENABLE_ENV: &str = "OMNIA_RESTORE_TEST";
pub const ACTIVITY: &str = "restore_test";
/// `system_settings` keys: on/off ("1"/"0"), ISO weekday 1-7, hour 0-23.
pub const ENABLED_KEY: &str = "restore_test_enabled";
pub const WEEKDAY_KEY: &str = "restore_test_weekday";
pub const HOUR_KEY: &str = "restore_test_hour";
/// Sunday at 03:00, server local time.
pub const DEFAULT_WEEKDAY: u32 = 7;
pub const DEFAULT_HOUR: u32 = 3;
/// Results kept in `restore_tests`.
pub const MAX_ROWS: i64 = 200;
/// Tables counted in one test (an Omnia database has about 120).
pub const MAX_TABLES: usize = 1000;
/// SQLite page cache of the temporary copy, in KiB (negative `cache_size`).
pub const CACHE_KIB: i64 = 2048;
pub const CACHE_KIB_LITE: i64 = 512;

/// The weekly job, run by the `digest_schedule` tick in a loop of its own.
pub static JOB: DigestJob =
    DigestJob { name: ACTIVITY, weekday_setting: Some((WEEKDAY_KEY, DEFAULT_WEEKDAY)), hour_setting: (HOUR_KEY, DEFAULT_HOUR), run: run_job };

/// Whether this process runs the weekly job (`OMNIA_RESTORE_TEST`, on by default).
pub fn env_enabled() -> bool {
    switch_is_on(std::env::var(ENABLE_ENV).ok().as_deref())
}

/// The Admin switch (off until enabled).
pub async fn admin_enabled(ctx: &AppContext) -> bool {
    digest_schedule::int_setting(ctx, ENABLED_KEY, 0, 0, 1).await == 1
}

fn run_job(ctx: AppContext) -> RunFuture {
    Box::pin(async move {
        // `Ok(None)` leaves the day open: enabling the test later that day still runs it
        if !admin_enabled(&ctx).await {
            return Ok(None);
        }
        let id = check::run_and_record(&ctx, store::Trigger::Scheduled).await?;
        Ok(Some(id))
    })
}

/// Starts the weekly loop unless `OMNIA_RESTORE_TEST=off`.
pub fn spawn(ctx: AppContext) {
    if !env_enabled() {
        tracing::info!("Restore test loop off ({ENABLE_ENV}=off).");
        return;
    }
    tokio::spawn(async move {
        loop {
            digest_schedule::tick(&ctx, &JOB, chrono::Local::now().naive_local()).await;
            tokio::time::sleep(digest_schedule::TICK).await;
        }
    });
}
