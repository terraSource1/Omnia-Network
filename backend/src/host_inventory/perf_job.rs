// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Salvatore Lombardo (TerraSource)
//! The light "performance only" reading of the SSH hosts (session 20b-srv, part D): one fixed
//! read-only command (`ssh::Command::Performance`) every 1–60 minutes (default 5), parsed by
//! `perf`, recorded with `server_history::record(ctx, ServerSource::Ssh, <host id>, ...)`.
//!
//! The full inventory keeps its own schedule (`collect`). A host is read when it is enabled, its
//! key accepted and nothing waits for an Admin, and no full collection of it is running. At most
//! `collect::MAX_PARALLEL` readings at once and `collect::MAX_PER_MINUTE` started per minute (their
//! own gate, apart from the inventory's). The previous reading of each host (for the CPU, network
//! and disk rates) is kept in memory only, bounded by the number of hosts allowed: after a restart
//! the first reading gives the instant values only. Never in tests or with
//! `OMNIA_SSH_INVENTORY=off`; the Admin switch `ssh_perf_enabled` stops it.

use super::collect::{self, Gate};
use super::perf::{self, Reading};
use super::ssh::{self, Command, SshError};
use super::ssh_hosts::{self, max_hosts};
use super::db;
use crate::context::AppContext;
use crate::server_history::{self, ServerSource};
use sqlx::SqlitePool;
use std::collections::HashMap;
use std::sync::{LazyLock, Mutex};
use std::time::{Duration, Instant};

pub const ENABLED_KEY: &str = "ssh_perf_enabled";
pub const INTERVAL_KEY: &str = "ssh_perf_interval_minutes";
pub const DEFAULT_INTERVAL_MINUTES: i64 = 5;
pub const MIN_INTERVAL_MINUTES: i64 = 1;
pub const MAX_INTERVAL_MINUTES: i64 = 60;
const LOOP_TICK: Duration = Duration::from_secs(30);

pub async fn interval_minutes(pool: &SqlitePool) -> i64 {
    crate::winrm::setting(pool, INTERVAL_KEY)
        .await
        .and_then(|v| v.trim().parse::<i64>().ok())
        .filter(|m| (MIN_INTERVAL_MINUTES..=MAX_INTERVAL_MINUTES).contains(m))
        .unwrap_or(DEFAULT_INTERVAL_MINUTES)
}

/// On until an Admin switches it off.
pub async fn enabled(pool: &SqlitePool) -> bool {
    crate::winrm::setting(pool, ENABLED_KEY).await.is_none_or(|v| v.trim() != "false")
}

/// The last attempt and the last reading of each host, at most `cap` hosts.
#[derive(Debug, Default)]
pub struct Memory {
    attempts: HashMap<i64, Instant>,
    readings: HashMap<i64, Reading>,
}

impl Memory {
    /// The hosts of `ids` due now (never tried, or tried at least `interval` ago), in that order.
    pub fn due(&self, ids: &[i64], now: Instant, interval: Duration) -> Vec<i64> {
        ids.iter().copied().filter(|id| self.attempts.get(id).is_none_or(|t| now.duration_since(*t) >= interval)).collect()
    }

    /// Forgets the hosts that are no longer in `ids` (deleted, disabled).
    pub fn keep_only(&mut self, ids: &[i64]) {
        self.attempts.retain(|id, _| ids.contains(id));
        self.readings.retain(|id, _| ids.contains(id));
    }

    pub fn attempted(&mut self, id: i64, now: Instant, cap: usize) {
        if !self.attempts.contains_key(&id) && self.attempts.len() >= cap {
            return;
        }
        self.attempts.insert(id, now);
    }

    /// The samples of a new reading against the previous one, which it then replaces.
    pub fn next_samples(&mut self, id: i64, reading: Reading, cap: usize) -> Vec<(String, f64)> {
        let samples = perf::samples(self.readings.get(&id), &reading);
        if self.readings.contains_key(&id) || self.readings.len() < cap {
            self.readings.insert(id, reading);
        }
        samples
    }

    pub fn len(&self) -> usize {
        self.attempts.len().max(self.readings.len())
    }

    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }
}

static MEMORY: LazyLock<Mutex<Memory>> = LazyLock::new(|| Mutex::new(Memory::default()));
static GATE: LazyLock<Mutex<Gate>> = LazyLock::new(|| Mutex::new(Gate::default()));

fn memory() -> std::sync::MutexGuard<'static, Memory> {
    MEMORY.lock().unwrap_or_else(|p| p.into_inner())
}

fn gate() -> std::sync::MutexGuard<'static, Gate> {
    GATE.lock().unwrap_or_else(|p| p.into_inner())
}

struct Slot(i64);

impl Drop for Slot {
    fn drop(&mut self) {
        gate().finish(self.0);
    }
}

fn cap(ctx: &AppContext) -> usize {
    usize::try_from(max_hosts(ctx.settings.lite)).unwrap_or(0)
}

/// Records parsed samples (also the path the tests drive without a server).
pub async fn record_reading(ctx: &AppContext, id: i64, text: &str) -> usize {
    let samples = memory().next_samples(id, perf::parse(text), cap(ctx));
    let refs: Vec<(&str, f64)> = samples.iter().map(|(m, v)| (m.as_str(), *v)).collect();
    if !refs.is_empty() {
        server_history::record(ctx, ServerSource::Ssh, &id.to_string(), &refs).await;
    }
    refs.len()
}

/// Reads one host now. `Ok(None)`: the host is gone; `Ok(Some(Err))`: the fixed error code.
pub async fn read_host(ctx: &AppContext, id: i64) -> Result<Option<Result<usize, SshError>>, sqlx::Error> {
    let Some(host) = ssh_hosts::load(&ctx.pool, id).await? else { return Ok(None) };
    if let Err(e) = host.keys.may_collect() {
        return Ok(Some(Err(e)));
    }
    let target = match collect::target_of(&ctx.settings.project_root, &host).await {
        Ok(t) => t,
        Err(e) => return Ok(Some(Err(e))),
    };
    let known_hosts = match ssh_hosts::write_known_hosts(&ctx.pool, &ctx.settings.project_root).await? {
        Ok(path) => path,
        Err(e) => return Ok(Some(Err(e))),
    };
    Ok(Some(match ssh::run(&target, &known_hosts, Command::Performance).await {
        Ok(text) => Ok(record_reading(ctx, id, &text).await),
        Err(e) => Err(e),
    }))
}

/// The hosts that may be read: enabled, key accepted, nothing waiting.
pub async fn readable_hosts(pool: &SqlitePool, limit: i64) -> Result<Vec<i64>, sqlx::Error> {
    sqlx::query_scalar("SELECT id FROM ssh_hosts WHERE enabled = 1 AND host_key IS NOT NULL AND pending_host_key IS NULL ORDER BY id LIMIT ?")
        .bind(limit)
        .fetch_all(pool)
        .await
}

fn start(ctx: &AppContext, id: i64) -> Result<(), &'static str> {
    gate().try_start(id, Instant::now())?;
    let slot = Slot(id);
    let ctx = ctx.clone();
    tokio::spawn(async move {
        let _slot = slot;
        match read_host(&ctx, id).await {
            Ok(Some(Err(e))) => tracing::info!("ssh performance host {id}: not read: {}", e.code()),
            Err(e) => tracing::warn!("ssh performance host {id}: {e}"),
            _ => {}
        }
    });
    Ok(())
}

/// One tick: starts the due hosts the limits allow (the rest wait for the next tick).
pub async fn tick(ctx: &AppContext) -> Result<usize, sqlx::Error> {
    if !db::schema_present(&ctx.pool).await? || !enabled(&ctx.pool).await {
        return Ok(0);
    }
    let ids = readable_hosts(&ctx.pool, max_hosts(ctx.settings.lite)).await?;
    let interval = Duration::from_secs(u64::try_from(interval_minutes(&ctx.pool).await).unwrap_or(5) * 60);
    let due = {
        let mut m = memory();
        m.keep_only(&ids);
        m.due(&ids, Instant::now(), interval)
    };
    let mut started = 0;
    for id in due {
        // one SSH session per host at a time: the full collection goes first
        if collect::is_collecting(id) {
            continue;
        }
        match start(ctx, id) {
            Ok(()) => {
                memory().attempted(id, Instant::now(), cap(ctx));
                started += 1;
            }
            Err("already_collecting") => continue,
            Err(_) => break,
        }
    }
    Ok(started)
}

/// The scheduled readings; nothing starts in tests or with `OMNIA_SSH_INVENTORY=off`.
pub fn spawn(ctx: AppContext) {
    if !collect::job_enabled() {
        tracing::info!("SSH performance job off (test run or {}=off)", ssh::ENABLE_ENV);
        return;
    }
    tokio::spawn(async move {
        let mut ticker = tokio::time::interval(LOOP_TICK);
        loop {
            ticker.tick().await;
            if let Err(e) = tick(&ctx).await {
                tracing::warn!("ssh performance: reading cycle failed: {e}");
            }
        }
    });
}

#[cfg(test)]
mod tests {
    use super::*;

    const DEBIAN_1: &str = include_str!(concat!(env!("CARGO_MANIFEST_DIR"), "/tests/fixtures/ssh_perf/debian12_first.txt"));
    const DEBIAN_2: &str = include_str!(concat!(env!("CARGO_MANIFEST_DIR"), "/tests/fixtures/ssh_perf/debian12_second.txt"));

    #[test]
    fn hosts_are_due_once_per_interval() {
        let mut m = Memory::default();
        let t0 = Instant::now();
        let five = Duration::from_secs(300);
        assert_eq!(m.due(&[1, 2], t0, five), vec![1, 2], "never tried");
        m.attempted(1, t0, 10);
        assert_eq!(m.due(&[1, 2], t0 + Duration::from_secs(60), five), vec![2]);
        assert_eq!(m.due(&[1, 2], t0 + five, five), vec![1, 2]);
    }

    #[test]
    fn the_rates_need_the_previous_reading_of_the_same_host() {
        let mut m = Memory::default();
        let first = m.next_samples(7, perf::parse(DEBIAN_1), 10);
        assert!(!first.iter().any(|(k, _)| k == "cpu.percent"));
        // another host's reading is never the previous one
        let other = m.next_samples(8, perf::parse(DEBIAN_2), 10);
        assert!(!other.iter().any(|(k, _)| k == "cpu.percent"));
        let second = m.next_samples(7, perf::parse(DEBIAN_2), 10);
        assert!(second.iter().any(|(k, v)| k == "cpu.percent" && *v == 32.3));
    }

    #[test]
    fn the_memory_is_bounded_and_forgets_removed_hosts() {
        let mut m = Memory::default();
        let t0 = Instant::now();
        for id in 0..10 {
            m.attempted(id, t0, 3);
            m.next_samples(id, perf::parse(DEBIAN_1), 3);
        }
        assert_eq!(m.len(), 3);
        m.keep_only(&[1]);
        assert_eq!(m.len(), 1);
        m.keep_only(&[]);
        assert!(m.is_empty());
    }

    #[tokio::test]
    async fn the_settings_are_bounded() {
        let pool = SqlitePool::connect("sqlite::memory:").await.unwrap();
        sqlx::query("CREATE TABLE system_settings (key TEXT PRIMARY KEY, value TEXT NOT NULL)").execute(&pool).await.unwrap();
        assert_eq!(interval_minutes(&pool).await, 5);
        assert!(enabled(&pool).await);
        crate::winrm::store_setting(&pool, ENABLED_KEY, "false").await.unwrap();
        assert!(!enabled(&pool).await);
        for (stored, read) in [("0", 5), ("61", 5), ("x", 5), ("1", 1), ("60", 60)] {
            crate::winrm::store_setting(&pool, INTERVAL_KEY, stored).await.unwrap();
            assert_eq!(interval_minutes(&pool).await, read, "{stored}");
        }
    }
}
