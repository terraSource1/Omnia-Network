// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Salvatore Lombardo (TerraSource)
//! One collection over SSH and the scheduled job (part A).
//!
//! A collection runs the fixed commands one by one. An error that ends the session (unreachable,
//! authentication, host key, something on Omnia's side) or a first command that times out keeps
//! the previous snapshot and stores only the error code. Otherwise the parts that could be read
//! replace the host's snapshot in one transaction and the first part that could not be read is
//! stored as the error next to them: never a false "OK".
//!
//! Limits: 4 collections at once and 10 started per minute, scheduled or "Collect now" alike. The
//! job runs every 15–1440 minutes (default 360); it never starts under `threats::is_test_env()` or
//! with `OMNIA_SSH_INVENTORY=off`.

use super::parse::{self, Listing, OsRelease};
use super::server_checks;
use super::snapshot::{self, Snapshot};
use super::ssh::{self, Auth, Command, SshError, Target, Tools};
use super::ssh_hosts::{self, Host, AUTH_PASSWORD};
use super::{db, Caps, SSH};
use crate::context::AppContext;
use crate::util_time::now_iso;
use serde_json::{json, Value};
use sqlx::SqlitePool;
use std::collections::{HashSet, VecDeque};
use std::path::Path;
use std::sync::{LazyLock, Mutex};
use std::time::{Duration, Instant};

pub const INTERVAL_KEY: &str = "ssh_inventory_interval_minutes";
/// The Admin's schedule switch (`"false"` stops the scheduled collections; on when never set).
pub const ENABLED_KEY: &str = "ssh_inventory_enabled";
pub const DEFAULT_INTERVAL_MINUTES: i64 = 360;
pub const MIN_INTERVAL_MINUTES: i64 = 15;
pub const MAX_INTERVAL_MINUTES: i64 = 1440;
pub const MAX_PARALLEL: usize = 4;
pub const MAX_PER_MINUTE: usize = 10;
const RATE_WINDOW: Duration = Duration::from_secs(60);
const LOOP_TICK: Duration = Duration::from_secs(60);

pub async fn interval_minutes(pool: &SqlitePool) -> i64 {
    crate::winrm::setting(pool, INTERVAL_KEY)
        .await
        .and_then(|v| v.trim().parse::<i64>().ok())
        .filter(|m| (MIN_INTERVAL_MINUTES..=MAX_INTERVAL_MINUTES).contains(m))
        .unwrap_or(DEFAULT_INTERVAL_MINUTES)
}

pub async fn schedule_enabled(pool: &SqlitePool) -> bool {
    crate::winrm::setting(pool, ENABLED_KEY).await.is_none_or(|v| v.trim() != "false")
}

/// Whether the scheduled job runs in this process.
pub fn job_enabled() -> bool {
    !crate::threats::is_test_env() && ssh::env_enabled()
}

/// Collections running now and the start times of the last minute.
#[derive(Debug, Default)]
pub struct Gate {
    running: HashSet<i64>,
    started: VecDeque<Instant>,
}

impl Gate {
    pub fn try_start(&mut self, id: i64, now: Instant) -> Result<(), &'static str> {
        while self.started.front().is_some_and(|t| now.duration_since(*t) >= RATE_WINDOW) {
            self.started.pop_front();
        }
        if self.running.contains(&id) {
            return Err("already_collecting");
        }
        if self.running.len() >= MAX_PARALLEL || self.started.len() >= MAX_PER_MINUTE {
            return Err("too_many_collections");
        }
        self.running.insert(id);
        self.started.push_back(now);
        Ok(())
    }

    pub fn finish(&mut self, id: i64) {
        self.running.remove(&id);
    }

    pub fn is_running(&self, id: i64) -> bool {
        self.running.contains(&id)
    }
}

static GATE: LazyLock<Mutex<Gate>> = LazyLock::new(|| Mutex::new(Gate::default()));

fn gate() -> std::sync::MutexGuard<'static, Gate> {
    GATE.lock().unwrap_or_else(|p| p.into_inner())
}

/// A claimed collection; the slot is released when dropped (also on a panic).
pub struct Slot(i64);

impl Drop for Slot {
    fn drop(&mut self) {
        gate().finish(self.0);
    }
}

pub fn claim(id: i64) -> Result<Slot, &'static str> {
    gate().try_start(id, Instant::now()).map(|()| Slot(id))
}

pub fn is_collecting(id: i64) -> bool {
    gate().is_running(id)
}

/// Starts a collection in the background ("Collect now" and the job).
pub fn start(ctx: &AppContext, id: i64) -> Result<(), &'static str> {
    let slot = claim(id)?;
    let ctx = ctx.clone();
    tokio::spawn(async move {
        let _slot = slot;
        if let Err(e) = collect_host(&ctx, id).await {
            tracing::error!("ssh inventory host {id}: collection not stored: {e}");
        }
    });
    Ok(())
}

/// The login data of a stored host, checked again before use.
pub async fn target_of(project_root: &Path, host: &Host) -> Result<Target, SshError> {
    if !ssh_hosts::valid_address(&host.address) || ssh_hosts::check_username(&host.username).is_err() {
        tracing::error!("ssh inventory host {}: stored address or user not valid", host.id);
        return Err(SshError::LocalError);
    }
    let auth = if host.auth == AUTH_PASSWORD {
        let sealed = host.password_sealed.as_deref().ok_or(SshError::LocalError)?;
        // never an empty password: that would read as "wrong password" on the server
        let password = crate::secret_box::open_or_plain(sealed).map_err(|e| {
            tracing::error!("ssh inventory host {}: password not readable: {e:?}", host.id);
            SshError::LocalError
        })?;
        Auth::Password(password)
    } else {
        Auth::Key(ssh::own_key(project_root).await?.path)
    };
    Ok(Target { id: host.id, address: host.address.clone(), port: host.port, user: host.username.clone(), auth })
}

/// One part of a collection: its outcome is kept per part for the answer.
struct Parts {
    outcomes: Vec<(&'static str, Option<SshError>)>,
}

impl Parts {
    fn first_error(&self) -> Option<SshError> {
        self.outcomes.iter().find_map(|(_, e)| *e)
    }

    /// Whether `part` was read (session 20b-srv: the port comparison needs a real listing).
    fn read_ok(&self, part: &str) -> bool {
        self.outcomes.iter().any(|(p, e)| *p == part && e.is_none())
    }

    /// Runs one command and parses its output; a part that fails yields an empty listing, an
    /// error that ends the session is returned.
    async fn read<T: Default>(&mut self, part: &'static str, target: &Target, known_hosts: &Path, command: Option<Command>, parse: impl FnOnce(&str) -> T) -> Result<T, SshError> {
        let Some(command) = command else {
            self.outcomes.push((part, Some(SshError::NotSupported)));
            return Ok(T::default());
        };
        match ssh::run(target, known_hosts, command).await {
            Ok(text) => {
                self.outcomes.push((part, None));
                Ok(parse(&text))
            }
            Err(e) if e.ends_session() => Err(e),
            Err(e) => {
                self.outcomes.push((part, Some(e)));
                Ok(T::default())
            }
        }
    }
}

/// Reads one host with the fixed commands.
async fn read_host(target: &Target, known_hosts: &Path, caps: Caps) -> Result<(Snapshot, Parts), SshError> {
    let mut parts = Parts { outcomes: Vec::new() };
    // the first command shows whether the server answers at all: its timeout ends the session
    let os = match ssh::run(target, known_hosts, Command::OsRelease).await {
        Ok(text) => {
            parts.outcomes.push(("os_release", None));
            parse::os_release(&text)
        }
        Err(e) if e.ends_session() || e == SshError::Timeout => return Err(e),
        Err(e) => {
            parts.outcomes.push(("os_release", Some(e)));
            OsRelease::default()
        }
    };
    let tools = parts.read("tools", target, known_hosts, Some(Command::Tools), Tools::parse).await?;
    let packages_command = tools.packages();
    let packages = parts
        .read("packages", target, known_hosts, packages_command.map(|(c, _)| c), |text| {
            parse::packages(text, packages_command.map_or("", |(_, kind)| kind), caps.packages)
        })
        .await?;
    let ss = tools.ss.then_some(Command::Listening);
    let ports = parts.read("ports", target, known_hosts, ss, |text| parse::listening(text, caps.ports)).await?;
    let ss = tools.ss.then_some(Command::Established);
    let connections = parts.read("connections", target, known_hosts, ss, |text| parse::established(text, caps.connections)).await?;
    let updates_command = tools.updates();
    let mut updates = parts
        .read("security_updates", target, known_hosts, updates_command, |text| match updates_command {
            Some(Command::AptUpdates) => parse::apt_security_updates(text, caps.security_updates),
            Some(Command::DnfUpdates | Command::YumUpdates) => parse::dnf_security_updates(text, caps.security_updates),
            Some(Command::ApkUpdates) => parse::apk_updates(text, caps.security_updates),
            _ => Listing::default(),
        })
        .await?;
    // dnf/yum name only the fixed version: the installed one comes from the package listing
    updates.items = parse::with_installed(std::mem::take(&mut updates.items), &packages.items);
    // session 20a-net: read-only checks of a public server (a part not read is "not checked")
    let sshd = parts.read("sshd", target, known_hosts, Some(Command::SshdConfig), server_checks::parse_sshd).await?;
    let services = parts.read("services", target, known_hosts, Some(Command::Services), server_checks::parse_services).await?;
    let checks = Some(server_checks::facts_from_ssh(packages_command.map_or("", |(_, kind)| kind), sshd, &services));
    let error = parts.first_error().map(SshError::code);
    Ok((Snapshot { os, packages, ports, connections, updates, checks, error }, parts))
}

async fn record_attempt(pool: &SqlitePool, id: i64, at: &str, error: Option<SshError>) -> Result<(), sqlx::Error> {
    sqlx::query("UPDATE ssh_hosts SET last_collected_at = ?, last_error = ? WHERE id = ?").bind(at).bind(error.map(SshError::code)).bind(id).execute(pool).await.map(|_| ())
}

/// After a changed key: read the server's keys so an Admin sees the new fingerprint.
async fn note_new_key(pool: &SqlitePool, host: &Host) -> Result<(), sqlx::Error> {
    match ssh::keyscan(&host.address, host.port).await {
        Ok(seen) => {
            let keys = host.keys.observe(&seen);
            if keys != host.keys {
                // a row changed meanwhile (accepted or edited) is left as it is
                ssh_hosts::store_keys(pool, host, &keys).await?;
            }
        }
        Err(e) => tracing::info!("ssh inventory host {}: new host key not read: {}", host.id, e.code()),
    }
    Ok(())
}

fn failure(error: SshError) -> Value {
    json!({ "ok": false, "error": error.code() })
}

/// The vulnerability check (`asset_kind = "ssh"`) after a stored snapshot. A failed check keeps
/// the snapshot: the collection itself worked.
async fn after_snapshot(ctx: &AppContext, id: i64) {
    match crate::vuln::host_check::check_ssh_host(&ctx.pool, &crate::vuln::Caps::new(ctx.settings.lite), id).await {
        // session 20f: a new finding on this server is a Threat centre notice at once
        Ok(()) => crate::vuln::notices::raise_logged(ctx).await,
        Err(e) => tracing::warn!("ssh inventory host {id}: vulnerability check failed: {e}"),
    }
}

/// Collects one host now and stores the outcome. The JSON is the summary of what was read.
pub async fn collect_host(ctx: &AppContext, id: i64) -> Result<Option<Value>, sqlx::Error> {
    db::ensure_schema(&ctx.pool).await?;
    let Some(host) = ssh_hosts::load(&ctx.pool, id).await? else { return Ok(None) };
    let now = now_iso();
    if let Err(e) = host.keys.may_collect() {
        record_attempt(&ctx.pool, id, &now, Some(e)).await?;
        return Ok(Some(failure(e)));
    }
    let prepared = match target_of(&ctx.settings.project_root, &host).await {
        Ok(target) => ssh_hosts::write_known_hosts(&ctx.pool, &ctx.settings.project_root).await?.map(|kh| (target, kh)),
        Err(e) => Err(e),
    };
    let read = match prepared {
        Ok((target, known_hosts)) => read_host(&target, &known_hosts, Caps::for_profile(ctx.settings.lite)).await,
        Err(e) => Err(e),
    };
    let (snap, parts) = match read {
        Ok(done) => done,
        Err(e) => {
            if e == SshError::HostKeyChanged {
                note_new_key(&ctx.pool, &host).await?;
            }
            record_attempt(&ctx.pool, id, &now, Some(e)).await?;
            return Ok(Some(failure(e)));
        }
    };
    snapshot::replace(&ctx.pool, SSH, id, &host.name, &snap, Caps::for_profile(ctx.settings.lite), &now).await?;
    record_attempt(&ctx.pool, id, &now, parts.first_error()).await?;
    after_snapshot(ctx, id).await;
    // session 20b-srv: a new externally reachable port since the previous collection is an alert
    if parts.read_ok("ports") {
        let server = super::port_watch::Server { kind: SSH, id, name: host.name.clone(), ip: super::port_watch::ip_of(&host.address), windows: false };
        super::port_watch::observe(ctx, &server, &snap.ports).await;
    }
    let outcomes: serde_json::Map<String, Value> = parts.outcomes.iter().map(|(part, e)| (part.to_string(), json!(e.map_or("ok", SshError::code)))).collect();
    Ok(Some(json!({
        "ok": snap.error.is_none(),
        "error": snap.error,
        "collected_at": now,
        "parts": outcomes,
        "packages": snap.packages.items.len(),
        "ports": snap.ports.items.len(),
        "connections": snap.connections.items.len(),
        "security_updates": snap.updates.items.len(),
    })))
}

/// The hosts due now: enabled, key accepted and nothing waiting, last attempt older than the interval.
pub async fn due_hosts(pool: &SqlitePool, interval_minutes: i64) -> Result<Vec<i64>, sqlx::Error> {
    let cutoff = (chrono::Utc::now() - chrono::Duration::minutes(interval_minutes)).format("%Y-%m-%dT%H:%M:%SZ").to_string();
    sqlx::query_scalar(
        "SELECT id FROM ssh_hosts WHERE enabled = 1 AND host_key IS NOT NULL AND pending_host_key IS NULL \
         AND (last_collected_at IS NULL OR last_collected_at < ?) ORDER BY COALESCE(last_collected_at, ''), id LIMIT ?",
    )
    .bind(cutoff)
    .bind(MAX_PER_MINUTE as i64)
    .fetch_all(pool)
    .await
}

/// One tick of the job: starts the due hosts the limits allow (the rest wait for the next tick).
pub async fn tick(ctx: &AppContext) -> Result<usize, sqlx::Error> {
    if !db::schema_present(&ctx.pool).await? || !schedule_enabled(&ctx.pool).await {
        return Ok(0);
    }
    let mut started = 0;
    for id in due_hosts(&ctx.pool, interval_minutes(&ctx.pool).await).await? {
        match start(ctx, id) {
            Ok(()) => started += 1,
            Err("already_collecting") => continue,
            Err(_) => break,
        }
    }
    Ok(started)
}

/// The scheduled collections; nothing starts in tests or with `OMNIA_SSH_INVENTORY=off`.
pub fn spawn(ctx: AppContext) {
    if !job_enabled() {
        tracing::info!("SSH server inventory job off (test run or {}=off)", ssh::ENABLE_ENV);
        return;
    }
    tokio::spawn(async move {
        let mut ticker = tokio::time::interval(LOOP_TICK);
        loop {
            ticker.tick().await;
            if let Err(e) = tick(&ctx).await {
                tracing::warn!("ssh inventory: collection cycle failed: {e}");
            }
        }
    });
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn at_most_four_at_once_and_ten_per_minute() {
        let mut gate = Gate::default();
        let t0 = Instant::now();
        for id in 1..=4 {
            gate.try_start(id, t0).unwrap();
        }
        assert_eq!(gate.try_start(1, t0), Err("already_collecting"));
        assert_eq!(gate.try_start(5, t0), Err("too_many_collections"));
        assert!(gate.is_running(2));
        // finished ones free their place, but the minute counts every start
        for id in 1..=4 {
            gate.finish(id);
        }
        for id in 5..=10 {
            gate.try_start(id, t0).unwrap();
            gate.finish(id);
        }
        assert_eq!(gate.try_start(11, t0), Err("too_many_collections"));
        assert_eq!(gate.try_start(11, t0 + RATE_WINDOW), Ok(()));
        assert!(!gate.is_running(5));
    }

    #[tokio::test]
    async fn due_hosts_need_an_accepted_key_and_an_old_last_attempt() {
        let pool = SqlitePool::connect("sqlite::memory:").await.unwrap();
        db::ensure_schema(&pool).await.unwrap();
        let rows = [
            // id, host_key, pending, enabled, last_collected_at
            (1, Some("k"), None, 1, None),
            (2, Some("k"), None, 1, Some("2000-01-01T00:00:00Z")),
            (3, Some("k"), None, 1, Some("2999-01-01T00:00:00Z")),
            (4, None, None, 1, None),
            (5, Some("k"), Some("k2"), 1, None),
            (6, Some("k"), None, 0, None),
        ];
        for (id, key, pending, enabled, last) in rows {
            sqlx::query(
                "INSERT INTO ssh_hosts (id, name, address, port, username, host_key, pending_host_key, enabled, last_collected_at, created_at, created_by) \
                 VALUES (?, 'h', ?, 22, 'u', ?, ?, ?, ?, 't', 'admin')",
            )
            .bind(id)
            .bind(format!("10.0.0.{id}"))
            .bind(key)
            .bind(pending)
            .bind(enabled)
            .bind(last)
            .execute(&pool)
            .await
            .unwrap();
        }
        assert_eq!(due_hosts(&pool, 360).await.unwrap(), vec![1, 2]);
    }

    #[tokio::test]
    async fn the_interval_setting_is_bounded() {
        let pool = SqlitePool::connect("sqlite::memory:").await.unwrap();
        sqlx::query("CREATE TABLE system_settings (key TEXT PRIMARY KEY, value TEXT NOT NULL)").execute(&pool).await.unwrap();
        assert_eq!(interval_minutes(&pool).await, 360);
        assert!(schedule_enabled(&pool).await, "on until an Admin switches it off");
        crate::winrm::store_setting(&pool, ENABLED_KEY, "false").await.unwrap();
        assert!(!schedule_enabled(&pool).await);
        for (stored, read) in [("5", 360), ("2000", 360), ("abc", 360), ("15", 15), (" 1440 ", 1440)] {
            crate::winrm::store_setting(&pool, INTERVAL_KEY, stored).await.unwrap();
            assert_eq!(interval_minutes(&pool).await, read, "{stored}");
        }
    }
}
