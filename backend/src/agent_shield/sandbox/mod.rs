// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Salvatore Lombardo (TerraSource)
//! Part B: the Linux sandbox (Landlock filesystem + network, seccomp, rlimits, no_new_privs,
//! own session and process group) and the supervisor of the runs. Contract: spec §Sandbox.
//!
//! - `exec`: the `shield-exec` helper (a fresh process: Landlock, seccomp, then `execve`);
//! - `netns` (Linux): the agent's own network namespace and the forwarder to the proxy;
//! - `host`: can this host run agents (`GET host-support`);
//! - `entry`: the entry command and the clean environment of a run;
//! - `lifecycle` (Linux): start sequence, supervision, stop/kill, after-exit bookkeeping;
//! - `supervisor` (Linux): spawning and signalling processes;
//! - `watch`, `logs`: limits and run log.
//!
//! At most one run per agent; the in-memory registry below is the truth for "is it running".

pub mod entry;
pub mod exec;
pub mod host;
#[cfg(target_os = "linux")]
pub mod lifecycle;
pub mod logs;
#[cfg(target_os = "linux")]
mod netns;
#[cfg(target_os = "linux")]
mod seccomp;
#[cfg(target_os = "linux")]
mod supervisor;
pub mod watch;

use super::{audit_chain, db, proxy, tokens};
use crate::context::AppContext;
use serde_json::json;
use std::collections::HashMap;
use std::path::PathBuf;
use std::sync::Mutex;
use std::time::Duration;

/// `stop`: SIGTERM, then SIGKILL after this long.
pub const STOP_GRACE: Duration = Duration::from_secs(10);
/// `kill_agent` waits this long for the run's bookkeeping before it returns.
const KILL_WAIT: Duration = Duration::from_secs(5);

/// A refusal of the run routes: the stable code D translates, and the HTTP status.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RunError {
    NotFound,
    NotManaged,
    AlreadyRunning,
    NotRunning,
    AgentKilled,
    NoVersion,
    HostUnsupported,
    TooManyRuns,
    BadEntryCommand,
    StartFailed,
    Database,
}

impl RunError {
    pub fn code(self) -> &'static str {
        match self {
            Self::NotFound => "agent_not_found",
            Self::NotManaged => "not_managed",
            Self::AlreadyRunning => "already_running",
            Self::NotRunning => "not_running",
            Self::AgentKilled => "agent_killed",
            Self::NoVersion => "no_version",
            Self::HostUnsupported => "host_unsupported",
            Self::TooManyRuns => "too_many_runs",
            Self::BadEntryCommand => "bad_entry_command",
            Self::StartFailed => "start_failed",
            Self::Database => "database_error",
        }
    }

    pub fn status(self) -> u16 {
        match self {
            Self::NotFound => 404,
            Self::BadEntryCommand | Self::NotManaged => 422,
            Self::StartFailed | Self::Database => 500,
            _ => 409,
        }
    }
}

impl From<sqlx::Error> for RunError {
    fn from(e: sqlx::Error) -> Self {
        tracing::error!("agent shield runs: database error: {e}");
        Self::Database
    }
}

/// Why a run is being ended by Omnia (none: it ended by itself).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum StopKind {
    /// `POST stop`: the agent goes back to `stopped`.
    Stopped,
    /// Kill switch, integrity failure, guard: the agent stays `killed` until re-enabled.
    Killed,
    /// A watch limit (`memory`, `processes`, `runtime`): the agent goes to `error`.
    Limit(&'static str),
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct StopRequest {
    pub kind: StopKind,
    /// `stopped`, `kill_switch`, `kill_all`, `integrity_failed`, a guard reason, `limit_exceeded`…
    pub reason: String,
    pub actor: String,
}

/// One agent's run in the registry.
struct Active {
    run_id: i64,
    /// 0 until the helper is spawned.
    pid: i32,
    stop: Option<StopRequest>,
    done: tokio::sync::watch::Receiver<bool>,
    done_tx: Option<tokio::sync::watch::Sender<bool>>,
    /// The systemd scope unit (without `.scope`), when there is one.
    scope_unit: Option<String>,
}

static ACTIVE: Mutex<Option<HashMap<i64, Active>>> = Mutex::new(None);

fn with_active<T>(f: impl FnOnce(&mut HashMap<i64, Active>) -> T) -> T {
    let mut guard = ACTIVE.lock().unwrap_or_else(|p| p.into_inner());
    f(guard.get_or_insert_with(HashMap::new))
}

/// Agents with a run in progress (starting or running).
pub fn running_agents() -> Vec<i64> {
    with_active(|map| map.keys().copied().collect())
}

pub fn is_running(agent_id: i64) -> bool {
    with_active(|map| map.contains_key(&agent_id))
}

/// The run id of the agent's run in progress (None while it is still being prepared).
pub fn current_run(agent_id: i64) -> Option<i64> {
    with_active(|map| map.get(&agent_id).map(|a| a.run_id).filter(|id| *id > 0))
}

/// Waits until the agent has no run any more (bookkeeping done) or `timeout` passes.
pub async fn wait_until_finished(agent_id: i64, timeout: Duration) -> bool {
    let Some(mut done) = with_active(|map| map.get(&agent_id).map(|a| a.done.clone())) else {
        return true;
    };
    tokio::time::timeout(timeout, done.wait_for(|finished| *finished)).await.is_ok() || !is_running(agent_id)
}

/// Reserves the agent's slot: `already_running` or `too_many_runs` otherwise.
#[cfg_attr(not(target_os = "linux"), allow(dead_code))]
fn reserve(agent_id: i64, max_runs: usize) -> Result<(), RunError> {
    with_active(|map| {
        if map.contains_key(&agent_id) {
            return Err(RunError::AlreadyRunning);
        }
        if map.len() >= max_runs {
            return Err(RunError::TooManyRuns);
        }
        let (tx, rx) = tokio::sync::watch::channel(false);
        map.insert(agent_id, Active { run_id: 0, pid: 0, stop: None, done: rx, done_tx: Some(tx), scope_unit: None });
        Ok(())
    })
}

/// Releases the slot and wakes the waiters.
#[cfg_attr(not(target_os = "linux"), allow(dead_code))]
fn release(agent_id: i64) {
    if let Some(active) = with_active(|map| map.remove(&agent_id)) {
        if let Some(tx) = active.done_tx {
            let _ = tx.send(true);
        }
    }
}

/// Records the run id, the PID and the scope; `true` when a stop was asked meanwhile.
#[cfg_attr(not(target_os = "linux"), allow(dead_code))]
fn register_spawned(agent_id: i64, run_id: i64, pid: i32, scope_unit: Option<String>) -> bool {
    with_active(|map| match map.get_mut(&agent_id) {
        Some(active) => {
            active.run_id = run_id;
            active.pid = pid;
            active.scope_unit = scope_unit;
            active.stop.is_some()
        }
        None => true,
    })
}

/// The helper was reaped: its PID may be reused from now on, so nobody signals it any more.
#[cfg_attr(not(target_os = "linux"), allow(dead_code))]
fn clear_pid(agent_id: i64) {
    with_active(|map| {
        if let Some(active) = map.get_mut(&agent_id) {
            active.pid = 0;
        }
    })
}

#[cfg_attr(not(target_os = "linux"), allow(dead_code))]
fn set_run_id(agent_id: i64, run_id: i64) {
    with_active(|map| {
        if let Some(active) = map.get_mut(&agent_id) {
            active.run_id = run_id;
        }
    })
}

/// Marks the run as being ended (the first request wins). Returns the PID and scope to signal,
/// or None when the agent has no run.
fn request_stop(agent_id: i64, request: StopRequest) -> Option<(i32, Option<String>)> {
    with_active(|map| {
        let active = map.get_mut(&agent_id)?;
        if active.stop.is_none() || request.kind == StopKind::Killed {
            active.stop = Some(request);
        }
        Some((active.pid, active.scope_unit.clone()))
    })
}

#[cfg_attr(not(target_os = "linux"), allow(dead_code))]
fn take_stop(agent_id: i64) -> Option<StopRequest> {
    with_active(|map| map.get_mut(&agent_id).and_then(|a| a.stop.take()))
}

pub fn now() -> String {
    chrono::Utc::now().to_rfc3339_opts(chrono::SecondsFormat::Millis, true)
}

/// `data/shield/run` under the project root.
pub fn run_root(ctx: &AppContext) -> PathBuf {
    ctx.settings.project_root.join("data").join("shield").join("run")
}

/// `data/shield/run/<agent_id>/<run_id>`: built from ids only, never from stored text.
pub fn run_dir(ctx: &AppContext, agent_id: i64, run_id: i64) -> PathBuf {
    run_root(ctx).join(agent_id.to_string()).join(run_id.to_string())
}

/// Removes `app/` and `work/` of a run (the agent may have left read-only folders), keeps
/// `run.log`. Symlinks are removed, never followed.
pub fn remove_run_files(run_dir: &std::path::Path) {
    for name in ["app", "work"] {
        let path = run_dir.join(name);
        make_writable(&path);
        let _ = std::fs::remove_dir_all(&path);
    }
    let _ = std::fs::remove_file(run_dir.join("spec.json"));
}

fn make_writable(path: &std::path::Path) {
    let Ok(meta) = std::fs::symlink_metadata(path) else {
        return;
    };
    if !meta.is_dir() {
        return;
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let _ = std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o700));
    }
    if let Ok(entries) = std::fs::read_dir(path) {
        for entry in entries.flatten() {
            make_writable(&entry.path());
        }
    }
}

/// What `GET host-support` answers.
pub async fn host_support(ctx: &AppContext) -> host::HostSupport {
    host::current(ctx.settings.lite).await
}

/// `POST agents/:id/start` with the production wiring (vault, proxy, this binary as helper).
pub async fn start(ctx: &AppContext, agent_id: i64, actor: &str) -> Result<i64, RunError> {
    #[cfg(target_os = "linux")]
    {
        let options = lifecycle::StartOptions::production().ok_or(RunError::HostUnsupported)?;
        lifecycle::start_with(ctx, agent_id, actor, options).await
    }
    #[cfg(not(target_os = "linux"))]
    {
        let _ = (ctx, agent_id, actor);
        Err(RunError::HostUnsupported)
    }
}

/// Signals the run (helper PID group and descendants, plus the scope).
async fn signal(pid: i32, scope_unit: Option<String>, hard: bool) {
    #[cfg(target_os = "linux")]
    {
        lifecycle::signal(pid, scope_unit, hard).await;
    }
    #[cfg(not(target_os = "linux"))]
    {
        let _ = (pid, scope_unit, hard);
    }
}

/// `POST agents/:id/stop`: SIGTERM now, SIGKILL after 10 s if the run is still there.
pub async fn stop(ctx: &AppContext, agent_id: i64, actor: &str) -> Result<i64, RunError> {
    let _ = ctx;
    let run_id = current_run(agent_id).ok_or(RunError::NotRunning)?;
    let (pid, scope) = request_stop(agent_id, StopRequest { kind: StopKind::Stopped, reason: "stopped".into(), actor: actor.into() }).ok_or(RunError::NotRunning)?;
    tokens::revoke_run(run_id);
    signal(pid, scope, false).await;
    tokio::spawn(async move {
        tokio::time::sleep(STOP_GRACE).await;
        let still = with_active(|map| map.get(&agent_id).filter(|a| a.run_id == run_id).map(|a| (a.pid, a.scope_unit.clone())));
        if let Some((pid, scope)) = still {
            signal(pid, scope, true).await;
        }
    });
    Ok(run_id)
}

/// Kills every process of the agent's running run (if any), revokes its tokens, records the stop
/// with `reason` and sets the agent's status. Used by the kill switch, by the integrity job
/// (part A) and by the guard (part C).
pub async fn kill_agent(ctx: &AppContext, agent_id: i64, reason: &str) -> Result<(), String> {
    kill_agent_as(ctx, agent_id, reason, "system").await.map_err(|e| e.code().to_string())
}

/// [`kill_agent`] with the user who asked (the audit actor).
pub async fn kill_agent_as(ctx: &AppContext, agent_id: i64, reason: &str, actor: &str) -> Result<(), RunError> {
    db::ensure_schema(&ctx.pool).await?;
    let updated = sqlx::query("UPDATE shield_agents SET killed = 1, status = 'killed' WHERE id = ?").bind(agent_id).execute(&ctx.pool).await?.rows_affected();
    if updated == 0 {
        return Err(RunError::NotFound);
    }
    tokens::revoke_agent(agent_id);
    let reason = reason.chars().filter(|c| c.is_ascii_alphanumeric() || *c == '_').take(64).collect::<String>();
    match request_stop(agent_id, StopRequest { kind: StopKind::Killed, reason: reason.clone(), actor: actor.into() }) {
        Some((pid, scope)) => {
            signal(pid, scope, true).await;
            if !wait_until_finished(agent_id, KILL_WAIT).await {
                tracing::warn!("agent shield: agent {agent_id} killed, bookkeeping still running");
            }
        }
        None => {
            audit_chain::record(&ctx.pool, Some(agent_id), "run_killed", actor, &json!({ "run_id": null, "reason": reason })).await?;
        }
    }
    proxy::stop_if_idle().await;
    Ok(())
}

/// `POST kill-all`: every running agent is killed; every token is revoked.
pub async fn kill_all(ctx: &AppContext, actor: &str) -> Result<Vec<i64>, RunError> {
    db::ensure_schema(&ctx.pool).await?;
    let agents = running_agents();
    tokens::revoke_all();
    for agent_id in &agents {
        if let Err(e) = kill_agent_as(ctx, *agent_id, "kill_all", actor).await {
            tracing::warn!("agent shield: kill-all could not kill agent {agent_id}: {}", e.code());
        }
    }
    audit_chain::record(&ctx.pool, None, "kill_all", actor, &json!({ "agents": agents })).await?;
    proxy::stop_if_idle().await;
    Ok(agents)
}

/// `POST agents/:id/reenable`: clears the kill flag of an agent that is not running.
pub async fn reenable(ctx: &AppContext, agent_id: i64, actor: &str) -> Result<(), RunError> {
    db::ensure_schema(&ctx.pool).await?;
    if is_running(agent_id) {
        return Err(RunError::AlreadyRunning);
    }
    let updated = sqlx::query("UPDATE shield_agents SET killed = 0, status = 'stopped' WHERE id = ?").bind(agent_id).execute(&ctx.pool).await?.rows_affected();
    if updated == 0 {
        return Err(RunError::NotFound);
    }
    audit_chain::record(&ctx.pool, Some(agent_id), "agent_reenabled", actor, &json!({})).await?;
    Ok(())
}

/// At server startup nothing is running: every `starting`/`running` agent becomes `stopped`
/// and every open run is closed with reason `server_restart` (its files removed, log kept).
pub async fn reset_after_restart(ctx: &AppContext) -> Result<(), sqlx::Error> {
    if !db::schema_present(&ctx.pool).await? {
        return Ok(());
    }
    let open: Vec<(i64, i64)> = sqlx::query_as("SELECT id, agent_id FROM shield_runs WHERE stopped_at IS NULL").fetch_all(&ctx.pool).await?;
    for (run_id, agent_id) in &open {
        sqlx::query("UPDATE shield_runs SET stopped_at = ?, stop_reason = 'server_restart' WHERE id = ?").bind(now()).bind(run_id).execute(&ctx.pool).await?;
        remove_run_files(&run_dir(ctx, *agent_id, *run_id));
        audit_chain::record(&ctx.pool, Some(*agent_id), "run_stopped", "system", &json!({ "run_id": run_id, "reason": "server_restart" })).await?;
    }
    sqlx::query("UPDATE shield_agents SET status = 'stopped' WHERE status IN ('starting', 'running')").execute(&ctx.pool).await?;
    Ok(())
}

/// The latest runs of an agent, newest first.
pub async fn runs(ctx: &AppContext, agent_id: i64, limit: i64) -> Result<Vec<serde_json::Value>, RunError> {
    db::ensure_schema(&ctx.pool).await?;
    type Row = (i64, i64, String, String, Option<String>, Option<String>, Option<i64>, Option<i64>, Option<i64>);
    let rows: Vec<Row> = sqlx::query_as(
        "SELECT id, version_id, started_at, started_by, stopped_at, stop_reason, exit_code, pid, peak_rss_kb FROM shield_runs WHERE agent_id = ? ORDER BY id DESC LIMIT ?",
    )
    .bind(agent_id)
    .bind(limit.clamp(1, 200))
    .fetch_all(&ctx.pool)
    .await?;
    let active = current_run(agent_id);
    Ok(rows
        .into_iter()
        .map(|(id, version_id, started_at, started_by, stopped_at, stop_reason, exit_code, pid, peak_rss_kb)| {
            json!({
                "id": id, "version_id": version_id, "started_at": started_at, "started_by": started_by,
                "stopped_at": stopped_at, "stop_reason": stop_reason, "exit_code": exit_code, "pid": pid,
                "peak_rss_kb": peak_rss_kb, "active": active == Some(id),
            })
        })
        .collect())
}

/// Whether `run_id` belongs to `agent_id`.
pub async fn run_belongs(ctx: &AppContext, agent_id: i64, run_id: i64) -> Result<bool, RunError> {
    db::ensure_schema(&ctx.pool).await?;
    let found: Option<(i64,)> = sqlx::query_as("SELECT id FROM shield_runs WHERE id = ? AND agent_id = ?").bind(run_id).bind(agent_id).fetch_optional(&ctx.pool).await?;
    Ok(found.is_some())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn one_slot_per_agent_and_a_global_cap() {
        // ids far from any test agent
        let (a, b, c) = (990_001, 990_002, 990_003);
        reserve(a, 2).unwrap();
        assert_eq!(reserve(a, 2), Err(RunError::AlreadyRunning));
        let others = running_agents().len();
        if others == 1 {
            reserve(b, 2).unwrap();
            assert_eq!(reserve(c, 2), Err(RunError::TooManyRuns));
            release(b);
        }
        assert!(request_stop(a, StopRequest { kind: StopKind::Stopped, reason: "stopped".into(), actor: "admin".into() }).is_some());
        // a kill replaces an earlier stop request, a later stop does not replace a kill
        request_stop(a, StopRequest { kind: StopKind::Killed, reason: "kill_switch".into(), actor: "admin".into() });
        request_stop(a, StopRequest { kind: StopKind::Stopped, reason: "stopped".into(), actor: "admin".into() });
        assert_eq!(take_stop(a).unwrap().kind, StopKind::Killed);
        release(a);
        assert!(!is_running(a));
    }

    #[test]
    fn error_codes_are_stable() {
        assert_eq!(RunError::AlreadyRunning.code(), "already_running");
        assert_eq!(RunError::HostUnsupported.status(), 409);
        assert_eq!(RunError::NotFound.status(), 404);
    }
}
