// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Salvatore Lombardo (TerraSource)
//! Part B (Linux): the life of one run. Start sequence (spec order: host and limits, vault,
//! proxy, token, spawn, audit; any failure undoes every step), supervision (output → run log,
//! watch every 5 s), and the bookkeeping after exit (tokens, proxy, `shield_runs`, status,
//! audit, threats, `app/` and `work/` removed). Contract: spec §Sandbox.

use super::supervisor::{self, ScopeSpec, Spawned};
use super::watch::{self, Limits};
use super::exec::NetworkMode;
use super::{clear_pid, entry, exec, host, logs, now, register_spawned, release, remove_run_files, reserve, run_dir, set_run_id, take_stop, RunError, StopKind, StopRequest};
use crate::agent_shield::{audit_chain, db, proxy, tokens, vault};
use crate::context::AppContext;
use crate::server_msg::Msg;
use crate::threats::NewThreat;
use serde_json::json;
use std::path::{Path, PathBuf};
use std::process::ExitStatus;
use std::time::{Duration, Instant};
use tokio::io::AsyncReadExt;

pub const THREAT_SANDBOX_VIOLATION: &str = "AGENT_SANDBOX_VIOLATION";
pub const THREAT_LIMIT_EXCEEDED: &str = "AGENT_LIMIT_EXCEEDED";
/// Output still read after the run ended, at most this long.
const DRAIN_TIMEOUT: Duration = Duration::from_secs(2);

/// Where `app/` comes from.
#[derive(Debug, Clone)]
pub enum AppSource {
    /// `vault::materialize` of the agent's current version (production).
    Vault,
    /// A prepared folder copied into `app/` (the integration tests' seam: no vault yet).
    Dir(PathBuf),
}

/// The wiring of a start. Production: vault, `proxy::ensure_running`, this binary as helper,
/// the systemd scope when the host has one, the watch every 5 s.
#[derive(Debug, Clone)]
pub struct StartOptions {
    pub app: AppSource,
    /// `None`: `proxy::ensure_running`. `Some(port)`: a listener the caller runs (tests).
    pub proxy_port: Option<u16>,
    pub helper: PathBuf,
    pub watch_interval: Duration,
    /// `None`: the scope when the host supports it; `Some(false)` forces the fallback.
    pub use_scope: Option<bool>,
    /// `None`: the network namespace when the host allows it; `Some(PortOnly)` forces the fallback.
    pub network: Option<NetworkMode>,
}

impl StartOptions {
    pub fn production() -> Option<Self> {
        Some(Self { app: AppSource::Vault, proxy_port: None, helper: std::env::current_exe().ok()?, watch_interval: watch::INTERVAL, use_scope: None, network: None })
    }
}

struct AgentRow {
    name: String,
    kind: String,
    killed: bool,
    version_id: Option<i64>,
    entry_command: String,
    limits: Limits,
}

async fn load_agent(ctx: &AppContext, agent_id: i64) -> Result<Option<AgentRow>, sqlx::Error> {
    type Row = (String, String, i64, Option<i64>, String, i64, i64, i64);
    let row: Option<Row> = sqlx::query_as(
        "SELECT name, kind, killed, current_version_id, entry_command, mem_limit_mb, nproc_limit, max_runtime_min FROM shield_agents WHERE id = ?",
    )
    .bind(agent_id)
    .fetch_optional(&ctx.pool)
    .await?;
    Ok(row.map(|(name, kind, killed, version_id, entry_command, mem_limit_mb, nproc_limit, max_runtime_min)| AgentRow {
        name,
        kind,
        killed: killed != 0,
        version_id,
        entry_command,
        limits: Limits { mem_limit_mb, nproc_limit: nproc_limit.clamp(4, 256), max_runtime_min: max_runtime_min.max(0) },
    }))
}

/// Everything the supervision and the bookkeeping need about one run.
struct Run {
    agent_id: i64,
    agent_name: String,
    run_id: i64,
    pid: i32,
    scope: Option<ScopeSpec>,
    limits: Limits,
    dir: PathBuf,
    started: Instant,
}

/// The start sequence. Returns the run id.
pub async fn start_with(ctx: &AppContext, agent_id: i64, actor: &str, options: StartOptions) -> Result<i64, RunError> {
    db::ensure_schema(&ctx.pool).await?;
    let agent = load_agent(ctx, agent_id).await?.ok_or(RunError::NotFound)?;
    if agent.kind != "managed" {
        return Err(RunError::NotManaged);
    }
    if agent.killed {
        return Err(RunError::AgentKilled);
    }
    let version_id = agent.version_id.ok_or(RunError::NoVersion)?;
    // 1. host support and limits
    let support = host::current_for(ctx.settings.lite, &options.helper).await;
    if !support.supported {
        return Err(RunError::HostUnsupported);
    }
    let use_scope = match options.use_scope {
        Some(true) if !support.systemd_scope => return Err(RunError::HostUnsupported),
        Some(choice) => choice,
        None => support.systemd_scope,
    };
    let netns_available = support.network_isolation == NetworkMode::Netns.id();
    let network = match options.network {
        Some(NetworkMode::Netns) if !netns_available => return Err(RunError::HostUnsupported),
        Some(mode) => mode,
        None if netns_available => NetworkMode::Netns,
        None => NetworkMode::PortOnly,
    };
    let limits = Limits {
        mem_limit_mb: host::effective_mem_limit_mb(agent.limits.mem_limit_mb, &host::HostSupport { systemd_scope: use_scope, ..support.clone() }, ctx.settings.lite),
        ..agent.limits
    };
    reserve(agent_id, support.max_runs)?;
    let started = sqlx::query("INSERT INTO shield_runs (agent_id, version_id, started_at, started_by) VALUES (?, ?, ?, ?)")
        .bind(agent_id)
        .bind(version_id)
        .bind(now())
        .bind(actor)
        .execute(&ctx.pool)
        .await;
    let run_id = match started {
        Ok(done) => done.last_insert_rowid(),
        Err(e) => {
            release(agent_id);
            return Err(e.into());
        }
    };
    set_run_id(agent_id, run_id);
    let dir = run_dir(ctx, agent_id, run_id);
    let mode = LaunchMode { use_scope, network };
    match launch(ctx, &agent, agent_id, version_id, run_id, &dir, &options, limits, mode).await {
        Ok(()) => {
            audit_chain::record(
                &ctx.pool,
                Some(agent_id),
                "run_started",
                actor,
                &json!({ "run_id": run_id, "version_id": version_id, "mem_limit_mb": limits.mem_limit_mb, "nproc_limit": limits.nproc_limit, "systemd_scope": use_scope, "network_isolation": network.id() }),
            )
            .await?;
            Ok(run_id)
        }
        Err((error, cause)) => {
            tracing::warn!("agent shield: start of agent {agent_id} failed ({cause})");
            tokens::revoke_run(run_id);
            proxy::stop_if_idle().await;
            remove_run_files(&dir);
            let _ = sqlx::query("UPDATE shield_runs SET stopped_at = ?, stop_reason = ? WHERE id = ?")
                .bind(now())
                .bind(format!("start_failed:{cause}"))
                .bind(run_id)
                .execute(&ctx.pool)
                .await;
            let _ = sqlx::query("UPDATE shield_agents SET status = CASE WHEN killed = 1 THEN 'killed' ELSE 'stopped' END WHERE id = ?").bind(agent_id).execute(&ctx.pool).await;
            release(agent_id);
            Err(error)
        }
    }
}

type LaunchError = (RunError, &'static str);

#[derive(Debug, Clone, Copy)]
struct LaunchMode {
    use_scope: bool,
    network: NetworkMode,
}

fn failed(cause: &'static str) -> impl Fn(std::io::Error) -> LaunchError {
    move |e| {
        tracing::warn!("agent shield: {cause}: {e}");
        (RunError::StartFailed, cause)
    }
}

/// Steps 2–5 of the start sequence; the caller undoes them on error.
#[allow(clippy::too_many_arguments)]
async fn launch(ctx: &AppContext, agent: &AgentRow, agent_id: i64, version_id: i64, run_id: i64, dir: &Path, options: &StartOptions, limits: Limits, mode: LaunchMode) -> Result<(), LaunchError> {
    let use_scope = mode.use_scope;
    let db_failed = |_| (RunError::Database, "database");
    sqlx::query("UPDATE shield_agents SET status = 'starting' WHERE id = ?").bind(agent_id).execute(&ctx.pool).await.map_err(db_failed)?;
    create_private_dirs(&run_dir_root(dir), dir).map_err(failed("run_dir"))?;
    // 2. the application folder
    let app_dir = match &options.app {
        AppSource::Vault => match vault::materialize(ctx, agent_id, version_id, dir).await {
            Ok(done) => done.app_dir,
            Err(e) => {
                tracing::warn!("agent shield: vault: {e}");
                return Err((RunError::StartFailed, "vault"));
            }
        },
        AppSource::Dir(source) => {
            let app = dir.join("app");
            copy_read_only(source, &app).map_err(failed("app_copy"))?;
            app
        }
    };
    let work_dir = dir.join("work");
    create_private_dirs(dir, &work_dir.join("tmp")).map_err(failed("work_dir"))?;
    let resolved = entry::resolve(&agent.entry_command, &app_dir).map_err(|cause| {
        tracing::warn!("agent shield: entry command of agent {agent_id}: {cause}");
        (RunError::BadEntryCommand, "entry_command")
    })?;
    // 4. the token, before the proxy: once it exists, another run's `stop_if_idle` cannot see
    // `active_count() == 0` and stop the proxy this run is about to use (failures revoke it)
    let token = tokens::issue(agent_id, run_id);
    // 3. the proxy
    let port = match options.proxy_port {
        Some(port) => port,
        None => proxy::ensure_running(ctx).await.map_err(|e| {
            tracing::warn!("agent shield: proxy: {e}");
            (RunError::StartFailed, "proxy")
        })?,
    };
    // 5. spawn
    let spec = exec::ExecSpec {
        parent_pid: std::process::id(),
        app_dir: app_dir.clone(),
        work_dir: work_dir.clone(),
        program: resolved.program,
        argv: resolved.argv,
        env: entry::environment(&work_dir, &token, port),
        proxy_port: port,
        network: mode.network,
    };
    let spec_path = dir.join("spec.json");
    write_private(&spec_path, serde_json::to_string(&spec).unwrap_or_default().as_bytes()).map_err(failed("spec"))?;
    let mut log = logs::LogWriter::create(dir).map_err(failed("run_log"))?;
    let _ = log.note(&format!("run {run_id} starting (memory {} MB, processes {}, scope {use_scope}, network {})", limits.mem_limit_mb, limits.nproc_limit, mode.network.id()));
    let scope = use_scope.then(|| ScopeSpec { unit: format!("omnia-shield-{agent_id}-{run_id}"), mem_limit_mb: limits.mem_limit_mb, nproc_limit: limits.nproc_limit });
    let spawned = supervisor::spawn(&options.helper, &spec_path, scope.as_ref()).await.map_err(failed("spawn"))?;
    let pid = spawned.pid;
    let stop_pending = register_spawned(agent_id, run_id, pid, scope.as_ref().map(|s| s.unit.clone()));
    sqlx::query("UPDATE shield_runs SET pid = ? WHERE id = ?").bind(pid).bind(run_id).execute(&ctx.pool).await.map_err(db_failed)?;
    sqlx::query("UPDATE shield_agents SET status = CASE WHEN killed = 1 THEN 'killed' ELSE 'running' END WHERE id = ?")
        .bind(agent_id)
        .execute(&ctx.pool)
        .await
        .map_err(db_failed)?;
    let run = Run { agent_id, agent_name: agent.name.clone(), run_id, pid, scope, limits, dir: dir.to_path_buf(), started: Instant::now() };
    if stop_pending {
        // killed while it was being prepared: the token issued meanwhile goes too
        tokens::revoke_run(run_id);
        signal(pid, run.scope.as_ref().map(|s| s.unit.clone()), true).await;
    }
    tokio::spawn(supervise(ctx.clone(), run, spawned, log, options.watch_interval));
    Ok(())
}

fn run_dir_root(dir: &Path) -> PathBuf {
    // data/shield/run/<agent>/<run> → data/shield
    dir.ancestors().nth(3).map(Path::to_path_buf).unwrap_or_else(|| dir.to_path_buf())
}

/// Creates `target` and its parents below `base` with mode 0700.
fn create_private_dirs(base: &Path, target: &Path) -> std::io::Result<()> {
    use std::os::unix::fs::{DirBuilderExt, PermissionsExt};
    std::fs::DirBuilder::new().recursive(true).mode(0o700).create(target)?;
    for dir in target.ancestors().take_while(|d| d.starts_with(base)) {
        std::fs::set_permissions(dir, std::fs::Permissions::from_mode(0o700))?;
    }
    Ok(())
}

fn write_private(path: &Path, bytes: &[u8]) -> std::io::Result<()> {
    use std::io::Write;
    use std::os::unix::fs::OpenOptionsExt;
    let mut file = std::fs::OpenOptions::new().write(true).create_new(true).mode(0o600).open(path)?;
    file.write_all(bytes)
}

/// Copies a prepared folder (regular files and folders only) and makes it read-only.
fn copy_read_only(source: &Path, target: &Path) -> std::io::Result<()> {
    use std::os::unix::fs::PermissionsExt;
    std::fs::create_dir(target)?;
    for entry in std::fs::read_dir(source)? {
        let entry = entry?;
        let kind = entry.file_type()?;
        let to = target.join(entry.file_name());
        if kind.is_dir() {
            copy_read_only(&entry.path(), &to)?;
        } else if kind.is_file() {
            std::fs::copy(entry.path(), &to)?;
            let exec = entry.metadata()?.permissions().mode() & 0o111 != 0;
            std::fs::set_permissions(&to, std::fs::Permissions::from_mode(if exec { 0o555 } else { 0o444 }))?;
        }
    }
    std::fs::set_permissions(target, std::fs::Permissions::from_mode(0o555))
}

/// Signals the run: SIGTERM (`hard` = false) or SIGKILL, to the group and descendants and,
/// with a scope, to the whole scope.
pub async fn signal(pid: i32, scope_unit: Option<String>, hard: bool) {
    if pid > 0 {
        supervisor::signal_run(pid, if hard { libc::SIGKILL } else { libc::SIGTERM });
    }
    if let Some(unit) = scope_unit {
        let scope = ScopeSpec { unit, mem_limit_mb: 0, nproc_limit: 0 };
        supervisor::signal_scope(&scope, if hard { "SIGKILL" } else { "SIGTERM" }).await;
    }
}

/// Output → run log, the watch, then the bookkeeping once the helper exits.
async fn supervise(ctx: AppContext, run: Run, mut spawned: Spawned, mut log: logs::LogWriter, interval: Duration) {
    let mut ticker = tokio::time::interval(interval);
    ticker.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
    let mut buffer = vec![0u8; 16 * 1024];
    let mut output_open = true;
    let mut peak_rss_kb = 0u64;
    loop {
        tokio::select! {
            _ = &mut spawned.exited => break,
            read = spawned.output.read(&mut buffer), if output_open => match read {
                Ok(0) | Err(_) => output_open = false,
                Ok(n) => {
                    let _ = log.write(&buffer[..n]);
                }
            },
            _ = ticker.tick() => {
                let usage = watch::measure(run.pid, run.pid);
                peak_rss_kb = peak_rss_kb.max(usage.rss_kb);
                if let Some(exceeded) = watch::check(&run.limits, &usage, run.started.elapsed()) {
                    let request = StopRequest { kind: StopKind::Limit(exceeded.id()), reason: "limit_exceeded".into(), actor: "system".into() };
                    if let Some((pid, scope)) = super::request_stop(run.agent_id, request) {
                        tokens::revoke_run(run.run_id);
                        signal(pid, scope, true).await;
                    }
                }
            }
        }
    }
    // the run is over when its first process ends: whatever it left behind goes too, while the
    // zombie still holds the PID (so the group id cannot name anyone else)
    signal(run.pid, run.scope.as_ref().map(|s| s.unit.clone()), true).await;
    clear_pid(run.agent_id);
    let _ = spawned.reap.send(());
    let status: Option<ExitStatus> = spawned.exit.await.ok().and_then(Result::ok);
    if output_open {
        let _ = tokio::time::timeout(DRAIN_TIMEOUT, async {
            while let Ok(n) = spawned.output.read(&mut buffer).await {
                if n == 0 {
                    break;
                }
                let _ = log.write(&buffer[..n]);
            }
        })
        .await;
    }
    finish(&ctx, &run, status, peak_rss_kb, &mut log).await;
}

/// How a run ended.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Outcome {
    pub reason: String,
    pub status: &'static str,
    pub audit_kind: &'static str,
    pub actor: String,
    /// A limit id for `limit_exceeded`.
    pub limit: Option<&'static str>,
}

/// Decides the outcome from Omnia's own request (if any) and the exit status.
pub fn classify(stop: Option<StopRequest>, signal: Option<i32>, code: Option<i32>, with_scope: bool) -> Outcome {
    let outcome = |reason: &str, status, audit_kind, actor: &str, limit| Outcome { reason: reason.into(), status, audit_kind, actor: actor.into(), limit };
    if signal == Some(libc::SIGSYS) {
        return outcome("sandbox_violation", "error", "sandbox_violation", "system", None);
    }
    match stop {
        Some(StopRequest { kind: StopKind::Stopped, reason, actor }) => outcome(&reason, "stopped", "run_stopped", &actor, None),
        Some(StopRequest { kind: StopKind::Killed, reason, actor }) => outcome(&reason, "killed", "run_killed", &actor, None),
        Some(StopRequest { kind: StopKind::Limit(limit), actor, .. }) => outcome("limit_exceeded", "error", "limit_exceeded", &actor, Some(limit)),
        // SIGKILL nobody in Omnia asked for: the scope's memory limit (kernel OOM killer)
        None if signal == Some(libc::SIGKILL) && with_scope => outcome("limit_exceeded", "error", "limit_exceeded", "system", Some("memory")),
        None if code == Some(exec::EXIT_SETUP_FAILED) => outcome("sandbox_setup_failed", "error", "run_stopped", "system", None),
        None if code == Some(0) => outcome("exited", "stopped", "run_stopped", "system", None),
        None => outcome("exited", "error", "run_stopped", "system", None),
    }
}

async fn finish(ctx: &AppContext, run: &Run, status: Option<ExitStatus>, peak_rss_kb: u64, log: &mut logs::LogWriter) {
    let stop = take_stop(run.agent_id);
    let signal = status.as_ref().and_then(supervisor::exit_signal);
    let code = status.as_ref().and_then(|s| s.code());
    let outcome = classify(stop, signal, code, run.scope.is_some());
    let exit_code = status.as_ref().and_then(supervisor::exit_code);
    tokens::revoke_run(run.run_id);
    proxy::stop_if_idle().await;
    let _ = log.note(&format!("run {} ended: {} (exit {})", run.run_id, outcome.reason, exit_code.map_or("unknown".into(), |c| c.to_string())));
    if let Err(e) = record(ctx, run, &outcome, exit_code, peak_rss_kb).await {
        tracing::error!("agent shield: bookkeeping of run {} failed: {e}", run.run_id);
    }
    raise_threat(ctx, run, &outcome).await;
    remove_run_files(&run.dir);
    release(run.agent_id);
}

async fn record(ctx: &AppContext, run: &Run, outcome: &Outcome, exit_code: Option<i64>, peak_rss_kb: u64) -> Result<(), sqlx::Error> {
    let stop_reason = match outcome.limit {
        Some(limit) => format!("limit_exceeded:{limit}"),
        None => outcome.reason.clone(),
    };
    sqlx::query("UPDATE shield_runs SET stopped_at = ?, stop_reason = ?, exit_code = ?, peak_rss_kb = ? WHERE id = ?")
        .bind(now())
        .bind(&stop_reason)
        .bind(exit_code)
        .bind(peak_rss_kb as i64)
        .bind(run.run_id)
        .execute(&ctx.pool)
        .await?;
    sqlx::query("UPDATE shield_agents SET status = CASE WHEN killed = 1 THEN 'killed' ELSE ? END WHERE id = ?")
        .bind(outcome.status)
        .bind(run.agent_id)
        .execute(&ctx.pool)
        .await?;
    let mut detail = json!({ "run_id": run.run_id, "reason": outcome.reason, "exit_code": exit_code, "peak_rss_kb": peak_rss_kb });
    if let Some(limit) = outcome.limit {
        detail["limit"] = json!(limit);
    }
    audit_chain::record(&ctx.pool, Some(run.agent_id), outcome.audit_kind, &outcome.actor, &detail).await?;
    Ok(())
}

async fn raise_threat(ctx: &AppContext, run: &Run, outcome: &Outcome) {
    let (threat_type, severity, msg) = match outcome.audit_kind {
        "sandbox_violation" => (THREAT_SANDBOX_VIOLATION, "HIGH", Msg::new("agent_shield.threat.sandbox_violation").with("agent", run.agent_name.as_str())),
        "limit_exceeded" => (
            THREAT_LIMIT_EXCEEDED,
            "LOW",
            Msg::new("agent_shield.threat.limit_exceeded").with("agent", run.agent_name.as_str()).with("limit", outcome.limit.unwrap_or("memory")),
        ),
        _ => return,
    };
    let details = match outcome.limit {
        Some(limit) => format!("Agent Shield: agente {} fermato, limite superato ({limit}).", run.agent_name),
        None => format!("Agent Shield: agente {} fermato per una violazione della sandbox.", run.agent_name),
    };
    ctx.threats
        .record_quietly(NewThreat {
            threat_type: threat_type.into(),
            source_ip: "127.0.0.1".into(),
            hostname: Some(format!("agent:{}", run.agent_id)),
            details,
            details_msg: Some(msg),
            severity: severity.into(),
            // the agent runs on this host: the safe-list (which holds this host) must not hide it
            scan_finding: true,
            no_cti_escalation: true,
            ..Default::default()
        })
        .await;
}

#[cfg(test)]
mod tests {
    use super::*;

    fn request(kind: StopKind, reason: &str) -> Option<StopRequest> {
        Some(StopRequest { kind, reason: reason.into(), actor: "admin".into() })
    }

    #[test]
    fn outcomes_follow_the_request_and_the_exit() {
        assert_eq!(classify(None, Some(libc::SIGSYS), None, true).audit_kind, "sandbox_violation");
        assert_eq!(classify(request(StopKind::Killed, "kill_switch"), Some(libc::SIGSYS), None, true).audit_kind, "sandbox_violation");
        let killed = classify(request(StopKind::Killed, "integrity_failed"), Some(libc::SIGKILL), None, true);
        assert_eq!((killed.status, killed.audit_kind, killed.reason.as_str(), killed.actor.as_str()), ("killed", "run_killed", "integrity_failed", "admin"));
        let stopped = classify(request(StopKind::Stopped, "stopped"), Some(libc::SIGTERM), None, false);
        assert_eq!((stopped.status, stopped.audit_kind), ("stopped", "run_stopped"));
        let limit = classify(request(StopKind::Limit("processes"), "limit_exceeded"), Some(libc::SIGKILL), None, false);
        assert_eq!((limit.status, limit.audit_kind, limit.limit), ("error", "limit_exceeded", Some("processes")));
        let oom = classify(None, Some(libc::SIGKILL), None, true);
        assert_eq!((oom.audit_kind, oom.limit), ("limit_exceeded", Some("memory")));
        assert_eq!(classify(None, Some(libc::SIGKILL), None, false).audit_kind, "run_stopped");
        assert_eq!(classify(None, None, Some(0), true).status, "stopped");
        assert_eq!(classify(None, None, Some(3), true).status, "error");
        assert_eq!(classify(None, None, Some(exec::EXIT_SETUP_FAILED), true).reason, "sandbox_setup_failed");
    }

    #[test]
    fn the_run_folder_root_is_data_shield() {
        assert_eq!(run_dir_root(Path::new("/p/data/shield/run/3/9")), PathBuf::from("/p/data/shield"));
    }
}
