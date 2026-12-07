// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Salvatore Lombardo (TerraSource)
//! Proactive server actions (`/api/server/actions/*`), ported from src/routers/server_monitor.py.
//! Terminating a process is for administrators only (access_control.rs) and never reaches
//! Omnia's own processes; Python let any session kill anything the service user owns.

use crate::auth_routes::detail;
use crate::context::AppContext;
use crate::py_compat::{py_str, round, truthy};
use crate::sysmetrics;
use crate::threats::ThreatRecord;
use axum::body::Bytes;
use axum::extract::State;
use axum::http::StatusCode;
use axum::response::{IntoResponse, Response};
use axum::Json;
use serde_json::{json, Map, Value};
use sqlx::sqlite::SqliteConnectOptions;
use sqlx::{ConnectOptions, Connection};
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant, SystemTime};

const MB: f64 = 1024.0 * 1024.0;
const TERMINATE_GRACE: Duration = Duration::from_secs(2);
const APT_TIMEOUT: Duration = Duration::from_secs(5);
const SAMPLE_TABLES: usize = 15;
const LISTED_PACKAGES: usize = 10;
/// Command-line markers of Omnia's own services, which a kill must never reach.
const OMNIA_PROCESSES: [&str; 1] = ["omnia_backend_rust"];

fn unprocessable(errors: Value) -> Response {
    (StatusCode::UNPROCESSABLE_ENTITY, Json(json!({ "detail": errors }))).into_response()
}

/// `Optional[Dict[str, Any]] = Body(default=None)` (`required` for `Body(...)`).
fn dict_body(body: &Bytes, required: bool) -> Result<Map<String, Value>, Response> {
    let trimmed = body.trim_ascii();
    if trimmed.is_empty() || (!required && trimmed == b"null") {
        return if required {
            Err(unprocessable(json!([{ "type": "missing", "loc": ["body"], "msg": "Field required", "input": null }])))
        } else {
            Ok(Map::new())
        };
    }
    match crate::validation::json_input(body)? {
        Value::Object(map) => Ok(map),
        other => Err(unprocessable(json!([{ "type": "dict_type", "loc": ["body"], "msg": "Input should be a valid dictionary", "input": other }]))),
    }
}

/// `__pycache__` folders under `root`, not following symlinks.
fn pycaches(root: &Path) -> Vec<PathBuf> {
    let mut found = Vec::new();
    let mut pending = vec![root.to_path_buf()];
    while let Some(dir) = pending.pop() {
        let Ok(entries) = std::fs::read_dir(&dir) else { continue };
        for entry in entries.filter_map(Result::ok) {
            let Ok(kind) = entry.file_type() else { continue };
            if !kind.is_dir() {
                continue;
            }
            if entry.file_name() == "__pycache__" {
                found.push(entry.path());
            } else {
                pending.push(entry.path());
            }
        }
    }
    found
}

/// Like Python, also empties the application cache (the gateway's, `response_cache.rs`).
fn cleanup(project_root: &Path) -> (u64, usize) {
    let (mut freed, mut items) = (0u64, 0usize);
    if let Ok(entries) = std::fs::read_dir("/tmp") {
        for entry in entries.filter_map(Result::ok) {
            let is_omnia = entry.file_name().to_str().is_some_and(|n| n.starts_with("omnia_"));
            let Ok(meta) = entry.metadata() else { continue };
            if is_omnia && meta.is_file() && std::fs::remove_file(entry.path()).is_ok() {
                freed += meta.len();
                items += 1;
            }
        }
    }
    for cache in pycaches(project_root) {
        let _ = std::fs::remove_dir_all(&cache);
        items += 1;
    }
    crate::response_cache::clear("");
    items += 1;
    (freed, items)
}

pub async fn cleanup_disk(State(ctx): State<AppContext>) -> Response {
    let root = ctx.settings.web_dir.parent().map(Path::to_path_buf).unwrap_or_else(|| ctx.settings.project_root.clone());
    let (freed, items) = tokio::task::spawn_blocking(move || cleanup(&root)).await.unwrap_or((0, 0));
    let freed_mb = round(freed as f64 / MB, 2);
    Json(json!({
        "status": "success",
        "action": "cleanup_disk",
        "message": format!("Pulizia preventiva eseguita con successo. Spazio liberato: {} MB.", crate::py_compat::float_repr(freed_mb)),
        "freed_mb": freed_mb,
        "cleaned_items_count": items,
    }))
    .into_response()
}

/// `omnia_*` backups (no metadata), newest first; the folder is the one `_get_backup_status` uses.
fn latest_backup(ctx: &AppContext) -> (PathBuf, Option<PathBuf>) {
    let mut dir = crate::system_routes::backup_dir(ctx);
    if !dir.exists() {
        dir = PathBuf::from("backups");
    }
    let mut files: Vec<(SystemTime, PathBuf)> = std::fs::read_dir(&dir)
        .map(|entries| {
            entries
                .filter_map(Result::ok)
                .filter(|e| e.file_name().to_str().is_some_and(|n| n.starts_with("omnia_") && !n.ends_with(".meta.json")))
                .map(|e| (e.metadata().and_then(|m| m.modified()).unwrap_or(SystemTime::UNIX_EPOCH), e.path()))
                .collect()
        })
        .unwrap_or_default();
    files.sort_by(|a, b| b.0.cmp(&a.0));
    let latest = files.into_iter().next().map(|(_, p)| p);
    (dir, latest)
}

fn sqlite_message(e: sqlx::Error) -> String {
    match e {
        sqlx::Error::Database(d) => d.message().to_string(),
        other => other.to_string(),
    }
}

enum Rehearsal {
    Corrupt(String),
    Ok { tables: usize, counts: Map<String, Value> },
}

async fn rehearse(sandbox: &Path) -> Result<Rehearsal, String> {
    let mut conn = SqliteConnectOptions::new().filename(sandbox).connect().await.map_err(sqlite_message)?;
    let result = async {
        let check: Option<(String,)> = sqlx::query_as("PRAGMA integrity_check;").fetch_optional(&mut conn).await.map_err(sqlite_message)?;
        match check {
            Some((v,)) if v == "ok" => {}
            Some((v,)) => return Ok(Rehearsal::Corrupt(format!("('{v}',)"))),
            None => return Ok(Rehearsal::Corrupt("None".into())),
        }
        let tables: Vec<(String,)> = sqlx::query_as("SELECT name FROM sqlite_master WHERE type='table' AND name NOT LIKE 'sqlite_%'")
            .fetch_all(&mut conn)
            .await
            .map_err(sqlite_message)?;
        let mut counts = Map::new();
        for (table,) in tables.iter().take(SAMPLE_TABLES) {
            let (n,): (i64,) = sqlx::query_as(&format!("SELECT COUNT(*) FROM \"{}\"", table.replace('"', "\"\""))).fetch_one(&mut conn).await.map_err(sqlite_message)?;
            counts.insert(table.clone(), json!(n));
        }
        Ok(Rehearsal::Ok { tables: tables.len(), counts })
    }
    .await;
    let _ = conn.close().await;
    result
}

/// Restores the newest backup into a throwaway copy and reads it back.
pub async fn test_backup_restore(State(ctx): State<AppContext>) -> Response {
    let (dir, latest) = latest_backup(&ctx);
    let Some(latest) = latest else {
        return detail(StatusCode::NOT_FOUND, "Nessun file di backup disponibile per il test di ripristino.");
    };
    let sandbox = dir.join("omnia_test_restore_sandbox.db");
    let copied = {
        let (from, to) = (latest.clone(), sandbox.clone());
        // the nightly automatic backup is a zip bundle: rehearse the database inside it
        tokio::task::spawn_blocking(move || {
            if from.extension().is_some_and(|e| e == "zip") {
                crate::backup_restore::extract_db_to(&from, &to, crate::backup_restore::MAX_EXTRACTED_DB_BYTES)
            } else {
                std::fs::copy(&from, &to).map(|_| ()).map_err(|e| e.to_string())
            }
        })
        .await
    };
    let outcome = match copied {
        Ok(Ok(())) => rehearse(&sandbox).await,
        Ok(Err(e)) => Err(e),
        Err(e) => Err(e.to_string()),
    };
    let _ = std::fs::remove_file(&sandbox);
    // evidence for the compliance reports (session 8): when the last restore test ran and how it went
    crate::compliance::evidence::record_restore_test(&ctx.pool, matches!(outcome, Ok(Rehearsal::Ok { .. }))).await;
    match outcome {
        Ok(Rehearsal::Corrupt(check)) => Json(json!({
            "status": "error", "integrity_valid": false,
            "message": format!("Test di ripristino fallito: errore di integrità ({check})."),
        }))
        .into_response(),
        Ok(Rehearsal::Ok { tables, counts }) => Json(json!({
            "status": "success",
            "integrity_valid": true,
            "backup_tested": latest.file_name().and_then(|n| n.to_str()).unwrap_or_default(),
            "message": "Simulazione ripristino reale completata con successo! Dati coerenti e leggibili al 100%.",
            "tables_verified": tables,
            "sample_counts": counts,
        }))
        .into_response(),
        Err(e) => detail(StatusCode::INTERNAL_SERVER_ERROR, format!("Errore durante la simulazione del ripristino: {e}")),
    }
}

/// Python's `int(pid)`: integers, whole or fractional numbers (truncated), numeric text.
fn parse_pid(value: &Value) -> Option<i64> {
    match value {
        Value::Bool(b) => Some(*b as i64),
        Value::Number(n) => n.as_i64().or_else(|| n.as_f64().filter(|f| f.is_finite()).map(|f| f.trunc() as i64)),
        Value::String(s) => s.trim().replace('_', "").parse().ok(),
        _ => None,
    }
}

/// pid 1, this process, its parent (the service manager) and any Omnia service.
fn is_protected(pid: i64) -> bool {
    let own = std::process::id() as i64;
    if pid == 1 || pid == own || pid == parent_pid() {
        return true;
    }
    u32::try_from(pid)
        .ok()
        .and_then(sysmetrics::process_identity)
        .is_some_and(|(_, cmdline)| OMNIA_PROCESSES.iter().any(|marker| cmdline.contains(marker)))
}

/// The parent of this process (the service manager).
#[cfg(unix)]
fn parent_pid() -> i64 {
    // SAFETY: getppid has no preconditions.
    unsafe { libc::getppid() as i64 }
}

/// The parent of this process (the service manager); -1 when it cannot be read.
#[cfg(not(unix))]
fn parent_pid() -> i64 {
    use sysinfo::{Pid, ProcessRefreshKind, ProcessesToUpdate, System};
    let own = Pid::from_u32(std::process::id());
    let parent = System::new().ok().and_then(|mut sys| {
        sys.refresh_processes_specifics(ProcessesToUpdate::Some(&[own]), true, ProcessRefreshKind::nothing().without_tasks());
        sys.process(own)?.parent()
    });
    parent.map_or(-1, |p| i64::from(p.as_u32()))
}

/// The error of a process that no longer exists.
#[cfg(unix)]
fn already_gone(e: &std::io::Error) -> bool {
    e.raw_os_error() == Some(libc::ESRCH)
}

/// The error of a process that no longer exists.
#[cfg(not(unix))]
fn already_gone(e: &std::io::Error) -> bool {
    e.kind() == std::io::ErrorKind::NotFound
}

#[cfg(unix)]
fn signal(pid: i32, sig: i32) -> std::io::Result<()> {
    // SAFETY: kill only sends a signal; the pid was checked to be positive.
    if unsafe { libc::kill(pid, sig) } == 0 { Ok(()) } else { Err(std::io::Error::last_os_error()) }
}

#[cfg(unix)]
fn alive(pid: i32) -> bool {
    // signal 0 checks existence; a zombie still answers, so look at its state too (Linux /proc)
    signal(pid, 0).is_ok() && !std::fs::read_to_string(format!("/proc/{pid}/stat")).is_ok_and(|s| s.rsplit(')').next().is_some_and(|r| r.trim_start().starts_with('Z')))
}

/// Windows has no SIGTERM for another program: TerminateProcess (through `sysinfo`), then
/// wait up to the grace period for the process to be gone.
#[cfg(not(unix))]
async fn terminate(pid: i32) -> std::io::Result<()> {
    use sysinfo::{Pid, ProcessRefreshKind, ProcessStatus, ProcessesToUpdate, System};
    let target = [Pid::from_u32(pid as u32)];
    let lookup = || -> std::io::Result<System> {
        let mut sys = System::new().map_err(std::io::Error::other)?;
        sys.refresh_processes_specifics(ProcessesToUpdate::Some(&target), true, ProcessRefreshKind::nothing().without_tasks());
        Ok(sys)
    };
    let killed = match lookup()?.process(target[0]) {
        None => return Err(std::io::ErrorKind::NotFound.into()),
        Some(process) => process.kill(),
    };
    if !killed {
        return Err(std::io::Error::new(std::io::ErrorKind::PermissionDenied, "access denied"));
    }
    let deadline = Instant::now() + TERMINATE_GRACE;
    while Instant::now() < deadline {
        // an ended process its parent has not reaped yet still answers, as a zombie
        if lookup()?.process(target[0]).is_none_or(|p| matches!(p.status(), ProcessStatus::Zombie | ProcessStatus::Dead)) {
            return Ok(());
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    Err(std::io::ErrorKind::TimedOut.into())
}

/// SIGTERM, then SIGKILL if it is still running after the grace period (psutil's terminate/wait/kill).
#[cfg(unix)]
async fn terminate(pid: i32) -> std::io::Result<()> {
    signal(pid, libc::SIGTERM)?;
    let deadline = Instant::now() + TERMINATE_GRACE;
    while Instant::now() < deadline {
        if !alive(pid) {
            return Ok(());
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    match signal(pid, libc::SIGKILL) {
        Err(e) if e.raw_os_error() == Some(libc::ESRCH) => Ok(()),
        other => other,
    }
}

pub async fn kill_orphan(body: Bytes) -> Response {
    let payload = match dict_body(&body, true) {
        Ok(p) => p,
        Err(response) => return response,
    };
    let Some(raw) = payload.get("pid").filter(|v| truthy(v)) else {
        return detail(StatusCode::BAD_REQUEST, "Specificare il PID del processo da terminare.");
    };
    let Some(pid) = parse_pid(raw) else {
        return detail(StatusCode::BAD_REQUEST, "PID non valido.");
    };
    if is_protected(pid) {
        return detail(StatusCode::FORBIDDEN, "Operazione rifiutata: non è possibile terminare un processo critico di sistema.");
    }
    let identity = u32::try_from(pid).ok().filter(|p| *p > 0).and_then(sysmetrics::process_identity);
    let Some((name, _)) = identity else {
        return Json(json!({ "status": "success", "message": format!("Il processo con PID {pid} è già terminato.") })).into_response();
    };
    match terminate(pid as i32).await {
        Ok(()) => Json(json!({
            "status": "success", "action": "kill_orphan",
            "message": format!("Processo '{name}' (PID: {pid}) terminato con successo."),
        }))
        .into_response(),
        Err(e) if already_gone(&e) => {
            Json(json!({ "status": "success", "message": format!("Il processo con PID {pid} è già terminato.") })).into_response()
        }
        Err(e) => detail(StatusCode::INTERNAL_SERVER_ERROR, format!("Impossibile terminare il processo: {e}")),
    }
}

fn on_path(program: &str) -> bool {
    std::env::var_os("PATH").is_some_and(|paths| std::env::split_paths(&paths).any(|dir| dir.join(program).is_file()))
}

pub async fn check_updates() -> Response {
    if !cfg!(target_os = "linux") {
        // no package manager Omnia can ask here: say so instead of reporting "up to date"
        return Json(json!({
            "status": "not_supported", "package_manager": "unsupported", "pending_updates_count": 0, "packages": [],
            "message": "Verifica degli aggiornamenti non disponibile su questo sistema: usare Windows Update o Aggiornamento Software di macOS.",
        }))
        .into_response();
    }
    if on_path("apt-get") {
        let run = tokio::process::Command::new("apt-get").args(["-s", "upgrade"]).kill_on_drop(true).output();
        if let Ok(Ok(out)) = tokio::time::timeout(APT_TIMEOUT, run).await {
            if out.status.success() {
                return Json(apt_result(&String::from_utf8_lossy(&out.stdout))).into_response();
            }
        }
    }
    Json(updates_not_checked()).into_response()
}

/// The packages `apt-get -s upgrade` would install.
fn apt_result(stdout: &str) -> Value {
    let packages: Vec<String> =
        stdout.lines().filter(|l| l.starts_with("Inst ")).filter_map(|l| l.split_whitespace().nth(1).map(str::to_string)).collect();
    json!({
        "status": "success",
        "package_manager": "apt",
        "pending_updates_count": packages.len(),
        "packages": packages.iter().take(LISTED_PACKAGES).collect::<Vec<_>>(),
        "message": format!("Verifica completata: {} aggiornamenti disponibili nel repository.", packages.len()),
    })
}

/// No apt-get, or it failed or ran out of time: nothing was checked, so never "up to date".
fn updates_not_checked() -> Value {
    json!({
        "status": "not_checked", "package_manager": "unavailable", "pending_updates_count": 0, "packages": [],
        "message": "Impossibile verificare gli aggiornamenti: apt-get non è disponibile su questo sistema o non ha risposto in tempo.",
    })
}

/// Python calls a notifier method that does not exist, swallows the error and reports
/// success without sending anything; here the alert really goes out when e-mail is set up.
pub async fn send_test_alert(State(ctx): State<AppContext>, body: Bytes) -> Response {
    let payload = match dict_body(&body, false) {
        Ok(p) => p,
        Err(response) => return response,
    };
    let server_name = payload.get("server_name").filter(|v| truthy(v)).map_or("Server Supervisione".to_string(), py_str);
    let message = payload
        .get("message")
        .filter(|v| truthy(v))
        .map_or_else(|| format!("Test allarme di emergenza generato da Omnia per {server_name}."), py_str);
    crate::notifier::send_threat_alert(ctx.pool.clone(), ThreatRecord {
        id: None,
        threat_type: "DIAGNOSTIC_SERVER_ALERT".into(),
        source_ip: "127.0.0.1".into(),
        source_mac: "Sconosciuto".into(),
        hostname: server_name.clone(),
        vendor: String::new(),
        switch_port: None,
        severity: "HIGH".into(),
        details: message,
        status: "active".into(),
        timestamp: chrono::Local::now().format("%Y-%m-%d %H:%M:%S").to_string(),
    });
    Json(json!({
        "status": "success", "action": "send_test_alert",
        "message": format!("Allarme di test per '{server_name}' inoltrato con successo ai canali di notifica."),
    }))
    .into_response()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn pids_parse_like_python_int() {
        assert_eq!(parse_pid(&json!(42)), Some(42));
        assert_eq!(parse_pid(&json!(" 42 ")), Some(42));
        assert_eq!(parse_pid(&json!(12.9)), Some(12));
        assert_eq!(parse_pid(&json!("1_000")), Some(1000));
        assert_eq!(parse_pid(&json!("abc")), None);
        assert_eq!(parse_pid(&json!([1])), None);
    }

    #[test]
    fn omnia_and_system_processes_are_protected() {
        assert!(is_protected(1));
        assert!(is_protected(std::process::id() as i64));
        assert!(is_protected(parent_pid()));
    }

    #[test]
    fn updates_are_never_up_to_date_unchecked() {
        let unchecked = updates_not_checked();
        assert_eq!(unchecked["status"], "not_checked");
        assert!(!unchecked["message"].as_str().unwrap().contains("aggiornato"));
        let apt = apt_result("Inst libc6 [2.35] (2.36 Debian)\nConf libc6\nInst curl [7] (8 Debian)\n");
        assert_eq!(apt["status"], "success");
        assert_eq!(apt["pending_updates_count"], 2);
        assert_eq!(apt["packages"], json!(["libc6", "curl"]));
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn terminates_a_child_process() {
        let mut child = std::process::Command::new("sleep").arg("30").spawn().unwrap();
        let pid = child.id() as i32;
        terminate(pid).await.unwrap();
        assert!(child.wait().unwrap().code().is_none(), "ended by a signal");
    }
}
