// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Salvatore Lombardo (TerraSource)
//! Runs the Admin's subnet list (`scan_subnets`): one sweep per /24 chunk, one after another
//! under the process-wide scan lock (never in parallel), each recorded as its own row of the
//! scan history; progress per chunk and a cancel that takes effect before the next chunk.
//!
//! Routes (Scanner area; writes are Admin-level):
//! - `GET  /api/it-assets/scan-subnets`        the list, the caps and the hosts it covers
//! - `PUT  /api/it-assets/scan-subnets`        `{"subnets": [...], "max_hosts"?: n, "confirm_public"?: bool}`
//! - `POST /api/it-assets/scan-subnets/run`    `{"mode"?: "standard" | "passive"}`: 202, runs in the background
//! - `GET  /api/it-assets/scan-subnets/status` the progress of the current or last run
//! - `POST /api/it-assets/scan-subnets/cancel` stops the run after the chunk in progress
//!
//! The scheduled scans (auto-scan, nightly scan, calendar) call `scan_or_list`: without an
//! explicit subnet they sweep the list when it is not empty, and scan as before otherwise.

use crate::auth_routes::detail;
use crate::context::AppContext;
use crate::network_scanner;
use crate::py_compat::{internal_server_error, round};
use crate::scan_subnets::{self, Chunk, Plan};
use axum::body::Bytes;
use axum::extract::{ConnectInfo, State};
use axum::http::{HeaderMap, StatusCode};
use axum::response::{IntoResponse, Response};
use axum::Json;
use serde_json::{json, Map, Value};
use std::future::Future;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{LazyLock, Mutex};
use std::time::Instant;

const MODES: [&str; 3] = ["standard", "passive", "silent"];

/// The progress of the current (or last) list run.
#[derive(Debug, Clone, Default)]
pub struct Progress {
    pub running: bool,
    pub trigger: String,
    pub mode: String,
    pub total: usize,
    pub hosts: usize,
    pub current: Option<String>,
    /// One summary per finished chunk, in order.
    pub done: Vec<Value>,
    pub cancelled: bool,
    pub skipped: usize,
    pub started_at: Option<String>,
    pub finished_at: Option<String>,
}

impl Progress {
    fn to_json(&self) -> Value {
        json!({
            "running": self.running,
            "trigger": self.trigger,
            "mode": self.mode,
            "total": self.total,
            "completed": self.done.len(),
            "hosts": self.hosts,
            "current": self.current,
            "done": self.done,
            "cancelled": self.cancelled,
            "skipped_subnets": self.skipped,
            "started_at": self.started_at,
            "finished_at": self.finished_at,
        })
    }
}

static PROGRESS: LazyLock<Mutex<Progress>> = LazyLock::new(|| Mutex::new(Progress::default()));
static CANCEL: AtomicBool = AtomicBool::new(false);

fn now() -> String {
    chrono::Local::now().format("%Y-%m-%d %H:%M:%S").to_string()
}

fn update(progress: &Mutex<Progress>, change: impl FnOnce(&mut Progress)) {
    let mut guard = progress.lock().unwrap_or_else(|poisoned| poisoned.into_inner());
    change(&mut guard);
}

/// Sweeps `plan.chunks` in order with `scan_one`, reporting into `progress`; `cancel` is read
/// before each chunk. Returns the result of every chunk swept and whether the run was cancelled.
pub async fn run_chunks<F, Fut>(plan: &Plan, cancel: &AtomicBool, progress: &Mutex<Progress>, mut scan_one: F) -> (Vec<Value>, bool)
where
    F: FnMut(Chunk) -> Fut,
    Fut: Future<Output = Value>,
{
    let mut results = Vec::with_capacity(plan.chunks.len());
    let mut cancelled = false;
    for chunk in &plan.chunks {
        if cancel.load(Ordering::SeqCst) {
            cancelled = true;
            break;
        }
        update(progress, |p| p.current = Some(chunk.label.clone()));
        let result = scan_one(chunk.clone()).await;
        let summary = json!({
            "subnet": chunk.label,
            "status": result["status"],
            "scan_id": result["scan_id"],
            "total_discovered": result["total_discovered"],
            "new_count": result["new_count"],
            "elapsed_seconds": result["elapsed_seconds"],
        });
        update(progress, |p| p.done.push(summary));
        results.push(result);
    }
    update(progress, |p| {
        p.running = false;
        p.current = None;
        p.cancelled = cancelled;
        p.finished_at = Some(now());
    });
    (results, cancelled)
}

/// One answer for the whole run, shaped like a single scan's: the devices of every chunk
/// (distinct addresses, as the chunks do not overlap), the counts summed, the last scan id.
pub fn merge(results: Vec<Value>, plan: &Plan, cancelled: bool, mode: &str, elapsed: f64) -> Value {
    let sum = |k: &str| results.iter().map(|r| r[k].as_u64().unwrap_or(0)).sum::<u64>();
    let (scanned, discovered, new) = (sum("scanned_count"), sum("total_discovered"), sum("new_count"));
    let (registered, exceptions, protected) = (sum("registered_count"), sum("exception_count"), sum("protected_count"));
    let subnets: Vec<Value> = results
        .iter()
        .map(|r| json!({ "subnet": r["subnet"], "scan_id": r["scan_id"], "total_discovered": r["total_discovered"], "new_count": r["new_count"] }))
        .collect();
    let labels: Vec<String> = results.iter().filter_map(|r| r["subnet"].as_str().map(str::to_string)).collect();
    let last = results.last().cloned().unwrap_or(Value::Null);
    let mut devices = Vec::new();
    for mut result in results {
        if let Value::Array(list) = result["devices"].take() {
            devices.extend(list);
        }
    }
    let mut out = Map::new();
    for key in ["timestamp", "platform", "is_docker", "local_ip"] {
        out.insert(key.into(), last[key].clone());
    }
    out.extend([
        ("status".into(), json!(if cancelled { "cancelled" } else { "success" })),
        ("scan_id".into(), last["scan_id"].clone()),
        ("subnet".into(), json!(labels.join(", "))),
        ("subnets".into(), json!(subnets)),
        ("cancelled".into(), json!(cancelled)),
        ("skipped_subnets".into(), json!(plan.skipped + plan.chunks.len().saturating_sub(labels.len()))),
        ("scanned_count".into(), json!(scanned)),
        ("total_discovered".into(), json!(discovered)),
        ("new_count".into(), json!(new)),
        ("registered_count".into(), json!(registered)),
        ("exception_count".into(), json!(exceptions)),
        ("protected_count".into(), json!(protected)),
        ("elapsed_seconds".into(), json!(elapsed)),
        ("scan_mode".into(), json!(mode)),
        ("devices".into(), Value::Array(devices)),
    ]);
    Value::Object(out)
}

/// Runs `plan` now; the caller holds `network_scanner::lock_scans`. The progress is set to
/// running before this task starts, so a status read right after a 202 already sees the run.
async fn run_locked(ctx: &AppContext, plan: Plan, mode: &str, trigger: &str, triggered_by: &str) -> Value {
    if plan.skipped > 0 {
        tracing::warn!("Subnet list over the host cap: {} chunk(s) left out of this run", plan.skipped);
    }
    tracing::info!("Scanning {} subnet chunk(s), {} hosts, one after another", plan.chunks.len(), plan.hosts);
    let started = Instant::now();
    let (results, cancelled) =
        run_chunks(&plan, &CANCEL, &PROGRESS, |chunk| async move { network_scanner::sweep_chunk(ctx, &chunk, mode, trigger, triggered_by).await }).await;
    if cancelled {
        tracing::info!("Subnet list scan cancelled after {} chunk(s)", results.len());
    }
    merge(results, &plan, cancelled, mode, round(started.elapsed().as_secs_f64(), 2))
}

/// A fresh progress (and no pending cancel) for a run about to start; the caller holds the lock.
fn start_progress(plan: &Plan, mode: &str, trigger: &str) {
    CANCEL.store(false, Ordering::SeqCst);
    update(&PROGRESS, |p| {
        *p = Progress {
            running: true,
            trigger: trigger.into(),
            mode: mode.into(),
            total: plan.chunks.len(),
            hosts: plan.hosts,
            skipped: plan.skipped,
            started_at: Some(now()),
            ..Progress::default()
        }
    });
}

/// A scan for the schedulers: an explicit `subnet` (or an empty list) scans one /24 as before;
/// otherwise the saved list. `wait` false answers `already_in_progress` while a scan runs.
pub async fn scan_or_list(ctx: &AppContext, subnet: Option<&str>, mode: &str, trigger: &str, triggered_by: &str, wait: bool) -> Value {
    let explicit = subnet.filter(|s| !s.trim().is_empty());
    let plan = if explicit.is_some() { Plan::default() } else { scan_subnets::current_plan(ctx).await };
    if plan.chunks.is_empty() {
        return if wait {
            network_scanner::scan_when_free(ctx, explicit, mode, trigger, triggered_by).await
        } else {
            network_scanner::scan_local_network(ctx, explicit, mode, trigger, triggered_by).await
        };
    }
    scan_plan(ctx, plan, mode, trigger, triggered_by, wait).await
}

/// Sweeps `plan` under the scan lock with the list's progress; `wait` false answers
/// `already_in_progress` while a scan runs. Also the MCP request for one listed subnet.
pub async fn scan_plan(ctx: &AppContext, plan: Plan, mode: &str, trigger: &str, triggered_by: &str, wait: bool) -> Value {
    let Some(_one_scan) = network_scanner::lock_scans(wait).await else {
        return network_scanner::already_in_progress(mode);
    };
    start_progress(&plan, mode, trigger);
    run_locked(ctx, plan, mode, trigger, triggered_by).await
}

async fn settings_json(ctx: &AppContext) -> Value {
    let saved = scan_subnets::load(ctx).await;
    let lite = ctx.settings.lite;
    let max_hosts = scan_subnets::effective_max_hosts(saved.max_hosts, lite);
    let plan = scan_subnets::plan(&saved.blocks, max_hosts);
    json!({
        "subnets": saved.blocks.iter().map(ToString::to_string).collect::<Vec<_>>(),
        "max_hosts": max_hosts,
        "max_hosts_cap": scan_subnets::hard_cap(lite),
        "min_hosts": scan_subnets::MIN_HOSTS,
        "max_entries": scan_subnets::MAX_ENTRIES,
        "min_prefix": scan_subnets::MIN_PREFIX,
        "lite": lite,
        "hosts": plan.hosts,
        "chunks": plan.chunks.len(),
        "skipped_subnets": plan.skipped,
    })
}

pub async fn get_settings(State(ctx): State<AppContext>) -> Response {
    Json(settings_json(&ctx).await).into_response()
}

fn invalid(errors: Vec<Value>) -> Response {
    (StatusCode::BAD_REQUEST, Json(json!({ "detail": "invalid subnet list", "errors": errors }))).into_response()
}

/// `{"subnets": [str], "max_hosts"?: int, "confirm_public"?: bool}`, nothing else.
fn parse_put(body: &[u8]) -> Option<(Vec<String>, Option<u64>, bool)> {
    let Ok(Value::Object(body)) = serde_json::from_slice::<Value>(body) else {
        return None;
    };
    if body.keys().any(|k| !["subnets", "max_hosts", "confirm_public"].contains(&k.as_str())) {
        return None;
    }
    let subnets = body.get("subnets")?.as_array()?.iter().map(|v| v.as_str().map(str::to_string)).collect::<Option<Vec<_>>>()?;
    let max_hosts = match body.get("max_hosts") {
        None | Some(Value::Null) => None,
        Some(v) => Some(v.as_u64()?),
    };
    let confirm = match body.get("confirm_public") {
        None => false,
        Some(v) => v.as_bool()?,
    };
    Some((subnets, max_hosts, confirm))
}

pub async fn put_settings(State(ctx): State<AppContext>, body: Bytes) -> Response {
    let Some((entries, max_hosts, confirm_public)) = parse_put(&body) else {
        return detail(StatusCode::BAD_REQUEST, "body must be {\"subnets\": [\"a.b.c.d/n\", ...], \"max_hosts\"?: n, \"confirm_public\"?: bool}");
    };
    let cap = scan_subnets::hard_cap(ctx.settings.lite);
    let max_hosts = match max_hosts.map(|n| usize::try_from(n).unwrap_or(usize::MAX)) {
        Some(n) if !(scan_subnets::MIN_HOSTS..=cap).contains(&n) => {
            return invalid(vec![json!({ "entry": null, "code": "max_hosts_out_of_range", "min": scan_subnets::MIN_HOSTS, "max": cap })]);
        }
        other => other,
    };
    // no `max_hosts` in the body keeps the saved choice
    let keep = match max_hosts {
        Some(n) => Some(n),
        None => scan_subnets::load(&ctx).await.max_hosts,
    };
    let limit = scan_subnets::effective_max_hosts(keep, ctx.settings.lite);
    let blocks = match scan_subnets::validate(&entries, confirm_public, limit) {
        Ok(blocks) => blocks,
        Err(errors) => return invalid(errors),
    };
    if let Err(e) = scan_subnets::save(&ctx, &blocks, keep).await {
        tracing::error!("Subnet list not saved: {e}");
        return internal_server_error();
    }
    tracing::info!("Subnet list saved: {} block(s)", blocks.len());
    Json(settings_json(&ctx).await).into_response()
}

fn parse_mode(body: &[u8]) -> Option<String> {
    if body.trim_ascii().is_empty() {
        return Some("standard".into());
    }
    let Ok(Value::Object(body)) = serde_json::from_slice::<Value>(body) else {
        return None;
    };
    if body.keys().any(|k| k != "mode") {
        return None;
    }
    match body.get("mode") {
        None => Some("standard".into()),
        Some(v) => v.as_str().filter(|m| MODES.contains(m)).map(str::to_string),
    }
}

pub async fn run(
    State(ctx): State<AppContext>,
    ConnectInfo(peer): ConnectInfo<std::net::SocketAddr>,
    headers: HeaderMap,
    body: Bytes,
) -> Response {
    let Some(mode) = parse_mode(&body) else {
        return detail(StatusCode::BAD_REQUEST, "body must be empty or {\"mode\": \"standard\" | \"passive\"}");
    };
    let plan = scan_subnets::current_plan(&ctx).await;
    if plan.chunks.is_empty() {
        return detail(StatusCode::BAD_REQUEST, "no subnets saved");
    }
    let Some(one_scan) = network_scanner::lock_scans(false).await else {
        return (StatusCode::CONFLICT, Json(network_scanner::already_in_progress(&mode))).into_response();
    };
    let (chunks, hosts) = (plan.chunks.len(), plan.hosts);
    // the history rows name who started the run: the session's user (or "local console", session 20c)
    let author = crate::security_routes::current_user(&ctx, peer, &headers, "/api/it-assets/scan-subnets/run").await;
    start_progress(&plan, &mode, "manual");
    tokio::spawn(async move {
        let _one_scan = one_scan;
        run_locked(&ctx, plan, &mode, "manual", &author).await;
    });
    (StatusCode::ACCEPTED, Json(json!({ "status": "started", "subnets": chunks, "hosts": hosts }))).into_response()
}

pub async fn status() -> Response {
    let progress = PROGRESS.lock().unwrap_or_else(|poisoned| poisoned.into_inner()).to_json();
    Json(progress).into_response()
}

pub async fn cancel() -> Response {
    let running = PROGRESS.lock().unwrap_or_else(|poisoned| poisoned.into_inner()).running;
    if !running {
        return Json(json!({ "status": "idle" })).into_response();
    }
    CANCEL.store(true, Ordering::SeqCst);
    tracing::info!("Subnet list scan: cancel requested");
    Json(json!({ "status": "cancelling" })).into_response()
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::scan_subnets::{parse_cidr, plan};
    use std::sync::Arc;

    fn fake_result(chunk: &Chunk) -> Value {
        json!({
            "status": "success", "scan_id": 1, "subnet": chunk.label, "scanned_count": chunk.host_count(),
            "total_discovered": 1, "new_count": 1, "registered_count": 0, "exception_count": 0, "protected_count": 0,
            "timestamp": "t", "devices": [{ "ip_address": format!("{}{}", chunk.prefix, chunk.first) }],
        })
    }

    fn three_chunks() -> Plan {
        plan(&[parse_cidr("192.168.9.0/24").unwrap(), parse_cidr("10.0.0.0/23").unwrap()], 10_000)
    }

    #[tokio::test]
    async fn chunks_run_one_after_another_in_list_order() {
        let plan = three_chunks();
        let (cancel, progress) = (AtomicBool::new(false), Mutex::new(Progress { running: true, ..Progress::default() }));
        let seen = Arc::new(Mutex::new(Vec::new()));
        let active = Arc::new(AtomicBool::new(false));
        let (results, cancelled) = run_chunks(&plan, &cancel, &progress, |chunk| {
            let (seen, active) = (seen.clone(), active.clone());
            async move {
                // never two sweeps at once
                assert!(!active.swap(true, Ordering::SeqCst));
                tokio::task::yield_now().await;
                seen.lock().unwrap().push(chunk.label.clone());
                active.store(false, Ordering::SeqCst);
                fake_result(&chunk)
            }
        })
        .await;
        assert!(!cancelled);
        assert_eq!(*seen.lock().unwrap(), ["192.168.9.0/24", "10.0.0.0/24", "10.0.1.0/24"]);
        let p = progress.lock().unwrap().clone();
        assert!(!p.running && p.finished_at.is_some() && p.current.is_none());
        assert_eq!(p.done.len(), 3);
        assert_eq!(p.done[1]["subnet"], "10.0.0.0/24");

        let merged = merge(results, &plan, false, "standard", 1.0);
        assert_eq!(merged["status"], "success");
        assert_eq!(merged["scanned_count"], 3 * 254);
        assert_eq!(merged["total_discovered"], 3);
        assert_eq!(merged["devices"].as_array().unwrap().len(), 3);
        assert_eq!(merged["subnet"], "192.168.9.0/24, 10.0.0.0/24, 10.0.1.0/24");
        assert_eq!(merged["skipped_subnets"], 0);
    }

    #[tokio::test]
    async fn cancel_stops_before_the_next_chunk() {
        let plan = three_chunks();
        let (cancel, progress) = (Arc::new(AtomicBool::new(false)), Mutex::new(Progress::default()));
        let swept = Arc::new(Mutex::new(0usize));
        let (results, cancelled) = run_chunks(&plan, &cancel, &progress, |chunk| {
            let (cancel, swept) = (cancel.clone(), swept.clone());
            async move {
                *swept.lock().unwrap() += 1;
                // the Admin presses Cancel while the first chunk runs: it finishes, nothing else starts
                cancel.store(true, Ordering::SeqCst);
                fake_result(&chunk)
            }
        })
        .await;
        assert!(cancelled);
        assert_eq!(*swept.lock().unwrap(), 1);
        assert!(progress.lock().unwrap().cancelled);
        let merged = merge(results, &plan, true, "standard", 0.5);
        assert_eq!(merged["status"], "cancelled");
        assert_eq!(merged["skipped_subnets"], 2);
        assert_eq!(merged["total_discovered"], 1);
    }

    #[test]
    fn bodies_are_strict() {
        assert_eq!(parse_put(br#"{"subnets": ["10.0.0.0/24"]}"#), Some((vec!["10.0.0.0/24".into()], None, false)));
        assert_eq!(parse_put(br#"{"subnets": [], "max_hosts": 508, "confirm_public": true}"#), Some((vec![], Some(508), true)));
        for bad in [&br#"{"subnets": "10.0.0.0/24"}"#[..], br#"{"subnets": [1]}"#, br#"{}"#, br#"{"subnets": [], "x": 1}"#, br#"{"subnets": [], "max_hosts": -1}"#, br#"{"subnets": [], "confirm_public": "yes"}"#, b"[]"] {
            assert_eq!(parse_put(bad), None, "{}", String::from_utf8_lossy(bad));
        }
        assert_eq!(parse_mode(b""), Some("standard".into()));
        assert_eq!(parse_mode(br#"{"mode": "passive"}"#), Some("passive".into()));
        assert_eq!(parse_mode(br#"{"mode": "aggressive"}"#), None);
        assert_eq!(parse_mode(br#"{"mode": "passive", "x": 1}"#), None);
    }
}
