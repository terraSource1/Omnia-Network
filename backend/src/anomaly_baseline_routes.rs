// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Salvatore Lombardo (TerraSource)
//! The approved baseline (`anomaly_baseline.rs`) wired to the database, the detector feed and
//! the API:
//!
//! - `GET /api/anomaly/baseline` (Read): state, learning progress, proposed and approved values,
//!   live values, last drift and when the external heartbeat was last called;
//! - `POST /api/anomaly/baseline/approve` (Admin): the proposal becomes the approved baseline
//!   (409 when nothing is proposed);
//! - `POST /api/anomaly/baseline/relearn` (Admin): drops any proposal and learns again.
//!
//! The persisted part is one row of `anomaly_baseline` (Rust-only table, created here). The
//! learning sums and the live window live in memory: a restart while learning starts learning
//! again, a restart after approval keeps the approved baseline and measures live values afresh.
//! The learning window can be shortened with `OMNIA_BASELINE_WINDOW_SECS` only in test runs.

use crate::anomaly_baseline::{Event, Persisted, Refusal, State, Watch, DEFAULT_WINDOW_SECS, DRIFT_RATIO, MIN_SAMPLES};
use crate::auth_routes::detail;
use crate::context::AppContext;
use crate::py_compat;
use crate::server_msg::Msg;
use crate::security_routes::current_user;
use crate::threats::{is_test_env, NewThreat};
use axum::extract::{ConnectInfo, State as AxumState};
use axum::http::{HeaderMap, StatusCode};
use axum::response::{IntoResponse, Response};
use axum::Json;
use serde_json::{json, Value};
use std::net::SocketAddr;
use std::path::PathBuf;
use std::sync::{LazyLock, Mutex, MutexGuard, PoisonError};

pub const DRIFT_THREAT: &str = "BASELINE_DRIFT";
const WINDOW_ENV: &str = "OMNIA_BASELINE_WINDOW_SECS";
/// Devices listed in the answer (the approved list itself holds up to `MAX_DEVICES`).
const LISTED_DEVICES: usize = 50;

/// The watch of the database it was loaded from (tests open several databases in one process).
static WATCH: LazyLock<Mutex<Option<(PathBuf, Watch)>>> = LazyLock::new(|| Mutex::new(None));

fn watch_slot() -> MutexGuard<'static, Option<(PathBuf, Watch)>> {
    WATCH.lock().unwrap_or_else(PoisonError::into_inner)
}

fn window_secs() -> i64 {
    let custom = is_test_env().then(|| std::env::var(WINDOW_ENV).ok()?.trim().parse::<i64>().ok()).flatten();
    custom.filter(|s| *s > 0).unwrap_or(DEFAULT_WINDOW_SECS)
}

fn now() -> i64 {
    chrono::Utc::now().timestamp()
}

fn iso(secs: i64) -> Value {
    chrono::DateTime::from_timestamp(secs, 0).map_or(Value::Null, |d| json!(d.format("%Y-%m-%dT%H:%M:%SZ").to_string()))
}

async fn ensure_table(ctx: &AppContext) -> Result<(), sqlx::Error> {
    sqlx::query(
        "CREATE TABLE IF NOT EXISTS anomaly_baseline (id INTEGER PRIMARY KEY CHECK (id = 1), state TEXT NOT NULL, \
         data TEXT NOT NULL, updated_at TEXT NOT NULL)",
    )
    .execute(&ctx.pool)
    .await
    .map(|_| ())
}

async fn read_persisted(ctx: &AppContext) -> Result<Persisted, sqlx::Error> {
    ensure_table(ctx).await?;
    let data: Option<String> = sqlx::query_scalar("SELECT data FROM anomaly_baseline WHERE id = 1").fetch_optional(&ctx.pool).await?;
    Ok(match data {
        None => Persisted::default(),
        Some(text) => serde_json::from_str(&text).unwrap_or_else(|e| {
            // never silently approve anything: an unreadable row starts learning again
            tracing::error!("anomaly baseline row unreadable ({e}): learning again");
            Persisted::default()
        }),
    })
}

async fn write_persisted(ctx: &AppContext, persisted: &Persisted) -> Result<(), sqlx::Error> {
    ensure_table(ctx).await?;
    let state = serde_json::to_value(persisted.state()).unwrap_or(Value::Null);
    let data = serde_json::to_string(persisted).map_err(|e| sqlx::Error::Protocol(e.to_string()))?;
    sqlx::query(
        "INSERT INTO anomaly_baseline (id, state, data, updated_at) VALUES (1, ?, ?, ?) \
         ON CONFLICT(id) DO UPDATE SET state = excluded.state, data = excluded.data, updated_at = excluded.updated_at",
    )
    .bind(state.as_str().unwrap_or("learning"))
    .bind(data)
    .bind(chrono::Utc::now().format("%Y-%m-%dT%H:%M:%SZ").to_string())
    .execute(&ctx.pool)
    .await
    .map(|_| ())
}

/// Hands the approved per-device latencies to the detector.
fn sync_detector(persisted: &Persisted) {
    crate::anomaly_detector::set_approved(persisted.approved.as_ref().map(|a| a.profile.devices.clone()));
}

/// Loads this database's baseline once (the feed calls it at start, the routes on demand).
pub async fn ensure_loaded(ctx: &AppContext) -> Result<(), sqlx::Error> {
    let path = ctx.settings.db_path.clone();
    if watch_slot().as_ref().is_some_and(|(p, _)| *p == path) {
        return Ok(());
    }
    let persisted = read_persisted(ctx).await?;
    let mut slot = watch_slot();
    if !slot.as_ref().is_some_and(|(p, _)| *p == path) {
        sync_detector(&persisted);
        *slot = Some((path, Watch::new(window_secs(), persisted)));
    }
    Ok(())
}

fn with_watch<R>(ctx: &AppContext, f: impl FnOnce(&mut Watch) -> R) -> Option<R> {
    let mut slot = watch_slot();
    match slot.as_mut() {
        Some((path, watch)) if *path == ctx.settings.db_path => Some(f(watch)),
        _ => None,
    }
}

/// One feed cycle's observations: `(device label, latency ms, jitter ms, packet loss %)`.
pub async fn on_cycle(ctx: &AppContext, observations: &[(String, f64, f64, f64)]) {
    on_cycle_at(ctx, observations, now()).await;
}

/// `on_cycle` at a given time (seconds since the epoch), for tests.
pub async fn on_cycle_at(ctx: &AppContext, observations: &[(String, f64, f64, f64)], at: i64) {
    if observations.is_empty() {
        return;
    }
    if let Err(e) = ensure_loaded(ctx).await {
        tracing::debug!("anomaly baseline not loaded: {e}");
        return;
    }
    let Some((events, persisted)) = with_watch(ctx, |w| {
        let events: Vec<Event> = observations.iter().flat_map(|(label, latency, jitter, loss)| w.observe(label, *latency, *jitter, *loss, at)).collect();
        (events, w.persisted().clone())
    }) else {
        return;
    };
    if events.is_empty() {
        return;
    }
    if let Err(e) = write_persisted(ctx, &persisted).await {
        tracing::error!("anomaly baseline not saved: {e}");
    }
    for event in events {
        match event {
            Event::Proposed => tracing::info!("Anomaly baseline proposed: waiting for an administrator's approval"),
            Event::Drift(record) => raise_drift(ctx, &record).await,
        }
    }
}

async fn raise_drift(ctx: &AppContext, record: &crate::anomaly_baseline::DriftRecord) {
    let parts: Vec<String> = record
        .items
        .iter()
        .map(|d| match d.change_pct {
            Some(pct) => format!("{} {:.1} -> {:.1} ({pct:+.1} %)", d.metric, d.approved, d.live),
            None => format!("{} {:.1} -> {:.1}", d.metric, d.approved, d.live),
        })
        .collect();
    let details = format!(
        "The network's live values (last 24 h) moved more than {:.0} % away from the approved baseline: {}. \
         Possible slow poisoning of the anomaly detector's normal, or a real change of the network: check it, then re-learn if it is legitimate.",
        DRIFT_RATIO * 100.0,
        parts.join("; ")
    );
    let threat = NewThreat {
        threat_type: DRIFT_THREAT.into(),
        source_ip: "0.0.0.0".into(),
        hostname: Some("Omnia anomaly baseline".into()),
        details,
        details_msg: Some(Msg::new("anomaly.drift").with("ratio", format!("{:.0}", DRIFT_RATIO * 100.0)).with("changes", parts.join("; "))),
        severity: "HIGH".into(),
        skip_safe_list: true,
        ..Default::default()
    };
    ctx.threats.record_quietly(threat).await;
}

fn profile_json(profile: &crate::anomaly_baseline::Profile) -> Value {
    let mut devices: Vec<Value> = profile
        .devices
        .iter()
        .map(|(label, s)| json!({ "device": label, "latency_ms": s.latency_ms, "latency_sd": s.latency_sd, "samples": s.samples }))
        .collect();
    devices.truncate(LISTED_DEVICES);
    json!({
        "metrics": profile.metrics,
        "devices": devices,
        "devices_total": profile.devices.len(),
        "learned_from": iso(profile.learned_from),
        "learned_to": iso(profile.learned_to),
    })
}

fn snapshot(watch: &Watch) -> Value {
    let p = watch.persisted();
    let (started, samples, devices) = watch.learning_progress();
    let learning_active = p.state() == State::Learning;
    let proposed = p.proposed.as_ref().map(|prop| {
        let mut v = profile_json(&prop.profile);
        v["proposed_at"] = iso(prop.proposed_at);
        v
    });
    let approved = p.approved.as_ref().map(|a| {
        let mut v = profile_json(&a.profile);
        v["approved_at"] = iso(a.approved_at);
        v["approved_by"] = json!(a.approved_by);
        v
    });
    let drift = p.last_drift.as_ref().map(|d| json!({ "items": d.items, "detected_at": iso(d.detected_at) }));
    json!({
        "state": p.state(),
        "learning": {
            "active": learning_active,
            "started_at": started.map_or(Value::Null, iso),
            "samples": if learning_active { samples } else { 0 },
            "devices": if learning_active { devices } else { 0 },
            "min_samples": MIN_SAMPLES,
            "window_secs": watch.window_secs(),
            "ready_at": started.filter(|_| learning_active).map_or(Value::Null, |s| iso(s + watch.window_secs())),
        },
        "proposed": proposed,
        "approved": approved,
        "live": watch.live_metrics().filter(|_| p.approved.is_some()),
        "drift": drift,
        "drift_ratio": DRIFT_RATIO,
        "heartbeat": { "last_seen": crate::heartbeat::last_seen().map_or(Value::Null, iso) },
    })
}

async fn loaded_snapshot(ctx: &AppContext) -> Response {
    if let Err(e) = ensure_loaded(ctx).await {
        tracing::error!("anomaly baseline not loaded: {e}");
        return py_compat::internal_server_error();
    }
    match with_watch(ctx, |w| snapshot(w)) {
        Some(body) => Json(body).into_response(),
        None => py_compat::internal_server_error(),
    }
}

pub async fn get_baseline(AxumState(ctx): AxumState<AppContext>) -> Response {
    loaded_snapshot(&ctx).await
}

/// Applies a change to the persisted part: stored first, then taken over in memory.
async fn change(ctx: &AppContext, next: impl FnOnce(&Persisted) -> Result<Persisted, Refusal>) -> Result<(), Response> {
    ensure_loaded(ctx).await.map_err(|e| {
        tracing::error!("anomaly baseline not loaded: {e}");
        py_compat::internal_server_error()
    })?;
    let current = with_watch(ctx, |w| w.persisted().clone()).ok_or_else(py_compat::internal_server_error)?;
    let updated = next(&current).map_err(|Refusal::NothingProposed| detail(StatusCode::CONFLICT, "No proposed baseline to approve"))?;
    write_persisted(ctx, &updated).await.map_err(|e| {
        tracing::error!("anomaly baseline not saved: {e}");
        py_compat::internal_server_error()
    })?;
    sync_detector(&updated);
    with_watch(ctx, |w| w.set_persisted(updated));
    Ok(())
}

pub async fn approve(AxumState(ctx): AxumState<AppContext>, ConnectInfo(peer): ConnectInfo<SocketAddr>, headers: HeaderMap) -> Response {
    let user = current_user(&ctx, peer, &headers, "/api/anomaly/baseline/approve").await;
    let at = now();
    if let Err(response) = change(&ctx, |p| p.approve(&user, at)).await {
        return response;
    }
    let ip = crate::firewall::client_ip(peer.ip(), &headers);
    ctx.audit.record("ANOMALY_BASELINE_APPROVED", &format!("Anomaly baseline approved by '{user}'"), &ip);
    loaded_snapshot(&ctx).await
}

pub async fn relearn(AxumState(ctx): AxumState<AppContext>, ConnectInfo(peer): ConnectInfo<SocketAddr>, headers: HeaderMap) -> Response {
    let user = current_user(&ctx, peer, &headers, "/api/anomaly/baseline/relearn").await;
    if let Err(response) = change(&ctx, |p| Ok(p.relearn())).await {
        return response;
    }
    let ip = crate::firewall::client_ip(peer.ip(), &headers);
    ctx.audit.record("ANOMALY_BASELINE_RELEARN", &format!("Anomaly baseline re-learning started by '{user}'"), &ip);
    loaded_snapshot(&ctx).await
}
