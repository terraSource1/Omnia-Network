// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Salvatore Lombardo (TerraSource)
//! Network anomaly detector of src/core/anomaly_detector.py and its route
//! (`GET /api/security/anomalies`): per-device telemetry history (latency, jitter, packet
//! loss, drops, probes, hour of day), a statistical heuristic until 20 observations exist,
//! then an Isolation Forest (`isolation_forest.rs`, trained once like Python's), with the
//! same fixed thresholds, payloads and texts.
//!
//! Python's pinger was meant to feed it, but its call uses a variable that does not exist
//! and the error is ignored, so Python's detector never sees an observation. Here the feed
//! reads what the pinger (Python's or the gateway's) writes: every 3 seconds, each reachable
//! device whose `Ultimo_Ping` changed is one observation of `Latenza_ms`, as Python's call
//! intended (no loss, no drops: it ran only for devices found online).
//!
//! `OMNIA_ANOMALY_DETECTOR=off` stops the training (the tests); any other value, the old
//! "python" and "both" included (see legacy_switches.rs), or none, leaves it on.

use crate::anomaly_baseline::{approved_limit, DeviceStat};
use crate::context::AppContext;
use crate::isolation_forest::IsolationForest;
use crate::py_compat::round;
use axum::response::{IntoResponse, Response};
use axum::Json;
use chrono::{Local, TimeZone, Timelike};
use serde_json::{json, Map, Value};
use sqlx::Row;
use std::collections::{BTreeMap, HashMap, VecDeque};
use std::sync::{LazyLock, Mutex, MutexGuard, PoisonError};
use std::time::Duration;

pub const SWITCH_ENV: &str = "OMNIA_ANOMALY_DETECTOR";
/// The pinger's cycle.
pub const FEED_INTERVAL: Duration = Duration::from_secs(3);
/// The wait while no device answered (nothing to watch): release 0.3.0 keeps the CPU quiet.
pub const IDLE_FEED_INTERVAL: Duration = Duration::from_secs(30);

/// How long to wait before the next read: the pinger's cycle while devices answer, the idle wait
/// when the last read found nothing new (the first read only takes note, so it never counts).
pub fn next_feed_wait(interval: Duration, fresh: usize, first: bool) -> Duration {
    if !first && fresh == 0 {
        interval.max(IDLE_FEED_INTERVAL)
    } else {
        interval
    }
}
const CONTAMINATION: f64 = 0.03;
const MAX_HISTORY_PER_DEVICE: usize = 200;
const MIN_TRAINING_SAMPLES: usize = 20;
const N_ESTIMATORS: usize = 100;
const RANDOM_STATE: u64 = 42;
const DEVICE_LIMIT: i64 = 15000;

/// Whether the detector runs, from `OMNIA_ANOMALY_DETECTOR`.
#[derive(Debug, Clone, Copy, PartialEq)]
pub enum Owner {
    Rust,
    Off,
}

pub fn owner() -> Owner {
    owner_for(std::env::var(SWITCH_ENV).ok().as_deref())
}

fn owner_for(value: Option<&str>) -> Owner {
    if crate::util_parse::switch_value(SWITCH_ENV, value, true) {
        Owner::Rust
    } else {
        Owner::Off
    }
}

/// Whether this process feeds and trains the detector.
pub fn feed_enabled() -> bool {
    owner() == Owner::Rust
}

pub struct Observation {
    pub latency_ms: f64,
    pub packet_loss: f64,
    pub drops: i64,
    pub probes: i64,
    /// Seconds since the epoch.
    pub timestamp: f64,
}

#[derive(Default)]
pub struct Detector {
    /// Per device, in first-seen order (the training rows keep Python's dict order).
    history: Vec<VecDeque<Vec<f64>>>,
    index: HashMap<String, usize>,
    last_latency: HashMap<String, f64>,
    model: Option<IsolationForest>,
    /// Device -> payload, in insertion order like Python's dict.
    active: Map<String, Value>,
    /// Per device label, the latency an administrator approved (`anomaly_baseline.rs`).
    approved: Option<BTreeMap<String, DeviceStat>>,
}

impl Detector {
    /// `record_observation`: stores the sample, trains once enough exist, and evaluates it.
    pub fn record(&mut self, device: &str, obs: &Observation, lite: bool) -> Option<Value> {
        let local = Local.timestamp_opt(obs.timestamp as i64, 0).single().unwrap_or_else(Local::now);
        let hour = local.hour() as f64 + local.minute() as f64 / 60.0;
        let previous = self.last_latency.insert(device.to_string(), obs.latency_ms).unwrap_or(obs.latency_ms);
        let jitter = (obs.latency_ms - previous).abs();
        let features = vec![obs.latency_ms, jitter, obs.packet_loss, obs.drops as f64, obs.probes as f64, hour];

        let slot = match self.index.get(device) {
            Some(&slot) => slot,
            None => {
                self.history.push(VecDeque::with_capacity(MAX_HISTORY_PER_DEVICE));
                self.index.insert(device.to_string(), self.history.len() - 1);
                self.history.len() - 1
            }
        };
        let history = &mut self.history[slot];
        if history.len() == MAX_HISTORY_PER_DEVICE {
            history.pop_front();
        }
        history.push_back(features.clone());

        let total: usize = self.history.iter().map(VecDeque::len).sum();
        // the lite profile keeps the statistical heuristic only, as in Python
        if self.model.is_none() && total >= MIN_TRAINING_SAMPLES && !lite {
            self.train();
        }
        self.evaluate(device, &features, obs, jitter)
    }

    fn train(&mut self) {
        let rows: Vec<Vec<f64>> = self.history.iter().flatten().map(|r| r.iter().map(|&v| nan_to_num(v)).collect()).collect();
        self.model = Some(IsolationForest::fit(&rows, N_ESTIMATORS, CONTAMINATION, RANDOM_STATE));
        tracing::info!("Isolation Forest Anomaly Detector trained on {} observations.", rows.len());
    }

    fn evaluate(&mut self, device: &str, features: &[f64], obs: &Observation, jitter: f64) -> Option<Value> {
        // a device with an approved baseline is measured against it, not against what was learned alone
        if let Some(stat) = self.approved.as_ref().and_then(|a| a.get(device)) {
            let (mean, limit) = (stat.latency_ms, approved_limit(stat));
            if obs.latency_ms > limit || obs.latency_ms >= 350.0 || obs.drops >= 2 || obs.packet_loss >= 25.0 {
                let score = -((obs.latency_ms - mean) / (limit - mean).max(1.0) / 2.0).clamp(0.0, 1.0);
                return Some(self.flag(device, payload(device, obs, jitter, score, "approved_baseline")));
            }
            self.active.shift_remove(device);
            return None;
        }
        let Some(model) = &self.model else {
            if obs.latency_ms > 400.0 || obs.drops >= 3 || obs.packet_loss > 40.0 {
                return Some(self.flag(device, payload(device, obs, jitter, -0.8, "statistical_heuristic")));
            }
            self.active.shift_remove(device);
            return None;
        };
        // all metrics optimal: the device is back to normal
        if obs.latency_ms < 60.0 && obs.packet_loss == 0.0 && obs.drops == 0 && obs.probes == 0 {
            self.active.shift_remove(device);
            return None;
        }
        let score = model.score_samples(features);
        let is_anomaly = model.predict(features) == -1
            || model.decision_function(features) < 0.05
            || obs.latency_ms >= 350.0
            || obs.drops >= 2
            || obs.packet_loss >= 25.0;
        if is_anomaly {
            return Some(self.flag(device, payload(device, obs, jitter, score, "isolation_forest")));
        }
        self.active.shift_remove(device);
        None
    }

    fn flag(&mut self, device: &str, info: Value) -> Value {
        self.active.insert(device.to_string(), info.clone());
        info
    }

    /// The approved per-device latencies (`None`: nothing approved).
    pub fn set_approved(&mut self, approved: Option<BTreeMap<String, DeviceStat>>) {
        self.approved = approved;
    }

    /// The jitter of the device's last observation.
    pub fn last_jitter(&self, device: &str) -> Option<f64> {
        self.index.get(device).and_then(|&slot| self.history[slot].back()).map(|row| row[1])
    }

    pub fn trained(&self) -> bool {
        self.model.is_some()
    }

    pub fn active_anomalies(&self) -> Vec<Value> {
        self.active.values().cloned().collect()
    }
}

/// `np.nan_to_num(X, nan=0.0, posinf=9999.0, neginf=0.0)`
fn nan_to_num(v: f64) -> f64 {
    if v.is_nan() || v == f64::NEG_INFINITY {
        0.0
    } else if v == f64::INFINITY {
        9999.0
    } else {
        v
    }
}

/// `_build_anomaly_payload`
fn payload(device: &str, obs: &Observation, jitter: f64, score: f64, method: &str) -> Value {
    let (latency, loss, drops, probes) = (obs.latency_ms, obs.packet_loss, obs.drops, obs.probes);
    let mut reasons = Vec::new();
    if latency >= 300.0 {
        reasons.push(format!("Kritische Latenzverzögerung ({latency:.1} ms)"));
    }
    if jitter >= 150.0 {
        reasons.push(format!("Kritischer Jitter ({jitter:.1} ms - Instabile WLAN-/Funkverbindung)"));
    }
    if loss >= 25.0 {
        reasons.push(format!("Erhöhter Paketverlust ({loss:.0} %)"));
    }
    if drops >= 2 {
        reasons.push(format!("Wiederholte Verbindungsabbrüche ({drops} Ausfälle)"));
    }
    if probes >= 3 {
        reasons.push(format!("Auffällige Sondierungsfrequenz ({probes} Versuche)"));
    }
    let details = if reasons.is_empty() {
        format!("Statistische Abweichung vom normalen Netzwerkprofil (Score: {score:.3})")
    } else {
        reasons.join(" | ")
    };
    let severity = if drops >= 3 || latency >= 500.0 || loss >= 50.0 { "HIGH" } else { "MEDIUM" };
    json!({
        "device": device,
        "detected_at": Local::now().format("%Y-%m-%d %H:%M:%S").to_string(),
        "severity": severity,
        "anomaly_score": round(score, 4),
        "method": method,
        "latency_ms": round(latency, 1),
        "jitter_ms": round(jitter, 1),
        "packet_loss": round(loss, 1),
        "drops": drops,
        "details": details,
    })
}

static DETECTOR: LazyLock<Mutex<Detector>> = LazyLock::new(|| Mutex::new(Detector::default()));

fn detector() -> MutexGuard<'static, Detector> {
    DETECTOR.lock().unwrap_or_else(PoisonError::into_inner)
}

/// Called by `anomaly_baseline_routes` whenever the approved baseline changes.
pub fn set_approved(approved: Option<BTreeMap<String, DeviceStat>>) {
    detector().set_approved(approved);
}

pub async fn anomalies() -> Response {
    let detector = detector();
    let active = detector.active_anomalies();
    Json(json!({
        "status": "success",
        "total_anomalies": active.len(),
        "model_trained": detector.trained(),
        "anomalies": active,
    }))
    .into_response()
}

/// `Ultimo_Ping` of each device at the previous read.
type Seen = HashMap<i64, String>;

/// Devices the pinger reached since the previous read: `(id, label, latency, last ping)`.
async fn fresh_pings(ctx: &AppContext, seen: &Seen) -> Result<Vec<(i64, String, f64, String)>, sqlx::Error> {
    // the pinger's own selection, reachable devices only (it writes 0 ms for the others)
    let rows = sqlx::query(
        "SELECT ID, COALESCE(CAST(Nome AS TEXT), ''), COALESCE(CAST(IP_Address AS TEXT), ''), CAST(Latenza_ms AS REAL), \
         CAST(Ultimo_Ping AS TEXT) FROM Asset_Hardware WHERE Stato_Manutenzione != 'Dismesso' \
         AND Stato_Connessione = 'Connesso' AND Latenza_ms > 0 AND Ultimo_Ping IS NOT NULL ORDER BY ID LIMIT ?",
    )
    .bind(DEVICE_LIMIT)
    .fetch_all(&ctx.pool)
    .await?;
    Ok(rows
        .iter()
        .filter_map(|r| {
            let (id, name, ip): (i64, String, String) = (r.try_get(0).ok()?, r.try_get(1).ok()?, r.try_get(2).ok()?);
            let (latency, pinged): (f64, String) = (r.try_get(3).ok()?, r.try_get(4).ok()?);
            (seen.get(&id) != Some(&pinged)).then(|| (id, format!("{} ({ip})", if name.is_empty() { &ip } else { &name }), latency, pinged))
        })
        .collect())
}

/// One read of the pinger's results; the first read only takes note of them (they may be old).
pub async fn feed_once(ctx: &AppContext, seen: &mut Seen, first: bool) -> Result<usize, sqlx::Error> {
    let fresh = fresh_pings(ctx, seen).await?;
    let now = chrono::Utc::now().timestamp_millis() as f64 / 1000.0;
    let mut events = Vec::new();
    let mut observed = Vec::new();
    let active = {
        let mut detector = detector();
        for (id, label, latency, pinged) in &fresh {
            seen.insert(*id, pinged.clone());
            if first {
                continue;
            }
            let obs = Observation { latency_ms: *latency, packet_loss: 0.0, drops: 0, probes: 0, timestamp: now };
            if let Some(info) = detector.record(label, &obs, ctx.settings.lite) {
                events.push(info);
            }
            observed.push((label.clone(), obs.latency_ms, detector.last_jitter(label).unwrap_or(0.0), obs.packet_loss));
        }
        detector.active_anomalies()
    };
    for info in events {
        ctx.hub.publish(&json!({ "event": "network_anomaly_detected", "data": info }).to_string());
    }
    if !first {
        let assets: HashMap<String, i64> = fresh.iter().map(|(id, label, _, _)| (label.clone(), *id)).collect();
        crate::anomaly_incident::on_feed_cycle(ctx, &assets, &active).await;
        crate::anomaly_baseline_routes::on_cycle(ctx, &observed).await;
    }
    Ok(if first { 0 } else { fresh.len() })
}

/// The background feed: reads the pinger's results every `interval`.
pub async fn run_feed(ctx: AppContext, interval: Duration) {
    let mut seen = Seen::new();
    let mut first = true;
    if let Err(e) = crate::anomaly_baseline_routes::ensure_loaded(&ctx).await {
        tracing::warn!("anomaly baseline not loaded at start: {e}");
    }
    loop {
        let mut wait = interval;
        match feed_once(&ctx, &mut seen, first).await {
            Ok(fresh) => {
                wait = next_feed_wait(interval, fresh, first);
                first = false;
            }
            Err(e) => tracing::debug!("anomaly feed: {e}"),
        }
        tokio::time::sleep(wait).await;
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn obs(latency_ms: f64) -> Observation {
        Observation { latency_ms, packet_loss: 0.0, drops: 0, probes: 0, timestamp: 1_760_000_000.0 }
    }

    #[test]
    fn the_feed_backs_off_to_30_seconds_when_nothing_answers() {
        assert_eq!(next_feed_wait(FEED_INTERVAL, 0, false), Duration::from_secs(30));
        assert_eq!(next_feed_wait(FEED_INTERVAL, 4, false), FEED_INTERVAL);
        assert_eq!(next_feed_wait(FEED_INTERVAL, 0, true), FEED_INTERVAL, "the first read never counts as idle");
        assert_eq!(next_feed_wait(Duration::from_secs(60), 0, false), Duration::from_secs(60));
    }

    #[test]
    fn switch_values() {
        assert_eq!(owner_for(None), Owner::Rust);
        assert_eq!(owner_for(Some(" Rust ")), Owner::Rust);
        assert_eq!(owner_for(Some("python")), Owner::Rust);
        assert_eq!(owner_for(Some("both")), Owner::Rust);
        assert_eq!(owner_for(Some("off")), Owner::Off);
        assert_eq!(owner_for(Some("")), Owner::Rust);
    }

    #[test]
    fn heuristic_until_trained_then_isolation_forest() {
        let mut d = Detector::default();
        // before 20 samples: only the heuristic (latency > 400, drops >= 3, loss > 40)
        let flagged = d.record("Zebra (10.0.0.9)", &obs(450.0), false).unwrap();
        assert_eq!(flagged["method"], "statistical_heuristic");
        assert_eq!(flagged["anomaly_score"], json!(-0.8));
        assert_eq!(flagged["details"], "Kritische Latenzverzögerung (450.0 ms)");
        assert_eq!(flagged["severity"], "MEDIUM");
        assert_eq!(d.active_anomalies().len(), 1);
        // back to normal: removed
        assert!(d.record("Zebra (10.0.0.9)", &obs(12.0), false).is_none());
        assert!(d.active_anomalies().is_empty());
        for i in 0..17 {
            assert!(d.record(&format!("Dev {i} (10.0.0.{i})"), &obs(10.0 + (i % 5) as f64), false).is_none());
        }
        assert!(!d.trained());
        d.record("Dev 17 (10.0.0.17)", &obs(11.0), false);
        assert!(d.trained());

        // a jump of 800 ms: latency and jitter reasons, HIGH
        let info = d.record("Dev 3 (10.0.0.3)", &obs(813.0), false).unwrap();
        assert_eq!(info["method"], "isolation_forest");
        assert_eq!(info["severity"], "HIGH");
        assert_eq!(info["details"], "Kritische Latenzverzögerung (813.0 ms) | Kritischer Jitter (800.0 ms - Instabile WLAN-/Funkverbindung)");
        assert_eq!(info["jitter_ms"], json!(800.0));
        let score = info["anomaly_score"].as_f64().unwrap();
        assert!((-1.0..0.0).contains(&score));
        // fast and clean again: no longer active
        assert!(d.record("Dev 3 (10.0.0.3)", &obs(12.0), false).is_none());
        assert!(d.active_anomalies().is_empty());
    }

    #[test]
    fn model_payload_without_fixed_reasons_shows_the_score() {
        let mut d = Detector::default();
        for i in 0..40 {
            d.record(&format!("Dev {i}"), &obs(10.0 + (i % 5) as f64), false);
        }
        // 120 ms with no jump from its previous value: only the model can flag it
        d.record("Slow", &obs(120.0), false);
        let info = d.record("Slow", &obs(120.0), false).expect("far from the baseline");
        let details = info["details"].as_str().unwrap();
        assert!(details.starts_with("Statistische Abweichung vom normalen Netzwerkprofil (Score: -0."), "{details}");
        assert_eq!(info["severity"], "MEDIUM");
    }

    #[test]
    fn approved_baseline_replaces_the_learned_normal() {
        let mut d = Detector::default();
        let stat = DeviceStat { latency_ms: 10.0, latency_sd: 1.0, samples: 50 };
        d.set_approved(Some(BTreeMap::from([("Known".to_string(), stat)])));
        // limit 30 ms, also in the lite profile and before any training
        assert!(d.record("Known", &obs(25.0), true).is_none());
        let info = d.record("Known", &obs(45.0), true).unwrap();
        assert_eq!(info["method"], "approved_baseline");
        assert!(info["anomaly_score"].as_f64().unwrap() < -0.5);
        assert_eq!(d.last_jitter("Known"), Some(20.0));
        assert!(d.record("Known", &obs(12.0), true).is_none());
        assert!(d.active_anomalies().is_empty());
        // unknown devices keep the old rules
        assert!(d.record("Other", &obs(45.0), true).is_none());
    }

    #[test]
    fn lite_profile_never_trains() {
        let mut d = Detector::default();
        for i in 0..30 {
            d.record(&format!("Dev {i}"), &obs(10.0), true);
        }
        assert!(!d.trained());
    }

    #[test]
    fn history_is_capped_per_device() {
        let mut d = Detector::default();
        for _ in 0..(MAX_HISTORY_PER_DEVICE + 50) {
            d.record("One", &obs(10.0), true);
        }
        assert_eq!(d.history[0].len(), MAX_HISTORY_PER_DEVICE);
    }
}
