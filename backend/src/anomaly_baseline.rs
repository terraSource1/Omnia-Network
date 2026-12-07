// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Salvatore Lombardo (TerraSource)
//! Human-approved "normal" of the network for the anomaly detector (watching the watcher).
//!
//! Without it the detector learns "normal" on its own, so a patient attacker can shift it slowly
//! (poisoning). Here the learned values go through three states:
//!
//! - `learning`: the feed's observations are summed for a learning window (24 h) and at least
//!   `MIN_SAMPLES` observations;
//! - `proposed`: the summary is frozen and waits for an Admin; learning stops;
//! - `approved`: an Admin approved it. The detector then measures each known device against its
//!   approved latency (`approved_limit`), and the live values of the last 24 h are compared with
//!   the approved ones: a metric moving by more than 50 % raises `BASELINE_DRIFT`.
//!
//! Learning again needs an Admin (`relearn`); until the new proposal is approved the old approved
//! baseline stays in force. This module is pure (no database, no clock): the routes and the feed
//! glue live in `anomaly_baseline_routes.rs`.

use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, VecDeque};

/// Default learning window.
pub const DEFAULT_WINDOW_SECS: i64 = 24 * 3600;
/// Observations needed before a proposal (the detector's own training minimum).
pub const MIN_SAMPLES: u64 = 20;
/// Devices with their own approved latency; further devices only count in the totals.
pub const MAX_DEVICES: usize = 1000;
/// A live metric this far (relative) from the approved one is drift.
pub const DRIFT_RATIO: f64 = 0.5;
/// Live values are averaged over this window.
pub const DRIFT_WINDOW_SECS: i64 = 24 * 3600;
const BUCKET_SECS: i64 = 3600;
/// Live observations needed before drift is judged.
pub const MIN_LIVE_SAMPLES: u64 = 20;
/// A drift that stays is alerted again at most this often.
const DRIFT_REALERT_SECS: i64 = 6 * 3600;
/// Absolute changes below these are noise, whatever the ratio (ms, ms, percentage points).
const DRIFT_FLOORS: [(&str, f64); 3] = [("latency_ms", 5.0), ("jitter_ms", 5.0), ("packet_loss", 2.0)];

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "lowercase")]
pub enum State {
    Learning,
    Proposed,
    Approved,
}

#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
pub struct Metrics {
    pub latency_ms: f64,
    pub jitter_ms: f64,
    pub packet_loss: f64,
    pub devices: u64,
    pub samples: u64,
}

impl Metrics {
    fn value(&self, metric: &str) -> f64 {
        match metric {
            "latency_ms" => self.latency_ms,
            "jitter_ms" => self.jitter_ms,
            _ => self.packet_loss,
        }
    }
}

#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
pub struct DeviceStat {
    pub latency_ms: f64,
    pub latency_sd: f64,
    pub samples: u64,
}

#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
pub struct Profile {
    pub metrics: Metrics,
    /// Device label (`Name (IP)`, scan data: escape it when shown) → its approved latency.
    pub devices: BTreeMap<String, DeviceStat>,
    pub learned_from: i64,
    pub learned_to: i64,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct Proposal {
    pub profile: Profile,
    pub proposed_at: i64,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct Approval {
    pub profile: Profile,
    pub approved_at: i64,
    pub approved_by: String,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct Drift {
    pub metric: String,
    pub approved: f64,
    pub live: f64,
    /// `None` when the approved value is 0.
    pub change_pct: Option<f64>,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct DriftRecord {
    pub items: Vec<Drift>,
    pub detected_at: i64,
}

/// What survives a restart (stored as one row by the routes module).
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct Persisted {
    pub learning: bool,
    pub proposed: Option<Proposal>,
    pub approved: Option<Approval>,
    pub last_drift: Option<DriftRecord>,
}

impl Default for Persisted {
    fn default() -> Self {
        Self { learning: true, proposed: None, approved: None, last_drift: None }
    }
}

#[derive(Debug, PartialEq)]
pub enum Refusal {
    NothingProposed,
}

impl Persisted {
    pub fn state(&self) -> State {
        if self.proposed.is_some() {
            State::Proposed
        } else if self.approved.is_some() && !self.learning {
            State::Approved
        } else {
            State::Learning
        }
    }

    /// The proposal becomes the approved baseline.
    pub fn approve(&self, by: &str, now: i64) -> Result<Persisted, Refusal> {
        let proposal = self.proposed.clone().ok_or(Refusal::NothingProposed)?;
        Ok(Persisted {
            learning: false,
            proposed: None,
            approved: Some(Approval { profile: proposal.profile, approved_at: now, approved_by: by.to_string() }),
            last_drift: None,
        })
    }

    /// Drops any proposal and learns again; the approved baseline stays in force meanwhile.
    pub fn relearn(&self) -> Persisted {
        Persisted { learning: true, proposed: None, ..self.clone() }
    }
}

#[derive(Debug, Clone, Default)]
struct Sums {
    n: u64,
    latency: f64,
    jitter: f64,
    loss: f64,
}

impl Sums {
    fn add(&mut self, latency: f64, jitter: f64, loss: f64) {
        self.n += 1;
        self.latency += latency;
        self.jitter += jitter;
        self.loss += loss;
    }

    fn metrics(&self, devices: u64) -> Metrics {
        let n = self.n.max(1) as f64;
        Metrics {
            latency_ms: round1(self.latency / n),
            jitter_ms: round1(self.jitter / n),
            packet_loss: round1(self.loss / n),
            devices,
            samples: self.n,
        }
    }
}

/// Running mean and variance (Welford).
#[derive(Debug, Clone, Default)]
struct Running {
    n: u64,
    mean: f64,
    m2: f64,
}

impl Running {
    fn add(&mut self, x: f64) {
        self.n += 1;
        let delta = x - self.mean;
        self.mean += delta / self.n as f64;
        self.m2 += delta * (x - self.mean);
    }

    fn stat(&self) -> DeviceStat {
        let sd = if self.n > 1 { (self.m2 / (self.n - 1) as f64).sqrt() } else { 0.0 };
        DeviceStat { latency_ms: round1(self.mean), latency_sd: round1(sd), samples: self.n }
    }
}

#[derive(Debug, Default)]
struct Learning {
    started: Option<i64>,
    sums: Sums,
    devices: BTreeMap<String, Running>,
}

fn round1(v: f64) -> f64 {
    if v.is_finite() {
        (v * 10.0).round() / 10.0
    } else {
        0.0
    }
}

/// What one observation changed.
#[derive(Debug, PartialEq)]
pub enum Event {
    /// The learning window closed: `persisted.proposed` is new.
    Proposed,
    /// Live values left the approved baseline (first time, or again after the re-alert delay).
    Drift(DriftRecord),
}

/// The baseline state of one database.
pub struct Watch {
    window_secs: i64,
    persisted: Persisted,
    learning: Learning,
    /// Hourly sums of the live values since approval, newest last.
    live: VecDeque<(i64, Sums)>,
    drift_active: bool,
    last_alert: Option<i64>,
}

impl Watch {
    pub fn new(window_secs: i64, persisted: Persisted) -> Self {
        Self { window_secs: window_secs.max(1), persisted, learning: Learning::default(), live: VecDeque::new(), drift_active: false, last_alert: None }
    }

    pub fn persisted(&self) -> &Persisted {
        &self.persisted
    }

    pub fn window_secs(&self) -> i64 {
        self.window_secs
    }

    /// Replaces the persisted part after an approval or a re-learn: what was learned or measured
    /// for the previous state no longer applies.
    pub fn set_persisted(&mut self, persisted: Persisted) {
        if persisted.approved != self.persisted.approved {
            self.live.clear();
            self.drift_active = false;
            self.last_alert = None;
        }
        if persisted.learning && !self.persisted.learning || persisted.proposed.is_none() && self.persisted.proposed.is_some() {
            self.learning = Learning::default();
        }
        self.persisted = persisted;
    }

    /// One observation of the feed (`now` in seconds since the epoch).
    pub fn observe(&mut self, device: &str, latency: f64, jitter: f64, loss: f64, now: i64) -> Vec<Event> {
        let (latency, jitter, loss) = (finite(latency), finite(jitter), finite(loss));
        let mut events = Vec::new();
        if self.persisted.learning && self.persisted.proposed.is_none() && self.learn(device, latency, jitter, loss, now) {
            events.push(Event::Proposed);
        }
        if self.persisted.approved.is_some() {
            if let Some(record) = self.watch_live(latency, jitter, loss, now) {
                events.push(Event::Drift(record));
            }
        }
        events
    }

    fn learn(&mut self, device: &str, latency: f64, jitter: f64, loss: f64, now: i64) -> bool {
        let started = *self.learning.started.get_or_insert(now);
        self.learning.sums.add(latency, jitter, loss);
        if self.learning.devices.contains_key(device) || self.learning.devices.len() < MAX_DEVICES {
            self.learning.devices.entry(device.to_string()).or_default().add(latency);
        }
        if self.learning.sums.n < MIN_SAMPLES || now - started < self.window_secs {
            return false;
        }
        let learning = std::mem::take(&mut self.learning);
        let profile = Profile {
            metrics: learning.sums.metrics(learning.devices.len() as u64),
            devices: learning.devices.iter().map(|(label, r)| (label.clone(), r.stat())).collect(),
            learned_from: started,
            learned_to: now,
        };
        self.persisted.proposed = Some(Proposal { profile, proposed_at: now });
        self.persisted.learning = false;
        true
    }

    fn watch_live(&mut self, latency: f64, jitter: f64, loss: f64, now: i64) -> Option<DriftRecord> {
        let bucket = now - now.rem_euclid(BUCKET_SECS);
        while self.live.front().is_some_and(|(start, _)| *start <= now - DRIFT_WINDOW_SECS) {
            self.live.pop_front();
        }
        match self.live.back_mut() {
            Some((start, sums)) if *start == bucket => sums.add(latency, jitter, loss),
            _ => {
                let mut sums = Sums::default();
                sums.add(latency, jitter, loss);
                self.live.push_back((bucket, sums));
            }
        }
        let live = self.live_metrics()?;
        let approved = &self.persisted.approved.as_ref()?.profile.metrics;
        let items = drift(approved, &live);
        if items.is_empty() {
            self.drift_active = false;
            return None;
        }
        let due = self.last_alert.is_none_or(|at| now - at >= DRIFT_REALERT_SECS);
        if self.drift_active && !due {
            return None;
        }
        self.drift_active = true;
        self.last_alert = Some(now);
        let record = DriftRecord { items, detected_at: now };
        self.persisted.last_drift = Some(record.clone());
        Some(record)
    }

    /// Averages of the live window, once it holds `MIN_LIVE_SAMPLES` observations.
    pub fn live_metrics(&self) -> Option<Metrics> {
        let mut total = Sums::default();
        for (_, s) in &self.live {
            total.n += s.n;
            total.latency += s.latency;
            total.jitter += s.jitter;
            total.loss += s.loss;
        }
        (total.n >= MIN_LIVE_SAMPLES).then(|| total.metrics(0))
    }

    /// `(started_at, samples, devices)` of the current learning.
    pub fn learning_progress(&self) -> (Option<i64>, u64, usize) {
        (self.learning.started, self.learning.sums.n, self.learning.devices.len())
    }
}

fn finite(v: f64) -> f64 {
    if v.is_finite() && v >= 0.0 {
        v
    } else {
        0.0
    }
}

/// The metrics whose live value moved more than `DRIFT_RATIO` away from the approved one (and
/// more than the metric's noise floor).
pub fn drift(approved: &Metrics, live: &Metrics) -> Vec<Drift> {
    DRIFT_FLOORS
        .iter()
        .filter_map(|&(metric, floor)| {
            let (a, l) = (approved.value(metric), live.value(metric));
            let delta = (l - a).abs();
            (delta > floor && delta > DRIFT_RATIO * a).then(|| Drift {
                metric: metric.to_string(),
                approved: a,
                live: l,
                change_pct: (a > 0.0).then(|| round1((l - a) / a * 100.0)),
            })
        })
        .collect()
}

/// The latency above which a device with an approved baseline is anomalous.
pub fn approved_limit(stat: &DeviceStat) -> f64 {
    stat.latency_ms + (4.0 * stat.latency_sd).max(0.5 * stat.latency_ms).max(20.0)
}

#[cfg(test)]
mod tests {
    use super::*;

    const T0: i64 = 1_760_000_000;

    fn metrics(latency_ms: f64, jitter_ms: f64, packet_loss: f64) -> Metrics {
        Metrics { latency_ms, jitter_ms, packet_loss, devices: 3, samples: 100 }
    }

    #[test]
    fn drift_needs_half_again_and_more_than_the_noise_floor() {
        let approved = metrics(20.0, 4.0, 0.0);
        assert!(drift(&approved, &metrics(29.0, 6.0, 1.0)).is_empty());
        let items = drift(&approved, &metrics(31.0, 4.0, 0.0));
        assert_eq!(items, vec![Drift { metric: "latency_ms".into(), approved: 20.0, live: 31.0, change_pct: Some(55.0) }]);
        // falling by more than half is drift too
        assert_eq!(drift(&approved, &metrics(9.0, 4.0, 0.0))[0].change_pct, Some(-55.0));
        // from zero: only the floor counts, no percentage
        let loss = drift(&approved, &metrics(20.0, 4.0, 3.0));
        assert_eq!(loss[0].metric, "packet_loss");
        assert_eq!(loss[0].change_pct, None);
        // a tiny latency doubling is noise
        assert!(drift(&metrics(2.0, 1.0, 0.0), &metrics(5.0, 3.0, 0.0)).is_empty());
    }

    #[test]
    fn approved_limit_has_a_floor() {
        assert_eq!(approved_limit(&DeviceStat { latency_ms: 10.0, latency_sd: 1.0, samples: 9 }), 30.0);
        assert_eq!(approved_limit(&DeviceStat { latency_ms: 100.0, latency_sd: 2.0, samples: 9 }), 150.0);
        assert_eq!(approved_limit(&DeviceStat { latency_ms: 100.0, latency_sd: 30.0, samples: 9 }), 220.0);
    }

    fn feed(w: &mut Watch, from: i64, count: i64, step: i64, latency: f64) -> Vec<Event> {
        (0..count).flat_map(|i| w.observe(&format!("Dev {} (10.0.0.{})", i % 3, i % 3), latency, 1.0, 0.0, from + i * step)).collect()
    }

    #[test]
    fn learning_proposes_after_the_window_and_enough_samples() {
        let mut w = Watch::new(3600, Persisted::default());
        assert_eq!(w.persisted().state(), State::Learning);
        // many samples, but the window is not over
        assert!(feed(&mut w, T0, 50, 10, 12.0).is_empty());
        assert_eq!(w.learning_progress().1, 50);
        // window over
        assert_eq!(feed(&mut w, T0 + 3600, 1, 1, 12.0), vec![Event::Proposed]);
        assert_eq!(w.persisted().state(), State::Proposed);
        let proposal = w.persisted().proposed.clone().unwrap();
        assert_eq!(proposal.profile.metrics.samples, 51);
        assert_eq!(proposal.profile.metrics.devices, 3);
        assert_eq!(proposal.profile.devices["Dev 0 (10.0.0.0)"].latency_ms, 12.0);
        // frozen: more observations change nothing
        assert!(feed(&mut w, T0 + 4000, 50, 10, 500.0).is_empty());
        assert_eq!(w.persisted().proposed.as_ref().unwrap(), &proposal);
    }

    #[test]
    fn too_few_samples_never_propose() {
        let mut w = Watch::new(60, Persisted::default());
        assert!(feed(&mut w, T0, (MIN_SAMPLES - 1) as i64, 3600, 12.0).is_empty());
        assert_eq!(feed(&mut w, T0 + 999_999, 1, 1, 12.0), vec![Event::Proposed]);
    }

    #[test]
    fn approve_needs_a_proposal_and_relearn_keeps_the_approved_baseline() {
        let fresh = Persisted::default();
        assert_eq!(fresh.approve("boss", T0), Err(Refusal::NothingProposed));
        let mut w = Watch::new(60, fresh);
        feed(&mut w, T0, 30, 10, 12.0);
        let approved = w.persisted().approve("boss", T0 + 400).unwrap();
        assert_eq!(approved.state(), State::Approved);
        assert_eq!(approved.approved.as_ref().unwrap().approved_by, "boss");
        assert_eq!(approved.approve("boss", T0 + 500), Err(Refusal::NothingProposed));
        w.set_persisted(approved.clone());
        let again = w.persisted().relearn();
        assert_eq!(again.state(), State::Learning);
        assert_eq!(again.approved, approved.approved);
        w.set_persisted(again);
        assert_eq!(w.learning_progress(), (None, 0, 0));
    }

    #[test]
    fn drift_is_alerted_once_per_episode() {
        let mut w = Watch::new(60, Persisted::default());
        feed(&mut w, T0, 30, 10, 12.0);
        let approved = w.persisted().approve("boss", T0 + 400).unwrap();
        w.set_persisted(approved);
        // in line with the baseline: nothing, even with enough samples
        assert!(feed(&mut w, T0 + 1000, 30, 10, 13.0).is_empty());
        assert_eq!(w.live_metrics().unwrap().latency_ms, 13.0);
        // the live average climbs: one alert when it crosses +50 %
        let events = feed(&mut w, T0 + 2000, 60, 10, 40.0);
        assert_eq!(events.len(), 1, "{events:?}");
        let Event::Drift(record) = &events[0] else { panic!("{events:?}") };
        assert_eq!(record.items[0].metric, "latency_ms");
        assert_eq!(w.persisted().last_drift.as_ref(), Some(record));
        // still drifting a few hours later: no second alert before the re-alert delay
        assert!(feed(&mut w, T0 + 3 * 3600, 20, 10, 40.0).is_empty());
        // after it: reminded
        assert_eq!(feed(&mut w, T0 + 8 * 3600, 1, 1, 40.0).len(), 1);
    }

    #[test]
    fn live_window_forgets_old_hours() {
        let mut w = Watch::new(60, Persisted::default());
        feed(&mut w, T0, 30, 10, 12.0);
        w.set_persisted(w.persisted().approve("boss", T0).unwrap());
        feed(&mut w, T0 + 100, 30, 1, 12.0);
        assert!(w.live_metrics().is_some());
        feed(&mut w, T0 + DRIFT_WINDOW_SECS + 7200, 1, 1, 12.0);
        assert!(w.live_metrics().is_none(), "old buckets dropped");
    }

    #[test]
    fn device_list_is_capped_and_bad_numbers_are_zero() {
        let mut w = Watch::new(1, Persisted::default());
        for i in 0..(MAX_DEVICES + 10) {
            w.observe(&format!("d{i}"), f64::NAN, -3.0, f64::INFINITY, T0);
        }
        assert_eq!(w.learning_progress().2, MAX_DEVICES);
        w.observe("late", 1.0, 1.0, 1.0, T0 + 10);
        let p = w.persisted().proposed.clone().unwrap().profile;
        assert_eq!(p.devices.len(), MAX_DEVICES);
        assert_eq!(p.metrics.samples, MAX_DEVICES as u64 + 11);
        assert!(p.metrics.latency_ms < 0.1);
    }

    #[test]
    fn persisted_roundtrips_as_json() {
        let mut w = Watch::new(1, Persisted::default());
        feed(&mut w, T0, 25, 1, 9.0);
        let p = w.persisted().clone();
        let back: Persisted = serde_json::from_str(&serde_json::to_string(&p).unwrap()).unwrap();
        assert_eq!(back, p);
    }
}
