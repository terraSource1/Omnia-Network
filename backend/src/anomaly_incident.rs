// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Salvatore Lombardo (TerraSource)
//! Omnia Autopilot `anomaly_incident`: a device the anomaly detector keeps flagging for about five
//! minutes gets an incident (an `anomalia_rete` alarm in `Allarmi_Rete`), proposed, awaiting
//! confirmation or opened automatically according to the customer's level.
//!
//! The counters live in memory next to the detector state: one per device the detector has in
//! `active`, raised once per feed cycle and dropped as soon as the detector drops the device.
//!
//! The decision comes only from these counters and the level. The device label is built from the
//! asset row (`Nome (IP)`) and may hold scan data: it is stored cleaned, never used to choose the
//! action; the handler takes the asset by its integer id and reads `MAC_Address`, `Nome` and
//! `Reparto` from that row.

use crate::anomaly_detector::FEED_INTERVAL;
use crate::automation::{self, AutomationLevel};
use crate::automation_log::{self, HandlerOutcome, NewEntry};
use crate::context::AppContext;
use chrono::Local;
use serde_json::{json, Value};
use sqlx::Row;
use std::collections::HashMap;
use std::net::Ipv4Addr;
use std::sync::{LazyLock, Mutex, MutexGuard, PoisonError};

pub const ACTIVITY: &str = "anomaly_incident";
pub const ACTION: &str = "open_incident";
/// `Allarmi_Rete.Tipo_Allarme` of the incidents this activity opens.
pub const ALARM_TYPE: &str = "anomalia_rete";
const REASON: &str = "persistent_anomaly";
const ACTOR: &str = "omnia";
/// How long a device must stay anomalous before an incident is proposed.
const PERSIST_SECS: u64 = 300;
/// Consecutive feed cycles with the device anomalous: about five minutes at `FEED_INTERVAL`.
pub const ANOMALY_PERSIST_CYCLES: u32 = (PERSIST_SECS / FEED_INTERVAL.as_secs()) as u32;
/// Scan-derived text is cut to this many characters.
const MAX_LABEL_CHARS: usize = 128;
const ALARM_SEVERITY: &str = "Warning";
const ALARM_MESSAGE: &str = "Anomalia di rete persistente: latenza o perdita di pacchetti fuori norma da oltre 5 minuti";
const METHODS: [&str; 3] = ["isolation_forest", "statistical_heuristic", "approved_baseline"];

/// Per device label: consecutive anomalous feed cycles, and the asset the label was read from.
#[derive(Default)]
pub struct Persistence {
    streaks: HashMap<String, (u32, i64)>,
}

impl Persistence {
    /// One feed cycle. `active` holds the labels the detector flags now, `assets` the asset id of
    /// each label fed so far. Devices no longer active are forgotten (back to normal); the others
    /// count one more cycle. Returns `(label, asset_id)` of the devices reaching the threshold now,
    /// so each streak triggers once.
    pub fn cycle(&mut self, active: &[String], assets: &HashMap<String, i64>) -> Vec<(String, i64)> {
        self.streaks.retain(|label, _| active.contains(label));
        let mut reached = Vec::new();
        for label in active {
            let Some(&asset_id) = assets.get(label).or_else(|| self.streaks.get(label).map(|(_, id)| id)) else {
                continue;
            };
            let streak = self.streaks.entry(label.clone()).or_insert((0, asset_id));
            streak.0 = streak.0.saturating_add(1);
            streak.1 = asset_id;
            if streak.0 == ANOMALY_PERSIST_CYCLES {
                reached.push((label.clone(), asset_id));
            }
        }
        reached
    }

    pub fn cycles(&self, label: &str) -> u32 {
        self.streaks.get(label).map_or(0, |(n, _)| *n)
    }
}

static PERSISTENCE: LazyLock<Mutex<Persistence>> = LazyLock::new(|| Mutex::new(Persistence::default()));

fn persistence() -> MutexGuard<'static, Persistence> {
    PERSISTENCE.lock().unwrap_or_else(PoisonError::into_inner)
}

/// Removes control characters, trims and cuts scan-derived text to 128 characters.
pub fn clean_text(input: &str) -> String {
    let clean: String = input.chars().filter(|c| !c.is_control()).collect();
    clean.trim().chars().take(MAX_LABEL_CHARS).collect()
}

/// The MAC upper-cased if it is `XX:XX:XX:XX:XX:XX` (hex digits), else `None`.
pub fn valid_mac(raw: &str) -> Option<String> {
    let mac = raw.trim().to_ascii_uppercase();
    let ok = mac.len() == 17
        && mac.split(':').count() == 6
        && mac.split(':').all(|part| part.len() == 2 && part.chars().all(|c| c.is_ascii_hexdigit()));
    ok.then_some(mac)
}

/// The entry status for a level below `auto`; `None` for `off` (nothing is written) and `auto`.
pub fn status_for(level: AutomationLevel) -> Option<&'static str> {
    match level {
        AutomationLevel::Suggest => Some("proposed"),
        AutomationLevel::Confirm => Some("awaiting_confirmation"),
        AutomationLevel::Off | AutomationLevel::Auto => None,
    }
}

/// Called by the detector feed after each cycle (not the first read). `assets` maps the labels
/// fed this cycle to their asset id, `active` is the detector's current anomaly list.
pub async fn on_feed_cycle(ctx: &AppContext, assets: &HashMap<String, i64>, active: &[Value]) {
    let labels: Vec<String> = active.iter().filter_map(|info| info["device"].as_str().map(str::to_string)).collect();
    let reached = persistence().cycle(&labels, assets);
    for (label, asset_id) in reached {
        let info = active.iter().find(|i| i["device"].as_str() == Some(label.as_str())).cloned().unwrap_or(Value::Null);
        if let Err(e) = consider(ctx, &label, asset_id, &info, ANOMALY_PERSIST_CYCLES).await {
            tracing::warn!("anomaly_incident: {e}");
        }
    }
}

struct Asset {
    name: String,
    mac: Option<String>,
    ip: Option<Ipv4Addr>,
    department: Option<String>,
}

async fn asset(ctx: &AppContext, id: i64) -> Result<Option<Asset>, sqlx::Error> {
    let row = sqlx::query(
        "SELECT COALESCE(CAST(Nome AS TEXT), ''), COALESCE(CAST(MAC_Address AS TEXT), ''), COALESCE(CAST(IP_Address AS TEXT), ''), \
         CAST(Reparto AS TEXT) FROM Asset_Hardware WHERE ID = ?",
    )
    .bind(id)
    .fetch_optional(&ctx.pool)
    .await?;
    Ok(row.map(|r| Asset {
        name: r.get(0),
        mac: valid_mac(&r.get::<String, _>(1)),
        ip: r.get::<String, _>(2).trim().parse().ok(),
        department: r.get(3),
    }))
}

/// Whether an `anomalia_rete` alarm is still open (`Risolto = 0`) for this MAC or asset name.
async fn alarm_open(ctx: &AppContext, mac: Option<&str>, name: &str) -> Result<bool, sqlx::Error> {
    let sql = if mac.is_some() {
        "SELECT COUNT(*) FROM Allarmi_Rete WHERE Tipo_Allarme = ? AND COALESCE(Risolto, 0) = 0 AND MAC_Address = ?"
    } else {
        "SELECT COUNT(*) FROM Allarmi_Rete WHERE Tipo_Allarme = ? AND COALESCE(Risolto, 0) = 0 AND MAC_Address IS NULL AND Asset_Nome = ?"
    };
    let n: i64 = sqlx::query_scalar(sql).bind(ALARM_TYPE).bind(mac.unwrap_or(name)).fetch_one(&ctx.pool).await?;
    Ok(n > 0)
}

fn number(info: &Value, key: &str) -> Value {
    info[key].as_f64().filter(|v| v.is_finite()).map_or(Value::Null, |v| json!(v))
}

/// A device stayed anomalous for `cycles` feed cycles: write the entry the level asks for, unless
/// an incident is already open or proposed for it. Returns the entry id, if one was written.
pub async fn consider(ctx: &AppContext, label: &str, asset_id: i64, info: &Value, cycles: u32) -> Result<Option<i64>, sqlx::Error> {
    let level = automation::level(ctx, ACTIVITY).await;
    if level == AutomationLevel::Off {
        return Ok(None);
    }
    let device = clean_text(label);
    let asset = asset(ctx, asset_id).await?;
    let mac = asset.as_ref().and_then(|a| a.mac.clone());
    let alarm_name = asset.as_ref().map_or(device.clone(), |a| a.name.clone());
    if alarm_open(ctx, mac.as_deref(), &alarm_name).await? {
        return Ok(None);
    }
    let target = mac.clone().unwrap_or_else(|| device.clone());
    if automation_log::has_open(ctx, ACTIVITY, ACTION, &target).await {
        return Ok(None);
    }
    let method = info["method"].as_str().filter(|m| METHODS.contains(m));
    let details = json!({
        "asset_id": asset.as_ref().map(|_| asset_id),
        "device": device,
        "mac": mac,
        "ip": asset.as_ref().and_then(|a| a.ip).map(|ip| ip.to_string()),
        "latency_ms": number(info, "latency_ms"),
        "packet_loss": number(info, "packet_loss"),
        "score": number(info, "anomaly_score"),
        "method": method,
        "cycles": cycles,
    });
    let entry = |status: &str| NewEntry {
        activity: ACTIVITY.into(),
        action: ACTION.into(),
        target: target.clone(),
        level: level.as_str().into(),
        status: status.into(),
        reason: REASON.into(),
        actor: ACTOR.into(),
        details: details.clone(),
        undo: None,
    };
    let id = match status_for(level) {
        Some(status) => automation_log::record(ctx, entry(status)).await?,
        None => automation_log::act(ctx, entry("done"), ACTION, &details).await?,
    };
    Ok(Some(id))
}

/// `open_incident`: opens the `anomalia_rete` alarm. With an asset id that still exists, MAC, name
/// and department come from its row; otherwise the cleaned device label names the alarm. The
/// numbers are copied only if they are numbers.
pub async fn open_incident(ctx: &AppContext, payload: &Value) -> HandlerOutcome {
    match open_in(ctx, payload).await {
        Ok(outcome) => outcome,
        Err(e) => {
            tracing::warn!("open_incident: {e}");
            HandlerOutcome::Failed("database error".into())
        }
    }
}

async fn open_in(ctx: &AppContext, payload: &Value) -> Result<HandlerOutcome, sqlx::Error> {
    let asset = match payload["asset_id"].as_i64() {
        Some(id) => asset(ctx, id).await?,
        None => None,
    };
    let (mac, name, department) = match asset {
        Some(a) => (a.mac, a.name, a.department),
        None => (None, clean_text(payload["device"].as_str().unwrap_or_default()), None),
    };
    if name.is_empty() && mac.is_none() {
        return Ok(HandlerOutcome::Failed("no device".into()));
    }
    if alarm_open(ctx, mac.as_deref(), &name).await? {
        return Ok(HandlerOutcome::Failed("alarm already open".into()));
    }
    let details = json!({
        "latency_ms": number(payload, "latency_ms"),
        "packet_loss": number(payload, "packet_loss"),
        "score": number(payload, "score"),
        "cycles": payload["cycles"].as_u64(),
    });
    let id = sqlx::query(
        "INSERT INTO Allarmi_Rete (MAC_Address, Asset_Nome, Reparto, Tipo_Allarme, Severita, Messaggio, Dettagli, Risolto) \
         VALUES (?, ?, ?, ?, ?, ?, ?, 0)",
    )
    .bind(&mac)
    .bind(&name)
    .bind(&department)
    .bind(ALARM_TYPE)
    .bind(ALARM_SEVERITY)
    .bind(ALARM_MESSAGE)
    .bind(details.to_string())
    .execute(&ctx.pool)
    .await?
    .last_insert_rowid();
    // the live alert banner of the IT assets view (it escapes every field)
    let alert = json!({
        "type": "DEVICE_ALERT",
        "severity": "warning",
        "timestamp": crate::py_compat::isoformat(Local::now().naive_local()),
        "mac_address": mac,
        "terminal_name": name,
        "title": format!("⚠️ Persistent network anomaly: {name}"),
        "message": "Latency or packet loss has stayed abnormal for more than 5 minutes. Omnia Autopilot opened an incident.",
        "action_required": "Check the device's link, cabling and load.",
    });
    ctx.hub.publish(&json!({ "event": "alert", "data": alert }).to_string());
    Ok(HandlerOutcome::DoneWithUndo(json!({ "alarm_id": id })))
}

/// `undo:open_incident`: marks the alarm resolved, only if it is still an open `anomalia_rete`
/// alarm. Nothing is deleted.
pub async fn undo_open_incident(ctx: &AppContext, payload: &Value) -> HandlerOutcome {
    let Some(id) = payload["alarm_id"].as_i64() else {
        return HandlerOutcome::Failed("alarm_id missing".into());
    };
    let done = sqlx::query("UPDATE Allarmi_Rete SET Risolto = 1 WHERE ID = ? AND Tipo_Allarme = ? AND COALESCE(Risolto, 0) = 0")
        .bind(id)
        .bind(ALARM_TYPE)
        .execute(&ctx.pool)
        .await;
    match done {
        Ok(r) if r.rows_affected() == 1 => HandlerOutcome::Done,
        Ok(_) => HandlerOutcome::Failed("changed since".into()),
        Err(e) => {
            tracing::warn!("undo:open_incident: {e}");
            HandlerOutcome::Failed("database error".into())
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn ids(labels: &[&str]) -> HashMap<String, i64> {
        labels.iter().enumerate().map(|(i, l)| (l.to_string(), i as i64 + 1)).collect()
    }

    fn active(labels: &[&str]) -> Vec<String> {
        labels.iter().map(|l| l.to_string()).collect()
    }

    #[test]
    fn about_five_minutes_of_feed_cycles() {
        assert_eq!(ANOMALY_PERSIST_CYCLES as u64 * FEED_INTERVAL.as_secs(), 300);
    }

    #[test]
    fn triggers_once_after_the_threshold() {
        let mut p = Persistence::default();
        let assets = ids(&["A (10.0.0.1)"]);
        for _ in 1..ANOMALY_PERSIST_CYCLES {
            assert!(p.cycle(&active(&["A (10.0.0.1)"]), &assets).is_empty());
        }
        assert_eq!(p.cycle(&active(&["A (10.0.0.1)"]), &assets), vec![("A (10.0.0.1)".to_string(), 1)]);
        // the same streak never triggers again
        for _ in 0..10 {
            assert!(p.cycle(&active(&["A (10.0.0.1)"]), &assets).is_empty());
        }
        assert_eq!(p.cycles("A (10.0.0.1)"), ANOMALY_PERSIST_CYCLES + 10);
    }

    #[test]
    fn back_to_normal_resets_the_count() {
        let mut p = Persistence::default();
        let assets = ids(&["A", "B"]);
        for _ in 1..ANOMALY_PERSIST_CYCLES {
            p.cycle(&active(&["A", "B"]), &assets);
        }
        // A is back to normal for one cycle, B stays anomalous
        assert_eq!(p.cycle(&active(&["B"]), &assets), vec![("B".to_string(), 2)]);
        assert_eq!(p.cycles("A"), 0);
        for _ in 1..ANOMALY_PERSIST_CYCLES {
            assert!(p.cycle(&active(&["A"]), &assets).is_empty());
        }
        assert_eq!(p.cycles("B"), 0);
        assert_eq!(p.cycle(&active(&["A"]), &assets), vec![("A".to_string(), 1)]);
    }

    #[test]
    fn a_device_still_active_but_not_fed_this_cycle_keeps_counting() {
        let mut p = Persistence::default();
        p.cycle(&active(&["A"]), &ids(&["A"]));
        p.cycle(&active(&["A"]), &HashMap::new());
        assert_eq!(p.cycles("A"), 2);
        // a label never fed (no asset id) is not counted
        p.cycle(&active(&["A", "ghost"]), &HashMap::new());
        assert_eq!(p.cycles("ghost"), 0);
    }

    #[test]
    fn levels_map_to_statuses() {
        assert_eq!(status_for(AutomationLevel::Off), None);
        assert_eq!(status_for(AutomationLevel::Suggest), Some("proposed"));
        assert_eq!(status_for(AutomationLevel::Confirm), Some("awaiting_confirmation"));
        assert_eq!(status_for(AutomationLevel::Auto), None);
    }

    #[test]
    fn labels_are_cleaned_and_cut() {
        assert_eq!(clean_text("  Pump\u{7}\u{1b}[31m 7\n "), "Pump[31m 7");
        assert_eq!(clean_text(&"x".repeat(500)).chars().count(), MAX_LABEL_CHARS);
    }

    #[test]
    fn macs_are_validated() {
        assert_eq!(valid_mac(" aa:bb:cc:00:11:22 ").as_deref(), Some("AA:BB:CC:00:11:22"));
        for bad in ["", "AA-BB-CC-00-11-22", "AA:BB:CC:00:11", "AA:BB:CC:00:11:2G", "AA:BB:CC:00:11:22:33", "AAA:B:CC:00:11:22"] {
            assert_eq!(valid_mac(bad), None, "{bad}");
        }
    }
}
