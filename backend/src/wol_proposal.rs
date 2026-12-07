// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Salvatore Lombardo (TerraSource)
//! Omnia Autopilot `wake_on_lan`: when a planned calendar scan starts within the next 15 minutes,
//! its target devices (registered assets, filtered as the run filters them) that are offline and
//! have a valid MAC get a proposal to wake them. Called from the calendar scheduler tick.
//!
//! Offline means `Asset_Hardware.Stato_Connessione = 'Disconnesso'`, the value the dashboard
//! counts as offline. The activity goes at most to `confirm`: it never sends a packet by itself.
//! The handler re-reads the asset and uses only the MAC and IPv4 address it validated itself.

use crate::automation::{self, AutomationLevel};
use crate::automation_log::{self, HandlerOutcome, NewEntry};
use crate::calendar_runner;
use crate::context::AppContext;
use crate::device_assignment::valid_mac;
use chrono::{Duration, NaiveDate, NaiveDateTime, NaiveTime};
use serde_json::{json, Value};
use std::net::Ipv4Addr;

pub const ACTIVITY: &str = "wake_on_lan";
pub const ACTION: &str = "wake_device";
const REASON: &str = "scheduled_scan_soon";
const ACTOR: &str = "omnia";
const OFFLINE: &str = "Disconnesso";
const LEAD_MINUTES: i64 = 15;
const REJECT_COOLDOWN_DAYS: i64 = 30;
/// Text shown in an entry's details (asset names may come from scans) is cut to this length.
const MAX_SHOWN_CHARS: usize = 128;

/// Text for display only: control characters removed, at most 128 characters.
fn shown(text: &str) -> String {
    text.chars().filter(|c| !c.is_control()).take(MAX_SHOWN_CHARS).collect()
}

/// When a calendar item starts, from its stored date (`YYYY-MM-DD`) and time (`HH:MM[:SS]`).
fn starts_at(date: &str, time: &str) -> Option<NaiveDateTime> {
    let date = NaiveDate::parse_from_str(date.trim(), "%Y-%m-%d").ok()?;
    let time = NaiveTime::parse_from_str(time.trim(), "%H:%M").or_else(|_| NaiveTime::parse_from_str(time.trim(), "%H:%M:%S")).ok()?;
    Some(date.and_time(time))
}

/// Whether a scan starting at `start` begins after `now` and at most 15 minutes later.
pub fn starts_soon(now: NaiveDateTime, start: NaiveDateTime) -> bool {
    start > now && start <= now + Duration::minutes(LEAD_MINUTES)
}

struct Event {
    id: i64,
    start: NaiveDateTime,
    scan_type: Option<String>,
    device_filter: String,
    department: String,
}

async fn upcoming_events(ctx: &AppContext, now: NaiveDateTime) -> Result<Vec<Event>, sqlx::Error> {
    type Row = (i64, Option<String>, Option<String>, Option<String>, Option<String>, Option<String>);
    let rows: Vec<Row> = sqlx::query_as(
        "SELECT id, scan_type, device_filter, department, scheduled_date, scheduled_time FROM scheduled_scans \
         WHERE status = 'Pianificata' AND COALESCE(item_type, 'scan') = 'scan';",
    )
    .fetch_all(&ctx.pool)
    .await?;
    Ok(rows
        .into_iter()
        .filter_map(|(id, scan_type, device_filter, department, date, time)| {
            let start = starts_at(date.as_deref()?, time.as_deref()?)?;
            starts_soon(now, start).then(|| Event {
                id,
                start,
                scan_type,
                device_filter: device_filter.unwrap_or_default(),
                department: department.unwrap_or_default(),
            })
        })
        .collect())
}

/// Registered assets in the shape `calendar_runner::filter_devices` reads, plus their own fields.
async fn assets(ctx: &AppContext) -> Result<Vec<Value>, sqlx::Error> {
    type Row = (i64, Option<String>, Option<String>, Option<String>, Option<String>, Option<String>, Option<String>);
    let rows: Vec<Row> = sqlx::query_as("SELECT ID, Nome, Tipo_Dispositivo, Reparto, IP_Address, MAC_Address, Stato_Connessione FROM Asset_Hardware;")
        .fetch_all(&ctx.pool)
        .await?;
    Ok(rows
        .into_iter()
        .map(|(id, name, kind, dept, ip, mac, state)| {
            json!({
                "asset_id": id, "registered_name": name, "registered_type": kind, "registered_dept": dept,
                "suggested_type": null, "vendor": null, "hostname": null, "ip": ip, "mac": mac, "state": state,
            })
        })
        .collect())
}

/// One scheduler tick: proposes waking the offline target devices of scans starting soon.
/// `suggest` → `proposed`, `confirm` → `awaiting_confirmation`; one open entry per MAC, nothing
/// again within 30 days of a reject.
pub async fn check(ctx: &AppContext, now: NaiveDateTime) {
    if let Err(e) = check_once(ctx, now).await {
        tracing::warn!("wake-on-LAN check failed: {e}");
    }
}

async fn check_once(ctx: &AppContext, now: NaiveDateTime) -> Result<(), sqlx::Error> {
    let level = automation::level(ctx, ACTIVITY).await;
    // the catalogue caps this activity at `confirm`: there is no automatic path
    let status = match level {
        AutomationLevel::Off => return Ok(()),
        AutomationLevel::Suggest => "proposed",
        AutomationLevel::Confirm | AutomationLevel::Auto => "awaiting_confirmation",
    };
    let events = upcoming_events(ctx, now).await?;
    if events.is_empty() {
        return Ok(());
    }
    let assets = assets(ctx).await?;
    // no Wake-on-LAN inside a sensitive (medical or industrial) network (sessions 19b, 19e)
    let sensitive = crate::sensitive_networks::load(&ctx.pool).await;
    for event in events {
        let targets = calendar_runner::filter_devices(assets.clone(), event.scan_type.as_deref(), &event.device_filter, &event.department);
        for asset in targets {
            if asset["state"].as_str() != Some(OFFLINE) {
                continue;
            }
            let (Some(asset_id), Some(mac), Some(ip)) = (
                asset["asset_id"].as_i64(),
                asset["mac"].as_str().and_then(valid_mac),
                asset["ip"].as_str().and_then(|ip| ip.trim().parse::<Ipv4Addr>().ok()),
            ) else {
                continue;
            };
            if sensitive.contains(&ip.to_string()) {
                continue;
            }
            if automation_log::has_open(ctx, ACTIVITY, ACTION, &mac).await
                || automation_log::recently_rejected(ctx, ACTIVITY, ACTION, &mac, REJECT_COOLDOWN_DAYS).await
            {
                continue;
            }
            let entry = NewEntry {
                activity: ACTIVITY.into(),
                action: ACTION.into(),
                target: mac.clone(),
                level: level.as_str().into(),
                status: status.into(),
                reason: REASON.into(),
                actor: ACTOR.into(),
                details: json!({
                    "asset_id": asset_id, "name": shown(asset["registered_name"].as_str().unwrap_or_default()),
                    "ip": ip.to_string(), "mac": mac, "event_id": event.id,
                    "starts_at": event.start.format("%Y-%m-%dT%H:%M").to_string(),
                }),
                undo: None,
            };
            automation_log::record(ctx, entry).await?;
        }
    }
    Ok(())
}

/// `wake_device` (payload `{asset_id, mac}`): re-reads the asset (still there, same MAC, a valid
/// IPv4 address that `ai_tools_routes::wake_device` resolves to this same MAC) and sends the
/// magic packet. No undo.
pub async fn wake_device(ctx: &AppContext, payload: &Value) -> HandlerOutcome {
    match wake(ctx, payload).await {
        Ok(outcome) => outcome,
        Err(e) => {
            tracing::warn!("wake_device: {e}");
            HandlerOutcome::Failed("database error".into())
        }
    }
}

async fn wake(ctx: &AppContext, payload: &Value) -> Result<HandlerOutcome, sqlx::Error> {
    let failed = |reason: &str| Ok(HandlerOutcome::Failed(reason.into()));
    let (Some(asset_id), Some(mac)) = (payload["asset_id"].as_i64(), payload["mac"].as_str().and_then(valid_mac)) else {
        return failed("invalid payload");
    };
    let asset: Option<(Option<String>, Option<String>)> =
        sqlx::query_as("SELECT MAC_Address, IP_Address FROM Asset_Hardware WHERE ID = ?;").bind(asset_id).fetch_optional(&ctx.pool).await?;
    let Some((asset_mac, asset_ip)) = asset else {
        return failed("asset not found");
    };
    if asset_mac.as_deref().and_then(valid_mac).as_deref() != Some(mac.as_str()) {
        return failed("changed since");
    }
    let Some(ip) = asset_ip.and_then(|ip| ip.trim().parse::<Ipv4Addr>().ok()) else {
        return failed("changed since");
    };
    let ip = ip.to_string();
    // `wake_device` wakes the first valid MAC registered at the IP: it must be this asset's
    let macs: Vec<Option<String>> = sqlx::query_scalar("SELECT MAC_Address FROM Asset_Hardware WHERE IP_Address = ? ORDER BY ID;").bind(&ip).fetch_all(&ctx.pool).await?;
    if macs.iter().flatten().find_map(|m| valid_mac(m)).as_deref() != Some(mac.as_str()) {
        return failed("changed since");
    }
    match crate::ai_tools_routes::wake_device(ctx, &ip).await {
        Ok(result) if result["magic_packet_sent"] == true => Ok(HandlerOutcome::Done),
        _ => failed("magic packet not sent"),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn at(text: &str) -> NaiveDateTime {
        NaiveDateTime::parse_from_str(text, "%Y-%m-%d %H:%M").unwrap()
    }

    #[test]
    fn only_scans_starting_in_the_next_15_minutes() {
        let now = at("2026-11-02 08:00");
        assert!(starts_soon(now, at("2026-11-02 08:01")));
        assert!(starts_soon(now, at("2026-11-02 08:15")));
        assert!(!starts_soon(now, at("2026-11-02 08:16")));
        assert!(!starts_soon(now, at("2026-11-02 08:00")), "already due: the run itself takes it");
        assert!(!starts_soon(now, at("2026-11-01 08:10")));
    }

    #[test]
    fn stored_dates_and_times_parse_or_are_skipped() {
        assert_eq!(starts_at("2026-11-02", "08:10"), Some(at("2026-11-02 08:10")));
        assert_eq!(starts_at("2026-11-02", "08:10:30").map(|d| d.format("%H:%M:%S").to_string()).as_deref(), Some("08:10:30"));
        assert_eq!(starts_at("02/11/2026", "08:10"), None);
        assert_eq!(starts_at("2026-11-02", "8h"), None);
    }

    #[test]
    fn shown_text_is_cleaned() {
        assert_eq!(shown("pc\u{1b}[31m-01\n"), "pc[31m-01");
        assert_eq!(shown(&"x".repeat(500)).chars().count(), MAX_SHOWN_CHARS);
    }
}
