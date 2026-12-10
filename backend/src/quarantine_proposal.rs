// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Salvatore Lombardo (TerraSource)
//! Omnia Autopilot `device_quarantine`: a NEW CRITICAL threat makes Omnia propose isolating its
//! source device (firewall drop + `Quarantined_Devices` row). The catalogue caps this activity at
//! `confirm`: a person always decides, there is no automatic branch.
//!
//! The decision comes only from the threat's severity (set by Omnia's detectors), the fixed
//! refusals (protected nodes, default gateway, Omnia's own host, safe-list, already quarantined)
//! and the level. Hostname, vendor and threat type may hold scan data: they are stored cleaned,
//! never used to choose the action. The handler takes the threat by its integer id and the IP
//! only after `Ipv4Addr` parsed it.

use crate::anomaly_incident::{clean_text, status_for, valid_mac};
use crate::automation::{self, AutomationLevel};
use crate::automation_log::{self, HandlerOutcome, NewEntry};
use crate::context::AppContext;
use crate::security_routes::{isolate, remove_drop_rule, ENFORCEMENT_FIREWALL};
use crate::security_tools_routes::action_refusal;
use serde_json::{json, Value};
use std::net::Ipv4Addr;

pub const ACTIVITY: &str = "device_quarantine";
pub const ACTION: &str = "quarantine_device";
/// `Quarantined_Devices.isolated_by` of the isolations this activity makes.
pub const ISOLATED_BY: &str = "omnia_autopilot";
const REASON: &str = "critical_threat";
const ACTOR: &str = "omnia";
const REJECT_COOLDOWN_DAYS: i64 = 30;
const ISOLATION_REASON: &str = "Omnia Autopilot: isolamento confermato dopo una minaccia CRITICA";

/// The IP if it is one plain, usable IPv4 address (not `0.0.0.0`).
pub fn valid_ip(raw: &str) -> Option<Ipv4Addr> {
    raw.trim().parse::<Ipv4Addr>().ok().filter(|ip| !ip.is_unspecified())
}

struct Threat {
    status: String,
    ip: String,
    mac: String,
    threat_type: String,
    severity: String,
    hostname: String,
    vendor: String,
}

async fn threat(ctx: &AppContext, id: i64) -> Result<Option<Threat>, sqlx::Error> {
    let row: Option<(String, String, String, String, String, String, String)> = sqlx::query_as(
        "SELECT COALESCE(status, ''), COALESCE(source_ip, ''), COALESCE(source_mac, ''), COALESCE(threat_type, ''), \
         COALESCE(severity, ''), COALESCE(hostname, ''), COALESCE(vendor, '') FROM Network_Threats WHERE id = ?",
    )
    .bind(id)
    .fetch_optional(&ctx.pool)
    .await?;
    Ok(row.map(|(status, ip, mac, threat_type, severity, hostname, vendor)| Threat { status, ip, mac, threat_type, severity, hostname, vendor }))
}

async fn already_quarantined(ctx: &AppContext, ip: &str) -> Result<bool, sqlx::Error> {
    let n: i64 = sqlx::query_scalar("SELECT COUNT(*) FROM Quarantined_Devices WHERE ip_address = ? OR mac_address = ?")
        .bind(ip)
        .bind(format!("IP-{ip}"))
        .fetch_one(&ctx.pool)
        .await?;
    Ok(n > 0)
}

/// Why `ip` must not be isolated (protected node, gateway, Omnia's own host, safe-list, already
/// quarantined), or `None`.
pub(crate) async fn refusal(ctx: &AppContext, ip: &str) -> Result<Option<&'static str>, sqlx::Error> {
    if action_refusal(ctx, ip).await.is_some() {
        return Ok(Some("protected target"));
    }
    if ctx.threats.is_safe_target(Some(ip), None).await.0 {
        return Ok(Some("safe-listed target"));
    }
    if already_quarantined(ctx, ip).await? {
        return Ok(Some("already quarantined"));
    }
    Ok(None)
}

/// Spawned by `ThreatEngine::record_threat` after it inserted a new CRITICAL threat.
pub async fn on_threat(ctx: AppContext, threat_id: i64) {
    if let Err(e) = consider(&ctx, threat_id).await {
        tracing::warn!("device_quarantine: {e}");
    }
}

/// Writes the entry the level asks for, unless the threat is gone or not CRITICAL, its IP is not
/// a usable IPv4 address, a refusal applies, an entry is already open or one was rejected in the
/// last 30 days. Returns the entry id, if one was written.
pub async fn consider(ctx: &AppContext, threat_id: i64) -> Result<Option<i64>, sqlx::Error> {
    let level = automation::level(ctx, ACTIVITY).await;
    // `confirm` is the most this activity may do: `auto` has no branch here
    let Some(status) = status_for(level).filter(|_| level <= AutomationLevel::Confirm) else {
        return Ok(None);
    };
    let Some(t) = threat(ctx, threat_id).await? else {
        return Ok(None);
    };
    if t.status != "active" || t.severity != "CRITICAL" {
        return Ok(None);
    }
    let Some(ip) = valid_ip(&t.ip).map(|ip| ip.to_string()) else {
        return Ok(None);
    };
    // inside a sensitive (medical or industrial) network isolation is only suggested, never confirmed into action (sessions 19b, 19e)
    let (level, status) = if crate::sensitive_networks::load(&ctx.pool).await.contains(&ip) {
        (AutomationLevel::Suggest, "proposed")
    } else {
        (level, status)
    };
    if refusal(ctx, &ip).await?.is_some()
        || automation_log::has_open(ctx, ACTIVITY, ACTION, &ip).await
        || automation_log::recently_rejected(ctx, ACTIVITY, ACTION, &ip, REJECT_COOLDOWN_DAYS).await
    {
        return Ok(None);
    }
    let details = json!({
        "threat_id": threat_id,
        "threat_type": clean_text(&t.threat_type),
        "severity": "CRITICAL",
        "ip": ip,
        "mac": valid_mac(&t.mac),
        "hostname": clean_text(&t.hostname),
        "vendor": clean_text(&t.vendor),
    });
    let entry = NewEntry {
        activity: ACTIVITY.into(),
        action: ACTION.into(),
        target: ip,
        level: level.as_str().into(),
        status: status.into(),
        reason: REASON.into(),
        actor: ACTOR.into(),
        details,
        undo: None,
    };
    automation_log::record(ctx, entry).await.map(Some)
}

/// `quarantine_device` (payload `{threat_id, ip}`): the threat must still be active and from the
/// same IP, the refusals are checked again, then the device is isolated on behalf of
/// `omnia_autopilot`. The undo payload names the `Quarantined_Devices` row written.
pub async fn quarantine_device(ctx: &AppContext, payload: &Value) -> HandlerOutcome {
    match quarantine_in(ctx, payload).await {
        Ok(outcome) => outcome,
        Err(e) => {
            tracing::warn!("quarantine_device: {e}");
            HandlerOutcome::Failed("database error".into())
        }
    }
}

async fn quarantine_in(ctx: &AppContext, payload: &Value) -> Result<HandlerOutcome, sqlx::Error> {
    let (Some(threat_id), Some(ip)) = (payload["threat_id"].as_i64(), payload["ip"].as_str().and_then(valid_ip)) else {
        return Ok(HandlerOutcome::Failed("invalid payload".into()));
    };
    let ip = ip.to_string();
    let active = threat(ctx, threat_id).await?.is_some_and(|t| t.status == "active" && t.ip.trim() == ip);
    if !active {
        return Ok(HandlerOutcome::Failed("threat no longer active".into()));
    }
    if let Some(why) = refusal(ctx, &ip).await? {
        return Ok(HandlerOutcome::Failed(why.into()));
    }
    let result = isolate(ctx, &ip, "", ISOLATION_REASON, "firewall_drop", None, ISOLATED_BY).await;
    if result["success"] != json!(true) {
        return Ok(HandlerOutcome::Failed("isolation failed".into()));
    }
    let mac = result["mac"].as_str().unwrap_or_default();
    let key = if mac.is_empty() { format!("IP-{ip}") } else { mac.to_string() };
    if result["enforcement"] != json!(ENFORCEMENT_FIREWALL) {
        // never report an isolation that blocks nothing: take back what `isolate` wrote
        withdraw(ctx, &ip, &key, ISOLATED_BY).await?;
        return Ok(HandlerOutcome::Failed("firewall not available".into()));
    }
    Ok(HandlerOutcome::DoneWithUndo(json!({ "ip": ip, "key": key })))
}

/// Removes the `Quarantined_Devices` row `isolated_by` just wrote for `ip` and makes the threats
/// it marked `isolated` active again (the refusals guarantee there was no earlier row).
pub(crate) async fn withdraw(ctx: &AppContext, ip: &str, key: &str, isolated_by: &str) -> Result<(), sqlx::Error> {
    let mut tx = ctx.pool.begin().await?;
    sqlx::query("DELETE FROM Quarantined_Devices WHERE mac_address = ? AND ip_address = ? AND isolated_by = ?")
        .bind(key)
        .bind(ip)
        .bind(isolated_by)
        .execute(&mut *tx)
        .await?;
    let restore = "UPDATE Network_Threats SET status = 'active', defense_action = 'none', updated_at = CURRENT_TIMESTAMP \
                   WHERE status = 'isolated' AND {col} = ?";
    sqlx::query(&restore.replace("{col}", "source_ip")).bind(ip).execute(&mut *tx).await?;
    if key != format!("IP-{ip}") {
        sqlx::query(&restore.replace("{col}", "source_mac")).bind(key).execute(&mut *tx).await?;
    }
    tx.commit().await?;
    // the app-level block and the proposal `isolate` recorded go too
    crate::host_firewall::unblock(&ctx.pool, ip).await;
    let mac = if key.starts_with("IP-") { "" } else { key };
    ctx.threats.publish(&json!({ "event": "device_unblocked", "type": "device_unblocked", "data": { "ip": ip, "mac": mac }, "ip": ip, "mac": mac }));
    Ok(())
}

/// `undo:quarantine_device` (payload `{ip, key}`): only while the `Quarantined_Devices` row is
/// still the one Omnia Autopilot wrote. Removes the row and, when no other row holds the IP, the
/// firewall rule; threats of that IP/MAC marked `isolated` become `active` again.
pub async fn undo_quarantine_device(ctx: &AppContext, payload: &Value) -> HandlerOutcome {
    undo_isolation(ctx, payload, ISOLATED_BY).await
}

/// The undo of an isolation `isolated_by` made (payload `{ip, key}`), shared with the MCP requests.
pub(crate) async fn undo_isolation(ctx: &AppContext, payload: &Value, isolated_by: &str) -> HandlerOutcome {
    match undo_in(ctx, payload, isolated_by).await {
        Ok(outcome) => outcome,
        Err(e) => {
            tracing::warn!("undo of an isolation by {isolated_by}: {e}");
            HandlerOutcome::Failed("database error".into())
        }
    }
}

async fn undo_in(ctx: &AppContext, payload: &Value, isolated_by: &str) -> Result<HandlerOutcome, sqlx::Error> {
    let Some(ip) = payload["ip"].as_str().and_then(valid_ip).map(|ip| ip.to_string()) else {
        return Ok(HandlerOutcome::Failed("invalid payload".into()));
    };
    let ip_key = format!("IP-{ip}");
    let Some(key) = payload["key"].as_str().filter(|k| *k == ip_key).map(str::to_string).or_else(|| payload["key"].as_str().and_then(valid_mac)) else {
        return Ok(HandlerOutcome::Failed("invalid payload".into()));
    };
    let mut tx = ctx.pool.begin().await?;
    let removed = sqlx::query("DELETE FROM Quarantined_Devices WHERE mac_address = ? AND ip_address = ? AND isolated_by = ?")
        .bind(&key)
        .bind(&ip)
        .bind(isolated_by)
        .execute(&mut *tx)
        .await?
        .rows_affected();
    if removed == 0 {
        return Ok(HandlerOutcome::Failed("changed since".into()));
    }
    let restore = "UPDATE Network_Threats SET status = 'active', defense_action = 'none', updated_at = CURRENT_TIMESTAMP \
                   WHERE status = 'isolated' AND {col} = ?";
    sqlx::query(&restore.replace("{col}", "source_ip")).bind(&ip).execute(&mut *tx).await?;
    if key != ip_key {
        sqlx::query(&restore.replace("{col}", "source_mac")).bind(&key).execute(&mut *tx).await?;
    }
    let still_held: i64 = sqlx::query_scalar("SELECT COUNT(*) FROM Quarantined_Devices WHERE ip_address = ?").bind(&ip).fetch_one(&mut *tx).await?;
    tx.commit().await?;
    if still_held == 0 {
        remove_drop_rule(ctx, &ip).await;
    }
    let mac = if key == ip_key { String::new() } else { key };
    ctx.threats.publish(&json!({ "event": "device_unblocked", "type": "device_unblocked", "data": { "ip": ip, "mac": mac }, "ip": ip, "mac": mac }));
    Ok(HandlerOutcome::Done)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn only_plain_usable_ipv4_addresses_are_targets() {
        assert_eq!(valid_ip(" 10.0.0.5 "), Some(Ipv4Addr::new(10, 0, 0, 5)));
        for bad in ["", "0.0.0.0", "10.0.0.0/8", "10.0.0.256", "host.lan", "::1", "10.0.0.5; rm -rf /", "-s 0.0.0.0/0"] {
            assert_eq!(valid_ip(bad), None, "{bad}");
        }
    }

    #[test]
    fn no_level_maps_to_an_automatic_action() {
        // `status_for` gives no status for `auto`: `consider` then writes nothing
        assert_eq!(status_for(AutomationLevel::Auto), None);
        assert_eq!(automation::find(ACTIVITY).map(|a| a.max_level), Some(AutomationLevel::Confirm));
    }
}
