// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Salvatore Lombardo (TerraSource)
//! The new devices with what Omnia thinks they are and where it proposes to sort them
//! (`GET /api/hardware/new`).
//!
//! The devices are the ones `unregistered-devices` lists (`network_monitor_routes::unregistered`:
//! discovery log and ARP table, minus the inventory, the exceptions, the devices sorted into IoT,
//! OT or SNMP, this machine and the gateway). For each, the IoT classifier's verdict when it saw
//! the device (`iot_devices`), else the scanner's suggestion. Every text comes from the device or
//! the network: cleaned of control characters here, escaped where it is shown.

use super::catalogue::{self, Known};
use crate::context::AppContext;
use crate::device_triage::shown_text;
use crate::iot::{self, classify, kinds};
use serde_json::{json, Value};
use sqlx::SqlitePool;
use std::collections::HashMap;

/// Devices listed at most (all pages together).
pub const MAX_ITEMS: usize = 1000;
/// Evidence lines per device at most.
const MAX_EVIDENCE: usize = 20;

/// What the IoT classifier stored about one device.
struct Classified {
    ip: String,
    category: String,
    vendor: String,
    model: String,
    confidence: i64,
    evidence_json: String,
    /// A person set the category (part B: `category` is then the manual one).
    manual: bool,
}

type ClassifiedRow = (String, String, String, String, String, i64, String, bool);

/// The classifier's rows of `macs` (upper case), by MAC. Empty while IoT never ran.
async fn classified(pool: &SqlitePool, macs: &[&str]) -> Result<HashMap<String, Classified>, sqlx::Error> {
    if macs.is_empty() || !iot::db::schema_present(pool).await? {
        return Ok(HashMap::new());
    }
    iot::db::ensure_manual_columns(pool).await?;
    let wanted = serde_json::to_string(macs).unwrap_or_else(|_| "[]".into());
    // `category` is the verdict in force: the manual one when a person set it (part B)
    let rows: Vec<ClassifiedRow> = sqlx::query_as(
        "SELECT UPPER(mac), ip, category, vendor, model, confidence, evidence_json, manual_category IS NOT NULL FROM iot_devices \
         WHERE UPPER(mac) IN (SELECT value FROM json_each(?))",
    )
    .bind(wanted)
    .fetch_all(pool)
    .await?;
    Ok(rows
        .into_iter()
        .map(|(mac, ip, category, vendor, model, confidence, evidence_json, manual)| (mac, Classified { ip, category, vendor, model, confidence, evidence_json, manual }))
        .collect())
}

/// The evidence that counted, one line each: `source key: value (rule)`.
fn evidence_lines(evidence_json: &str) -> Vec<String> {
    let used: Vec<Value> = serde_json::from_str(evidence_json).unwrap_or_default();
    used.iter()
        .take(MAX_EVIDENCE)
        .map(|u| {
            let field = |k: &str| shown_text(u[k].as_str().unwrap_or(""));
            format!("{} {}: {} ({})", field("source"), field("key"), field("value"), field("rule"))
        })
        .collect()
}

fn item(device: &crate::network_monitor_routes::Unregistered, seen: Option<&Classified>) -> Value {
    let scanner_vendor = shown_text(&device.vendor);
    let suggested = shown_text(&device.kind);
    let Some(c) = seen.filter(|c| c.category != "unknown" || c.manual) else {
        let (area, kind) = catalogue::propose(&Known { suggested_type: &suggested, ..Known::default() });
        let mut evidence = Vec::new();
        if !scanner_vendor.is_empty() {
            evidence.push(format!("vendor: {scanner_vendor}"));
        }
        if !suggested.is_empty() {
            evidence.push(format!("scanner: {suggested}"));
        }
        return json!({
            "mac": device.mac, "ip": device.ip, "hostname": shown_text(&device.hostname), "vendor": scanner_vendor,
            "category": (!suggested.is_empty()).then_some(&suggested), "confidence": null, "evidence": evidence,
            "proposed_area": area, "proposed_type": kind, "manual": false,
        });
    };
    let kind = kinds::kind(&c.category, &c.vendor, &c.model, &c.evidence_json);
    let medical_kind = classify::medical_kind(&c.category, &c.vendor, &c.model, &c.evidence_json);
    let (area, proposed) = catalogue::propose(&Known { category: Some(&c.category), kind, medical_kind, suggested_type: &suggested });
    let vendor = if c.vendor.is_empty() { scanner_vendor } else { shown_text(&c.vendor) };
    json!({
        "mac": device.mac, "ip": if device.ip.is_empty() { &c.ip } else { &device.ip }, "hostname": shown_text(&device.hostname), "vendor": vendor,
        "category": c.category, "confidence": c.confidence.clamp(0, 100), "evidence": evidence_lines(&c.evidence_json),
        "proposed_area": area, "proposed_type": proposed, "manual": c.manual,
    })
}

/// The new devices (only `mac`, upper case, when given), at most `MAX_ITEMS`.
pub async fn new_devices(ctx: &AppContext, mac: Option<&str>) -> Result<Vec<Value>, sqlx::Error> {
    let mut devices = crate::network_monitor_routes::unregistered(ctx).await;
    devices.retain(|d| mac.map_or(true, |m| d.mac == m));
    devices.truncate(MAX_ITEMS);
    let macs: Vec<&str> = devices.iter().map(|d| d.mac.as_str()).collect();
    let seen = classified(&ctx.pool, &macs).await?;
    Ok(devices.iter().map(|d| item(d, seen.get(&d.mac))).collect())
}

/// Adds what `GET /api/hardware/new` proposes (`category`, `confidence`, `proposed_area`,
/// `proposed_type`) to devices of a LAN scan (`network_scanner` shape), for the live banner.
/// A device whose classification cannot be read keeps the scanner's suggestion.
pub async fn annotate(pool: &SqlitePool, devices: &mut [Value]) {
    let text = |d: &Value, k: &str| d[k].as_str().unwrap_or("").to_string();
    let macs: Vec<String> = devices.iter().map(|d| text(d, "mac").trim().to_uppercase()).collect();
    let refs: Vec<&str> = macs.iter().map(String::as_str).collect();
    let seen = classified(pool, &refs).await.unwrap_or_else(|e| {
        tracing::warn!("hardware triage: classification not readable for the banner: {e}");
        HashMap::new()
    });
    for (device, mac) in devices.iter_mut().zip(macs) {
        let scanned = crate::network_monitor_routes::Unregistered {
            ip: text(device, "ip"),
            vendor: text(device, "vendor"),
            hostname: text(device, "hostname"),
            name: text(device, "suggested_name"),
            kind: text(device, "suggested_type"),
            detected_at: String::new(),
            mac,
        };
        let proposal = item(&scanned, seen.get(&scanned.mac));
        for key in ["category", "confidence", "proposed_area", "proposed_type"] {
            device[key] = proposal[key].clone();
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::network_monitor_routes::Unregistered;

    fn device(vendor: &str, kind: &str) -> Unregistered {
        Unregistered {
            ip: "192.0.2.10".into(),
            mac: "00:07:4D:00:00:10".into(),
            vendor: vendor.into(),
            hostname: "cam\u{202E}era".into(),
            name: String::new(),
            kind: kind.into(),
            detected_at: String::new(),
        }
    }

    #[test]
    fn the_scanner_suggestion_is_used_when_the_classifier_never_saw_the_device() {
        let v = item(&device("Zebra Technologies", "Stampante Etichette"), None);
        assert_eq!((v["category"].as_str(), v["proposed_area"].as_str(), v["proposed_type"].as_str()), (Some("Stampante Etichette"), Some("printer"), Some("Stampante Etichette")));
        assert!(v["confidence"].is_null() && v["manual"] == json!(false));
        assert_eq!(v["hostname"], "camera", "control and bidi characters are dropped");
    }

    #[test]
    fn the_classifier_verdict_wins_with_its_evidence() {
        let c = Classified {
            ip: "192.0.2.10".into(),
            category: "camera".into(),
            vendor: "Hikvision".into(),
            model: "DS-2CD".into(),
            confidence: 140,
            evidence_json: r#"[{"source":"ports","key":"port.554","value":"open","rule":"port_554","weight":10}]"#.into(),
            manual: true,
        };
        let v = item(&device("", "Terminale Fisso"), Some(&c));
        assert_eq!((v["category"].as_str(), v["proposed_area"].as_str(), v["proposed_type"].as_str()), (Some("camera"), Some("iot"), Some("camera")));
        assert_eq!(v["confidence"], 100, "0-100");
        assert_eq!(v["evidence"], json!(["ports port.554: open (port_554)"]));
        assert_eq!(v["vendor"], "Hikvision");
        assert_eq!(v["manual"], true);
    }
}
