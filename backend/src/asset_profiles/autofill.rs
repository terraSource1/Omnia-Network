// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Salvatore Lombardo (TerraSource)
//! Where the automatic values of a technical card come from (`POST .../autofill`), strongest
//! first:
//!
//! - **SNMP** (`source` "snmp"): the `snmp_devices` row an Admin registered at the device's
//!   address. When it has working credentials, one GET of sysDescr, sysName and sysLocation and at
//!   most two GETs of the ENTITY-MIB chassis row (model, serial, software revision; index 1, then
//!   1001 for stacks): never a walk. When that read is not possible the poller's last sysDescr,
//!   sysName and readings are used. Cisco sysDescr gives maker, model family and firmware
//!   (`sys_descr.rs`).
//! - **Scan** (`source` "scan"): the inventory row (address), the last LAN scans (host name) and
//!   the MAC vendor registry (maker).
//!
//! Nothing is guessed: a field nobody reported stays empty. Every text is device data, cleaned
//! and cut (`fields::clean_device_text`) and stored as text.

use super::fields::clean_device_text;
use super::sys_descr;
use crate::context::AppContext;
use crate::snmp::ber::{Oid, Value as SnmpValue};
use crate::snmp::client::{Session, SnmpError, Target};
use crate::snmp::store::DeviceRow;
use serde_json::{json, Value};
use sqlx::SqlitePool;
use std::net::{IpAddr, SocketAddr};

pub const SOURCE_SNMP: &str = "snmp";
pub const SOURCE_SCAN: &str = "scan";

const SYS_DESCR: &str = "1.3.6.1.2.1.1.1.0";
const SYS_NAME: &str = "1.3.6.1.2.1.1.5.0";
const SYS_LOCATION: &str = "1.3.6.1.2.1.1.6.0";
/// ENTITY-MIB entPhysicalTable columns.
const ENT_CLASS: &str = "1.3.6.1.2.1.47.1.1.1.1.5";
const ENT_SOFTWARE_REV: &str = "1.3.6.1.2.1.47.1.1.1.1.10";
const ENT_SERIAL: &str = "1.3.6.1.2.1.47.1.1.1.1.11";
const ENT_MODEL: &str = "1.3.6.1.2.1.47.1.1.1.1.13";
/// entPhysicalClass `chassis(3)`.
const CHASSIS: i64 = 3;
/// Where the chassis usually is: 1, or 1001 for the first member of a Cisco stack.
const CHASSIS_INDEXES: [u32; 2] = [1, 1001];
/// Characters of sysDescr kept for the parser.
const DESCR_MAX: usize = 512;
/// LAN scans looked at for a host name, newest first.
const SCANS_LOOKED_AT: i64 = 5;

/// One value a source reports for a field.
#[derive(Debug, Clone, PartialEq)]
pub struct Candidate {
    pub key: &'static str,
    pub value: Value,
    pub source: &'static str,
}

fn candidate(key: &'static str, value: impl Into<Value>, source: &'static str) -> Candidate {
    Candidate { key, value: value.into(), source }
}

/// What one SNMP read (or the poller's last one) says about a device.
#[derive(Debug, Clone, Default, PartialEq)]
pub struct SnmpFacts {
    pub sys_descr: String,
    pub sys_name: Option<String>,
    pub sys_location: Option<String>,
    pub ent_model: Option<String>,
    pub ent_serial: Option<String>,
    pub ent_software: Option<String>,
}

fn oid(text: &str) -> Oid {
    Oid::parse(text).expect("constant OID")
}

fn octets(value: Option<&SnmpValue>) -> Option<String> {
    match value? {
        SnmpValue::OctetString(bytes) => Some(String::from_utf8_lossy(bytes).into_owned()),
        _ => None,
    }
}

/// Reads the system group and the chassis row of ENTITY-MIB: three GETs at most.
pub async fn read_facts(session: &mut Session) -> Result<SnmpFacts, SnmpError> {
    let system = session.get(&[oid(SYS_DESCR), oid(SYS_NAME), oid(SYS_LOCATION)]).await?;
    let at = |i: usize| system.get(i).map(|(_, v)| v);
    let mut facts = SnmpFacts {
        sys_descr: octets(at(0)).unwrap_or_default().chars().take(DESCR_MAX).collect(),
        sys_name: octets(at(1)).as_deref().and_then(clean_device_text),
        sys_location: octets(at(2)).as_deref().and_then(clean_device_text),
        ..SnmpFacts::default()
    };
    for index in CHASSIS_INDEXES {
        let columns = [ENT_CLASS, ENT_MODEL, ENT_SERIAL, ENT_SOFTWARE_REV].map(|c| oid(c).child(&[index]));
        // a device without ENTITY-MIB (or one that stops answering) keeps the system values
        let Ok(row) = session.get(&columns).await else { break };
        if !matches!(row.first().map(|(_, v)| v), Some(SnmpValue::Integer(CHASSIS))) {
            continue;
        }
        let text = |i: usize| octets(row.get(i).map(|(_, v)| v)).as_deref().and_then(clean_device_text);
        facts.ent_model = text(1);
        facts.ent_serial = text(2);
        facts.ent_software = text(3);
        break;
    }
    Ok(facts)
}

/// The first reading whose metric key starts with `prefix` and ends with `suffix` (the poller's
/// `last_values_json`, `{"metrics": {key: number}}`), as a whole number.
fn reading(last_values: &Value, prefix: &str, suffix: &str) -> Option<i64> {
    let metrics = last_values.get("metrics")?.as_object()?;
    let (_, value) = metrics.iter().find(|(k, _)| k.starts_with(prefix) && k.ends_with(suffix))?;
    value.as_f64().filter(|v| v.is_finite() && *v >= 0.0).map(|v| v.round() as i64)
}

/// The SNMP candidates of `facts` and the poller's last readings, best first.
pub fn snmp_candidates(facts: &SnmpFacts, last_values: &Value) -> Vec<Candidate> {
    let parsed = sys_descr::parse(&facts.sys_descr);
    let mut out = Vec::new();
    let mut push = |key: &'static str, value: Option<String>| {
        if let Some(value) = value {
            out.push(candidate(key, value, SOURCE_SNMP));
        }
    };
    push("manufacturer", parsed.manufacturer);
    // the chassis model ("WS-C2960X-48FPD-L") is more precise than the sysDescr family
    push("model", facts.ent_model.clone());
    push("model", parsed.model);
    push("serial", facts.ent_serial.clone());
    push("firmware", parsed.firmware);
    push("firmware", facts.ent_software.clone());
    push("hostname", facts.sys_name.clone());
    push("location_note", facts.sys_location.clone());
    if let Some(pages) = reading(last_values, "printer.pages.", "") {
        out.push(candidate("page_count", pages, SOURCE_SNMP));
    }
    if let Some(load) = reading(last_values, "ups.output.", ".load_percent") {
        out.push(candidate("load_percent", load, SOURCE_SNMP));
    }
    out
}

/// What the SNMP side gave: `status` "ok" (read now), "not_configured" (no SNMP device at this
/// address) or "failed" (`error` says why; the poller's last values were used).
#[derive(Debug, Clone, PartialEq)]
pub struct SnmpOutcome {
    pub status: &'static str,
    pub error: Option<&'static str>,
    pub candidates: Vec<Candidate>,
}

async fn table_exists(pool: &SqlitePool, name: &str) -> Result<bool, sqlx::Error> {
    let found: Option<i64> = sqlx::query_scalar("SELECT 1 FROM sqlite_master WHERE type = 'table' AND name = ?").bind(name).fetch_optional(pool).await?;
    Ok(found.is_some())
}

/// The SNMP device registered at `ip` (the first one when an Admin registered it twice).
pub async fn snmp_device_at(pool: &SqlitePool, ip: &str) -> Result<Option<DeviceRow>, sqlx::Error> {
    if ip.trim().is_empty() || !table_exists(pool, "snmp_devices").await? {
        return Ok(None);
    }
    sqlx::query_as("SELECT * FROM snmp_devices WHERE ip = ? ORDER BY id LIMIT 1").bind(ip.trim()).fetch_optional(pool).await
}

async fn read_now(device: &DeviceRow) -> Result<SnmpFacts, &'static str> {
    if !crate::snmp::poller::env_enabled() {
        return Err("disabled");
    }
    if device.enabled == 0 {
        return Err("device_disabled");
    }
    let credentials = device.credentials().ok_or("credentials_error")?;
    let ip: IpAddr = device.ip.parse().map_err(|_| "bad_address")?;
    let port = u16::try_from(device.port).unwrap_or(161);
    let mut session = Session::open(Target::new(SocketAddr::new(ip, port), credentials)).await.map_err(|e| e.code())?;
    read_facts(&mut session).await.map_err(|e| e.code())
}

pub async fn from_snmp(pool: &SqlitePool, ip: &str) -> Result<SnmpOutcome, sqlx::Error> {
    let Some(device) = snmp_device_at(pool, ip).await? else {
        return Ok(SnmpOutcome { status: "not_configured", error: None, candidates: Vec::new() });
    };
    let last_values: Value = serde_json::from_str(&device.last_values_json).unwrap_or_else(|_| json!({}));
    let (status, error, facts) = match read_now(&device).await {
        Ok(facts) => ("ok", None, facts),
        Err(code) => {
            let stored = SnmpFacts {
                sys_descr: device.sys_descr.chars().take(DESCR_MAX).collect(),
                sys_name: clean_device_text(&device.sys_name),
                ..SnmpFacts::default()
            };
            ("failed", Some(code), stored)
        }
    };
    Ok(SnmpOutcome { status, error, candidates: snmp_candidates(&facts, &last_values) })
}

/// The host name the newest LAN scans saw at `ip`.
async fn scanned_hostname(pool: &SqlitePool, ip: &str) -> Result<Option<String>, sqlx::Error> {
    if !table_exists(pool, "lan_scan_history").await? {
        return Ok(None);
    }
    // only the last few scans are opened, inside SQLite; a damaged row counts as empty
    let found: Option<Option<String>> = sqlx::query_scalar(
        "SELECT json_extract(j.value, '$.hostname') FROM (SELECT id, devices_json FROM lan_scan_history ORDER BY id DESC LIMIT ?) h, \
         json_each(CASE WHEN json_valid(h.devices_json) THEN h.devices_json ELSE '[]' END) j \
         WHERE json_extract(j.value, '$.ip_address') = ? AND TRIM(COALESCE(json_extract(j.value, '$.hostname'), '')) != '' ORDER BY h.id DESC LIMIT 1",
    )
    .bind(SCANS_LOOKED_AT)
    .bind(ip)
    .fetch_optional(pool)
    .await?;
    Ok(found.flatten().as_deref().and_then(clean_device_text))
}

/// The scan candidates of an inventory device: its address, the scanned host name, the maker of
/// its MAC address.
pub async fn from_scan(ctx: &AppContext, ip: &str, mac: &str) -> Result<Vec<Candidate>, sqlx::Error> {
    let mut out = Vec::new();
    let ip = ip.trim();
    if let Ok(address) = ip.parse::<IpAddr>() {
        out.push(candidate("mgmt_ip", address.to_string(), SOURCE_SCAN));
        if let Some(host) = scanned_hostname(&ctx.pool, ip).await? {
            out.push(candidate("hostname", host, SOURCE_SCAN));
        }
    }
    if crate::py_compat::validate_mac(mac) {
        let vendor = ctx.threats.vendors().resolve(mac).await;
        if vendor != crate::vendors::UNKNOWN {
            if let Some(vendor) = clean_device_text(&vendor) {
                out.push(candidate("manufacturer", vendor, SOURCE_SCAN));
            }
        }
    }
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn snmp_candidates_put_the_chassis_model_first_and_read_the_last_values() {
        let facts = SnmpFacts {
            sys_descr: "Cisco IOS Software, C2960X Software (C2960X-UNIVERSALK9-M), Version 15.2(7)E4, RELEASE SOFTWARE (fc2)".into(),
            sys_name: Some("sw-core".into()),
            sys_location: Some("Rack 2".into()),
            ent_model: Some("WS-C2960X-48FPD-L".into()),
            ent_serial: Some("FOC1234X0AB".into()),
            ent_software: Some("15.2(7)E4".into()),
        };
        let last = json!({ "metrics": { "printer.pages.1": 15234.0, "ups.output.1.load_percent": 37.4 } });
        let got: Vec<(&str, Value)> = snmp_candidates(&facts, &last).into_iter().map(|c| (c.key, c.value)).collect();
        assert_eq!(
            got,
            vec![
                ("manufacturer", json!("Cisco")),
                ("model", json!("WS-C2960X-48FPD-L")),
                ("model", json!("C2960X")),
                ("serial", json!("FOC1234X0AB")),
                ("firmware", json!("IOS 15.2(7)E4")),
                ("firmware", json!("15.2(7)E4")),
                ("hostname", json!("sw-core")),
                ("location_note", json!("Rack 2")),
                ("page_count", json!(15234)),
                ("load_percent", json!(37)),
            ]
        );
        assert!(snmp_candidates(&SnmpFacts::default(), &json!({})).is_empty());
        assert!(snmp_candidates(&SnmpFacts::default(), &json!({ "metrics": { "printer.pages.1": -1.0 } })).is_empty());
    }
}
