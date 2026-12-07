// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Salvatore Lombardo (TerraSource)
//! Part B: what a client may write on the biomedical card, checked before anything touches the
//! database. Every text is trimmed and capped (name 120 characters, notes 4000, the rest 200);
//! single-line texts refuse control characters. Choices come from the `db` constants. A refusal
//! is a fixed code the UI translates (`biomed.error.<code>`).

use super::db::{CONNECTIONS, MAINTENANCE_KINDS, PROTOCOLS, STATUSES};
use serde_json::{Map, Value};

pub const NAME_MAX: usize = 120;
pub const NOTES_MAX: usize = 4000;
pub const TEXT_MAX: usize = 200;

/// The plain text fields of a product, in the order of the `biomed_assets` columns.
pub const PRODUCT_TEXTS: [&str; 13] =
    ["udi", "emdn", "gmdn", "civab", "vendor", "model", "serial", "os", "firmware", "comm_vendor", "comm_model", "comm_firmware", "connected_via"];

type Object = Map<String, Value>;

#[derive(Debug, Clone, PartialEq)]
pub struct ProductDraft {
    pub name: String,
    pub hardware_id: Option<i64>,
    pub sector_id: Option<i64>,
    pub room_id: Option<i64>,
    pub status: String,
    /// The values of `PRODUCT_TEXTS`, same order.
    pub texts: Vec<String>,
    pub connected_via_id: Option<i64>,
    pub notes: String,
}

#[derive(Debug, Clone, PartialEq)]
pub struct NicDraft {
    pub ip: String,
    pub mac: String,
    pub connection: String,
    pub ssid: String,
    pub vlan: Option<i64>,
    pub switch_port: String,
    pub protocol: String,
    pub protocol_other: String,
    pub service_port: Option<i64>,
}

#[derive(Debug, Clone, PartialEq)]
pub struct MaintenanceDraft {
    pub kind: String,
    pub due_date: String,
    pub done_at: Option<String>,
    pub notes: String,
}

fn object(body: &[u8]) -> Result<Object, &'static str> {
    match serde_json::from_slice::<Value>(body) {
        Ok(Value::Object(map)) => Ok(map),
        _ => Err("bad_json"),
    }
}

/// A text field: missing or null is empty; trimmed; at most `max` characters.
fn text(map: &Object, key: &str, max: usize, multiline: bool) -> Result<String, &'static str> {
    let value = match map.get(key) {
        None | Some(Value::Null) => return Ok(String::new()),
        Some(Value::String(s)) => s.trim(),
        Some(_) => return Err("bad_text"),
    };
    if value.chars().count() > max {
        return Err("too_long");
    }
    let allowed = |c: char| multiline && matches!(c, '\n' | '\r' | '\t');
    if value.chars().any(|c| c.is_control() && !allowed(c)) {
        return Err("bad_text");
    }
    Ok(value.to_string())
}

/// A positive id or nothing (missing, null, or an empty string from a form select).
fn opt_id(map: &Object, key: &str) -> Result<Option<i64>, &'static str> {
    match map.get(key) {
        None | Some(Value::Null) => Ok(None),
        Some(Value::String(s)) if s.trim().is_empty() => Ok(None),
        Some(Value::Number(n)) => n.as_i64().filter(|id| *id > 0).map(Some).ok_or("bad_id"),
        Some(Value::String(s)) => s.trim().parse::<i64>().ok().filter(|id| *id > 0).map(Some).ok_or("bad_id"),
        Some(_) => Err("bad_id"),
    }
}

/// An integer in `range`, or nothing; `code` when it is anything else.
fn opt_int(map: &Object, key: &str, range: std::ops::RangeInclusive<i64>, code: &'static str) -> Result<Option<i64>, &'static str> {
    let n = match map.get(key) {
        None | Some(Value::Null) => return Ok(None),
        Some(Value::String(s)) if s.trim().is_empty() => return Ok(None),
        Some(Value::Number(n)) => n.as_i64(),
        Some(Value::String(s)) => s.trim().parse::<i64>().ok(),
        Some(_) => None,
    };
    n.filter(|n| range.contains(n)).map(Some).ok_or(code)
}

/// One of `allowed`, `default` when missing or empty.
fn choice(map: &Object, key: &str, allowed: &[&str], default: &str, code: &'static str) -> Result<String, &'static str> {
    let value = text(map, key, TEXT_MAX, false).map_err(|_| code)?;
    let value = if value.is_empty() { default.to_string() } else { value.to_lowercase() };
    if value.is_empty() || allowed.contains(&value.as_str()) {
        Ok(value)
    } else {
        Err(code)
    }
}

/// A calendar date `YYYY-MM-DD` (RFC 3339 full-date).
pub fn valid_date(value: &str) -> bool {
    value.len() == 10 && chrono::NaiveDate::parse_from_str(value, "%Y-%m-%d").is_ok()
}

/// A MAC address with `:`, `-` or `.` separators (or none), upper case with `:`.
pub fn normalize_mac(value: &str) -> Option<String> {
    let hex: String = value.chars().filter(|c| !matches!(c, ':' | '-' | '.')).collect();
    if hex.len() != 12 || !hex.chars().all(|c| c.is_ascii_hexdigit()) {
        return None;
    }
    let upper = hex.to_ascii_uppercase();
    Some((0..6).map(|i| &upper[i * 2..i * 2 + 2]).collect::<Vec<_>>().join(":"))
}

pub fn parse_product(body: &[u8]) -> Result<ProductDraft, &'static str> {
    let map = object(body)?;
    let name = text(&map, "name", NAME_MAX, false)?;
    if name.is_empty() {
        return Err("name_required");
    }
    let texts = PRODUCT_TEXTS.iter().map(|key| text(&map, key, TEXT_MAX, false)).collect::<Result<Vec<_>, _>>()?;
    Ok(ProductDraft {
        name,
        hardware_id: opt_id(&map, "hardware_id")?,
        sector_id: opt_id(&map, "sector_id")?,
        room_id: opt_id(&map, "room_id")?,
        status: choice(&map, "status", &STATUSES, "active", "bad_status")?,
        texts,
        connected_via_id: opt_id(&map, "connected_via_id")?,
        notes: text(&map, "notes", NOTES_MAX, true)?,
    })
}

pub fn parse_nic(body: &[u8]) -> Result<NicDraft, &'static str> {
    let map = object(body)?;
    let ip = text(&map, "ip", TEXT_MAX, false)?;
    if !ip.is_empty() && ip.parse::<std::net::IpAddr>().is_err() {
        return Err("bad_ip");
    }
    let mac = text(&map, "mac", TEXT_MAX, false)?;
    let mac = if mac.is_empty() { mac } else { normalize_mac(&mac).ok_or("bad_mac")? };
    let protocol = choice(&map, "protocol", &PROTOCOLS, "", "bad_protocol")?;
    let protocol_other = if protocol == "other" { text(&map, "protocol_other", TEXT_MAX, false)? } else { String::new() };
    Ok(NicDraft {
        ip,
        mac,
        connection: choice(&map, "connection", &CONNECTIONS, "lan", "bad_connection")?,
        ssid: text(&map, "ssid", TEXT_MAX, false)?,
        vlan: opt_int(&map, "vlan", 1..=4094, "bad_vlan")?,
        switch_port: text(&map, "switch_port", TEXT_MAX, false)?,
        protocol,
        protocol_other,
        service_port: opt_int(&map, "service_port", 1..=65535, "bad_port")?,
    })
}

pub fn parse_maintenance(body: &[u8]) -> Result<MaintenanceDraft, &'static str> {
    let map = object(body)?;
    let kind = choice(&map, "kind", &MAINTENANCE_KINDS, "", "bad_kind")?;
    if kind.is_empty() {
        return Err("bad_kind");
    }
    let due_date = text(&map, "due_date", TEXT_MAX, false)?;
    if !valid_date(&due_date) {
        return Err("bad_date");
    }
    let done_at = text(&map, "done_at", TEXT_MAX, false)?;
    if !done_at.is_empty() && !valid_date(&done_at) {
        return Err("bad_date");
    }
    Ok(MaintenanceDraft { kind, due_date, done_at: Some(done_at).filter(|d| !d.is_empty()), notes: text(&map, "notes", NOTES_MAX, true)? })
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    fn bytes(v: Value) -> Vec<u8> {
        v.to_string().into_bytes()
    }

    #[test]
    fn product_texts_are_trimmed_capped_and_checked() {
        let p = parse_product(&bytes(json!({ "name": "  CT scanner ", "vendor": "Siemens", "status": "MAINTENANCE", "sector_id": "3", "room_id": "" }))).unwrap();
        assert_eq!((p.name.as_str(), p.status.as_str(), p.sector_id, p.room_id), ("CT scanner", "maintenance", Some(3), None));
        assert_eq!(p.texts[PRODUCT_TEXTS.iter().position(|k| *k == "vendor").unwrap()], "Siemens");
        assert_eq!(parse_product(&bytes(json!({ "name": " " }))), Err("name_required"));
        assert_eq!(parse_product(b"[1]"), Err("bad_json"));
        assert_eq!(parse_product(&bytes(json!({ "name": "x".repeat(121) }))), Err("too_long"));
        assert!(parse_product(&bytes(json!({ "name": "x".repeat(120) }))).is_ok());
        assert_eq!(parse_product(&bytes(json!({ "name": "x", "model": "m".repeat(201) }))), Err("too_long"));
        assert_eq!(parse_product(&bytes(json!({ "name": "a\u{0007}b" }))), Err("bad_text"));
        assert_eq!(parse_product(&bytes(json!({ "name": "x", "serial": 5 }))), Err("bad_text"));
        assert_eq!(parse_product(&bytes(json!({ "name": "x", "status": "broken" }))), Err("bad_status"));
        assert_eq!(parse_product(&bytes(json!({ "name": "x", "hardware_id": -1 }))), Err("bad_id"));
        assert_eq!(parse_product(&bytes(json!({ "name": "x", "notes": "n".repeat(4001) }))), Err("too_long"));
        assert_eq!(parse_product(&bytes(json!({ "name": "x", "notes": "line 1\nline 2" }))).unwrap().notes, "line 1\nline 2");
    }

    #[test]
    fn network_cards_validate_addresses_and_ranges() {
        let n = parse_nic(&bytes(json!({ "ip": "10.140.24.50", "mac": "00-1a-2b-3c-4d-5e", "vlan": 40, "protocol": "DICOM", "service_port": 104 }))).unwrap();
        assert_eq!((n.mac.as_str(), n.connection.as_str(), n.protocol.as_str(), n.vlan, n.service_port), ("00:1A:2B:3C:4D:5E", "lan", "dicom", Some(40), Some(104)));
        assert!(parse_nic(&bytes(json!({}))).is_ok(), "every field is optional");
        assert!(parse_nic(&bytes(json!({ "ip": "fe80::1" }))).is_ok());
        assert_eq!(parse_nic(&bytes(json!({ "ip": "10.0.0.300" }))), Err("bad_ip"));
        assert_eq!(parse_nic(&bytes(json!({ "mac": "GEN-123" }))), Err("bad_mac"));
        assert_eq!(parse_nic(&bytes(json!({ "vlan": 0 }))), Err("bad_vlan"));
        assert_eq!(parse_nic(&bytes(json!({ "vlan": 4095 }))), Err("bad_vlan"));
        assert_eq!(parse_nic(&bytes(json!({ "service_port": 65536 }))), Err("bad_port"));
        assert_eq!(parse_nic(&bytes(json!({ "protocol": "modbus" }))), Err("bad_protocol"));
        assert_eq!(parse_nic(&bytes(json!({ "connection": "5g" }))), Err("bad_connection"));
        let other = parse_nic(&bytes(json!({ "protocol": "other", "protocol_other": "ASTM" }))).unwrap();
        assert_eq!(other.protocol_other, "ASTM");
        assert_eq!(parse_nic(&bytes(json!({ "protocol": "hl7", "protocol_other": "x" }))).unwrap().protocol_other, "");
    }

    #[test]
    fn maintenance_needs_a_kind_and_real_dates() {
        let m = parse_maintenance(&bytes(json!({ "kind": "calibration", "due_date": "2026-12-01" }))).unwrap();
        assert_eq!((m.kind.as_str(), m.done_at), ("calibration", None));
        assert_eq!(parse_maintenance(&bytes(json!({ "due_date": "2026-12-01" }))), Err("bad_kind"));
        assert_eq!(parse_maintenance(&bytes(json!({ "kind": "repaint", "due_date": "2026-12-01" }))), Err("bad_kind"));
        assert_eq!(parse_maintenance(&bytes(json!({ "kind": "preventive", "due_date": "2026-02-30" }))), Err("bad_date"));
        assert_eq!(parse_maintenance(&bytes(json!({ "kind": "preventive", "due_date": "2026-12-01", "done_at": "yesterday" }))), Err("bad_date"));
        assert_eq!(parse_maintenance(&bytes(json!({ "kind": "preventive", "due_date": "2026-12-01", "done_at": "2026-12-02" }))).unwrap().done_at.as_deref(), Some("2026-12-02"));
    }
}
