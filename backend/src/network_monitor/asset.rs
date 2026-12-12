// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Salvatore Lombardo (TerraSource)
//! One inventory row as the pinger reads it, and the small text helpers that match Python.

use crate::correlation;
use chrono::{Local, NaiveDateTime};
use serde_json::{Map, Value};

const NAME_STOP_WORDS: [&str; 10] = ["hardware", "terminale", "pc", "device", "dispositivo", "postazione", "client", "host", "laptop", "server"];

/// Python's f-string of a possibly NULL column.
pub(super) fn py_text(value: &Option<String>) -> String {
    value.clone().unwrap_or_else(|| "None".to_string())
}

pub(super) fn opt_json(value: &Option<String>) -> Value {
    value.clone().map(Value::from).unwrap_or(Value::Null)
}

/// `datetime.fromisoformat` for the forms the database holds; offsets become local time.
pub(super) fn parse_iso(text: &str) -> Option<NaiveDateTime> {
    let text = text.trim();
    for format in ["%Y-%m-%dT%H:%M:%S%.f", "%Y-%m-%d %H:%M:%S%.f", "%Y-%m-%dT%H:%M", "%Y-%m-%d %H:%M"] {
        if let Ok(t) = NaiveDateTime::parse_from_str(text, format) {
            return Some(t);
        }
    }
    if let Ok(d) = chrono::NaiveDate::parse_from_str(text, "%Y-%m-%d") {
        return d.and_hms_opt(0, 0, 0);
    }
    chrono::DateTime::parse_from_rfc3339(&text.replace(' ', "T")).ok().map(|t| t.with_timezone(&Local).naive_local())
}

/// "1h 2m 3s", "2m 3s" or "3s".
pub fn format_duration(secs: i64) -> String {
    let (h, m, s) = (secs / 3600, (secs % 3600) / 60, secs % 60);
    if h > 0 {
        format!("{h}h {m}m {s}s")
    } else if m > 0 {
        format!("{m}m {s}s")
    } else {
        format!("{s}s")
    }
}

/// `hostname_matches_asset`: a detected hostname that names this asset (NIC swapped).
pub fn hostname_matches_asset(hostname: Option<&str>, asset_name: &str) -> bool {
    let Some(hostname) = hostname.filter(|h| !h.is_empty()) else { return false };
    if asset_name.is_empty() {
        return false;
    }
    let short = hostname.trim().to_lowercase();
    let short = short.split('.').next().unwrap_or("");
    if short.chars().count() < 3 {
        return false;
    }
    let name = asset_name.trim().to_lowercase();
    name.contains(short)
        || name.split(|c: char| c.is_whitespace() || c == '-' || c == '_').filter(|t| !t.is_empty() && !NAME_STOP_WORDS.contains(t)).any(|t| t == short)
}

#[derive(Debug, Clone)]
pub(super) struct Asset {
    pub(super) id: Value,
    pub(super) name: Option<String>,
    pub(super) kind: Option<String>,
    pub(super) dept: Option<String>,
    pub(super) mac: String,
    pub(super) ip: Option<String>,
    pub(super) state: Option<String>,
    pub(super) ap: Option<String>,
    pub(super) fails: i64,
    pub(super) online_since: Option<String>,
    pub(super) disconnections: i64,
}

fn column_text(row: &Map<String, Value>, key: &str) -> Option<String> {
    match row.get(key) {
        Some(Value::String(s)) => Some(s.clone()),
        Some(Value::Null) | None => None,
        Some(other) => Some(other.to_string()),
    }
}

/// Python's `row.get(key) or 0` on an integer column.
fn column_int(row: &Map<String, Value>, key: &str) -> i64 {
    match row.get(key) {
        Some(Value::Number(n)) => n.as_i64().or_else(|| n.as_f64().map(|f| f as i64)).unwrap_or(0),
        _ => 0,
    }
}

impl Asset {
    pub(super) fn from_row(row: &Map<String, Value>) -> Self {
        Self {
            id: row.get("ID").cloned().unwrap_or(Value::Null),
            name: column_text(row, "Nome"),
            kind: column_text(row, "Tipo_Dispositivo"),
            dept: column_text(row, "Reparto"),
            mac: column_text(row, "MAC_Address").unwrap_or_default(),
            ip: column_text(row, "IP_Address"),
            state: column_text(row, "Stato_Connessione"),
            ap: column_text(row, "Ultimo_MAC_AP"),
            fails: column_int(row, "Fallimenti_Ping"),
            online_since: column_text(row, "Connesso_Da"),
            disconnections: column_int(row, "Conteggio_Disconnessioni"),
        }
    }

    pub(super) fn ip(&self) -> &str {
        self.ip.as_deref().unwrap_or("")
    }

    /// `Stato_Connessione or "Connesso"`
    pub(super) fn previous_state(&self) -> String {
        self.state.clone().filter(|s| !s.is_empty()).unwrap_or_else(|| "Connesso".into())
    }

    /// A phone or tablet by its type or name, or any device with a private (random) Wi-Fi
    /// address: phones and tablets use one, and their Wi-Fi sleeps when the screen is off, so a
    /// missed ping is standby, not a fault.
    pub(super) fn is_mobile(&self) -> bool {
        correlation::is_mobile(self.kind.as_deref().unwrap_or(""), self.name.as_deref().unwrap_or("")) || is_random_mac(&self.mac)
    }
}

/// A locally administered MAC address (second-lowest bit of the first byte set): the private,
/// random address phones, tablets and some laptops use on Wi-Fi instead of their burned-in one.
pub(super) fn is_random_mac(mac: &str) -> bool {
    let first = mac.trim().get(0..2).and_then(|h| u8::from_str_radix(h, 16).ok());
    first.is_some_and(|b| b & 0x02 != 0 && b & 0x01 == 0)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::py_compat::isoformat;
    use serde_json::json;

    #[test]
    fn durations_and_dates_like_python() {
        assert_eq!(format_duration(1), "1s");
        assert_eq!(format_duration(125), "2m 5s");
        assert_eq!(format_duration(3600 * 26 + 61), "26h 1m 1s");
        assert_eq!(parse_iso("2026-10-29T08:15:00").unwrap().to_string(), "2026-10-29 08:15:00");
        assert_eq!(parse_iso("2026-10-29 08:15:00.123456").map(isoformat).unwrap(), "2026-10-29T08:15:00.123456");
        assert!(parse_iso("ieri").is_none());
    }

    #[test]
    fn hostnames_name_assets_like_python() {
        assert!(hostname_matches_asset(Some("muletto07.lan"), "Muletto07 Halle 2"));
        assert!(hostname_matches_asset(Some("halle"), "PC Halle 2"));
        assert!(!hostname_matches_asset(Some("pc"), "PC Halle 2"));
        assert!(!hostname_matches_asset(None, "PC Halle 2"));
        assert!(!hostname_matches_asset(Some("scanner"), "Q1"));
    }

    #[test]
    fn assets_read_from_rows_like_python() {
        let row = json!({
            "ID": 7, "Nome": "Muletto 7", "Tipo_Dispositivo": "PC", "Reparto": null, "MAC_Address": "a8:bb",
            "IP_Address": "10.0.0.7", "Stato_Connessione": "", "Fallimenti_Ping": 1.0, "Conteggio_Disconnessioni": "x",
        });
        let a = Asset::from_row(row.as_object().unwrap());
        assert_eq!((a.fails, a.disconnections, a.ip(), a.mac.as_str()), (1, 0, "10.0.0.7", "a8:bb"));
        assert_eq!(a.previous_state(), "Connesso");
        assert_eq!(a.id, json!(7));
        assert!(a.name.as_deref() == Some("Muletto 7") && a.dept.is_none() && !a.is_mobile());
        assert_eq!(py_text(&a.dept), "None");
        assert_eq!(opt_json(&a.name), json!("Muletto 7"));
        let tablet = Asset::from_row(json!({ "Tipo_Dispositivo": "Tablet", "Stato_Connessione": "Disconnesso" }).as_object().unwrap());
        assert!(tablet.is_mobile() && tablet.previous_state() == "Disconnesso" && tablet.ip().is_empty() && tablet.mac.is_empty());
    }

    #[test]
    fn a_private_wifi_address_counts_as_mobile() {
        assert!(is_random_mac("DA:A1:19:00:00:0C") && is_random_mac("d2:00:5e:00:00:20") && is_random_mac("1E:00:5E:00:00:6A"));
        assert!(!is_random_mac("F8:75:A4:BC:55:6D") && !is_random_mac("70:DF:F7:CC:B5:53"), "burned-in vendor addresses");
        assert!(!is_random_mac("01:00:5E:00:00:01") && !is_random_mac("03:00:00:00:00:01"), "multicast is not a device");
        assert!(!is_random_mac("") && !is_random_mac("zz:00"));
    }
}
