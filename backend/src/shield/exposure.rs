// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Salvatore Lombardo (TerraSource)
//! VP2: is the vulnerable service reachable? Only what Omnia already stores is read, nothing is
//! probed here:
//! - the LAN scans (`lan_scan_history.devices_json`, newest first): every alive host is checked on
//!   tcp/80 and tcp/9100 (`network_scanner::gentle_service_probe`), so both are "checked" and open
//!   when the scan says so;
//! - the SNMP devices (`snmp_devices`): a device that answered its last poll (`ok`) has its SNMP
//!   port open (udp);
//! - the OT assets seen by the flow collector (`ot_assets`, role `device`): they serve the
//!   protocols listed (Modbus tcp/502, S7 tcp/102, OPC UA tcp/4840, EtherNet/IP tcp+udp/44818).
//!
//! An open port is evidence; a closed one only counts where a scan checked it. Anything else
//! is unknown (`None`), never "safe".

use sqlx::SqlitePool;
use std::collections::{HashMap, HashSet};

/// LAN scans read, newest first (each row holds every host of one scan).
const SCANS_READ: i64 = 10;
const SCANS_READ_LITE: i64 = 4;
/// Ports the LAN scan checks on every alive host.
const SCAN_CHECKED: [u16; 2] = [80, 9100];

pub type Port = (String, u16);

/// What Omnia knows about the ports of one address.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Observed {
    pub open: HashSet<Port>,
    /// Ports a scan looked at (open or closed).
    pub checked: HashSet<Port>,
}

impl Observed {
    fn see(&mut self, proto: &str, port: u16, open: bool) {
        let key = (proto.to_string(), port);
        if open {
            self.open.insert(key.clone());
        }
        self.checked.insert(key);
    }
}

/// Some(true) when one of `ports` is seen open, Some(false) when every one was checked and
/// none is open, None otherwise (no ports, or not all of them checked).
pub fn reachable(observed: Option<&Observed>, ports: &[Port]) -> Option<bool> {
    let observed = observed?;
    if ports.is_empty() {
        return None;
    }
    if ports.iter().any(|p| observed.open.contains(p)) {
        return Some(true);
    }
    ports.iter().all(|p| observed.checked.contains(p)).then_some(false)
}

fn ot_ports(protocol: &str) -> &'static [(&'static str, u16)] {
    match protocol {
        "modbus_tcp" => &[("tcp", 502)],
        "s7comm" => &[("tcp", 102)],
        "opc_ua" => &[("tcp", 4840)],
        "ethernet_ip" => &[("tcp", 44818), ("udp", 44818)],
        _ => &[],
    }
}

/// The observations for `ips` (other addresses are not kept).
pub async fn observe(pool: &SqlitePool, ips: &HashSet<String>, lite: bool) -> Result<HashMap<String, Observed>, sqlx::Error> {
    let mut out: HashMap<String, Observed> = HashMap::new();
    if ips.is_empty() {
        return Ok(out);
    }
    lan_scans(pool, ips, lite, &mut out).await?;
    crate::snmp::store::ensure_tables(pool).await?;
    let snmp: Vec<(String, i64)> = sqlx::query_as("SELECT ip, port FROM snmp_devices WHERE enabled = 1 AND last_status = 'ok'").fetch_all(pool).await?;
    for (ip, port) in snmp {
        if let (true, Ok(port)) = (ips.contains(&ip), u16::try_from(port)) {
            out.entry(ip).or_default().see("udp", port, true);
        }
    }
    crate::ot_assets::ensure_table(pool).await?;
    let ot: Vec<(String, String)> = sqlx::query_as("SELECT ip, protocols FROM ot_assets WHERE role = 'device'").fetch_all(pool).await?;
    for (ip, protocols) in ot {
        if !ips.contains(&ip) {
            continue;
        }
        let seen = out.entry(ip).or_default();
        for (proto, port) in protocols.split(',').flat_map(ot_ports) {
            seen.see(proto, *port, true);
        }
    }
    Ok(out)
}

/// The newest scan that saw an address decides its tcp/80 and tcp/9100.
async fn lan_scans(pool: &SqlitePool, ips: &HashSet<String>, lite: bool, out: &mut HashMap<String, Observed>) -> Result<(), sqlx::Error> {
    let exists: Option<String> = sqlx::query_scalar("SELECT name FROM sqlite_master WHERE type = 'table' AND name = 'lan_scan_history'").fetch_optional(pool).await?;
    if exists.is_none() {
        return Ok(());
    }
    let limit = if lite { SCANS_READ_LITE } else { SCANS_READ };
    let rows: Vec<String> = sqlx::query_scalar("SELECT devices_json FROM lan_scan_history ORDER BY id DESC LIMIT ?").bind(limit).fetch_all(pool).await?;
    let mut decided = HashSet::new();
    for text in rows {
        let Ok(serde_json::Value::Array(devices)) = serde_json::from_str::<serde_json::Value>(&text) else { continue };
        for device in devices {
            let Some(ip) = device["ip_address"].as_str().or_else(|| device["ip"].as_str()) else { continue };
            if !ips.contains(ip) || !decided.insert(ip.to_string()) {
                continue;
            }
            let services = &device["open_services"];
            let flags = [services["web_management_port_80"].as_bool(), services["raw_printer_port_9100"].as_bool()];
            let seen = out.entry(ip.to_string()).or_default();
            for (port, flag) in SCAN_CHECKED.into_iter().zip(flags) {
                // a record without the flag did not check the port
                if let Some(open) = flag {
                    seen.see("tcp", port, open);
                }
            }
        }
    }
    Ok(())
}
