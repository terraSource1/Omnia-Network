// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Salvatore Lombardo (TerraSource)
//! The fixed policy rules of Omnia IoT, raised through the threat engine:
//! - `IOT_EXPOSED_SERVICE` (MEDIUM): an IoT device with telnet (23/2323) or TR-069 (7547) open, or
//!   the UPnP port (49152) open on anything but a router;
//! - `IOT_IN_OFFICE_NETWORK` (LOW): an IoT device outside the subnets the Admin marked as IoT
//!   (setting `iot_subnets`, a JSON list of CIDRs; empty = the rule is off).
//!
//! Each fires once per device and kind and is re-armed after 7 days: while a threat of that kind
//! for the device was written or changed in the last 7 days nothing is recorded; after that the
//! engine is asked again and a threat the user handled no longer suppresses it. A device on the
//! safe-list (exceptions, this server, the gateway) never raises one. The facts used are Omnia's
//! own (the probe's TCP connect and the category from the fixed rules), never a device's text.

use super::{db, evidence};
use crate::context::AppContext;
use crate::server_msg::Msg;
use crate::threats::{NewThreat, ThreatRecord};
use ipnet::IpNet;
use serde_json::Value;
use sqlx::SqlitePool;
use std::collections::HashMap;
use std::net::IpAddr;

pub const EXPOSED_SERVICE: &str = "IOT_EXPOSED_SERVICE";
pub const IN_OFFICE_NETWORK: &str = "IOT_IN_OFFICE_NETWORK";
/// A policy threat is raised at most once per device and kind in this many seconds.
pub const REARM_SECS: i64 = 7 * 86_400;
/// Setting: probes on/off (`true`/`false`, on when missing); `OMNIA_IOT_PROBES=off` overrides it.
pub const PROBES_KEY: &str = "iot_probes";
pub const PROBES_ENV: &str = "OMNIA_IOT_PROBES";
/// Setting: the IoT subnets, a JSON list of CIDR strings.
pub const SUBNETS_KEY: &str = "iot_subnets";
pub const MAX_SUBNETS: usize = 64;
/// IoT devices checked per run at most.
const MAX_DEVICES: i64 = 4096;
/// Ports that are an exposure on any IoT device, and the UPnP port (not on a router).
const ALWAYS_EXPOSED: [u16; 3] = [23, 2323, 7547];
const UPNP_PORT: u16 = 49152;

/// One recognised device as the rules see it.
#[derive(Debug, Clone, PartialEq)]
pub struct Device {
    pub rowid: i64,
    pub mac: String,
    pub ip: String,
    pub category: String,
    pub vendor: String,
    pub model: String,
    pub is_iot: bool,
    /// Open ports the probe saw.
    pub ports: Vec<u16>,
}

impl Device {
    /// How messages name the device: vendor + model, else its address.
    pub fn label(&self) -> String {
        label(&self.vendor, &self.model, &self.ip)
    }
}

pub fn label(vendor: &str, model: &str, ip: &str) -> String {
    let name = format!("{vendor} {model}").trim().to_string();
    if name.is_empty() { ip.to_string() } else { name }
}

/// The exposure names of a port list (`telnet`, `tr069`, `upnp`, `rtsp`, `mqtt`, `mqtts`, `cast`,
/// `printing`, `http`, `https`), each once, in table order.
pub fn exposure(ports: &[u16]) -> Vec<&'static str> {
    let mut out: Vec<&'static str> = Vec::new();
    for (port, name) in super::rules::EXPOSURE_PORTS {
        if ports.contains(port) && !out.contains(name) {
            out.push(name);
        }
    }
    out
}

/// The open ports that make `IOT_EXPOSED_SERVICE` for this device (empty: none, or not IoT).
pub fn exposed_ports(d: &Device) -> Vec<u16> {
    if !d.is_iot {
        return Vec::new();
    }
    d.ports.iter().copied().filter(|p| ALWAYS_EXPOSED.contains(p) || (*p == UPNP_PORT && d.category != "router_ap")).collect()
}

/// Whether an IoT device at `ip` is outside every IoT subnet (false when the rule is off).
pub fn outside_iot_subnets(ip: &str, subnets: &[IpNet]) -> bool {
    match ip.parse::<IpAddr>() {
        Ok(addr) => !subnets.is_empty() && !subnets.iter().any(|n| n.contains(&addr)),
        Err(_) => false,
    }
}

/// The network a device is in, as shown in the message: its /24 (IPv4) or /64 (IPv6).
fn own_subnet(ip: &str) -> String {
    let prefix = match ip.parse::<IpAddr>() {
        Ok(IpAddr::V4(_)) => 24,
        Ok(IpAddr::V6(_)) => 64,
        Err(_) => return ip.to_string(),
    };
    format!("{ip}/{prefix}").parse::<IpNet>().map(|n| n.trunc().to_string()).unwrap_or_else(|_| ip.to_string())
}

/// Validates the `iot_subnets` list: CIDR strings only, at most `MAX_SUBNETS`. Returns them in
/// network form (`192.168.50.7/24` -> `192.168.50.0/24`, duplicates dropped), or the first bad value.
pub fn parse_subnets(list: &[Value]) -> Result<Vec<String>, String> {
    if list.len() > MAX_SUBNETS {
        return Err(format!("{} entries", list.len()));
    }
    let mut out: Vec<String> = Vec::new();
    for item in list {
        let Some(text) = item.as_str() else { return Err(item.to_string().chars().take(64).collect()) };
        let shown: String = text.chars().filter(|c| !c.is_control()).take(64).collect();
        let net: IpNet = text.trim().parse().map_err(|_| shown.clone())?;
        let net = net.trunc().to_string();
        if !out.contains(&net) {
            out.push(net);
        }
    }
    Ok(out)
}

/// The IoT subnets the Admin set (empty when unset or unreadable).
pub async fn subnets(pool: &SqlitePool) -> Vec<IpNet> {
    let raw = crate::snmp::store::get_setting(pool, SUBNETS_KEY).await.unwrap_or_default();
    let list: Vec<String> = serde_json::from_str(&raw).unwrap_or_default();
    list.iter().filter_map(|s| s.parse().ok()).collect()
}

/// The `iot_probes` setting (on when missing).
pub async fn probes_setting(pool: &SqlitePool) -> bool {
    crate::util_parse::switch_is_on(crate::snmp::store::get_setting(pool, PROBES_KEY).await.as_deref())
}

/// Whether probes may run: the setting and `OMNIA_IOT_PROBES` (on unless `off`).
pub async fn probes_enabled(pool: &SqlitePool) -> bool {
    crate::util_parse::switch_is_on(std::env::var(PROBES_ENV).ok().as_deref()) && probes_setting(pool).await
}

/// The devices of `iot_devices` with their open ports (`only_iot`: the IoT ones).
pub async fn load_devices(pool: &SqlitePool, only_iot: bool) -> Result<Vec<Device>, sqlx::Error> {
    if !db::schema_present(pool).await? {
        return Ok(Vec::new());
    }
    let rows: Vec<(i64, String, String, String, String, String, bool)> = sqlx::query_as(
        "SELECT rowid, mac, ip, category, vendor, model, is_iot FROM iot_devices WHERE (? = 0 OR is_iot = 1) ORDER BY mac LIMIT ?",
    )
    .bind(only_iot)
    .bind(MAX_DEVICES)
    .fetch_all(pool)
    .await?;
    let open: Vec<(String, String)> = sqlx::query_as("SELECT mac, key FROM iot_observations WHERE source = ? AND value = 'open'").bind(evidence::PORTS).fetch_all(pool).await?;
    let mut ports: HashMap<String, Vec<u16>> = HashMap::new();
    for (mac, key) in open {
        if let Some(port) = key.strip_prefix("port.").and_then(|p| p.parse().ok()) {
            ports.entry(mac).or_default().push(port);
        }
    }
    Ok(rows
        .into_iter()
        .map(|(rowid, mac, ip, category, vendor, model, is_iot)| {
            let mut p = ports.remove(&mac).unwrap_or_default();
            p.sort_unstable();
            Device { rowid, mac, ip, category, vendor, model, is_iot, ports: p }
        })
        .collect())
}

/// Whether a threat of `kind` for the device was written or changed in the last 7 days.
async fn raised_recently(pool: &SqlitePool, kind: &str, d: &Device) -> Result<bool, sqlx::Error> {
    let found: Option<i64> = sqlx::query_scalar(
        "SELECT 1 FROM Network_Threats WHERE threat_type = ? AND (UPPER(source_mac) = ? OR (COALESCE(source_mac, '') = '' AND source_ip = ?)) \
         AND COALESCE(updated_at, created_at) > datetime('now', ?) LIMIT 1",
    )
    .bind(kind)
    .bind(d.mac.to_uppercase())
    .bind(&d.ip)
    .bind(format!("-{REARM_SECS} seconds"))
    .fetch_optional(pool)
    .await?;
    Ok(found.is_some())
}

/// Records one Omnia IoT threat for `d`, once per device and kind in `REARM_SECS`. `None` when it
/// was not recorded (raised recently, or the device is on the safe-list).
pub async fn raise(ctx: &AppContext, d: &Device, kind: &str, severity: &str, details: String, msg: Msg) -> Result<Option<ThreatRecord>, sqlx::Error> {
    if raised_recently(&ctx.pool, kind, d).await? {
        return Ok(None);
    }
    let mac = Some(d.mac.to_uppercase()).filter(|m| crate::anomaly_incident::valid_mac(m).is_some());
    if ctx.threats.is_safe_target(Some(&d.ip), mac.as_deref()).await.0 {
        return Ok(None);
    }
    let threat = NewThreat {
        threat_type: kind.into(),
        source_ip: d.ip.clone(),
        source_mac: mac,
        details,
        details_msg: Some(msg),
        severity: severity.into(),
        hostname: Some(format!("IoT: {}", d.label())),
        // found by Omnia's own probe: never merged into another kind of threat (the safe-list is checked above)
        scan_finding: true,
        rearm_after_secs: Some(REARM_SECS),
        ..Default::default()
    };
    ctx.threats.record_threat(threat).await.map(Some)
}

fn joined<T: ToString>(items: &[T]) -> String {
    items.iter().map(ToString::to_string).collect::<Vec<_>>().join(", ")
}

/// Checks the two policy rules on one device; returns how many threats were recorded.
pub async fn check_device(ctx: &AppContext, d: &Device, iot_subnets: &[IpNet]) -> Result<usize, sqlx::Error> {
    let mut raised = 0;
    let exposed = exposed_ports(d);
    if !exposed.is_empty() {
        let device = d.label();
        let ports = joined(&exposed);
        let services = joined(&exposure(&exposed));
        let details = format!("Smart device {device} ({}) has risky services open: ports {ports} ({services}).", d.ip);
        let msg = Msg::new("iot.threat.exposed_service").with("device", device.as_str()).with("ports", ports.as_str()).with("services", services).with("ip", d.ip.as_str());
        raised += usize::from(raise(ctx, d, EXPOSED_SERVICE, "MEDIUM", details, msg).await?.is_some());
    }
    if d.is_iot && outside_iot_subnets(&d.ip, iot_subnets) {
        let device = d.label();
        let subnet = own_subnet(&d.ip);
        let wanted = joined(iot_subnets);
        let details = format!("Smart device {device} ({}) is in the network {subnet}, outside the IoT subnets ({wanted}).", d.ip);
        let msg = Msg::new("iot.threat.in_office_network").with("device", device.as_str()).with("subnet", subnet).with("iot_subnets", wanted).with("ip", d.ip.as_str());
        raised += usize::from(raise(ctx, d, IN_OFFICE_NETWORK, "LOW", details, msg).await?.is_some());
    }
    Ok(raised)
}

/// Checks the policy rules on every IoT device; returns how many threats were recorded.
pub async fn check_all(ctx: &AppContext) -> Result<usize, sqlx::Error> {
    let devices = load_devices(&ctx.pool, true).await?;
    if devices.is_empty() {
        return Ok(0);
    }
    let nets = subnets(&ctx.pool).await;
    let mut raised = 0;
    for d in &devices {
        raised += check_device(ctx, d, &nets).await?;
    }
    Ok(raised)
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    fn device(category: &str, is_iot: bool, ports: &[u16]) -> Device {
        Device {
            rowid: 1,
            mac: "aa:bb:cc:dd:ee:01".into(),
            ip: "192.168.1.20".into(),
            category: category.into(),
            vendor: String::new(),
            model: String::new(),
            is_iot,
            ports: ports.to_vec(),
        }
    }

    #[test]
    fn exposure_needs_an_iot_device_and_upnp_spares_routers() {
        assert_eq!(exposed_ports(&device("camera", true, &[23, 80, 554])), vec![23]);
        assert_eq!(exposed_ports(&device("tv_media", true, &[49152, 7547])), vec![49152, 7547]);
        assert!(exposed_ports(&device("router_ap", false, &[23, 7547, 49152])).is_empty());
        assert!(exposed_ports(&device("smart_plug_light", true, &[80, 1883])).is_empty());
        assert_eq!(exposure(&[23, 2323, 554, 1883, 8883, 80, 8080]), vec!["telnet", "rtsp", "mqtt", "mqtts", "http"]);
    }

    #[test]
    fn subnets_are_validated_and_normalised() {
        assert_eq!(parse_subnets(&[json!("192.168.50.7/24"), json!("192.168.50.0/24"), json!("fd00::1/64")]).unwrap(), vec!["192.168.50.0/24", "fd00::/64"]);
        assert_eq!(parse_subnets(&[json!("192.168.50.0/33")]).unwrap_err(), "192.168.50.0/33");
        assert_eq!(parse_subnets(&[json!("10.0.0.1")]).unwrap_err(), "10.0.0.1");
        assert_eq!(parse_subnets(&[json!(5)]).unwrap_err(), "5");
        assert!(parse_subnets(&vec![json!("10.0.0.0/8"); MAX_SUBNETS + 1]).is_err());
    }

    #[test]
    fn office_rule_is_off_without_subnets() {
        let nets: Vec<IpNet> = vec!["192.168.50.0/24".parse().unwrap()];
        assert!(outside_iot_subnets("192.168.1.20", &nets));
        assert!(!outside_iot_subnets("192.168.50.9", &nets));
        assert!(!outside_iot_subnets("192.168.1.20", &[]));
        assert_eq!(own_subnet("192.168.1.20"), "192.168.1.0/24");
    }

    #[test]
    fn devices_are_named_by_vendor_and_model_else_address() {
        assert_eq!(label("Hikvision", "DS-2CD2032-I", "10.0.0.5"), "Hikvision DS-2CD2032-I");
        assert_eq!(label("", "", "10.0.0.5"), "10.0.0.5");
    }
}
