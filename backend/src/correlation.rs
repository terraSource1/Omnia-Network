// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Salvatore Lombardo (TerraSource)
//! Root-cause analysis of disconnections, ported from src/core/correlation_engine.py:
//! `analyze_disconnection` (alias `analizza_disconnessione`), the alert rows in
//! `Allarmi_Rete` and `RootCauseAnalysisEngine.inspect_network_culprits`.
//! Alert texts are Python's, unchanged.

use crate::db_json::row_to_object;
use crate::host_identity::HostIdentity;
use crate::net_probe::ArpTable;
use crate::py_compat::isoformat;
use serde_json::{json, Map, Value};
use sqlx::SqliteConnection;
use std::collections::HashMap;

/// Device type or name words that mark a phone or tablet: sleeping is normal for them.
pub const MOBILE_MARKERS: [&str; 6] = ["smart", "mobil", "phone", "tablet", "ipad", "iphone"];
/// More than this many other troubled devices on the same AP blame the AP.
const AP_FAULT_THRESHOLD: usize = 2;
const FLAP_WINDOW_SECS: f64 = 300.0;
const FLAPS_FOR_ALERT: usize = 4;

pub fn is_mobile(device_type: &str, name: &str) -> bool {
    let (kind, name) = (device_type.to_lowercase(), name.to_lowercase());
    MOBILE_MARKERS.iter().any(|m| kind.contains(m) || name.contains(m))
}

fn now_iso() -> String {
    isoformat(chrono::Local::now().naive_local())
}

fn text(row: &Map<String, Value>, key: &str) -> Option<String> {
    match row.get(key) {
        Some(Value::String(s)) => Some(s.clone()),
        Some(Value::Null) | None => None,
        Some(other) => Some(other.to_string()),
    }
}

/// Python's `x or default` on a column.
fn text_or(row: &Map<String, Value>, key: &str, default: &str) -> String {
    text(row, key).filter(|s| !s.is_empty()).unwrap_or_else(|| default.to_string())
}

fn opt(value: &Option<String>) -> Value {
    value.clone().map(Value::from).unwrap_or(Value::Null)
}

/// Python's f-string of a possibly NULL column.
fn py_text(value: &Option<String>) -> String {
    value.clone().unwrap_or_else(|| "None".to_string())
}

fn truthy(value: Option<&Value>) -> bool {
    match value {
        Some(Value::Null) | None => false,
        Some(Value::Bool(b)) => *b,
        Some(Value::Number(n)) => n.as_f64().is_some_and(|f| f != 0.0),
        Some(Value::String(s)) => !s.is_empty(),
        Some(_) => true,
    }
}

/// An alert and whether Python broadcasts it (phones asleep are only returned).
pub struct Analysis {
    pub alert: Value,
    pub broadcast: bool,
}

async fn record_alert(conn: &mut SqliteConnection, mac: &str, name: Option<&str>, dept: &str, kind: &str, severity: &str, title: &str, message: &str) {
    let severity = if severity.eq_ignore_ascii_case("critical") { "Critical" } else { "Warning" };
    let done = sqlx::query(
        "INSERT INTO Allarmi_Rete (MAC_Address, Asset_Nome, Reparto, Tipo_Allarme, Severita, Messaggio, Dettagli, Risolto) \
         VALUES (?, ?, ?, ?, ?, ?, ?, 0)",
    )
    .bind(mac)
    .bind(name)
    .bind(dept)
    .bind(kind)
    .bind(severity)
    .bind(title)
    .bind(message)
    .execute(&mut *conn)
    .await;
    if let Err(e) = done {
        tracing::warn!("Could not register alert in Allarmi_Rete: {e}");
    }
}

/// `analyze_disconnection(terminal_mac)`: what took the device off the network.
pub async fn analyze_disconnection(conn: &mut SqliteConnection, host: &HostIdentity, terminal_mac: &str) -> Result<Analysis, sqlx::Error> {
    let asset = sqlx::query(
        "SELECT ID, Nome, Tipo_Dispositivo, Reparto, MAC_Address, IP_Address, Stato_Manutenzione, Ultimo_MAC_AP, \
         Ultimo_RSSI, Conflitto_IP_Rilevato FROM Asset_Hardware WHERE MAC_Address = ?",
    )
    .bind(terminal_mac)
    .fetch_optional(&mut *conn)
    .await?
    .map(|r| row_to_object(&r));

    let Some(asset) = asset else {
        let alert = json!({
            "type": "DEVICE_ALERT",
            "severity": "warning",
            "root_cause": "UNKNOWN_DEVICE",
            "timestamp": now_iso(),
            "mac_address": terminal_mac,
            "title": format!("Unknown Device Disconnected ({terminal_mac})"),
            "message": format!("No registered record found for MAC {terminal_mac}."),
            "action_required": "Verify device inventory registration in database.",
        });
        return Ok(Analysis { alert, broadcast: true });
    };

    let terminal_name = text(&asset, "Nome");
    let name = py_text(&terminal_name);
    // no department: none is invented, and the messages leave the brackets out (session 20c)
    let department = text(&asset, "Reparto").unwrap_or_default();
    let place = if department.is_empty() { String::new() } else { format!(" ({department})") };
    let device_type = text_or(&asset, "Tipo_Dispositivo", "Hardware");
    let last_ap = text(&asset, "Ultimo_MAC_AP").filter(|s| !s.is_empty());
    let ip = text(&asset, "IP_Address").unwrap_or_default();
    let has_conflict = truthy(asset.get("Conflitto_IP_Rilevato"));

    let gateway_hijack = ip == host.gateway_ip
        && host.gateway_mac.as_deref().is_some_and(|gw| !gw.is_empty() && terminal_mac.to_uppercase() != gw.to_uppercase());
    if gateway_hijack {
        let gw = &host.gateway_ip;
        let alert = json!({
            "type": "NETWORK_ALERT",
            "severity": "critical",
            "root_cause": "GATEWAY_IP_HIJACK",
            "timestamp": now_iso(),
            "mac_address": terminal_mac,
            "terminal_name": terminal_name,
            "reparto": department,
            "tipo_dispositivo": device_type,
            "title": format!("🚨 CRITICAL NETWORK OUTAGE: {name} occupies Gateway IP ({gw})!"),
            "message": format!("Device '{name}'{place} is causing a severe network outage by hijacking the Default Gateway IP ({gw})!"),
            "action_required": format!("Immediately disconnect device '{name}' from the network or switch IP address to DHCP."),
        });
        record_alert(conn, terminal_mac, terminal_name.as_deref(), &department, "Gateway Hijack Outage", "Critical", alert["title"].as_str().unwrap_or_default(), alert["message"].as_str().unwrap_or_default()).await;
        return Ok(Analysis { alert, broadcast: true });
    }

    if has_conflict {
        let alert = json!({
            "type": "DEVICE_ALERT",
            "severity": "warning",
            "root_cause": "IP_CONFLICT",
            "timestamp": now_iso(),
            "mac_address": terminal_mac,
            "terminal_name": terminal_name,
            "reparto": department,
            "tipo_dispositivo": device_type,
            "title": format!("⚠️ IP Conflict Detected: {name} ({ip})"),
            "message": format!("Device '{name}'{place} has an IP address conflict on {ip}. This causes connection drops and instability."),
            "action_required": "Inspect static IP addresses in the subnet and resolve the duplicate assignment.",
        });
        record_alert(conn, terminal_mac, terminal_name.as_deref(), &department, "IP Conflict", "Warning", alert["title"].as_str().unwrap_or_default(), alert["message"].as_str().unwrap_or_default()).await;
        return Ok(Analysis { alert, broadcast: true });
    }

    if is_mobile(&device_type, &name) {
        tracing::info!("Mobile device {name} ({terminal_mac}) disconnected: treated as power-saving standby, alert suppressed.");
        let alert = json!({
            "type": "DEVICE_INFO",
            "severity": "info",
            "root_cause": "MOBILE_SLEEP_STANDBY",
            "timestamp": now_iso(),
            "mac_address": terminal_mac,
            "terminal_name": terminal_name,
            "reparto": department,
            "tipo_dispositivo": device_type,
            "title": format!("📱 {name} (Standby)"),
            "message": format!("Il dispositivo mobile '{name}' è entrato in modalità risparmio energetico/standby."),
            "action_required": "Nessuna azione richiesta.",
        });
        return Ok(Analysis { alert, broadcast: false });
    }

    let Some(last_ap) = last_ap else {
        let alert = json!({
            "type": "DEVICE_ALERT",
            "severity": "warning",
            "root_cause": "DEVICE_DISCONNECTION",
            "timestamp": now_iso(),
            "mac_address": terminal_mac,
            "terminal_name": terminal_name,
            "reparto": department,
            "tipo_dispositivo": device_type,
            "title": format!("⚠️ DEVICE ALERT: {name} Disconnected"),
            "message": format!("Device '{name}'{place} disconnected (no Access Point registered in memory)."),
            "action_required": "Inspect network adapter status and wireless coverage.",
        });
        record_alert(conn, terminal_mac, terminal_name.as_deref(), &department, "Connection Loss", "Warning", alert["title"].as_str().unwrap_or_default(), alert["message"].as_str().unwrap_or_default()).await;
        return Ok(Analysis { alert, broadcast: true });
    };

    let ap = sqlx::query("SELECT MAC_AP, Nome_Fisico, Zona, Stato FROM Access_Points WHERE MAC_AP = ?")
        .bind(&last_ap)
        .fetch_optional(&mut *conn)
        .await?
        .map(|r| row_to_object(&r));
    let (ap_name_json, ap_zone_json) = match &ap {
        Some(ap) => (opt(&text(ap, "Nome_Fisico")), opt(&text(ap, "Zona"))),
        None => (json!(last_ap), json!("Undefined Zone")),
    };
    let (ap_name, ap_zone) = (crate::py_compat::py_str(&ap_name_json), crate::py_compat::py_str(&ap_zone_json));

    // Other devices on the same AP that are down or at a critical signal now or in the last 5 minutes
    let others: Vec<(String, Option<String>)> = sqlx::query_as(
        "SELECT DISTINCT a.MAC_Address, a.Nome FROM Asset_Hardware a \
         WHERE a.Ultimo_MAC_AP = ? AND a.MAC_Address != ? AND ( \
             a.Stato_Connessione = 'Disconnesso' OR a.Ultimo_RSSI <= -80 OR a.MAC_Address IN ( \
                 SELECT l.MAC_Address FROM Log_Rete_Terminali l WHERE l.MAC_AP = ? AND l.MAC_Address != ? \
                   AND datetime(l.Timestamp) >= datetime('now', '-5 minutes') \
                   AND (l.Stato = 'Disconnesso' OR l.Potenza_Segnale <= -80)))",
    )
    .bind(&last_ap)
    .bind(terminal_mac)
    .bind(&last_ap)
    .bind(terminal_mac)
    .fetch_all(&mut *conn)
    .await?;
    let other_names: Vec<String> = others.iter().map(|(_, n)| py_text(n)).collect();
    let other_names_json: Vec<Value> = others.iter().map(|(_, n)| n.clone().map(Value::from).unwrap_or(Value::Null)).collect();

    let alert = if others.len() > AP_FAULT_THRESHOLD {
        sqlx::query("UPDATE Access_Points SET Stato = 'Sovraccarico' WHERE MAC_AP = ?").bind(&last_ap).execute(&mut *conn).await?;
        let shown = other_names.iter().take(3).cloned().collect::<Vec<_>>().join(", ");
        let more = if other_names.len() > 3 { "..." } else { "" };
        json!({
            "type": "NETWORK_ALERT",
            "severity": "critical",
            "root_cause": "AP_OVERLOAD_OR_FAULT",
            "timestamp": now_iso(),
            "mac_ap": last_ap,
            "ap_name": ap_name_json,
            "ap_zona": ap_zone_json,
            "mac_address": terminal_mac,
            "terminal_name": terminal_name,
            "affected_count": others.len() + 1,
            "other_devices": other_names_json,
            "title": format!("🚨 NETWORK ALERT: Access Point '{ap_name}' overloaded or faulty!"),
            "message": format!("Detected {} devices disconnected or with critical signal on antenna '{ap_name}' (Zone: {ap_zone}). Impacted devices: {name}, {shown}{more}.", others.len() + 1),
            "action_required": "Promptly inspect the Access Point and floor switch.",
        })
    } else {
        json!({
            "type": "DEVICE_ALERT",
            "severity": "warning",
            "root_cause": "DEVICE_DISCONNECTION",
            "timestamp": now_iso(),
            "mac_ap": last_ap,
            "ap_name": ap_name_json,
            "ap_zona": ap_zone_json,
            "mac_address": terminal_mac,
            "terminal_name": terminal_name,
            "reparto": department,
            "tipo_dispositivo": device_type,
            "title": format!("⚠️ DEVICE ALERT: {name}"),
            "message": format!("Device '{name}'{place} has antenna hardware fault or entered a radio dead zone (AP: {ap_name})."),
            "action_required": "Inspect the device's antenna cabling or check whether it entered a shielded area.",
        })
    };
    let kind = if alert["type"] == "NETWORK_ALERT" { "Access Point Overload" } else { "Connection Loss" };
    let severity = alert["severity"].as_str().unwrap_or_default().to_string();
    record_alert(conn, terminal_mac, terminal_name.as_deref(), &department, kind, &severity, alert["title"].as_str().unwrap_or_default(), alert["message"].as_str().unwrap_or_default()).await;
    Ok(Analysis { alert, broadcast: true })
}

/// Recent link transitions per MAC, in first-seen order (Python's `_flap_history` dict).
#[derive(Default)]
pub struct FlapHistory {
    entries: Vec<(String, Vec<f64>)>,
    index: HashMap<String, usize>,
}

impl FlapHistory {
    /// Records a transition and returns how many happened in the last 5 minutes.
    pub fn record(&mut self, mac: &str, now: f64) -> usize {
        let at = *self.index.entry(mac.to_string()).or_insert_with(|| {
            self.entries.push((mac.to_string(), Vec::new()));
            self.entries.len() - 1
        });
        let history = &mut self.entries[at].1;
        history.push(now);
        history.retain(|t| now - t <= 600.0);
        let excess = history.len().saturating_sub(10);
        history.drain(..excess);
        history.iter().filter(|t| now - **t <= FLAP_WINDOW_SECS).count()
    }

    fn iter(&self) -> impl Iterator<Item = (&str, &[f64])> {
        self.entries.iter().map(|(mac, h)| (mac.as_str(), h.as_slice()))
    }
}

pub fn is_flapping(recent: usize) -> bool {
    recent >= FLAPS_FOR_ALERT
}

/// `inspect_network_culprits`: hardware that is causing drops right now (gateway hijack,
/// duplicate or stolen IPs, flapping fixed devices).
pub async fn inspect_network_culprits(
    conn: &mut SqliteConnection,
    host: &HostIdentity,
    arp: &ArpTable,
    flaps: &FlapHistory,
    now: f64,
) -> Result<Vec<Value>, sqlx::Error> {
    let mut culprits = Vec::new();
    let gw_ip = &host.gateway_ip;
    // Python reads the gateway's MAC from /proc/net/arp on every call, the same table
    // `arp` comes from, so the two only differ when the table is replaced in between.
    // A cached MAC would raise false alarms for a while after a router swap or failover.
    let gateway_mac = arp.get(gw_ip).filter(|m| !m.is_empty());
    if let (Some(detected), Some(gw_mac)) = (arp.get(gw_ip), gateway_mac) {
        let detected = detected.to_uppercase();
        if detected != gw_mac.to_uppercase() {
            let row: Option<(Option<String>, Option<String>)> =
                sqlx::query_as("SELECT Nome, Reparto FROM Asset_Hardware WHERE MAC_Address = ?").bind(&detected).fetch_optional(&mut *conn).await?;
            let (shown, name, dept) = match row {
                Some((n, d)) => (py_text(&n), n.map(Value::from).unwrap_or(Value::Null), d.map(Value::from).unwrap_or(Value::Null)),
                None => (format!("Unmanaged Device ({detected})"), json!(format!("Unmanaged Device ({detected})")), json!("Netzwerk")),
            };
            let name_text = shown;
            culprits.push(json!({
                "culprit_mac": detected,
                "culprit_name": name,
                "culprit_dept": dept,
                "incident_type": "GATEWAY_HIJACK",
                "severity": "CRITICAL",
                "conflicted_ip": gw_ip,
                "impact": "The entire local network and internet access are compromised. The device has hijacked the Default Gateway IP!",
                "action_required": format!("Immediately isolate {name_text} ({detected}) or reconfigure network adapter to automatic DHCP."),
            }));
        }
    }

    let ap_macs: Vec<String> = sqlx::query_as::<_, (Option<String>,)>("SELECT MAC_AP FROM Access_Points")
        .fetch_all(&mut *conn)
        .await?
        .into_iter()
        .map(|(m,)| m.unwrap_or_default().to_uppercase())
        .collect();
    let assets: Vec<(String, String, Option<String>, Option<String>)> = sqlx::query_as(
        "SELECT COALESCE(MAC_Address, ''), IP_Address, Nome, Reparto FROM Asset_Hardware WHERE IP_Address IS NOT NULL AND IP_Address != ''",
    )
    .fetch_all(&mut *conn)
    .await?;

    // addresses in first-seen order, like Python's dict
    let mut by_ip: Vec<(&str, Vec<usize>)> = Vec::new();
    let mut slot: HashMap<&str, usize> = HashMap::new();
    for (i, (_, ip, _, _)) in assets.iter().enumerate() {
        match slot.get(ip.as_str()) {
            Some(&at) => by_ip[at].1.push(i),
            None => {
                slot.insert(ip.as_str(), by_ip.len());
                by_ip.push((ip.as_str(), vec![i]));
            }
        }
    }
    for (ip, list) in &by_ip {
        if list.len() > 1 {
            let (first, last) = (&assets[list[0]], &assets[*list.last().unwrap()]);
            culprits.push(json!({
                "culprit_mac": last.0,
                "culprit_name": last.2,
                "culprit_dept": last.3,
                "incident_type": "DUPLICATE_IP",
                "severity": "HIGH",
                "conflicted_ip": ip,
                "impact": format!("Duplicate IP conflict between '{}' and '{}' on IP address {ip}. Causes dropouts and intermittent flapping.", py_text(&first.2), py_text(&last.2)),
                "action_required": "Assign a unique static IP or configure DHCP on one of the devices.",
            }));
        }
    }

    for (mac, ip, name, _) in &assets {
        let Some(active) = arp.get(ip) else { continue };
        let active = active.to_uppercase();
        if active == mac.to_uppercase() || ap_macs.contains(&active) {
            continue;
        }
        let rogue: Option<(Option<String>, Option<String>)> =
            sqlx::query_as("SELECT Nome, Reparto FROM Asset_Hardware WHERE MAC_Address = ?").bind(&active).fetch_optional(&mut *conn).await?;
        let rogue_name = match &rogue {
            Some((n, _)) => py_text(n),
            None => format!("Unknown Device ({active})"),
        };
        let rogue_dept = match rogue {
            Some((_, d)) => d.map(Value::from).unwrap_or(Value::Null),
            None => json!("Unknown"),
        };
        let victim = py_text(name);
        culprits.push(json!({
            "culprit_mac": active,
            "culprit_name": rogue_name,
            "culprit_dept": rogue_dept,
            "victim_mac": mac.to_uppercase(),
            "victim_name": name,
            "incident_type": "IP_COLLISION",
            "severity": "HIGH",
            "conflicted_ip": ip,
            "impact": format!("Device '{rogue_name}' ({active}) occupied IP {ip} belonging to '{victim}', causing disconnection."),
            "action_required": format!("Verify IP address of '{rogue_name}' and release the conflicted IP."),
        }));
    }

    for (mac, history) in flaps.iter() {
        let recent = history.iter().filter(|t| now - **t <= FLAP_WINDOW_SECS).count();
        if !is_flapping(recent) {
            continue;
        }
        let row: Option<(Option<String>, Option<String>, Option<String>)> =
            sqlx::query_as("SELECT Nome, Reparto, Tipo_Dispositivo FROM Asset_Hardware WHERE MAC_Address = ?").bind(mac).fetch_optional(&mut *conn).await?;
        let Some((name, dept, kind)) = row else { continue };
        let display = py_text(&name);
        if is_mobile(kind.as_deref().unwrap_or(""), name.as_deref().unwrap_or("")) {
            continue;
        }
        culprits.push(json!({
            "culprit_mac": mac,
            "culprit_name": name,
            "culprit_dept": dept,
            "incident_type": "HARDWARE_FLAPPING",
            "severity": "MEDIUM",
            "conflicted_ip": "",
            "impact": format!("Fixed device '{display}' shows unstable connection ({recent} flaps in 5 min)."),
            "action_required": "Inspect RJ45 Ethernet patch cable, wall socket, or power supply stability.",
        }));
    }
    Ok(culprits)
}

#[cfg(test)]
mod tests {
    use super::*;
    use sqlx::Connection;

    async fn db() -> SqliteConnection {
        let mut conn = SqliteConnection::connect("sqlite::memory:").await.unwrap();
        for sql in [
            "CREATE TABLE Asset_Hardware (ID INTEGER PRIMARY KEY, Nome TEXT, Tipo_Dispositivo TEXT, Reparto TEXT, MAC_Address TEXT, IP_Address TEXT, \
             Stato_Manutenzione TEXT, Stato_Connessione TEXT, Ultimo_MAC_AP TEXT, Ultimo_RSSI INTEGER, Conflitto_IP_Rilevato INTEGER DEFAULT 0)",
            "CREATE TABLE Access_Points (MAC_AP TEXT PRIMARY KEY, Nome_Fisico TEXT, Zona TEXT, Stato TEXT)",
            "CREATE TABLE Log_Rete_Terminali (ID INTEGER PRIMARY KEY, MAC_Address TEXT, MAC_AP TEXT, Potenza_Segnale INTEGER, Timestamp TIMESTAMP DEFAULT CURRENT_TIMESTAMP, Stato TEXT)",
            "CREATE TABLE Allarmi_Rete (ID INTEGER PRIMARY KEY, MAC_Address TEXT, Asset_Nome TEXT, Reparto TEXT, Tipo_Allarme TEXT, Severita TEXT, Messaggio TEXT, Dettagli TEXT, Risolto INTEGER)",
            "INSERT INTO Access_Points VALUES ('AP1', 'Antenna Nord', 'Halle 2', 'Online')",
        ] {
            sqlx::query(sql).execute(&mut conn).await.unwrap();
        }
        conn
    }

    fn host() -> HostIdentity {
        HostIdentity { gateway_ip: "10.0.0.1".into(), gateway_mac: Some("GG:GG:GG:GG:GG:GG".into()), ..Default::default() }
    }

    async fn add(conn: &mut SqliteConnection, mac: &str, name: &str, kind: &str, ip: &str, stato: &str, ap: Option<&str>) {
        sqlx::query("INSERT INTO Asset_Hardware (Nome, Tipo_Dispositivo, Reparto, MAC_Address, IP_Address, Stato_Connessione, Ultimo_MAC_AP, Ultimo_RSSI) VALUES (?, ?, NULL, ?, ?, ?, ?, -60)")
            .bind(name).bind(kind).bind(mac).bind(ip).bind(stato).bind(ap).execute(&mut *conn).await.unwrap();
    }

    async fn alarms(conn: &mut SqliteConnection) -> Vec<(String, String)> {
        sqlx::query_as("SELECT Tipo_Allarme, Severita FROM Allarmi_Rete ORDER BY ID").fetch_all(conn).await.unwrap()
    }

    #[tokio::test]
    async fn root_causes_in_python_order() {
        let mut conn = db().await;
        add(&mut conn, "M1", "Terminal 1", "Terminale", "10.0.0.1", "Disconnesso", Some("AP1")).await;
        let a = analyze_disconnection(&mut conn, &host(), "M1").await.unwrap();
        assert_eq!(a.alert["root_cause"], "GATEWAY_IP_HIJACK");
        assert_eq!(a.alert["reparto"], "", "no department is invented");
        assert_eq!(a.alert["message"], "Device 'Terminal 1' is causing a severe network outage by hijacking the Default Gateway IP (10.0.0.1)!");

        add(&mut conn, "M2", "Tablet Lager", "Hardware", "10.0.0.2", "Disconnesso", Some("AP1")).await;
        let a = analyze_disconnection(&mut conn, &host(), "M2").await.unwrap();
        assert_eq!((a.alert["root_cause"].as_str(), a.broadcast), (Some("MOBILE_SLEEP_STANDBY"), false));

        add(&mut conn, "M3", "Scanner 3", "Scanner", "10.0.0.3", "Disconnesso", None).await;
        let a = analyze_disconnection(&mut conn, &host(), "M3").await.unwrap();
        assert_eq!(a.alert["title"], "⚠️ DEVICE ALERT: Scanner 3 Disconnected");

        let a = analyze_disconnection(&mut conn, &host(), "NOPE").await.unwrap();
        assert_eq!(a.alert["root_cause"], "UNKNOWN_DEVICE");
        assert_eq!(alarms(&mut conn).await, vec![("Gateway Hijack Outage".into(), "Critical".into()), ("Connection Loss".into(), "Warning".into())]);
    }

    #[tokio::test]
    async fn a_stored_department_is_named_in_the_message() {
        let mut conn = db().await;
        sqlx::query("INSERT INTO Asset_Hardware (Nome, Tipo_Dispositivo, Reparto, MAC_Address, IP_Address, Stato_Connessione) VALUES ('PC 9', 'PC', 'Office', 'D9', '10.0.3.9', 'Disconnesso')")
            .execute(&mut conn)
            .await
            .unwrap();
        let a = analyze_disconnection(&mut conn, &host(), "D9").await.unwrap();
        assert_eq!(a.alert["reparto"], "Office");
        assert_eq!(a.alert["message"], "Device 'PC 9' (Office) disconnected (no Access Point registered in memory).");
    }

    #[tokio::test]
    async fn three_troubled_neighbours_blame_the_access_point() {
        let mut conn = db().await;
        add(&mut conn, "T0", "Terminal 0", "Terminale", "10.0.1.10", "Disconnesso", Some("AP1")).await;
        let a = analyze_disconnection(&mut conn, &host(), "T0").await.unwrap();
        assert_eq!(a.alert["root_cause"], "DEVICE_DISCONNECTION");
        assert_eq!(a.alert["message"], "Device 'Terminal 0' has antenna hardware fault or entered a radio dead zone (AP: Antenna Nord).");
        for i in 1..=4 {
            add(&mut conn, &format!("T{i}"), &format!("Terminal {i}"), "Terminale", &format!("10.0.1.{i}"), "Disconnesso", Some("AP1")).await;
        }
        let a = analyze_disconnection(&mut conn, &host(), "T0").await.unwrap();
        assert_eq!(a.alert["root_cause"], "AP_OVERLOAD_OR_FAULT");
        assert_eq!(a.alert["affected_count"], 5);
        assert!(a.alert["message"].as_str().unwrap().ends_with("Impacted devices: Terminal 0, Terminal 1, Terminal 2, Terminal 3...."));
        let stato: (String,) = sqlx::query_as("SELECT Stato FROM Access_Points").fetch_one(&mut conn).await.unwrap();
        assert_eq!(stato.0, "Sovraccarico");
    }

    #[tokio::test]
    async fn culprits_duplicate_and_stolen_addresses() {
        let mut conn = db().await;
        add(&mut conn, "AA:01", "Uno", "PC", "10.0.2.1", "Connesso", None).await;
        add(&mut conn, "AA:02", "Due", "PC", "10.0.2.1", "Connesso", None).await;
        add(&mut conn, "AA:03", "Tre", "PC", "10.0.2.3", "Connesso", None).await;
        let mut arp = ArpTable::default();
        arp.insert("10.0.2.3".into(), "BB:99".into());
        arp.insert("10.0.0.1".into(), "EV:IL".into());
        let mut flaps = FlapHistory::default();
        for t in 0..4 {
            flaps.record("AA:03", 1000.0 + t as f64);
        }
        let found = inspect_network_culprits(&mut conn, &host(), &arp, &flaps, 1010.0).await.unwrap();
        let kinds: Vec<&str> = found.iter().map(|c| c["incident_type"].as_str().unwrap()).collect();
        // the gateway's MAC comes from the same table, as in Python: no hijack from a stale cache
        assert_eq!(kinds, vec!["DUPLICATE_IP", "IP_COLLISION", "HARDWARE_FLAPPING"]);
        assert_eq!(found[0]["impact"], "Duplicate IP conflict between 'Uno' and 'Due' on IP address 10.0.2.1. Causes dropouts and intermittent flapping.");
        assert_eq!(found[1]["culprit_name"], "Unknown Device (BB:99)");
        assert_eq!(found[2]["impact"], "Fixed device 'Tre' shows unstable connection (4 flaps in 5 min).");
    }

    #[test]
    fn flap_history_keeps_ten_entries_within_ten_minutes() {
        let mut flaps = FlapHistory::default();
        for t in 0..15 {
            flaps.record("X", t as f64);
        }
        assert_eq!(flaps.entries[0].1.len(), 10);
        assert_eq!(flaps.record("X", 1000.0), 1);
    }
}
