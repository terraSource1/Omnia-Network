// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Salvatore Lombardo (TerraSource)
//! Network monitoring routes of src/routers/it_assets.py: telemetry, on-demand ping
//! cycles, LAN scans, the disconnection list, single-host ping and the devices on the
//! network that are not in the inventory yet.

use crate::auth_routes::detail;
use crate::context::AppContext;
use crate::db_json::row_to_object;
use crate::net_probe;
use crate::network_monitor;
use crate::network_scanner;
use crate::py_compat::{internal_server_error, round};
use crate::scope::Scope;
use crate::validation::{optional, parse_body, parse_params, required, text, Field, Kind};
use axum::body::Bytes;
use axum::extract::{ConnectInfo, Path, Query, State};
use axum::http::{HeaderMap, StatusCode};
use axum::response::{IntoResponse, Response};
use axum::Json;
use regex::Regex;
use serde_json::{json, Value};
use std::collections::{HashMap, HashSet};
use std::net::Ipv4Addr;
use std::sync::LazyLock;

const TELEMETRY_FIELDS: [Field; 4] =
    [required("MAC_Address"), optional("MAC_AP"), Field::int("Potenza_Segnale").or("null").nullable(), optional("Stato")];
const SCAN_FIELDS: [Field; 2] = [optional("subnet"), required("mode").or("\"standard\"").nullable()];
const DISCOVERY_LOG: &str = "hardware_scoperti.log";
/// Lines of the discovery log read for the unregistered list (the newest ones).
const DISCOVERY_LOG_TAIL: usize = 200;

static DOTTED_QUAD: LazyLock<Regex> = LazyLock::new(|| Regex::new(r"^\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3}$").unwrap());
static DISCOVERY_LINE: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(
        r"\[(.*?)\]\s+(?:NUOVO HARDWARE RILEVATO IN RETE|NEW HARDWARE DETECTED ON NETWORK):\s+IP=([\d\.]+)\s+\|\s+MAC=([0-9A-Fa-f:]+)\s+\|\s+Vendor='(.*?)'\s+\|\s+Hostname='(.*?)'\s+\|\s+(?:Suggerito|Suggested):\s+'(.*?)'\s*\((.*?)\)",
    )
    .unwrap()
});

/// FastAPI's answer to a missing required body.
fn missing_body() -> Response {
    crate::validation::unprocessable_errors(vec![json!({ "type": "missing", "loc": ["body"], "msg": "Field required", "input": null })])
}

pub async fn telemetry(State(ctx): State<AppContext>, body: Bytes) -> Response {
    if body.trim_ascii().is_empty() || body.trim_ascii() == b"null" {
        return missing_body();
    }
    let p = match parse_body(&body, &TELEMETRY_FIELDS) {
        Ok(p) => p,
        Err(response) => return response,
    };
    let mac = text(&p, "MAC_Address");
    let (ap, signal, state) = (p["MAC_AP"].as_str().map(str::to_string), p["Potenza_Segnale"].as_i64(), p["Stato"].as_str().map(str::to_string));
    let task_mac = mac.clone();
    let work = tokio::spawn(async move { network_monitor::process_telemetry(&ctx, &task_mac, ap.as_deref(), signal, state.as_deref()).await });
    match work.await.unwrap_or_else(|e| Err(sqlx::Error::Protocol(format!("telemetry task aborted: {e}")))) {
        Ok(Some(result)) => Json(result).into_response(),
        Ok(None) => detail(StatusCode::NOT_FOUND, format!("Asset {mac} not registered")),
        Err(e) => {
            tracing::error!("telemetry failed: {e}");
            internal_server_error()
        }
    }
}

pub async fn ping_now(State(ctx): State<AppContext>) -> Response {
    let results = network_monitor::run_pinger_cycle(&ctx, false).await;
    Json(json!({ "status": "success", "results": results })).into_response()
}

pub async fn pinger_run(State(ctx): State<AppContext>) -> Response {
    let result = network_monitor::run_pinger_cycle(&ctx, true).await;
    Json(json!({ "status": "success", "result": result })).into_response()
}

pub async fn scan_network(
    State(ctx): State<AppContext>,
    ConnectInfo(peer): ConnectInfo<std::net::SocketAddr>,
    headers: HeaderMap,
    body: Bytes,
) -> Response {
    let trimmed = body.trim_ascii();
    let payload = if trimmed.is_empty() || trimmed == b"null" {
        None
    } else {
        match parse_body(&body, &SCAN_FIELDS) {
            Ok(p) => Some(p),
            Err(response) => return response,
        }
    };
    let subnet = payload.as_ref().and_then(|p| p["subnet"].as_str().map(str::to_string));
    let mode = payload.as_ref().and_then(|p| p["mode"].as_str()).filter(|m| !m.is_empty()).unwrap_or("standard").to_string();
    // the history row names who started it: the session's user (or "local console")
    let author = crate::security_routes::current_user(&ctx, peer, &headers, "/api/it-assets/scan-network").await;
    // its own task: a client that gives up does not cut the scan between its history row and its events
    let scan = tokio::spawn(async move { network_scanner::scan_local_network(&ctx, subnet.as_deref(), &mode, "manual", &author).await });
    match scan.await {
        Ok(result) => Json(result).into_response(),
        Err(e) => {
            tracing::error!("LAN scan aborted: {e}");
            internal_server_error()
        }
    }
}

/// The most rows the disconnection list returns.
const DISCONNECTIONS_MAX: i64 = 1000;

pub async fn disconnections(State(ctx): State<AppContext>, scope: Scope, Query(params): Query<HashMap<String, String>>) -> Response {
    let fields = [Field::int("limit").or("100"), Field::int("check_now").kind(Kind::Bool).or("false")];
    let p = match parse_params(&params, &fields, "query") {
        Ok(p) => p,
        Err(response) => return response,
    };
    if p["check_now"].as_bool() == Some(true) {
        network_monitor::run_pinger_cycle(&ctx, true).await;
    }
    // a negative limit is "all rows" to SQLite: both it and anything above the cap get the cap
    let limit = p["limit"].as_i64().filter(|l| (0..=DISCONNECTIONS_MAX).contains(l)).unwrap_or(DISCONNECTIONS_MAX);
    match disconnection_overview(&ctx, &scope, limit).await {
        Ok(v) => Json(v).into_response(),
        Err(e) => {
            tracing::error!("disconnection list failed: {e}");
            internal_server_error()
        }
    }
}

async fn disconnection_overview(ctx: &AppContext, scope: &Scope, limit: i64) -> Result<Value, sqlx::Error> {
    let events_scope = scope.by_mac("MAC_Address");
    // every column: the drop with its online time before it, and (session 4d) when the device
    // answered again and how long it was offline (`Data_Riconnessione`, `Durata_Offline_Secondi`,
    // NULL while it is still down); a database from before those columns lists the rest
    let sql = format!("SELECT * FROM Log_Disconnessioni_Muletti WHERE 1=1{} ORDER BY ID DESC LIMIT ?", events_scope.sql);
    let rows = events_scope.bind(sqlx::query(&sql)).bind(limit).fetch_all(&ctx.pool).await?;
    let events: Vec<Value> = rows.iter().map(|r| Value::Object(row_to_object(r))).collect();
    let sql = format!(
        "SELECT COUNT(*) as total_events, COUNT(DISTINCT MAC_Address) as affected_vehicles, AVG(Durata_Online_Secondi) as avg_uptime_sec \
         FROM Log_Disconnessioni_Muletti WHERE 1=1{}",
        events_scope.sql
    );
    let stats = row_to_object(&events_scope.bind(sqlx::query(&sql)).fetch_one(&ctx.pool).await?);
    let hw = scope.hardware("a");
    let sql = format!(
        "SELECT ID, Nome, Tipo_Dispositivo, Reparto, MAC_Address, IP_Address, Stato_Connessione, Connesso_Da, \
         Tempo_Online_Pre_Errore, Conteggio_Disconnessioni, Ultima_Disconnessione, Ultimo_MAC_AP, Latenza_ms, \
         Porta_Servizio_Stato, Dettaglio_Servizio, Conflitto_IP_Rilevato FROM Asset_Hardware a \
         WHERE Stato_Manutenzione != 'Dismesso'{} ORDER BY Nome ASC",
        hw.sql
    );
    let rows = hw.bind(sqlx::query(&sql)).fetch_all(&ctx.pool).await?;
    let vehicles: Vec<Value> = rows.iter().map(|r| Value::Object(row_to_object(r))).collect();
    // `round(avg or 0, 1)`: an empty log keeps the integer 0
    let average = match stats.get("avg_uptime_sec").and_then(Value::as_f64) {
        Some(avg) if avg != 0.0 => json!(round(avg, 1)),
        _ => json!(0),
    };
    let or_zero = |k: &str| stats.get(k).filter(|v| crate::py_compat::truthy(v)).cloned().unwrap_or(json!(0));
    Ok(json!({
        "status": "success",
        "total_disconnections": or_zero("total_events"),
        "affected_vehicles": or_zero("affected_vehicles"),
        "avg_uptime_sec": average,
        // the history keeps this many days (the counters above count only those)
        "retention_days": network_monitor::RETENTION_DAYS,
        "disconnections": events,
        "vehicles": vehicles,
    }))
}

/// Pings one host given as an IPv4 address, or as the MAC or name of an inventory device.
/// Only an address that parses as IPv4 reaches `ping` (Python also let 999.1.1.1 through).
pub async fn ping_single(State(ctx): State<AppContext>, Path(target): Path<String>) -> Response {
    let mut ip = target.trim().to_string();
    let (mut mac, mut device) = (json!(""), json!(""));
    if target.contains(':') || target.contains('-') || !DOTTED_QUAD.is_match(&target) {
        let row: Result<Option<(Option<String>, Option<String>, Option<String>)>, _> = sqlx::query_as(
            "SELECT IP_Address, MAC_Address, Nome FROM Asset_Hardware WHERE LOWER(MAC_Address) = LOWER(?) OR LOWER(Nome) = LOWER(?) LIMIT 1",
        )
        .bind(&target)
        .bind(&target)
        .fetch_optional(&ctx.pool)
        .await;
        match row {
            Ok(Some((Some(found), found_mac, name))) if !found.is_empty() => {
                ip = found;
                mac = found_mac.map(Value::from).unwrap_or(Value::Null);
                device = name.map(Value::from).unwrap_or(Value::Null);
            }
            Ok(_) => {}
            Err(e) => {
                tracing::error!("ping-single lookup failed: {e}");
                return internal_server_error();
            }
        }
    }
    if ip.parse::<Ipv4Addr>().is_err() {
        return Json(json!({ "status": "error", "online": false, "rtt_ms": 0.0, "message": "Indirizzo IP non valido o non assegnato" }))
            .into_response();
    }
    let outcome = net_probe::ping_host(&ip).await;
    Json(json!({
        "status": "success",
        "target": target,
        "ip": ip,
        "mac": mac,
        "device_name": device,
        "online": outcome.online,
        "rtt_ms": outcome.rtt_ms,
        "timestamp": chrono::Local::now().format("%Y-%m-%d %H:%M:%S").to_string(),
    }))
    .into_response()
}

/// The scanner's placeholder vendor texts (German, or Italian in old log lines): no vendor known.
const PLACEHOLDER_VENDORS: [&str; 7] = [
    "Netzwerkgerät",
    "Netzwerkgerät (Ethernet/WLAN)",
    "Dispositivo di Rete",
    "Dispositivo di Rete Ethernet/WiFi",
    "Dispositivo LAN",
    "Network Device / Mobile",
    "Unbekannter Hersteller",
];

/// `hardware_type.<slug>` of a stored type code (as `hardware_triage::catalogue`), for the pages to translate.
fn type_key(kind: &str) -> Option<String> {
    let mut slug = String::new();
    for c in kind.trim().to_lowercase().chars() {
        if c.is_ascii_alphanumeric() {
            slug.push(c);
        } else if !slug.is_empty() && !slug.ends_with('_') {
            slug.push('_');
        }
    }
    let slug = slug.trim_end_matches('_');
    (!slug.is_empty()).then(|| format!("hardware_type.{slug}"))
}

#[derive(Default)]
struct Known {
    macs: HashSet<String>,
    ips: HashSet<String>,
    excepted_macs: HashSet<String>,
    excepted_ips: HashSet<String>,
    /// sorted into IoT, OT or SNMP (session 19h, `hardware_triage`)
    sorted_macs: HashSet<String>,
}

impl Known {
    fn is_new(&self, ip: &str, mac: &str) -> bool {
        !self.macs.contains(mac)
            && !self.ips.contains(ip)
            && !self.excepted_macs.contains(mac)
            && !self.excepted_ips.contains(ip)
            && !self.sorted_macs.contains(mac)
    }
}

async fn known_devices(ctx: &AppContext) -> Known {
    let host = ctx.threats.host_identity().await;
    let mut known = Known { macs: host.local_macs.clone(), ips: host.local_ips.clone(), ..Default::default() };
    known.ips.insert(host.gateway_ip.clone());
    if let Some(mac) = host.gateway_mac.filter(|m| !m.is_empty()) {
        known.macs.insert(mac.trim().to_uppercase());
    }
    let tables = async {
        let assets: Vec<(Option<String>, Option<String>)> = sqlx::query_as("SELECT MAC_Address, IP_Address FROM Asset_Hardware").fetch_all(&ctx.pool).await?;
        let exceptions: Vec<(Option<String>, Option<String>)> =
            sqlx::query_as("SELECT MAC_Address, IP_Address FROM Network_Exceptions").fetch_all(&ctx.pool).await?;
        Ok::<_, sqlx::Error>((assets, exceptions))
    };
    match tables.await {
        Ok((assets, exceptions)) => {
            for (mac, ip) in assets {
                known.macs.extend(mac.filter(|m| !m.is_empty()).map(|m| m.trim().to_uppercase()));
                known.ips.extend(ip.filter(|i| !i.is_empty()).map(|i| i.trim().to_string()));
            }
            for (mac, ip) in exceptions {
                known.excepted_macs.extend(mac.filter(|m| !m.is_empty()).map(|m| m.trim().to_uppercase()));
                known.excepted_ips.extend(ip.filter(|i| !i.is_empty()).map(|i| i.trim().to_string()));
            }
        }
        Err(e) => tracing::error!("Error reading registered assets for unregistered discovery: {e}"),
    }
    known.sorted_macs = crate::hardware_triage::handled_elsewhere(&ctx.pool).await.into_keys().collect();
    known
}

/// One device of the list, language-neutral (session 20c): the vendor as the registry knows it
/// ('' when unknown), the scanner's suggested name and stored type code as they are, and the
/// type's translation key. The pages say "unknown vendor" and the type in the user's language.
fn unregistered_entry(ip: &str, mac: &str, vendor: &str, hostname: &str, name: &str, kind: &str, detected_at: &str) -> Value {
    let vendor = vendor.trim();
    let vendor = if PLACEHOLDER_VENDORS.contains(&vendor) { "" } else { vendor };
    json!({
        "ip": ip,
        "mac": mac,
        "vendor": vendor,
        "hostname": hostname,
        "suggested_name": name,
        "suggested_type": kind,
        "suggested_type_key": type_key(kind),
        "detected_at": detected_at,
        "status": "unregistered",
    })
}

/// The discovery log's newest lines, newest first (Python reads it with errors="ignore").
fn discovery_log_lines() -> Vec<String> {
    let path = crate::fleet_log_routes::log_dir().join(DISCOVERY_LOG);
    let Ok(bytes) = std::fs::read(path) else { return Vec::new() };
    let text = String::from_utf8_lossy(&bytes).replace('\u{FFFD}', "");
    let lines: Vec<&str> = text.lines().collect();
    lines[lines.len().saturating_sub(DISCOVERY_LOG_TAIL)..].iter().rev().map(|l| l.to_string()).collect()
}

/// A device on the network that is in no inventory: from the discovery log (`kind` and `name` as
/// the scanner suggested them when it logged the device) or from the ARP table (suggested now).
/// Every text is as the device or the log gave it: attacker data, escaped where it is shown.
pub struct Unregistered {
    pub ip: String,
    /// Upper case, as the scanner stores it.
    pub mac: String,
    pub vendor: String,
    pub hostname: String,
    pub name: String,
    pub kind: String,
    pub detected_at: String,
}

/// Devices seen on the network (discovery log, then the ARP table) that are neither in the
/// inventory, nor excluded, nor sorted into IoT, OT or SNMP, nor this machine or the default
/// gateway. One per MAC, newest log line first; bounded by the log tail and the ARP table.
pub async fn unregistered(ctx: &AppContext) -> Vec<Unregistered> {
    let known = known_devices(ctx).await;
    let mut found: Vec<Unregistered> = Vec::new();
    let mut macs: HashSet<String> = HashSet::new();
    for line in tokio::task::spawn_blocking(discovery_log_lines).await.unwrap_or_default() {
        let Some(m) = DISCOVERY_LINE.captures(&line) else { continue };
        let (ip, mac) = (&m[2], m[3].trim().to_uppercase());
        if known.is_new(ip, &mac) && macs.insert(mac.clone()) {
            found.push(Unregistered { ip: ip.into(), mac, vendor: m[4].into(), hostname: m[5].into(), name: m[6].into(), kind: m[7].into(), detected_at: m[1].into() });
        }
    }
    let now = chrono::Local::now().format("%Y-%m-%d %H:%M:%S").to_string();
    for (ip, mac) in net_probe::scanner_arp_table().await.iter() {
        let mac = mac.trim().to_uppercase();
        if mac.is_empty() || !known.is_new(ip, &mac) || macs.contains(&mac) {
            continue;
        }
        let vendor = network_scanner::scanner_vendor(ctx.threats.vendors(), &mac).await;
        let (kind, name) = network_scanner::suggest_device_type_and_name(ip, None, &vendor, false);
        macs.insert(mac.clone());
        found.push(Unregistered { ip: ip.to_string(), mac, vendor, hostname: String::new(), name, kind, detected_at: now.clone() });
    }
    found
}

/// Devices seen on the network that are not in the inventory yet (`unregistered`).
pub async fn unregistered_devices(State(ctx): State<AppContext>) -> Response {
    let devices: Vec<Value> =
        unregistered(&ctx).await.iter().map(|d| unregistered_entry(&d.ip, &d.mac, &d.vendor, &d.hostname, &d.name, &d.kind, &d.detected_at)).collect();
    Json(json!({ "status": "success", "count": devices.len(), "devices": devices })).into_response()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn discovery_lines_in_both_languages() {
        let line = "[2026-10-29 09:00:00] NEW HARDWARE DETECTED ON NETWORK: IP=192.0.2.5 | MAC=00:07:4D:AA:BB:CC | Vendor='Zebra Technologies (Stampante)' | Hostname='' | Suggested: 'Stampante Zebra LAN .5' (Stampante Etichette)";
        let m = DISCOVERY_LINE.captures(line).unwrap();
        assert_eq!((&m[2], &m[3], &m[6], &m[7]), ("192.0.2.5", "00:07:4D:AA:BB:CC", "Stampante Zebra LAN .5", "Stampante Etichette"));
        let old = "[t] NUOVO HARDWARE RILEVATO IN RETE: IP=10.0.0.9 | MAC=aa:bb:cc:dd:ee:ff | Vendor='' | Hostname='h' | Suggerito: '' ()";
        assert!(DISCOVERY_LINE.captures(old).is_some());
        assert!(DISCOVERY_LINE.captures("[t] NEW HARDWARE DETECTED ON NETWORK: IP=10.0.0.9 | MAC=N/D (Pending ARP) | Vendor=''").is_none());
    }

    #[test]
    fn unregistered_entries_are_language_neutral() {
        let entry = unregistered_entry("192.0.2.10", "AA", "Netzwerkgerät (Ethernet/WLAN)", "", "Terminale Rugged LAN .10", "Terminale Rugged", "t");
        assert_eq!((entry["vendor"].as_str(), entry["suggested_type"].as_str()), (Some(""), Some("Terminale Rugged")));
        assert_eq!(entry["suggested_type_key"], "hardware_type.terminale_rugged");
        assert_eq!(entry["suggested_name"], "Terminale Rugged LAN .10");
        let entry = unregistered_entry("192.0.2.5", "BB", "Zebra Technologies", "", "", "", "t");
        assert_eq!((entry["vendor"].as_str(), entry["suggested_type_key"].is_null()), (Some("Zebra Technologies"), true));
        assert_eq!(type_key("PC Industriale / Server Omnia").as_deref(), Some("hardware_type.pc_industriale_server_omnia"));
    }
}
