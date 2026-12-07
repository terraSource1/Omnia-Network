// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Salvatore Lombardo (TerraSource)
//! Sentinel maintenance and hardware tools of src/routers/ai_agent.py: backup retention
//! (`GET /api/ai/backup/rotate`), the predictive threat score and the operator tools of
//! src/core/omnia_hardware_tools.py (`POST /api/ai/tools/wake-on-lan`, `/tools/quarantine`,
//! `/tools/reset-printer`).
//!
//! The tools are deliberately stricter than Python's, which acts on any address it is given:
//! - Wake-on-LAN only wakes a device registered in Asset_Hardware with a valid MAC (Python
//!   looks in a table that does not exist, then the ARP cache, then broadcasts a made-up MAC).
//! - Quarantine goes through the real isolation (`security_routes::isolate`: firewall rule,
//!   Quarantined_Devices row, safe-list) and refuses the default gateway and protected nodes,
//!   like one-click remediation (Python only writes a note to that missing table).
//! - The printer reset only opens a printer port (9100 RAW, 515 LPD, 631 IPP) on an address
//!   registered as a printer: an Asset_Hardware printer (as the printer list identifies them)
//!   or the printer a terminal is paired with.
//! Refusals answer `{"detail", "code"}`. The copilot's contextual commands ("bloccalo",
//! "sveglialo", "resetta la stampante", ai_memory.rs) go through the same functions.

use crate::context::AppContext;
use crate::printer_routes::{self, python_error, PRINTER_MATCH};
use crate::py_compat::{self, internal_server_error};
use crate::security_routes::{current_user, isolate};
use crate::security_tools_routes::action_refusal;
use crate::system_routes::backup_dir;
use crate::validation::{parse_params, required, text, Field};
use axum::extract::{ConnectInfo, Query, State};
use axum::http::{HeaderMap, StatusCode};
use axum::response::{IntoResponse, Response};
use axum::Json;
use chrono::{DateTime, Local, NaiveDateTime};
use serde_json::{json, Value};
use std::collections::HashMap;
use std::io::Write;
use std::net::{SocketAddr, ToSocketAddrs, UdpSocket};
use std::path::Path;
use std::time::Duration;

pub(crate) const RETENTION_DAYS: i64 = 7;
const BACKUP_PREFIX: &str = "omnia_database_backup_";
const BACKUP_SUFFIX: &str = ".db";
/// Active threats the score looks at (`get_active_threats`).
const SCORED_THREATS: i64 = 50;
/// How `predictive_threat_score` is computed, returned with the score.
const RISK_INDEX_FORMULA: &str = "max(10, 100 - 15 x active HIGH/CRITICAL threats among the last 50 active ones)";
const PRINTER_PORTS: [i64; 3] = [9100, 515, 631];
const PRINTER_TIMEOUT: Duration = Duration::from_millis(2500);
const WOL_TIMEOUT: Duration = Duration::from_secs(2);
/// Zebra ZPL "cancel all": empties the print buffer.
const ZPL_CANCEL_ALL: &[u8] = b"~JA\n";

const WOL_FIELDS: [Field; 1] = [required("ip")];
const QUARANTINE_FIELDS: [Field; 2] = [required("ip"), required("reason").or("\"Quarantena Sentinel\"")];
/// No address is assumed: a request without `ip` names no printer and is refused as such.
const RESET_FIELDS: [Field; 2] = [required("ip").or("\"\""), Field::int("port").or("9100")];

fn refusal(status: StatusCode, code: &str, message: String) -> Response {
    (status, Json(json!({ "detail": message, "code": code }))).into_response()
}

/// Why a tool did not act: refused (`{"detail", "code"}` with `status`) or a database error.
#[derive(Debug)]
pub(crate) enum ToolError {
    Refused { status: StatusCode, code: &'static str, message: String },
    Internal,
}

fn refused(status: StatusCode, code: &'static str, message: String) -> ToolError {
    ToolError::Refused { status, code, message }
}

impl IntoResponse for ToolError {
    fn into_response(self) -> Response {
        match self {
            ToolError::Refused { status, code, message } => refusal(status, code, message),
            ToolError::Internal => internal_server_error(),
        }
    }
}

fn respond(result: Result<Value, ToolError>) -> Response {
    match result {
        Ok(body) => Json(body).into_response(),
        Err(e) => e.into_response(),
    }
}

// ---------------------------------------------------------------- backups and score

/// `backup_dir.glob("omnia_database_backup_*.db")`
fn is_rotated_backup(name: &str) -> bool {
    name.len() >= BACKUP_PREFIX.len() + BACKUP_SUFFIX.len() && name.starts_with(BACKUP_PREFIX) && name.ends_with(BACKUP_SUFFIX)
}

/// `rotate_backups_retention`: deletes snapshots older than `days` (local wall-clock time, as
/// Python compares naive datetimes) and lists the others, in directory order like `glob`.
pub(crate) fn rotate(dir: &Path, days: i64, now: NaiveDateTime) -> Value {
    if !dir.exists() {
        return json!({ "status": "ok", "deleted_count": 0, "remaining_count": 0 });
    }
    let cutoff = now - chrono::Duration::days(days);
    let (mut deleted, mut remaining) = (0, Vec::new());
    let entries = std::fs::read_dir(dir).map(|e| e.filter_map(Result::ok).collect::<Vec<_>>()).unwrap_or_default();
    for entry in entries {
        let name = entry.file_name().to_string_lossy().to_string();
        if !is_rotated_backup(&name) {
            continue;
        }
        let path = entry.path();
        let Ok(meta) = std::fs::metadata(&path) else { continue };
        let Ok(modified) = meta.modified() else { continue };
        let mtime = DateTime::<Local>::from(modified).naive_local();
        if mtime < cutoff {
            if std::fs::remove_file(&path).is_ok() {
                deleted += 1;
            }
        } else {
            remaining.push(json!({
                "filename": name,
                "size_kb": py_compat::round(meta.len() as f64 / 1024.0, 1),
                "created": mtime.format("%Y-%m-%d %H:%M:%S").to_string(),
            }));
        }
    }
    json!({ "status": "success", "deleted_count": deleted, "remaining_count": remaining.len(), "backups": remaining })
}

pub async fn backup_rotate(State(ctx): State<AppContext>) -> Response {
    let dir = backup_dir(&ctx);
    match tokio::task::spawn_blocking(move || rotate(&dir, RETENTION_DAYS, Local::now().naive_local())).await {
        Ok(result) => Json(result).into_response(),
        Err(_) => internal_server_error(),
    }
}

pub async fn predictive_threat_score(State(ctx): State<AppContext>) -> Response {
    let Ok(severities) = sqlx::query_scalar::<_, Option<String>>(
        "SELECT severity FROM Network_Threats WHERE status = 'active' ORDER BY id DESC LIMIT ?;",
    )
    .bind(SCORED_THREATS)
    .fetch_all(&ctx.pool)
    .await
    else {
        return internal_server_error();
    };
    let critical = severities.iter().filter(|s| matches!(s.as_deref(), Some("CRITICAL" | "HIGH"))).count() as i64;
    let score = (100 - critical * 15).max(10);
    let posture = if score >= 85 { "Eccellente" } else if score >= 60 { "Attenzione" } else { "Critico" };
    Json(json!({
        "status": "success",
        "score": score,
        "posture": posture,
        "active_threats": severities.len(),
        "critical_threats": critical,
        "sentinel_status": "Vigilanza Attiva",
        // a plain count, not a prediction: the UI shows it as a risk index with this formula
        "formula": RISK_INDEX_FORMULA,
        "scored_threats_window": SCORED_THREATS,
    }))
    .into_response()
}

// ---------------------------------------------------------------- Wake-on-LAN

/// The six bytes of a MAC in any notation (`re.sub('[^0-9a-fA-F]', '', mac)` must leave 12).
fn mac_bytes(mac: &str) -> Option<[u8; 6]> {
    let hex: String = mac.chars().filter(char::is_ascii_hexdigit).collect();
    let bytes = hex::decode(&hex).ok()?;
    bytes.try_into().ok()
}

/// 6 x 0xFF, then the MAC 16 times.
fn magic_packet(mac: [u8; 6]) -> Vec<u8> {
    let mut packet = vec![0xFF; 6];
    for _ in 0..16 {
        packet.extend_from_slice(&mac);
    }
    packet
}

fn send_magic_packet(mac: [u8; 6], target: &str) -> bool {
    let sent = UdpSocket::bind("0.0.0.0:0").and_then(|socket| {
        socket.set_broadcast(true)?;
        socket.set_write_timeout(Some(WOL_TIMEOUT))?;
        socket.send_to(&magic_packet(mac), target)
    });
    if let Err(e) = &sent {
        tracing::warn!("Wake-on-LAN to {target} failed: {e}");
    }
    sent.is_ok()
}

/// Wakes the device registered at `ip` (a stripped address).
pub(crate) async fn wake_device(ctx: &AppContext, ip: &str) -> Result<Value, ToolError> {
    // devices of a sensitive (medical or industrial) network are never woken by Omnia (sessions 19b, 19e)
    if crate::sensitive_networks::load(&ctx.pool).await.contains(ip) {
        return Err(refused(StatusCode::CONFLICT, "wol_sensitive_network", format!("{ip} is in a sensitive network: Omnia sends no Wake-on-LAN there.")));
    }
    let macs = sqlx::query_scalar::<_, Option<String>>("SELECT MAC_Address FROM Asset_Hardware WHERE IP_Address = ? ORDER BY ID")
        .bind(ip)
        .fetch_all(&ctx.pool)
        .await
        .map_err(|_| ToolError::Internal)?;
    if macs.is_empty() {
        return Err(refused(StatusCode::NOT_FOUND, "wol_unknown_device", format!("No registered device has the IP address {ip}.")));
    }
    let Some((mac, bytes)) = macs.into_iter().flatten().find_map(|m| mac_bytes(&m).map(|b| (m, b))) else {
        return Err(refused(StatusCode::CONFLICT, "wol_no_mac", format!("The device registered at {ip} has no valid MAC address.")));
    };
    let target = ctx.settings.wol_broadcast.clone();
    let sent = tokio::task::spawn_blocking(move || send_magic_packet(bytes, &target)).await.unwrap_or(false);
    Ok(json!({ "status": if sent { "success" } else { "error" }, "ip": ip, "mac": mac, "magic_packet_sent": sent }))
}

pub async fn wake_on_lan(State(ctx): State<AppContext>, Query(params): Query<HashMap<String, String>>) -> Response {
    let p = match parse_params(&params, &WOL_FIELDS, "query") {
        Ok(p) => p,
        Err(response) => return response,
    };
    respond(wake_device(&ctx, text(&p, "ip").trim()).await)
}

// ---------------------------------------------------------------- quarantine

/// Isolates `ip` (a stripped address) through the firewall, on behalf of `admin`.
pub(crate) async fn quarantine_host(ctx: &AppContext, ip: &str, reason: &str, admin: &str) -> Result<Value, ToolError> {
    if let Some(why) = action_refusal(ctx, ip).await {
        return Err(refused(StatusCode::FORBIDDEN, "quarantine_protected", why));
    }
    if !py_compat::validate_ipv4(ip) {
        return Err(refused(StatusCode::BAD_REQUEST, "quarantine_invalid_ip", format!("'{ip}' is not a valid IPv4 address.")));
    }
    let (safe, why) = ctx.threats.is_safe_target(Some(ip), None).await;
    if safe {
        return Err(refused(StatusCode::FORBIDDEN, "quarantine_safe_list", format!("{ip} is on the safe-list and cannot be isolated: {why}.")));
    }
    let details = isolate(ctx, ip, "", reason, "firewall_drop", None, admin).await;
    if details["success"] != json!(true) {
        let error = details["error"].as_str().unwrap_or("isolation failed").to_string();
        return Err(refused(StatusCode::INTERNAL_SERVER_ERROR, "quarantine_failed", error));
    }
    Ok(json!({ "status": "quarantined", "ip": ip, "reason": reason, "active": true, "isolation_details": details }))
}

pub async fn quarantine(
    State(ctx): State<AppContext>,
    ConnectInfo(peer): ConnectInfo<SocketAddr>,
    headers: HeaderMap,
    Query(params): Query<HashMap<String, String>>,
) -> Response {
    let p = match parse_params(&params, &QUARANTINE_FIELDS, "query") {
        Ok(p) => p,
        Err(response) => return response,
    };
    let admin = current_user(&ctx, peer, &headers, "/api/ai/tools/quarantine").await;
    respond(quarantine_host(&ctx, text(&p, "ip").trim(), &text(&p, "reason"), &admin).await)
}

// ---------------------------------------------------------------- printer reset

async fn is_registered_printer(ctx: &AppContext, ip: &str) -> Result<bool, sqlx::Error> {
    if ip.is_empty() {
        return Ok(false);
    }
    let sql = format!(
        "SELECT EXISTS(SELECT 1 FROM Asset_Hardware WHERE (IP_Address = ? AND {PRINTER_MATCH}) OR Stampante_IP = ?)"
    );
    sqlx::query_scalar::<_, bool>(&sql).bind(ip).bind(ip).fetch_one(&ctx.pool).await
}

/// `reset_printer_socket`: connect, send ZPL "cancel all", close; worded like Python, where a
/// name that does not resolve raises (`simulated`) and a refused or silent port does not.
fn reset_socket(ip: &str, port: i64) -> Value {
    let reply = |status: &str, detail: String| json!({ "status": status, "ip": ip, "port": port, "detail": detail });
    if let Err(e) = (ip, port as u16).to_socket_addrs() {
        return reply("simulated", format!("Simulazione reset socket: {e}"));
    }
    match printer_routes::connect(ip, port, PRINTER_TIMEOUT) {
        Ok(mut stream) => match stream.write_all(ZPL_CANCEL_ALL) {
            Ok(()) => reply("success", "Socket attivo e buffer svuotato".into()),
            Err(e) => reply("simulated", format!("Simulazione reset socket: {}", python_error(&e))),
        },
        Err(_) => reply("warning", "Socket non raggiungibile".into()),
    }
}

/// Resets the print buffer of the printer registered at `ip` (a stripped address).
pub(crate) async fn reset_printer_socket(ctx: &AppContext, ip: &str, port: i64) -> Result<Value, ToolError> {
    if !PRINTER_PORTS.contains(&port) {
        return Err(refused(StatusCode::BAD_REQUEST, "printer_port_not_allowed", format!("Port {port} is not a printer port (9100, 515, 631).")));
    }
    if !is_registered_printer(ctx, ip).await.map_err(|_| ToolError::Internal)? {
        return Err(refused(StatusCode::FORBIDDEN, "printer_not_registered", format!("{ip} is not a registered printer.")));
    }
    let ip = ip.to_string();
    tokio::task::spawn_blocking(move || reset_socket(&ip, port)).await.map_err(|_| ToolError::Internal)
}

pub async fn reset_printer(State(ctx): State<AppContext>, Query(params): Query<HashMap<String, String>>) -> Response {
    let p = match parse_params(&params, &RESET_FIELDS, "query") {
        Ok(p) => p,
        Err(response) => return response,
    };
    respond(reset_printer_socket(&ctx, text(&p, "ip").trim(), p["port"].as_i64().unwrap_or_default()).await)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn magic_packet_repeats_the_mac() {
        let mac = mac_bytes("aa:BB-cc.dd:ee:0F").unwrap();
        assert_eq!(mac, [0xAA, 0xBB, 0xCC, 0xDD, 0xEE, 0x0F]);
        let packet = magic_packet(mac);
        assert_eq!(packet.len(), 102);
        assert_eq!(&packet[..6], &[0xFF; 6]);
        assert!(packet[6..].chunks(6).all(|c| c == mac));
        assert_eq!(mac_bytes("AA:BB:CC:DD:EE"), None);
        assert_eq!(mac_bytes("N/A"), None);
    }

    #[test]
    fn rotation_keeps_the_last_days() {
        let dir = std::env::temp_dir().join(format!("omnia-rotate-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        for name in ["omnia_database_backup_1.db", "omnia_database_backup_2.zip", "other.db"] {
            std::fs::write(dir.join(name), vec![0; 2048]).unwrap();
        }
        let now = Local::now().naive_local();
        let kept = rotate(&dir, RETENTION_DAYS, now);
        assert_eq!((kept["deleted_count"].as_i64(), kept["remaining_count"].as_i64()), (Some(0), Some(1)));
        assert_eq!(kept["backups"][0]["size_kb"], json!(2.0));
        // seen from eight days later, the .db snapshot is past retention; other files stay
        let rotated = rotate(&dir, RETENTION_DAYS, now + chrono::Duration::days(8));
        assert_eq!((rotated["deleted_count"].as_i64(), rotated["remaining_count"].as_i64()), (Some(1), Some(0)));
        assert!(!dir.join("omnia_database_backup_1.db").exists() && dir.join("other.db").exists());
        std::fs::remove_dir_all(&dir).unwrap();
        assert_eq!(rotate(&dir, RETENTION_DAYS, now), json!({ "status": "ok", "deleted_count": 0, "remaining_count": 0 }));
        assert!(is_rotated_backup("omnia_database_backup_.db") && !is_rotated_backup("omnia_database_backup.db"));
    }
}
