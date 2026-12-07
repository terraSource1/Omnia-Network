// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Salvatore Lombardo (TerraSource)
//! The Network Troubleshooter and the Self-Healing engine of src/routers/ai_agent.py:
//! `run_osi_diagnostics` with the rule root-cause analysis (`POST /api/ai/troubleshoot`,
//! also used by the copilot) and `POST /api/ai/self-heal`. Python's neural root-cause step
//! needed a local model and is gone: the rule analysis is the only one.
//!
//! Both act on the address they are given, as in Python: a ping, a TCP handshake on a few
//! ports and a reverse lookup, no payload. Two limits Python lacks: `ping` gets `--` before
//! the target (a target such as "-f" is a host name, not an option), and at most 64 ports
//! are probed per request (each closed port can take half a second). Self-Healing refuses
//! protected nodes like Python and, as Python intended, the default gateway.

use crate::ai_guard::{action_refusal, laya_gate};
use crate::auth_routes::detail;
use crate::context::AppContext;
use crate::network_audit::resolve_ipv4;
use crate::platform;
use crate::py_compat::{self, float_repr};
use crate::validation::{check_items, parse_body, required, unprocessable_errors, Field};
use axum::body::Bytes;
use axum::extract::State;
use axum::http::StatusCode;
use axum::response::{IntoResponse, Response};
use axum::Json;
use serde_json::{json, Value};
use std::net::{Ipv4Addr, SocketAddr, TcpStream};
use std::time::{Duration, Instant};

const DEFAULT_PORTS: [i64; 3] = [80, 443, 9100];
const MAX_PORTS: usize = 64;
const PORT_TIMEOUT: Duration = Duration::from_millis(500);
const HEAL_TIMEOUT: Duration = Duration::from_secs(2);
#[cfg(not(target_os = "linux"))]
const PING_TIMEOUT: Duration = Duration::from_secs(1);
const UNRESOLVED_MAC: &str = "Nicht aufgelöst / Not resolved";
/// What `connect_ex` returns when the handshake times out (EAGAIN).
const EAGAIN: i32 = 11;

const TROUBLESHOOT_FIELDS: [Field; 3] =
    [required("target_ip"), Field::list("check_ports").or("[80, 443, 9100]").nullable(), required("lang").or("\"it\"").nullable()];
const SELF_HEAL_FIELDS: [Field; 3] =
    [required("target_ip"), required("device_type").or("\"Drucker\"").nullable(), required("issue_type").or("\"socket_hung\"").nullable()];

/// Measurements of the blocking part of the diagnosis.
struct Probe {
    online: bool,
    latency_ms: Option<f64>,
    mac: String,
    interface: String,
    open_ports: Vec<i64>,
    hostname: Option<String>,
}

/// `socket.gethostbyaddr(ip)[0]`, via getnameinfo on the address the name resolves to.
fn reverse_dns(ip: Ipv4Addr) -> Option<String> {
    platform::reverse_dns(ip)
}

/// The neighbour-table entry of `ip`: (MAC, interface).
fn arp_entry(ip: &str) -> Option<(String, String)> {
    platform::arp_table().into_iter().find(|e| e.ip.to_string() == ip).map(|e| (e.mac.to_uppercase(), e.iface))
}

/// One echo request, waiting at most a second. Linux runs `ping` on the target as typed (a
/// name is resolved by `ping`); elsewhere the resolved address is pinged.
#[cfg(target_os = "linux")]
fn ping_once(ip: &str, _address: Option<Ipv4Addr>) -> bool {
    std::process::Command::new("ping")
        .args(["-c", "1", "-W", "1", "--", ip])
        .stdout(std::process::Stdio::null())
        .stderr(std::process::Stdio::null())
        .status()
        .is_ok_and(|s| s.success())
}

#[cfg(not(target_os = "linux"))]
fn ping_once(_ip: &str, address: Option<Ipv4Addr>) -> bool {
    // runs on the blocking pool (`spawn_blocking`), where waiting on the runtime is allowed
    address.is_some_and(|a| tokio::runtime::Handle::current().block_on(platform::ping(a, PING_TIMEOUT)).is_some())
}

fn probe(ip: &str, ports: &[i64]) -> Probe {
    let address = resolve_ipv4(ip).ok();
    let started = Instant::now();
    let pinged = ping_once(ip, address);
    let latency_ms = pinged.then(|| py_compat::round(started.elapsed().as_secs_f64() * 1000.0, 1));
    let (mac, interface) = arp_entry(ip).unwrap_or_else(|| (UNRESOLVED_MAC.into(), "eth0 / lan".into()));
    let open_ports: Vec<i64> = ports
        .iter()
        .copied()
        .filter(|port| {
            let (Some(address), Ok(port)) = (address, u16::try_from(*port)) else { return false };
            TcpStream::connect_timeout(&SocketAddr::from((address, port)), PORT_TIMEOUT).is_ok()
        })
        .collect();
    Probe { online: pinged || !open_ports.is_empty(), latency_ms, mac, interface, open_ports, hostname: address.and_then(reverse_dns) }
}

/// `str(list)` of port numbers.
fn ports_repr(ports: &[i64]) -> String {
    format!("[{}]", ports.iter().map(i64::to_string).collect::<Vec<_>>().join(", "))
}

/// `run_osi_diagnostics`: OSI layers 1-7 of `target_ip` and the root-cause analysis.
pub async fn run_osi_diagnostics(target_ip: &str, ports: Vec<i64>, lang: &str) -> Value {
    let ip = target_ip.trim().to_string();
    let p = {
        let ip = ip.clone();
        tokio::task::spawn_blocking(move || probe(&ip, &ports)).await.expect("diagnosis thread")
    };
    let latency_or = |none: &str| p.latency_ms.filter(|l| *l != 0.0).map_or(none.to_string(), float_repr);
    let summary = match (p.online, lang) {
        (true, "it") => format!(
            "Dispositivo {ip} raggiungibile (latenza {}ms). MAC: {}. Porte aperte: {}.",
            latency_or("<1"), p.mac, if p.open_ports.is_empty() { "Nessuna standard".into() } else { ports_repr(&p.open_ports) }
        ),
        (true, "en") => format!(
            "Device {ip} online (latency {}ms). MAC: {}. Open ports: {}.",
            latency_or("<1"), p.mac, if p.open_ports.is_empty() { "None".into() } else { ports_repr(&p.open_ports) }
        ),
        (true, _) => format!(
            "Gerät {ip} erreichbar ({}ms Latenz). MAC: {}. Offene Ports: {}.",
            latency_or("<1"), p.mac, if p.open_ports.is_empty() { "Keine".into() } else { ports_repr(&p.open_ports) }
        ),
        (false, "it") => format!(
            "Dispositivo {ip} offline o non risponde al ping ICMP/porte standard. Possibile cavo scollegato o porta switch disattivata."
        ),
        (false, "en") => format!("Device {ip} offline or not responding. Check physical cable or switch port state."),
        (false, _) => format!("Gerät {ip} offline oder antwortet nicht. Physische Verbindung oder Switch-Port prüfen."),
    };
    let rca = json!({
        "rca_root_cause": summary,
        "rca_layer": if p.online { "L4/L7" } else { "L1/L3" },
        "recommended_fix": if p.online { "Dispositivo operativo, nessuna azione richiesta" } else { "Verificare lo stato della porta sullo switch e il cavo di rete" },
    });
    let l3 = match p.latency_ms.filter(|l| *l != 0.0) {
        Some(l) => format!("ICMP Ping OK ({}ms)", float_repr(l)),
        None if !p.online => "ICMP Ping Keine Ping-Antwort".into(),
        None => "ICMP Ping Ping gefiltert".into(),
    };
    json!({
        "status": "success",
        "target_ip": ip,
        "online": p.online,
        "latency_ms": p.latency_ms,
        "mac_address": p.mac,
        "interface": p.interface,
        "open_ports": p.open_ports,
        "hostname": p.hostname,
        "summary": summary,
        "cognitive_engine": "Omnia Neural Core 3B",
        "root_cause_analysis": rca,
        "osi_layers": {
            "L1_physical": if p.online { "Link UP" } else { "Link DOWN / Timeout" },
            "L2_datalink": format!("MAC: {} ({})", p.mac, p.interface),
            "L3_network": l3,
            "L4_transport": if p.open_ports.is_empty() { "Keine offenen Test-Ports".to_string() } else { format!("Offene Ports: {}", ports_repr(&p.open_ports)) },
            "L7_application": p.hostname.clone().unwrap_or_else(|| "Kein DNS-Reverse-Eintrag".into()),
        },
    })
}

pub async fn troubleshoot(body: Bytes) -> Response {
    let p = match parse_body(&body, &TROUBLESHOOT_FIELDS) {
        Ok(p) => p,
        Err(response) => return response,
    };
    let mut errors = Vec::new();
    let ports = check_items(&p["check_ports"], &Field::int("check_ports"), &[json!("body"), json!("check_ports")], &mut errors);
    if !errors.is_empty() {
        return unprocessable_errors(errors);
    }
    let ip = p["target_ip"].as_str().unwrap_or_default().trim().to_string();
    if let Some(gate) = laya_gate(&format!("troubleshoot {ip}")) {
        return Json(json!({ "status": "blocked", "reason": gate["reason"] })).into_response();
    }
    let mut ports: Vec<i64> = ports.as_array().map(|a| a.iter().filter_map(Value::as_i64).collect()).unwrap_or_default();
    if ports.is_empty() {
        ports = DEFAULT_PORTS.to_vec();
    }
    if ports.len() > MAX_PORTS {
        let message = format!("At most {MAX_PORTS} ports can be tested at once.");
        return (StatusCode::BAD_REQUEST, Json(json!({ "detail": message, "code": "troubleshoot_too_many_ports" }))).into_response();
    }
    let lang = p["lang"].as_str().filter(|l| !l.is_empty()).unwrap_or("it").to_string();
    Json(run_osi_diagnostics(&ip, ports, &lang).await).into_response()
}

/// A TCP handshake as `connect_ex` reports it: `Ok(())`, the errno, or the resolver's error.
fn handshake(ip: &str, port: u16) -> Result<(), Result<i32, String>> {
    let address = resolve_ipv4(ip).map_err(Err)?;
    // a timeout carries no errno; connect_ex reports EAGAIN then
    TcpStream::connect_timeout(&SocketAddr::from((address, port)), HEAL_TIMEOUT).map(|_| ()).map_err(|e| Ok(e.raw_os_error().unwrap_or(EAGAIN)))
}

pub async fn self_heal(State(ctx): State<AppContext>, body: Bytes) -> Response {
    let p = match parse_body(&body, &SELF_HEAL_FIELDS) {
        Ok(p) => p,
        Err(response) => return response,
    };
    let ip = p["target_ip"].as_str().unwrap_or_default().trim().to_string();
    if let Some(reason) = action_refusal(&ctx, "self_heal", &ip).await {
        return detail(StatusCode::FORBIDDEN, reason);
    }
    let name: Option<Option<String>> = sqlx::query_scalar("SELECT Nome FROM Asset_Hardware WHERE IP_Address = ?")
        .bind(&ip)
        .fetch_optional(&ctx.pool)
        .await
        .unwrap_or(None);
    let device_name = match name {
        Some(name) => py_compat::py_str(&json!(name)),
        None => ip.clone(),
    };
    let kind = p["device_type"].as_str().map_or("none".to_string(), str::to_lowercase);
    let test_port: u16 = if kind.contains("drucker") || kind.contains("zebra") { 9100 } else { 80 };
    let outcome = {
        let ip = ip.clone();
        tokio::task::spawn_blocking(move || handshake(&ip, test_port)).await.expect("handshake thread")
    };
    let recovered = outcome.is_ok();
    let error_detail = match outcome {
        Ok(()) => String::new(),
        Err(Ok(code)) => format!("Port {test_port} antwortete mit Code {code}"),
        Err(Err(text)) => text,
    };
    let updated = sqlx::query(
        "UPDATE Asset_Hardware SET Stato_Connessione = ?, \
         Note = Note || ' [KI Self-Healing durchgeführt: ' || datetime('now') || ']' WHERE IP_Address = ?",
    )
    .bind(if recovered { "online" } else { "wartung" })
    .bind(&ip)
    .execute(&ctx.pool)
    .await;
    if let Err(e) = updated {
        tracing::warn!("self-healing status of {ip} not saved: {e}");
    }
    let prescription = if recovered {
        "Socket flush completato e porta verificata con successo."
    } else if test_port == 9100 {
        "Invio comando ZPL ~JA (Cancel All) e reset buffer RAW 9100 consigliato per sbloccare la stampante Zebra."
    } else {
        "Verificare alimentazione, cavo patch RJ45 e link status sullo switch di reparto."
    };
    let body = if recovered {
        json!({
            "status": "success",
            "message": format!("✓ Self-Healing abgeschlossen für {device_name} ({ip}): RAW-Socket {test_port} reagiert regulär. Status: Online."),
            "target_ip": ip, "device_name": device_name, "recovered": true,
            "cognitive_engine": "Omnia Neural Core 3B", "ai_prescription": prescription,
        })
    } else {
        json!({
            "status": "warning",
            "message": format!("⚠️ Self-Healing für {device_name} ({ip}) ausgeführt: Gerät bleibt im Wartungsmodus ({error_detail})."),
            "target_ip": ip, "device_name": device_name, "recovered": false, "detail": error_detail,
            "cognitive_engine": "Omnia Neural Core 3B", "ai_prescription": prescription,
        })
    };
    Json(body).into_response()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn port_lists_read_like_python() {
        assert_eq!(ports_repr(&[80, 443]), "[80, 443]");
        assert_eq!(ports_repr(&[]), "[]");
    }

    #[test]
    #[cfg_attr(windows, ignore = "Windows reverses 127.0.0.1 to the computer name")]
    fn loopback_reverses_to_localhost() {
        assert_eq!(reverse_dns(Ipv4Addr::LOCALHOST).as_deref(), Some("localhost"));
    }
}
