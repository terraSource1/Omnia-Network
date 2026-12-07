// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Salvatore Lombardo (TerraSource)
//! Status of the autonomous agent squad and the SOC audit of src/routers/ai_agent.py:
//! `GET /api/ai/agents`, `GET /api/ai/sla/probes` (`SyntheticSLAProberAgent` of
//! src/core/sla_prober_agent.py) and `GET|POST /api/ai/soc-audit`
//! (`generate_soc_threat_hunting_audit`, also answered by the copilot).
//!
//! `nemo_guardrails` is the shared guardrail status of guardrails.rs.

use crate::ai_agents_routes::{audit_devices, cve_card, incident_card, roaming_card, roaming_telemetry};
use crate::ai_conversation::fleet_counts;
use crate::ai_ops_routes::compliance_card;
use crate::ai_tools_routes::{rotate, RETENTION_DAYS};
use crate::config::listen_addr;
use crate::context::AppContext;
use crate::network_audit::resolve_ipv4;
use crate::printer_routes::{self, PRINTER_MATCH, RAW_PORT};
use crate::py_compat::{self, float_repr, internal_server_error};
use crate::system_routes::backup_dir;
use crate::validation::{optional, parse_body, required, Field};
use axum::body::Bytes;
use axum::extract::State;
use axum::response::{IntoResponse, Response};
use axum::Json;
use serde_json::{json, Value};
use std::net::{Ipv4Addr, Ipv6Addr, SocketAddr, TcpStream};
use crate::util_time::now_secs;
use std::time::{Duration, Instant};

const API_PROBE_TIMEOUT: Duration = Duration::from_millis(500);
const PRINTER_PROBE_TIMEOUT: Duration = Duration::from_secs(1);
const NOT_CONFIGURED: &str = "NOT_CONFIGURED";
const SOC_FIELDS: [Field; 3] = [optional("logs_or_context"), required("target_subnet").or("null").nullable(), required("lang").or("\"it\"").nullable()];

// ---------------------------------------------------------------- SOC audit

/// `generate_soc_threat_hunting_audit`: the five-block SOC report, built from the recorded data (soc_report.rs).
pub async fn soc_audit(ctx: &AppContext, lang: &str, input: Option<&str>) -> Value {
    let report = crate::soc_report::render(&crate::soc_report::collect(ctx).await, lang, input);
    json!({
        "status": "success",
        "intent": "soc_security_audit",
        "title": "🛡️ SOC Threat Hunting & Security Audit",
        "answer": report.answer,
        "spoken_response": report.spoken,
        "suggested_action": "view_security",
        "action_target": "infrastruttura-rete",
        "action_label": "🛡️ Centro Sicurezza & Allarmi",
        "total_assets": report.total_assets,
        "online_count": report.online_count,
        "offline_count": report.offline_count,
    })
}

/// `GET` and `POST`: the request body is optional (`Optional[SocAuditRequest] = None`).
pub async fn soc_audit_route(State(ctx): State<AppContext>, body: Bytes) -> Response {
    let (lang, logs) = if body.iter().all(u8::is_ascii_whitespace) || body.as_ref() == b"null" {
        ("it".to_string(), None)
    } else {
        let p = match parse_body(&body, &SOC_FIELDS) {
            Ok(p) => p,
            Err(response) => return response,
        };
        let lang = p["lang"].as_str().filter(|l| !l.is_empty()).unwrap_or("it").to_string();
        (lang, p["logs_or_context"].as_str().map(str::to_string))
    };
    Json(soc_audit(&ctx, &lang, logs.as_deref()).await).into_response()
}

// ---------------------------------------------------------------- SLA prober

/// The first printer the inventory knows: a paired printer (`Stampante_IP`), else a device that is a printer.
async fn configured_printer(ctx: &AppContext) -> Option<(String, i64)> {
    let sql = format!(
        "SELECT ip, port FROM (\
         SELECT TRIM(Stampante_IP) AS ip, COALESCE(Stampante_Porta, {RAW_PORT}) AS port, 0 AS pick, ID FROM Asset_Hardware \
         WHERE TRIM(COALESCE(Stampante_IP, '')) != '' \
         UNION ALL SELECT TRIM(IP_Address), {RAW_PORT}, 1, ID FROM Asset_Hardware \
         WHERE {PRINTER_MATCH} AND TRIM(COALESCE(IP_Address, '')) != '') ORDER BY pick, ID LIMIT 1"
    );
    match sqlx::query_as::<_, (String, i64)>(&sql).fetch_optional(&ctx.pool).await {
        Ok(printer) => printer,
        Err(e) => {
            tracing::warn!("printer for the SLA probe not readable: {e}");
            None
        }
    }
}

/// Connect time in ms, or None when the port does not answer.
fn timed_connect(connect: impl FnOnce() -> bool) -> Option<f64> {
    let started = Instant::now();
    connect().then(|| py_compat::round(started.elapsed().as_secs_f64() * 1000.0, 2))
}

/// The server's own API: the address it listens on, a loopback one when it listens on every interface.
fn api_probe_addr() -> SocketAddr {
    let mut addr = listen_addr().unwrap_or_else(|_| SocketAddr::from(([127, 0, 0, 1], 8000)));
    if addr.ip().is_unspecified() {
        addr.set_ip(if addr.is_ipv4() { Ipv4Addr::LOCALHOST.into() } else { Ipv6Addr::LOCALHOST.into() });
    }
    addr
}

/// `probe_services`: the server's own API port, name resolution and, when the inventory has one,
/// the RAW spooler of a printer. A probe that has nothing to check is reported as not configured
/// and left out of the verdict and the average.
fn probe_services(printer: Option<(String, i64)>) -> Value {
    let timestamp = now_secs();
    let api_addr = api_probe_addr();
    let api = timed_connect(|| TcpStream::connect_timeout(&api_addr, API_PROBE_TIMEOUT).is_ok());
    let dns = timed_connect(|| resolve_ipv4("localhost").is_ok());
    let mut probes = vec![
        json!({ "service": format!("Omnia Core Web API (Port {})", api_addr.port()), "status": verdict(api),
                "latency_ms": api, "target_sla_ms": 15.0 }),
        json!({ "service": "Local DNS / Name Resolution", "status": verdict(dns), "latency_ms": dns, "target_sla_ms": 10.0 }),
    ];
    probes.push(match printer {
        Some((ip, port)) => {
            let spooler = timed_connect(|| printer_routes::connect(&ip, port, PRINTER_PROBE_TIMEOUT).is_ok());
            json!({ "service": format!("Printer RAW Spooler ({ip}:{port})"), "status": verdict(spooler),
                    "latency_ms": spooler, "target_sla_ms": 25.0 })
        }
        None => json!({ "service": "Printer RAW Spooler", "status": NOT_CONFIGURED, "latency_ms": null, "target_sla_ms": 25.0 }),
    });
    let run: Vec<&Value> = probes.iter().filter(|p| p["status"] != NOT_CONFIGURED).collect();
    let passed = run.iter().filter(|p| p["status"] == "PASS").count();
    // measured values only: a probe that did not answer has no latency, and the percentage is the
    // share of this run's probes that passed (never a fixed figure)
    let latencies: Vec<f64> = run.iter().filter_map(|p| p["latency_ms"].as_f64()).collect();
    let average = (!latencies.is_empty()).then(|| py_compat::round(latencies.iter().sum::<f64>() / latencies.len() as f64, 2));
    let percentage = (!run.is_empty()).then(|| py_compat::round(passed as f64 * 100.0 / run.len() as f64, 2));
    json!({
        "status": if passed == run.len() { "nominal" } else { "degraded" },
        "sla_percentage": percentage,
        "probes_count": run.len(),
        "passed_count": passed,
        "probes": probes,
        "avg_latency_ms": average,
        "timestamp": timestamp,
    })
}

fn verdict(latency: Option<f64>) -> &'static str {
    if latency.is_some() { "PASS" } else { "FAIL" }
}

async fn probes(ctx: &AppContext) -> Value {
    let printer = configured_printer(ctx).await;
    tokio::task::spawn_blocking(move || probe_services(printer)).await.expect("probe thread")
}

pub async fn sla_probes(State(ctx): State<AppContext>) -> Response {
    Json(probes(&ctx).await).into_response()
}

/// The texts are English for API clients; the agent hub shows its own (agent_hub.card.sla_*) from `details`.
fn sla_card(data: Value) -> Value {
    let latency = data["avg_latency_ms"].as_f64().map(float_repr).unwrap_or_else(|| "-".to_string());
    json!({
        "id": "synthetic_sla_prober",
        "name": "Synthetic Probes",
        "role": "Synthetic checks of the web API, name resolution and printer spooler",
        "status": "online",
        "status_text": format!("Active ({}/{} probes passed, average latency {latency} ms)", data["passed_count"], data["probes_count"]),
        "icon": "⏱️",
        "last_action": format!("Synthetic probe completed: {}/{} services passed", data["passed_count"], data["probes_count"]),
        "health_score": data["sla_percentage"].as_f64().map(|share| share.round() as i64),
        "details": data,
    })
}

// ---------------------------------------------------------------- squad overview

// The card texts are English for API clients; the agent hub shows its own (agent_hub.agent.* and
// agent_hub.card.*, five languages) from the figures of each card.

/// The printers and terminals of the inventory; the integrity is the share of devices online (null without devices).
fn sentinel_card(total: i64, offline: i64, printers: i64, terminals: i64) -> Value {
    let health = (total > 0).then(|| ((total - offline).max(0) * 100 / total).min(100));
    json!({
        "id": "sentinel_watchdog",
        "name": "Sentinel Watchdog",
        "role": "Printers and terminals of the inventory",
        "status": "online",
        "status_text": format!("Active (monitoring {printers} printers and {terminals} terminals)"),
        "icon": "\u{1f5a8}\u{fe0f}",
        // the agent hub translates the status from these (agent_hub.card.sentinel_status)
        "printer_count": printers,
        "terminal_count": terminals,
        "device_count": total,
        "offline_count": offline,
        "last_action": format!("{total} network devices in the inventory"),
        "health_score": health,
    })
}

/// A card without its own measurements: no status claim, no last action, no integrity figure.
fn idle_card(id: &str, name: &str, role: &str, icon: &str) -> Value {
    json!({
        "id": id,
        "name": name,
        "role": role,
        "status": "online",
        "status_text": "No measurement available",
        "icon": icon,
        "last_action": null,
        "health_score": null,
    })
}

/// The backups in the data folder and how many old ones the last rotation removed (null when unreadable).
fn backup_card(backup_count: Option<i64>, rotated: Option<i64>) -> Value {
    let figure = |n: Option<i64>| n.map_or_else(|| "-".to_string(), |n| n.to_string());
    json!({
        "id": "backup_keeper",
        "name": "Backup Keeper",
        "role": "Daily database backup with rotation",
        "status": "online",
        "status_text": format!("Active ({} backups kept, rotation: {RETENTION_DAYS} days)", figure(backup_count)),
        "icon": "\u{1f4be}",
        "backup_count": backup_count,
        "rotated_count": rotated,
        "retention_days": RETENTION_DAYS,
        "last_action": format!("Automatic clean-up: {} old snapshots rotated", figure(rotated)),
        "health_score": null,
    })
}

pub async fn agents(State(ctx): State<AppContext>) -> Response {
    // the same COUNT(*) and offline SUM as Python's query; 0 when the table cannot be read
    let (total, offline, printers, terminals) = match fleet_counts(&ctx).await {
        Ok(counts) => (counts[0], counts[1], counts[2], counts[4]),
        Err(e) => {
            tracing::warn!("device counts not readable: {e}");
            (0, 0, 0, 0)
        }
    };
    let dir = backup_dir(&ctx);
    let backups = tokio::task::spawn_blocking(move || rotate(&dir, RETENTION_DAYS, chrono::Local::now().naive_local())).await.unwrap_or(Value::Null);
    let Ok(guardrails) = crate::guardrails::stats(&ctx).await else {
        return internal_server_error();
    };

    let cards = async {
        let wifi = roaming_card(roaming_telemetry(&ctx).await?);
        let cve = cve_card(audit_devices(&ctx).await?);
        Some((wifi, cve))
    }
    .await;
    let Some((wifi, cve)) = cards else {
        return internal_server_error();
    };
    // measured or null: a figure the server does not have is never filled in (the hub shows "—")
    let backup_count = backups.get("remaining_count").and_then(Value::as_i64);
    let rotated = backups.get("deleted_count").and_then(Value::as_i64);
    let agents = vec![
        sentinel_card(total, offline, printers, terminals),
        idle_card("network_hunter", "Network Hunter", "Disconnections and switch uplinks", "\u{1f4e1}"),
        idle_card("self_healing_daemon", "Self-Healing Engine", "Printer socket and ARP clean-up", "\u{26a1}"),
        backup_card(backup_count, rotated),
        idle_card("network_troubleshooter", "Network Troubleshooter", "OSI layer 1-7 diagnostics", "\u{1fa7a}"),
        wifi,
        cve,
        compliance_card(&ctx).await,
        sla_card(probes(&ctx).await),
        incident_card(&ctx).await,
    ];
    let active = agents.iter().filter(|a| a["status"] == "online" || a["status"] == "active").count();
    Json(json!({
        "status": "success",
        "active_agents_count": active,
        "total_agents_count": agents.len(),
        "system_autonomy_level": "Level 4 - Omnia Multi-Agent Autonomous NOC & Auto-Remediation",
        "cognitive_engine": "Omnia Neural Multi-Agent Core (Local Engine)",
        // no counter of prevented anomalies exists: nothing is invented
        "anomalies_prevented_today": null,
        "agents": agents,
        "qwen_engine_status": "active",
        "nemo_guardrails": guardrails,
        "offline_devices_count": offline,
        "total_devices_count": total,
    }))
    .into_response()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn without_a_printer_the_spooler_is_not_configured_and_left_out() {
        let data = probe_services(None);
        assert_eq!(data["probes"][2], json!({ "service": "Printer RAW Spooler", "status": "NOT_CONFIGURED", "latency_ms": null, "target_sla_ms": 25.0 }));
        assert_eq!(data["probes_count"], 2);
    }

    #[test]
    fn cards_without_measurements_claim_nothing() {
        let idle = idle_card("network_hunter", "Network Hunter", "role", "x");
        assert_eq!((&idle["last_action"], &idle["health_score"]), (&Value::Null, &Value::Null));
        // no devices: no integrity figure; 1 of 4 offline: 75 %
        assert_eq!(sentinel_card(0, 0, 0, 0)["health_score"], Value::Null);
        assert_eq!(sentinel_card(4, 1, 1, 1)["health_score"], 75);
        let backup = backup_card(None, Some(2));
        assert_eq!((&backup["backup_count"], &backup["rotated_count"], &backup["health_score"]), (&Value::Null, &json!(2), &Value::Null));
        for card in [idle, sentinel_card(4, 1, 1, 1), backup] {
            let text = card.to_string();
            assert!(!text.contains("Aktiv") && !text.contains("<3ms") && !text.contains("Gateway-Latenz"), "{text}");
        }
    }

    #[test]
    fn the_percentage_and_latency_are_measured_never_fixed() {
        let data = probe_services(Some(("127.0.0.1".into(), 1)));
        let passed = data["passed_count"].as_u64().unwrap();
        assert_eq!(data["probes"][2]["latency_ms"], Value::Null, "a probe that did not answer has no latency");
        let expected = py_compat::round(passed as f64 * 100.0 / 3.0, 2);
        assert_eq!(data["sla_percentage"].as_f64(), Some(expected));
        let card = sla_card(data.clone());
        assert_eq!(card["last_action"], format!("Synthetic probe completed: {passed}/3 services passed"));
        assert!(!card["role"].as_str().unwrap().contains("99.9") && !card["status_text"].as_str().unwrap().contains("Attivo"));
        assert_eq!(card["health_score"], json!(expected.round() as i64), "the integrity is the measured share");
    }

    #[test]
    fn a_printer_that_does_not_answer_fails_the_probe() {
        let data = probe_services(Some(("127.0.0.1".into(), 1)));
        assert_eq!(data["probes"][2]["service"], "Printer RAW Spooler (127.0.0.1:1)");
        assert_eq!(data["probes"][2]["status"], "FAIL");
        assert_eq!((&data["status"], &data["probes_count"]), (&json!("degraded"), &json!(3)));
    }
}
