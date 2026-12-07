// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Salvatore Lombardo (TerraSource)
//! Security posture and analyst tools (`/api/security/*`), ported from
//! src/routers/security_threats.py with src/core/security_score.py and the action check of
//! src/core/nemo_guardrails_service.py.

use crate::auth_routes::detail;
use crate::py_compat::truthy;
use crate::context::AppContext;
use crate::security_routes::{current_user, dismiss, isolate};
use crate::server_msg::Msg;
use crate::validation::{optional, parse_body, required, text, Field};
use crate::{cable_diagnostics, dga, threat_intel};
use axum::body::Bytes;
use axum::extract::{ConnectInfo, State};
use axum::http::{HeaderMap, StatusCode};
use axum::response::{IntoResponse, Response};
use axum::Json;
use serde_json::{json, Value};
use std::net::SocketAddr;

/// Never isolated by an automatic or one-click action (`PROTECTED_IPS`).
const PROTECTED_IPS: [&str; 3] = ["127.0.0.1", "0.0.0.0", "localhost"];
const MAX_RECOMMENDATIONS: usize = 5;

#[derive(Default)]
struct Posture {
    penalties: i64,
    bonuses: i64,
    recommendations: Vec<Value>,
    active: i64,
    critical: i64,
    high: i64,
    unnamed: i64,
    total_assets: i64,
    quarantined: i64,
    email_alerts: bool,
}

fn recommendation(kind: &str, severity: &str, points: i64, action: String) -> Value {
    json!({ "type": kind, "severity": severity, "points": points, "action": action })
}

/// The checks of `calculate_score`, in order; like Python's single try block, the first
/// failure stops the rest and keeps what was gathered so far.
async fn gather(ctx: &AppContext, p: &mut Posture) -> Result<(), String> {
    let e = |e: sqlx::Error| e.to_string();
    let by_severity: Vec<(Option<String>, i64)> =
        sqlx::query_as("SELECT severity, COUNT(*) as count FROM Network_Threats WHERE status = 'active' GROUP BY severity")
            .fetch_all(&ctx.pool)
            .await
            .map_err(e)?;
    for (severity, count) in by_severity {
        p.active += count;
        match severity.map_or("NONE".to_string(), |s| s.to_uppercase()).as_str() {
            "CRITICAL" => {
                p.critical += count;
                p.penalties += count * 20;
                p.recommendations.push(recommendation("threat", "CRITICAL", count * 20, format!(
                    "Risolvere o isolare {count} minaccia/e CRITICHE attive (ARP Spoofing o brute-force in corso)."
                )));
            }
            "HIGH" => {
                p.high += count;
                p.penalties += count * 10;
                p.recommendations.push(recommendation("threat", "HIGH", count * 10, format!(
                    "Mitigare {count} minaccia/e ad ALTA gravità (scansioni porte o sonde ostili)."
                )));
            }
            _ => p.penalties += count * 4,
        }
    }

    let count = |sql: &'static str| async move { sqlx::query_as::<_, (i64,)>(sql).fetch_one(&ctx.pool).await.map(|r| r.0) };
    p.total_assets = count("SELECT COUNT(*) as total FROM Asset_Hardware").await.map_err(e)?;
    p.unnamed = count(
        "SELECT COUNT(*) as count FROM Asset_Hardware \
         WHERE Nome IS NULL OR Nome = '' OR LOWER(Nome) LIKE '%unbekannt%' OR LOWER(Nome) LIKE '%sconosciuto%'",
    )
    .await
    .map_err(e)?;
    if p.unnamed > 0 {
        let deduction = (p.unnamed * 3).min(15);
        p.penalties += deduction;
        p.recommendations.push(recommendation("inventory", "MEDIUM", deduction, format!(
            "Assegnare un nome e un reparto a {} dispositivo/i anonimo/i nell'inventario.", p.unnamed
        )));
    }

    p.quarantined = count("SELECT COUNT(*) as count FROM Quarantined_Devices").await.map_err(e)?;
    if p.quarantined > 0 {
        p.bonuses += (p.quarantined * 2).min(6);
    }

    let config: Option<(Option<String>,)> = sqlx::query_as("SELECT value FROM system_settings WHERE key = 'email_alert_config'")
        .fetch_optional(&ctx.pool)
        .await
        .map_err(e)?;
    if let Some(raw) = config.and_then(|(v,)| v).filter(|v| !v.is_empty()) {
        let cfg: Value = serde_json::from_str(&raw).map_err(|e| e.to_string())?;
        let cfg = cfg.as_object().ok_or("email_alert_config is not an object")?;
        if cfg.get("enabled").is_some_and(truthy) && cfg.get("smtp_server").is_some_and(truthy) {
            p.email_alerts = true;
            p.bonuses += 5;
        }
    }
    if !p.email_alerts {
        p.recommendations.push(recommendation("config", "LOW", 5,
            "Configurare le notifiche email istantanee nelle Impostazioni per monitoraggio proattivo.".to_string()));
    }
    Ok(())
}

/// Grade, status text and colour of a posture score.
pub(crate) fn grade(score: i64) -> (&'static str, &'static str, &'static str) {
    match score {
        95.. => ("A+", "Eccellente", "#16a34a"),
        85.. => ("A", "Molto Buono", "#22c55e"),
        70.. => ("B", "Buono", "#0284c7"),
        50.. => ("C", "Attenzione Richiesta", "#eab308"),
        30.. => ("D", "Vulnerabile", "#f97316"),
        _ => ("F", "Critico / Compromesso", "#dc2626"),
    }
}

/// `SecurityScoreEngine.calculate_score`
pub(crate) async fn posture(ctx: &AppContext) -> Value {
    let mut p = Posture::default();
    if let Err(e) = gather(ctx, &mut p).await {
        tracing::error!("Error calculating security score: {e}");
    }
    let score = (100 - p.penalties + p.bonuses).clamp(0, 100);
    let (grade, status, color) = grade(score);
    p.recommendations.truncate(MAX_RECOMMENDATIONS);
    json!({
        "score": score, "grade": grade, "status_text": status, "color": color,
        "active_threats": p.active, "critical_threats": p.critical, "high_threats": p.high,
        "unnamed_devices": p.unnamed, "total_assets": p.total_assets, "quarantined_devices": p.quarantined,
        "email_alerts_active": p.email_alerts, "recommendations": p.recommendations,
    })
}

pub async fn score(State(ctx): State<AppContext>) -> Response {
    Json(json!({ "status": "success", "posture": posture(&ctx).await })).into_response()
}

pub async fn dga_check(body: Bytes) -> Response {
    match parse_body(&body, &[required("domain")]) {
        Ok(p) => Json(json!({ "status": "success", "analysis": dga::analyze(&text(&p, "domain")) })).into_response(),
        Err(response) => response,
    }
}

pub async fn cable_diagnostics_report() -> Response {
    let reports = tokio::task::spawn_blocking(cable_diagnostics::scan_all).await.unwrap_or_default();
    let mut body = json!({ "status": "success", "interface_count": reports.len(), "interfaces": reports });
    if !cable_diagnostics::AVAILABLE {
        body["reason"] = json!(cable_diagnostics::NOT_AVAILABLE_REASON);
    }
    Json(body).into_response()
}

pub async fn cable_test(body: Bytes) -> Response {
    match parse_body(&body, &[required("interface")]) {
        Ok(p) => Json(json!({ "status": "success", "data": cable_diagnostics::run_tdr_test(&text(&p, "interface")).await })).into_response(),
        Err(response) => response,
    }
}

pub async fn threat_intel_stats() -> Response {
    Json(json!({ "status": "success", "stats": threat_intel::stats() })).into_response()
}

const MOBILE_VENDORS: [&str; 9] = ["apple", "samsung", "xiaomi", "huawei", "oneplus", "oppo", "vivo", "motorola", "google"];

/// `check_rogue_mobile_vendors`: inventory devices whose MAC belongs to a phone maker and
/// that are not company phones ("Diensthandy" / MDM) are recorded as threats. Python passes
/// a `vendor=` argument `record_threat` does not take, so it never recorded any (ADR-005).
async fn rogue_mobile_devices(ctx: &AppContext) -> Vec<Value> {
    let rows = match sqlx::query(
        "SELECT ID, Nome, Tipo_Dispositivo, Reparto, IP_Address, MAC_Address FROM Asset_Hardware \
         WHERE MAC_Address IS NOT NULL AND MAC_Address != '';",
    )
    .fetch_all(&ctx.pool)
    .await
    {
        Ok(rows) => rows,
        Err(e) => {
            tracing::debug!("rogue mobile check unavailable: {e}");
            return Vec::new();
        }
    };
    let mut findings = Vec::new();
    for row in rows {
        let asset = crate::db_json::row_to_object(&row);
        let mac = crate::py_compat::py_str(&asset["MAC_Address"]);
        let vendor = ctx.threats.resolve_vendor(&mac).await;
        if !MOBILE_VENDORS.iter().any(|m| vendor.to_lowercase().contains(m)) {
            continue;
        }
        let kind = asset["Tipo_Dispositivo"].as_str().unwrap_or_default().to_lowercase();
        if kind.contains("diensthandy") || kind.contains("mdm") {
            continue;
        }
        let name = crate::py_compat::py_str(&asset["Nome"]);
        let ip = asset["IP_Address"].as_str().filter(|s| !s.is_empty()).unwrap_or("0.0.0.0").to_string();
        let details_msg = Msg::new("threat.rogue_private_device")
            .with("area", crate::py_compat::py_str(&asset["Reparto"]))
            .with("name", name.as_str())
            .with("vendor", vendor.as_str())
            .with("mac", mac.as_str())
            .with("ip", crate::py_compat::py_str(&asset["IP_Address"]));
        let threat = crate::threats::NewThreat {
            threat_type: "ROGUE_PRIVATE_DEVICE".into(),
            source_ip: ip,
            source_mac: Some(mac.clone()),
            hostname: asset["Nome"].as_str().map(str::to_string),
            details: format!(
                "Nicht autorisiertes privates Mobilgerät in Halle '{}' erkannt: Gerät '{name}' (Hersteller: {vendor}, MAC: {mac}, IP: {}). \
                 Möglicher privater Hotspot oder illegitimer LAN-Zugriff.",
                crate::py_compat::py_str(&asset["Reparto"]),
                crate::py_compat::py_str(&asset["IP_Address"]),
            ),
            details_msg: Some(details_msg.clone()),
            severity: "HIGH".into(),
            ..Default::default()
        };
        match ctx.threats.record_threat(threat).await {
            Ok(record) => {
                let mut finding = json!(record);
                finding["details_msg"] = details_msg.to_value();
                findings.push(finding);
            }
            Err(e) => tracing::warn!("could not record rogue device {mac}: {e}"),
        }
    }
    findings
}

pub async fn scan_rogue_hotspots(State(ctx): State<AppContext>) -> Response {
    let findings = rogue_mobile_devices(&ctx).await;
    Json(json!({
        "status": "success",
        "findings_count": findings.len(),
        "message": format!("Scan abgeschlossen: {} unautorisierte Mobilgeräte/Hotspots erkannt.", findings.len()),
        "msg": Msg::new("rogue_scan.done").with("count", findings.len()),
        "findings": findings,
    }))
    .into_response()
}

/// `inspect_action_safety("isolate_device", ip)`. Python's gateway check reads the gateway
/// tuple as a dict, fails and lets the default gateway through; here it is refused.
pub(crate) async fn action_refusal(ctx: &AppContext, target_ip: &str) -> Option<String> {
    if target_ip.is_empty() {
        return None;
    }
    let clean = target_ip.trim();
    if PROTECTED_IPS.contains(&clean) {
        return Some(format!("Action 'isolate_device' rejected: IP {clean} is a protected critical node (Safe-List)."));
    }
    if ctx.threats.host_identity().await.gateway_ip == clean {
        return Some(format!("Action 'isolate_device' rejected: IP {clean} is the default network gateway."));
    }
    None
}

pub async fn remediate(
    State(ctx): State<AppContext>,
    ConnectInfo(peer): ConnectInfo<SocketAddr>,
    headers: HeaderMap,
    body: Bytes,
) -> Response {
    let fields = [
        Field::int("threat_id").or("null").nullable(),
        required("target_ip"),
        optional("target_mac"),
        required("remediation_action").or("\"isolate_ip\"").nullable(),
        required("lang").or("\"it\"").nullable(),
    ];
    let p = match parse_body(&body, &fields) {
        Ok(p) => p,
        Err(response) => return response,
    };
    let raw_ip = text(&p, "target_ip");
    let ip = raw_ip.trim().to_string();
    if let Some(reason) = action_refusal(&ctx, &raw_ip).await {
        return detail(StatusCode::FORBIDDEN, reason);
    }
    let admin = current_user(&ctx, peer, &headers, "/api/security/threats/remediate").await;
    // Python's f-string of an Optional[str]
    let action = p["remediation_action"].as_str().unwrap_or("None");
    let details = isolate(&ctx, &ip, &text(&p, "target_mac"), &format!("1-Click SOC Remediation: {action}"), "firewall_drop", None, &admin).await;
    if let Some(id) = p["threat_id"].as_i64().filter(|i| *i != 0) {
        let _ = dismiss(&ctx, Some(id), None, None).await;
    }
    // the firewall wording only when the rules are really in (see `isolate`)
    let applied = details["firewall_applied"] == json!(true);
    let msg = match (details["success"] == json!(true), applied) {
        // the isolation's own error text (security_routes.rs) has no code yet: shown as it is
        (false, _) => Value::Null,
        (true, true) => Msg::new("remediation.isolated").with("ip", ip.as_str()).to_value(),
        (true, false) => Msg::new("remediation.recorded_no_firewall").with("ip", ip.as_str()).to_value(),
    };
    let message = match (p["lang"] == "it", applied) {
        _ if details["success"] != json!(true) => details["error"].as_str().unwrap_or("Isolamento non eseguito.").to_string(),
        (true, true) => format!("Contromisura applicata: host {ip} isolato con successo dal firewall aziendale."),
        (false, true) => format!("Mitigation angewendet: Host {ip} erfolgreich durch Firewall isoliert."),
        (true, false) => format!("Quarantena registrata per {ip}, ma il firewall NON è stato applicato: il traffico non è bloccato."),
        (false, false) => format!("Quarantäne für {ip} registriert, aber die Firewall wurde NICHT angewendet: der Verkehr ist nicht blockiert."),
    };
    Json(json!({
        "status": "success",
        "action_taken": p["remediation_action"],
        "target_ip": ip,
        "target_mac": p["target_mac"],
        "message": message,
        "msg": msg,
        "isolation_details": details,
    }))
    .into_response()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn truthiness_matches_python() {
        assert!(!truthy(&json!(null)) && !truthy(&json!(0)) && !truthy(&json!("")) && !truthy(&json!([])) && !truthy(&json!({})));
        assert!(truthy(&json!(true)) && truthy(&json!(1)) && truthy(&json!("smtp.example.com")));
    }
}
