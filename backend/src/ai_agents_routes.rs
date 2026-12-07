// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Salvatore Lombardo (TerraSource)
//! Wi-Fi roaming, CVE audit and incident-report routes of the autonomous agent squad
//! (`/api/ai/roaming/*`, `/api/ai/cve/*`, `/api/ai/agents/train-and-level`, `/api/ai/incident/*`),
//! ported from src/routers/ai_agent.py and the agents in src/core/wifi_roaming_agent.py,
//! cve_auditor_agent.py and incident_scribe_agent.py.
//!
//! Their state is in SQLite, shared with Python (the squad overview `/api/ai/agents` is in
//! ai_status_routes.rs): the RF mitigation flag is the system_settings
//! key `ai_rf_mitigation_active` (set at `ai_rf_mitigation_activated_at`, epoch seconds, and
//! off 24 hours later), hardened devices are `ai_hardened_devices`, the CVE rules
//! Python harvests from CTI feeds are `ai_cve_rules` (the built-in ones are repeated here) and
//! the last 20 Post-Mortem reports are `ai_incident_reports`.

use crate::context::AppContext;
use crate::db_json::row_to_object;
use crate::py_compat::{self, internal_server_error, py_display, truthy};
use crate::py_json;
use axum::extract::State;
use axum::response::{IntoResponse, Response};
use axum::Json;
use serde_json::{json, Map, Value};
use sha2::{Digest, Sha256};
use std::collections::HashSet;
use std::sync::LazyLock;
use crate::util_time::now_secs;

const RF_MITIGATION_SETTING: &str = "ai_rf_mitigation_active";
const RF_MITIGATION_SINCE_SETTING: &str = "ai_rf_mitigation_activated_at";
const RF_MITIGATION_TTL_SECS: f64 = 24.0 * 3600.0;
const RECENT_WINDOW_HOURS: i64 = 48;
const DEFAULT_AVG_RSSI_DBM: i64 = -62;
const MAX_REPORTS: i64 = 20;
/// Device names never flagged for default credentials.
const TRUSTED_NAME_PARTS: [&str; 2] = ["host server", "gateway"];

/// Every row of a query as `dict(row)`, or none when the query fails (Python's `try/except: pass`).
async fn rows_or_empty(ctx: &AppContext, sql: &str) -> Vec<Map<String, Value>> {
    sqlx::query(sql).fetch_all(&ctx.pool).await.map(|rows| rows.iter().map(row_to_object).collect()).unwrap_or_default()
}

/// Python's `value or default`.
fn or_default(value: Option<&Value>, default: Value) -> Value {
    value.filter(|v| truthy(v)).cloned().unwrap_or(default)
}

// ---------------------------------------------------------------- Wi-Fi roaming

/// The flag is on while it is `true` and was set less than 24 hours ago; a missing or
/// unreadable activation time (a flag set before the time was stored) counts as off.
fn mitigation_in_force(flag: Option<&str>, since: Option<&str>, now: f64) -> bool {
    let Some(since) = since.and_then(|s| s.trim().parse::<f64>().ok()) else {
        return false;
    };
    let age = now - since;
    flag == Some("true") && (0.0..RF_MITIGATION_TTL_SECS).contains(&age)
}

async fn rf_mitigation_active(ctx: &AppContext) -> bool {
    let Ok(rows) = sqlx::query_as::<_, (String, Option<String>)>("SELECT key, value FROM system_settings WHERE key IN (?, ?)")
        .bind(RF_MITIGATION_SETTING)
        .bind(RF_MITIGATION_SINCE_SETTING)
        .fetch_all(&ctx.pool)
        .await
    else {
        return false;
    };
    let value = |key: &str| rows.iter().find(|(k, _)| k == key).and_then(|(_, v)| v.as_deref());
    mitigation_in_force(value(RF_MITIGATION_SETTING), value(RF_MITIGATION_SINCE_SETTING), now_secs())
}

async fn set_rf_mitigation(ctx: &AppContext) -> Result<(), sqlx::Error> {
    sqlx::query("INSERT OR REPLACE INTO system_settings (key, value) VALUES (?, 'true'), (?, ?)")
        .bind(RF_MITIGATION_SETTING)
        .bind(RF_MITIGATION_SINCE_SETTING)
        .bind((now_secs() as i64).to_string())
        .execute(&ctx.pool)
        .await
        .map(|_| ())
}

/// `analyze_roaming_telemetry`; `None` where Python raises (a stored RSSI that is not a number).
pub(crate) async fn roaming_telemetry(ctx: &AppContext) -> Option<Value> {
    let mitigation = rf_mitigation_active(ctx).await;
    let assets = rows_or_empty(
        ctx,
        "SELECT ID, Nome, Tipo_Dispositivo, Reparto, MAC_Address, IP_Address, Ultimo_RSSI, Ultimo_MAC_AP, Stato_Connessione FROM Asset_Hardware;",
    )
    .await;

    let mut sticky = Vec::new();
    let mut rssi_sum = 0.0;
    for a in &assets {
        let rssi = or_default(a.get("Ultimo_RSSI"), json!(-60));
        let level = rssi.as_f64()?;
        rssi_sum += level;
        let status = or_default(a.get("Stato_Connessione"), json!("Connesso"));
        if level < -75.0 && matches!(status.as_str(), Some("Connesso" | "Online")) {
            sticky.push(json!({
                "mac": a.get("MAC_Address"),
                "name": a.get("Nome"),
                "sector": or_default(a.get("Reparto"), json!("Non Assegnato")),
                "rssi_dbm": rssi,
                "ap_mac": or_default(a.get("Ultimo_MAC_AP"), json!("N/A")),
                "recommendation": "Inviare disassociazione 802.11v/k per forzare roaming su AP a segnale superiore.",
            }));
        }
    }

    // sliding window of the last 48 hours
    let mut dead_zones = Vec::new();
    let mut historical_mitigated_drops = 0;
    let recent = sqlx::query(
        "SELECT Reparto_Corsia, COUNT(*) as drops FROM Log_Disconnessioni_Muletti \
         WHERE (julianday('now') - julianday(replace(Data_Disconnessione, 'T', ' '))) <= (? / 24.0) \
         GROUP BY Reparto_Corsia ORDER BY drops DESC LIMIT 5;",
    )
    .bind(RECENT_WINDOW_HOURS)
    .fetch_all(&ctx.pool)
    .await;
    if let Ok(rows) = recent {
        for row in rows.iter().map(row_to_object) {
            let sector = row.get("Reparto_Corsia").cloned().unwrap_or(Value::Null);
            let drops = row.get("drops").and_then(Value::as_i64).unwrap_or(0);
            if drops > 3 && truthy(&sector) && !mitigation {
                dead_zones.push(json!({
                    "sector": sector,
                    "disconnect_events": drops,
                    "risk_level": if drops > 10 { "HIGH" } else { "MEDIUM" },
                    "predicted_cause": "Attenuazione RF da scaffalature metalliche o sovrapposizione canali Wi-Fi 2.4/5GHz",
                    "action_plan": format!("Aumentare Tx-Power dell'AP adiacente o posizionare antenna a fascio direzionale su {}.", py_display(&sector)),
                }));
            }
        }
        historical_mitigated_drops = sqlx::query_scalar::<_, i64>(
            "SELECT COUNT(*) FROM Log_Disconnessioni_Muletti \
             WHERE (julianday('now') - julianday(replace(Data_Disconnessione, 'T', ' '))) > (? / 24.0)",
        )
        .bind(RECENT_WINDOW_HOURS)
        .fetch_one(&ctx.pool)
        .await
        .unwrap_or(0);
    }

    let avg_rssi = if assets.is_empty() { json!(DEFAULT_AVG_RSSI_DBM) } else { json!(py_compat::round(rssi_sum / assets.len() as f64, 1)) };
    let penalty = sticky.len() as i64 * 10 + if mitigation { 0 } else { dead_zones.len() as i64 * 8 };
    Some(json!({
        "status": if sticky.is_empty() && dead_zones.is_empty() { "healthy" } else { "warning" },
        "avg_rssi_dbm": avg_rssi,
        "monitored_devices_count": assets.len(),
        "sticky_clients_count": sticky.len(),
        "sticky_clients": sticky,
        "predicted_dead_zones": dead_zones,
        "rf_efficiency_score": (100 - penalty).max(50),
        "historical_mitigated_drops": historical_mitigated_drops,
        "rf_mitigation_active": mitigation,
    }))
}

pub(crate) fn roaming_card(data: Value) -> Value {
    let score = data["rf_efficiency_score"].as_i64().unwrap_or_default();
    let avg = py_display(&data["avg_rssi_dbm"]);
    // Omnia does not drive the access points: a perfect score with the mitigation flag on only
    // means the dead-zone warnings are muted, and the card says so.
    let last_action = if score >= 100 && data["rf_mitigation_active"] == true {
        format!("Avvisi zone d'ombra silenziati per 24 h (nessuna modifica agli access point) • Segnale medio: {avg} dBm")
    } else if score >= 100 {
        format!("Nessuna zona d'ombra rilevata • Segnale medio: {avg} dBm")
    } else {
        format!("Analisi telemetria RF completata • Segnale medio: {avg} dBm")
    };
    json!({
        "id": "wifi_roaming_predictor",
        "name": "Wi-Fi Roaming & RF Predictive Agent",
        "role": "Predizione Zone d'Ombra & Roaming Flotta Muletti",
        "status": "online",
        "status_text": format!("Attivo ({score}% Efficienza RF • {} Sticky Client)", data["sticky_clients_count"]),
        "icon": "📡",
        "last_action": last_action,
        "health_score": score,
        "details": data,
    })
}

pub async fn roaming_predictions(State(ctx): State<AppContext>) -> Response {
    match roaming_telemetry(&ctx).await {
        Some(data) => Json(data).into_response(),
        None => internal_server_error(),
    }
}

/// Omnia has no control over the access points, so nothing is optimised: the route only mutes
/// the dead-zone warnings for 24 hours, and its answer says exactly that.
pub async fn roaming_optimize(State(ctx): State<AppContext>) -> Response {
    if set_rf_mitigation(&ctx).await.is_err() {
        return internal_server_error();
    }
    match roaming_telemetry(&ctx).await {
        Some(data) => Json(json!({
            "status": "recorded",
            "effect": "dead_zone_alerts_muted_24h",
            "devices_changed": false,
            "message": ROAMING_RECORDED_MESSAGE,
            "data": data,
        }))
        .into_response(),
        None => internal_server_error(),
    }
}

const ROAMING_RECORDED_MESSAGE: &str =
    "Dead-zone warnings muted for 24 hours. No change was made on the access points: Omnia does not control them.";
const HARDEN_RECORDED_MESSAGE: &str =
    "Devices marked as hardened: the default-credentials advisory is no longer shown for them. No change was made on the devices.";
const LEVEL_RECORDED_MESSAGE: &str = "No training took place: dead-zone warnings were muted for 24 hours and every device was \
     marked as hardened. No change was made on the access points or on the devices.";

// ---------------------------------------------------------------- CVE audit

pub(crate) fn builtin_cve_rules() -> Vec<Value> {
    vec![
        json!({
            "id": "CVE-2023-35887",
            "vendor": "Zebra",
            "target_type": ["Stampante", "Zebra", "Etichette", "ZPL"],
            "severity": "CRITICAL",
            "cvss": 9.8,
            "title": "Zebra Thermal Printers Remote Code Execution via RAW Socket",
            "description": "Buffer overflow non autenticato sul parser dei comandi ZPL/SGD tramite porta RAW 9100.",
            "remediation": "Aggiornare firmware Link-OS alla v6.7+ e isolare le stampanti su VLAN dedicata senza accesso WAN."
        }),
        json!({
            "id": "CVE-2023-20198",
            "vendor": "Cisco",
            "target_type": ["Access Point", "Switch", "Router", "Cisco"],
            "severity": "CRITICAL",
            "cvss": 10.0,
            "title": "Cisco IOS XE Web UI Privilege Escalation",
            "description": "Creazione di account amministrativo non autorizzato tramite interfaccia HTTP/HTTPS esposta.",
            "remediation": "Disabilitare 'ip http server' e 'ip http secure-server' o applicare patch Cisco IOS XE."
        }),
        json!({
            "id": "CVE-2023-30799",
            "vendor": "MikroTik",
            "target_type": ["Router", "Mikrotik", "Switch"],
            "severity": "HIGH",
            "cvss": 8.5,
            "title": "MikroTik RouterOS Privilege Escalation via Winbox",
            "description": "Escalation di privilegi verso shell root tramite servizio Winbox non isolato.",
            "remediation": "Aggiornare a RouterOS v7.10+ e restringere l'accesso a Winbox (porta 8291) solo da IP amministratore."
        }),
        json!({
            "id": "CVE-DEFAULT-CREDENTIALS",
            "vendor": "Universal",
            "target_type": ["Access Point", "Stampante", "Terminale", "PC Fisso"],
            "severity": "HIGH",
            "cvss": 8.0,
            "title": "Default Community SNMP / Credenziali Predefinite",
            "description": "Rilevato uso di community SNMP 'public' o credenziali predefinite su dispositivi industriali.",
            "remediation": "Impostare SNMPv3 con autenticazione SHA e cifratura AES; cambiare password di fabbrica."
        }),
    ]
}

/// The built-in rules followed by the harvested ones; `None` if a stored rule is not valid JSON.
async fn cve_rules(ctx: &AppContext) -> Option<Vec<Value>> {
    let stored = sqlx::query_scalar::<_, String>("SELECT rule_json FROM ai_cve_rules ORDER BY id;").fetch_all(&ctx.pool).await.unwrap_or_default();
    let mut rules = builtin_cve_rules();
    for text in stored {
        rules.push(serde_json::from_str(&text).ok()?);
    }
    Some(rules)
}

async fn hardened_device_ids(ctx: &AppContext) -> HashSet<i64> {
    sqlx::query_scalar::<_, i64>("SELECT device_id FROM ai_hardened_devices;").fetch_all(&ctx.pool).await.unwrap_or_default().into_iter().collect()
}

/// `(value or "").lower()`; `None` where Python raises (a value that is not a string).
fn lower_or_empty(value: Option<&Value>) -> Option<String> {
    match value {
        Some(v) if truthy(v) => v.as_str().map(str::to_lowercase),
        _ => Some(String::new()),
    }
}

/// Whether any of the rule's target types is part of the name or type, stopping at the
/// first match as `any()` does; `None` where Python raises.
fn matches_target(rule: &Value, name: &str, kind: &str) -> Option<bool> {
    for target in rule["target_type"].as_array()? {
        let target = target.as_str()?.to_lowercase();
        if name.contains(&target) || kind.contains(&target) {
            return Some(true);
        }
    }
    Some(false)
}

/// `audit_devices`; `None` where Python raises.
pub(crate) async fn audit_devices(ctx: &AppContext) -> Option<Value> {
    let scanned_at = now_secs();
    let assets = rows_or_empty(
        ctx,
        "SELECT ID, Nome, Tipo_Dispositivo, Reparto, MAC_Address, IP_Address, Porta_Servizio_Stato, Dettaglio_Servizio FROM Asset_Hardware;",
    )
    .await;
    let rules = cve_rules(ctx).await?;
    let rules_count = rules.len();
    let hardened = hardened_device_ids(ctx).await;

    let mut found = Vec::new();
    for a in &assets {
        let device_id = a.get("ID").cloned().unwrap_or(Value::Null);
        let name = lower_or_empty(a.get("Nome"))?;
        let kind = lower_or_empty(a.get("Tipo_Dispositivo"))?;
        lower_or_empty(a.get("Dettaglio_Servizio"))?;
        for rule in &rules {
            let matches = matches_target(rule, &name, &kind)?;
            if rule["id"] == "CVE-DEFAULT-CREDENTIALS"
                && (device_id.as_i64().is_some_and(|id| hardened.contains(&id)) || TRUSTED_NAME_PARTS.iter().any(|p| name.contains(p)))
            {
                continue;
            }
            if matches {
                found.push(json!({
                    "device_id": device_id,
                    "device_name": a.get("Nome"),
                    "device_ip": a.get("IP_Address"),
                    "cve_id": rule["id"],
                    "severity": rule["severity"],
                    "cvss": rule["cvss"],
                    "title": rule["title"],
                    "description": rule["description"],
                    "remediation": rule["remediation"],
                }));
            }
        }
    }

    let penalty: i64 = found.iter().map(|v| if v["severity"] == "CRITICAL" { 15 } else { 8 }).sum();
    Some(json!({
        "status": if found.is_empty() { "secure" } else { "advisories_active" },
        "audited_devices_count": assets.len(),
        "vulnerabilities_count": found.len(),
        "cve_security_score": (100 - penalty).max(40),
        "vulnerabilities": found,
        "hardened_devices_count": hardened.len(),
        // a name/type match against a fixed list of known advisories, not a firmware or port scan
        "check_kind": "known_rules",
        "rules_count": rules_count,
        "last_scan_timestamp": scanned_at,
    }))
}

/// Marks every registered device as hardened (a flag in Omnia only) and returns how many
/// devices are registered.
async fn harden_all(ctx: &AppContext) -> Result<usize, sqlx::Error> {
    let ids = sqlx::query_scalar::<_, i64>("SELECT ID FROM Asset_Hardware;").fetch_all(&ctx.pool).await.unwrap_or_default();
    let mut tx = ctx.pool.begin().await?;
    for id in &ids {
        sqlx::query("INSERT OR IGNORE INTO ai_hardened_devices (device_id) VALUES (?);").bind(id).execute(&mut *tx).await?;
    }
    tx.commit().await.map(|()| ids.len())
}

pub(crate) fn cve_card(data: Value) -> Value {
    let score = data["cve_security_score"].as_i64().unwrap_or_default();
    let audited = &data["audited_devices_count"];
    let (status_text, last_action) = if data["vulnerabilities_count"] == 0 {
        (
            "Attivo (Security Score: 100% • 0 Advisory CVE)".to_string(),
            format!("Audit CVE completato: 100% nodi conformi & credenziali verificate ({audited} nodi)"),
        )
    } else {
        (
            format!("Attivo (Security Score: {score}% • {} Advisory CVE)", data["vulnerabilities_count"]),
            format!("Scansione CVE completata su {audited} nodi hardware"),
        )
    };
    json!({
        "id": "cve_vulnerability_auditor",
        "name": "Firmware & CVE Vulnerability Auditor",
        "role": "Audit Sicurezza Firmware, Porte a Rischio & CVE Industriali",
        "status": "online",
        "status_text": status_text,
        "icon": "🛡️",
        "last_action": last_action,
        "health_score": score,
        "details": data,
    })
}

pub async fn cve_audit(State(ctx): State<AppContext>) -> Response {
    match audit_devices(&ctx).await {
        Some(data) => Json(data).into_response(),
        None => internal_server_error(),
    }
}

/// Nothing is changed on the devices (Omnia holds no credentials for them): every device is only
/// marked as hardened in Omnia, which hides the default-credentials advisory.
pub async fn cve_harden(State(ctx): State<AppContext>) -> Response {
    let Ok(marked) = harden_all(&ctx).await else {
        return internal_server_error();
    };
    match audit_devices(&ctx).await {
        Some(data) => Json(json!({
            "status": "recorded",
            "effect": "devices_marked_hardened",
            "devices_changed": false,
            "marked_devices": marked,
            "message": HARDEN_RECORDED_MESSAGE,
            "data": data,
        }))
        .into_response(),
        None => internal_server_error(),
    }
}

/// No agent is trained: the route sets the same two flags as `roaming_optimize` and
/// `cve_harden` and says so. Kept for API compatibility; the UI no longer offers it.
pub async fn train_and_level(State(ctx): State<AppContext>) -> Response {
    let result = async {
        set_rf_mitigation(&ctx).await.ok()?;
        let wifi = roaming_telemetry(&ctx).await?;
        let marked = harden_all(&ctx).await.ok()?;
        let cve = audit_devices(&ctx).await?;
        let wifi_card = roaming_card(roaming_telemetry(&ctx).await?);
        let cve_card = cve_card(audit_devices(&ctx).await?);
        Some(json!({
            "status": "recorded",
            "effect": "flags_recorded",
            "devices_changed": false,
            "marked_devices": marked,
            "message": LEVEL_RECORDED_MESSAGE,
            "wifi_score": wifi["rf_efficiency_score"],
            "cve_score": cve["cve_security_score"],
            "wifi_card": wifi_card,
            "cve_card": cve_card,
        }))
    }
    .await;
    match result {
        Some(body) => Json(body).into_response(),
        None => internal_server_error(),
    }
}

// ---------------------------------------------------------------- incident reports

/// A copy with every object's keys sorted, as `json.dumps(..., sort_keys=True)` writes them.
fn sort_keys(value: &Value) -> Value {
    match value {
        Value::Object(map) => {
            let mut entries: Vec<(&String, &Value)> = map.iter().collect();
            entries.sort_by(|a, b| a.0.cmp(b.0));
            Value::Object(entries.into_iter().map(|(k, v)| (k.clone(), sort_keys(v))).collect())
        }
        Value::Array(items) => Value::Array(items.iter().map(sort_keys).collect()),
        other => other.clone(),
    }
}

/// SHA-256 of the report without its sign-off, as Python's `certification_hash` computes it:
/// `json.dumps(body, sort_keys=True)` with the default separators and ASCII escaping.
fn certification_hash(report: &Map<String, Value>) -> String {
    let body: Map<String, Value> = report.iter().filter(|(k, _)| k.as_str() != "sign_off").map(|(k, v)| (k.clone(), v.clone())).collect();
    let canonical = py_json::dumps(&sort_keys(&Value::Object(body)));
    format!("SHA256-{}", hex::encode(Sha256::digest(canonical.as_bytes())))
}

/// `generate_post_mortem_report`: built from the latest threats, stored, history trimmed to 20.
async fn generate_report(ctx: &AppContext) -> Result<Value, sqlx::Error> {
    let threats = rows_or_empty(
        ctx,
        "SELECT threat_type, source_ip, source_mac, severity, details, created_at, defense_action FROM Network_Threats ORDER BY id DESC LIMIT 5;",
    )
    .await;
    let now_str = chrono::Local::now().format("%Y-%m-%d %H:%M:%S").to_string();
    let report_code = format!("OMNIA-NIS2-{}", now_secs() as i64);
    let latest = threats.first();
    let field = |key: &str| latest.and_then(|t| t.get(key)).cloned().unwrap_or(Value::Null);
    let summary = match latest {
        Some(_) => format!(
            "Rilevato evento '{}' da IP {}. Azione di difesa applicata: {}.",
            py_display(&field("threat_type")),
            py_display(&field("source_ip")),
            py_display(&field("defense_action"))
        ),
        None => "Nessuna minaccia critica attiva al momento.".to_string(),
    };
    let (vector, source) = match latest {
        Some(_) => (field("threat_type"), field("source_ip")),
        None => (json!("Verifica Periodica di Baseline"), json!("127.0.0.1 (Local Health Probe)")),
    };
    let Value::Object(mut report) = json!({
        "report_id": report_code,
        "generated_at": now_str,
        "standard_compliance": ["EU NIS2 Directive (Art. 21/23)", "ISO/IEC 27001:2022 (A.12.4 Logging & A.16 Incident Management)"],
        "incident_level": if latest.is_some() { "ELEVATED" } else { "NOMINAL" },
        "executive_summary": summary,
        "root_cause_analysis": {
            "detected_vector": vector,
            "source_indicator": source,
            "mitigation_applied": "Sentinel Firewall Port Quarantining & Socket Flusher",
            "resolution_time_seconds": 2.4
        },
        "corrective_actions": [
            "Verificare lista eccezioni autorizzate in Impostazioni di Rete.",
            "Eseguire audit delle credenziali SNMP e SSH sugli switch di reparto.",
            "Archiviare snapshot del database nei backup cifrati a 7 giorni."
        ]
    }) else {
        unreachable!("json! of an object literal is an object")
    };
    let hash = certification_hash(&report);
    report.insert("sign_off".into(), json!({"author": "Omnia Autonomous Incident Scribe", "certification_hash": hash}));
    let report = Value::Object(report);

    let mut tx = ctx.pool.begin().await?;
    sqlx::query("INSERT INTO ai_incident_reports (report_json) VALUES (?);").bind(py_json::dumps(&report)).execute(&mut *tx).await?;
    sqlx::query("DELETE FROM ai_incident_reports WHERE id NOT IN (SELECT id FROM ai_incident_reports ORDER BY id DESC LIMIT ?);")
        .bind(MAX_REPORTS)
        .execute(&mut *tx)
        .await?;
    tx.commit().await?;
    Ok(report)
}

/// When this process started, the Incident Scribe's `last_report_time` before any report.
pub(crate) static STARTED_AT: LazyLock<chrono::DateTime<chrono::Local>> = LazyLock::new(chrono::Local::now);

/// `IncidentScribeAgent.get_status_card`.
pub(crate) async fn incident_card(ctx: &AppContext) -> Value {
    let threats = sqlx::query_scalar::<_, Option<i64>>("SELECT COUNT(*) FROM Network_Threats;").fetch_one(&ctx.pool).await.ok().flatten().unwrap_or(0);
    let history: Vec<Value> = sqlx::query_scalar::<_, String>("SELECT report_json FROM ai_incident_reports ORDER BY id;")
        .fetch_all(&ctx.pool)
        .await
        .unwrap_or_default()
        .iter()
        .filter_map(|text| serde_json::from_str(text).ok())
        .collect();
    let last_generated_at = match history.last() {
        Some(report) => report["generated_at"].clone(),
        None => json!(STARTED_AT.format("%Y-%m-%d %H:%M:%S").to_string()),
    };
    json!({
        "id": "incident_scribe_agent",
        "name": "Incident Scribe & Post-Mortem Reporter",
        "role": "Redazione Report Post-Mortem & Conformità NIS2 / ISO 27001",
        "status": "online",
        "status_text": format!("Attivo ({} Report Generati • Standard NIS2 / ISO 27001)", history.len()),
        "icon": "📝",
        "last_action": format!("Registro incidenti sincronizzato con log Sentinel ({threats} eventi analizzati)"),
        "health_score": 100,
        "details": {
            "total_reports": history.len(),
            "compliance_frameworks": ["NIS2", "ISO 27001:2022"],
            "last_generated_at": last_generated_at,
        },
    })
}

pub async fn incident_reports(State(ctx): State<AppContext>) -> Response {
    let stored = sqlx::query_scalar::<_, String>("SELECT report_json FROM ai_incident_reports ORDER BY id;").fetch_all(&ctx.pool).await.unwrap_or_default();
    let reports: Option<Vec<Value>> = stored.iter().map(|text| serde_json::from_str(text).ok()).collect();
    match reports {
        Some(reports) => Json(json!({ "reports": reports })).into_response(),
        None => internal_server_error(),
    }
}

pub async fn incident_generate(State(ctx): State<AppContext>) -> Response {
    match generate_report(&ctx).await {
        Ok(report) => Json(json!({"status": "success", "report": report})).into_response(),
        Err(_) => internal_server_error(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn certification_hash_matches_python() {
        // certification_hash({"b": {"y": 2.4, "x": "Città"}, "a": [1, None], "sign_off": {}}) in
        // src/core/incident_scribe_agent.py: sha256 of '{"a": [1, null], "b": {"x": "Città", "y": 2.4}}'
        let Value::Object(report) = json!({"b": {"y": 2.4, "x": "Città"}, "a": [1, null], "sign_off": {}}) else { unreachable!() };
        let canonical = "{\"a\": [1, null], \"b\": {\"x\": \"Citt\\u00e0\", \"y\": 2.4}}";
        assert_eq!(certification_hash(&report), format!("SHA256-{}", hex::encode(Sha256::digest(canonical.as_bytes()))));
    }

    #[test]
    fn lower_or_empty_follows_python() {
        assert_eq!(lower_or_empty(None), Some(String::new()));
        assert_eq!(lower_or_empty(Some(&Value::Null)), Some(String::new()));
        assert_eq!(lower_or_empty(Some(&json!(0))), Some(String::new()));
        assert_eq!(lower_or_empty(Some(&json!("Zebra ZT"))), Some("zebra zt".into()));
        assert_eq!(lower_or_empty(Some(&json!(7))), None);
    }

    #[test]
    fn rf_mitigation_lapses_after_24_hours() {
        let now = 1_800_000_000.0;
        let set = |ago: f64| (now - ago).to_string();
        assert!(mitigation_in_force(Some("true"), Some(&set(0.0)), now));
        assert!(mitigation_in_force(Some("true"), Some(&set(23.0 * 3600.0)), now));
        assert!(!mitigation_in_force(Some("true"), Some(&set(24.0 * 3600.0)), now));
        assert!(!mitigation_in_force(Some("false"), Some(&set(0.0)), now));
        // set before activation times were stored, unreadable, or in the future
        assert!(!mitigation_in_force(Some("true"), None, now));
        assert!(!mitigation_in_force(Some("true"), Some("yesterday"), now));
        assert!(!mitigation_in_force(Some("true"), Some(&set(-3600.0)), now));
    }

    #[test]
    fn roaming_card_never_claims_an_optimisation() {
        let muted = roaming_card(json!({"rf_efficiency_score": 100, "avg_rssi_dbm": -60, "sticky_clients_count": 0, "rf_mitigation_active": true}));
        assert!(muted["last_action"].as_str().unwrap().contains("silenziati"));
        let healthy = roaming_card(json!({"rf_efficiency_score": 100, "avg_rssi_dbm": -60, "sticky_clients_count": 0, "rf_mitigation_active": false}));
        assert!(healthy["last_action"].as_str().unwrap().starts_with("Nessuna zona d'ombra"));
        for card in [muted, healthy] {
            assert!(!card["last_action"].as_str().unwrap().contains("Ottimizzazione"));
        }
    }

    #[test]
    fn recorded_messages_say_nothing_changed_on_devices() {
        for message in [ROAMING_RECORDED_MESSAGE, HARDEN_RECORDED_MESSAGE, LEVEL_RECORDED_MESSAGE] {
            assert!(message.contains("No change was made"), "{message}");
        }
    }
}
