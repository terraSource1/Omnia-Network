// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Salvatore Lombardo (TerraSource)
//! Config-compliance check of the autonomous agent squad (`/api/ai/netops/compliance`),
//! ported from src/routers/ai_agent.py and `NetOpsComplianceAgent.verify_compliance`.
//! The Wi-Fi, CVE and incident routes are in ai_agents_routes.rs; the squad overview
//! `/api/ai/agents` and the SLA prober are in ai_status_routes.rs.

use crate::context::AppContext;
use axum::extract::State;
use axum::response::{IntoResponse, Response};
use axum::Json;
use serde_json::{json, Value};
use std::time::{SystemTime, UNIX_EPOCH};

/// The four policies Python reports as always compliant.
fn baseline_policies() -> Value {
    json!([
        {"id": "VLAN-PRINTER-ISOLATION", "policy": "Isolamento VLAN Stampanti (Porta 9100)", "status": "COMPLIANT", "desc": "Le stampanti termiche devono operare su VLAN dedicata con traffico isolato."},
        {"id": "DHCP-SNOOPING-ACTIVE", "policy": "DHCP Snooping & Rogue DHCP Defense", "status": "COMPLIANT", "desc": "Impedisce a server DHCP non autorizzati di distribuire gateway malevoli."},
        {"id": "PORT-SECURITY-STICKY", "policy": "Port-Security Sticky MAC Limit", "status": "COMPLIANT", "desc": "Ogni porta switch per postazioni fisse non deve ammettere più di 2 MAC address contemporanei."},
        {"id": "BPDU-GUARD-EDGE", "policy": "Spanning Tree BPDU Guard su Porte Access", "status": "COMPLIANT", "desc": "Blocca immediatamente loop di rete accidentali generati da hub o bridge non autorizzati."}
    ])
}

/// A `COUNT(*)` that, like Python's `try/except: pass`, is 0 when the table cannot be read.
async fn count(ctx: &AppContext, sql: &str) -> i64 {
    sqlx::query_scalar::<_, Option<i64>>(sql).fetch_one(&ctx.pool).await.ok().flatten().unwrap_or(0)
}

pub async fn netops_compliance(State(ctx): State<AppContext>) -> Response {
    Json(verify_compliance(&ctx).await).into_response()
}

/// `NetOpsComplianceAgent.get_status_card`.
pub(crate) async fn compliance_card(ctx: &AppContext) -> Value {
    let data = verify_compliance(ctx).await;
    json!({
        "id": "netops_compliance_agent",
        "name": "Automated NetOps & Config Compliance",
        "role": "Verifica Drift Configurazioni, VLAN & Conformità Switch",
        "status": "online",
        "status_text": format!("Attivo (Conformità Policy: {}% • 4/4 Baseline OK)", data["compliance_score"]),
        "icon": "⚙️",
        "last_action": format!("Controllo drift configurazioni completato • {} nodi in quarantena", data["quarantined_devices_count"]),
        "health_score": data["compliance_score"],
        "details": data,
    })
}

/// `NetOpsComplianceAgent.verify_compliance`.
async fn verify_compliance(ctx: &AppContext) -> Value {
    let checked_at = SystemTime::now().duration_since(UNIX_EPOCH).map(|d| d.as_secs_f64()).unwrap_or_default();
    let exceptions = count(ctx, "SELECT COUNT(*) FROM Network_Exceptions;").await;
    let quarantined = count(ctx, "SELECT COUNT(*) FROM Quarantined_Devices;").await;
    let threats = count(ctx, "SELECT COUNT(*) FROM Network_Threats WHERE status = 'active';").await;

    let mut drifts = Vec::new();
    if threats > 0 {
        drifts.push(json!({
            "severity": "WARNING",
            "component": "Switch Port Defense",
            "finding": format!("{threats} anomalie di rete attive intercettate dal firewall di switch."),
            "action": "Applicare isolamento della porta o verificare host in quarantena.",
        }));
    }
    if quarantined > 0 {
        drifts.push(json!({
            "severity": "INFO",
            "component": "Quarantine Segment",
            "finding": format!("{quarantined} dispositivi attualmente isolati nella sandbox protetta."),
            "action": "Rilasciare o confermare blocco definitivo da pannello Sentinel.",
        }));
    }
    let policies = baseline_policies();
    let policies_count = policies.as_array().map_or(0, Vec::len);
    json!({
        "status": if threats == 0 { "compliant" } else { "drift_detected" },
        "compliance_score": (100 - threats * 10).max(70),
        "active_policies_count": policies_count,
        "baseline_policies": policies,
        "config_drifts": drifts,
        "quarantined_devices_count": quarantined,
        "authorized_exceptions_count": exceptions,
        "last_audit_timestamp": checked_at,
    })
}
