// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Salvatore Lombardo (TerraSource)
//! Canary honey-traps, ported from src/core/canary_honey_traps.py: decoy paths no
//! legitimate client ever requests. A hit records a threat, isolates the prober and
//! answers a plain 404, so the scanner does not learn it tripped a trap. The trap
//! statistics (`/api/security/canary/stats`) live in this process, as in Python, so
//! the decoys and the statistics move together.

use crate::auth_routes::detail;
use crate::context::AppContext;
use crate::firewall::client_ip;
use crate::security_routes::isolate_with;
use crate::server_msg::Msg;
use crate::threat_intel;
use crate::threats::NewThreat;
use axum::extract::{ConnectInfo, State};
use axum::http::{header, HeaderMap, StatusCode};
use axum::response::{IntoResponse, Response};
use axum::routing::get;
use axum::{Json, Router};
use serde_json::{json, Value};
use std::collections::VecDeque;
use std::net::SocketAddr;
use std::sync::{LazyLock, Mutex};

/// Decoy path -> what a prober there is after, as a neutral code (`intent_text`, `intent_msg`).
pub const DECOY_PATHS: [(&str, &str); 9] = [
    ("/.env", "env_harvester"),
    ("/.git/config", "git_sniffer"),
    ("/actuator/health", "spring_probe"),
    ("/wp-login.php", "cms_scanner"),
    ("/api/v1/debug/sql_dump", "db_exfiltration"),
    ("/backup.sql", "backup_collector"),
    ("/phpmyadmin", "db_admin_probe"),
    ("/server-status", "server_recon"),
    ("/config.json", "config_harvester"),
];
/// Start of the `reason` of a quarantine the canary recorded on its own (read back by
/// `host_firewall::reapply_quarantine`).
pub const AUTO_CONTAINMENT_REASON: &str = "Auto-containment: canary decoy ";
/// The intent of a decoy path missing from `DECOY_PATHS`.
const UNKNOWN_INTENT: &str = "decoy_probe";

/// The intent in English (stored text, logs); the browser shows `intent_msg` in the user's language.
pub fn intent_text(code: &str) -> &'static str {
    match code {
        "env_harvester" => "Harvesting credentials and environment variables (.env harvester)",
        "git_sniffer" => "Unauthorised look at the source code repository (.git sniffer)",
        "spring_probe" => "Spring / Java microservice reconnaissance probe",
        "cms_scanner" => "Automated CMS scanner and bot probe",
        "db_exfiltration" => "Decoy for unauthorised database exfiltration",
        "backup_collector" => "Automated database backup collector",
        "db_admin_probe" => "Probing database administration pages",
        "server_recon" => "Server information query / reconnaissance probe",
        "config_harvester" => "Decoy for API keys and system configuration",
        _ => "Unauthorised probe of a decoy path",
    }
}

/// The intent as a translatable text (`server_msg.canary.intent.*`).
pub fn intent_msg(code: &str) -> Msg {
    match code {
        "env_harvester" => Msg::new("canary.intent.env_harvester"),
        "git_sniffer" => Msg::new("canary.intent.git_sniffer"),
        "spring_probe" => Msg::new("canary.intent.spring_probe"),
        "cms_scanner" => Msg::new("canary.intent.cms_scanner"),
        "db_exfiltration" => Msg::new("canary.intent.db_exfiltration"),
        "backup_collector" => Msg::new("canary.intent.backup_collector"),
        "db_admin_probe" => Msg::new("canary.intent.db_admin_probe"),
        "server_recon" => Msg::new("canary.intent.server_recon"),
        "config_harvester" => Msg::new("canary.intent.config_harvester"),
        _ => Msg::new("canary.intent.decoy_probe"),
    }
}
const HISTORY_LIMIT: usize = 200;
const RECENT_SHOWN: usize = 10;

/// Tripped traps since start: the last 200 incidents and the total count.
#[derive(Default)]
pub struct TrapLog {
    state: Mutex<(VecDeque<Value>, u64)>,
}

impl TrapLog {
    pub fn push(&self, incident: Value) {
        let mut state = self.state.lock().unwrap_or_else(|e| e.into_inner());
        state.0.push_back(incident);
        if state.0.len() > HISTORY_LIMIT {
            state.0.pop_front();
        }
        state.1 += 1;
    }

    /// `CanaryHoneyManager.get_stats`: newest incident first.
    pub fn stats(&self) -> Value {
        let state = self.state.lock().unwrap_or_else(|e| e.into_inner());
        let recent: Vec<&Value> = state.0.iter().rev().take(RECENT_SHOWN).collect();
        json!({
            "active_honey_routes": DECOY_PATHS.iter().map(|(path, _)| path).collect::<Vec<_>>(),
            "total_triggers": state.1,
            "recent_incidents": recent,
            "status": "active_silent_deception",
        })
    }
}

static TRAPS: LazyLock<TrapLog> = LazyLock::new(TrapLog::default);

/// The latest tripped traps, newest first (`get_stats()["recent_incidents"]`), for the copilot.
pub(crate) fn recent_incidents() -> Vec<Value> {
    TRAPS.stats()["recent_incidents"].as_array().cloned().unwrap_or_default()
}

use crate::util_time::now_secs;

/// One route per decoy; Python answers GET, POST and HEAD (axum's `get` covers HEAD).
pub fn decoy_routes() -> Router<AppContext> {
    DECOY_PATHS.iter().fold(Router::new(), |router, (path, _)| {
        let path: &'static str = path;
        let trap = move |State(ctx): State<AppContext>, ConnectInfo(peer): ConnectInfo<SocketAddr>, headers: HeaderMap| async move {
            trigger(&ctx, path, peer, &headers).await;
            // Same bytes as Python's generic 404
            (StatusCode::NOT_FOUND, [(header::CONTENT_TYPE, "text/plain; charset=utf-8")], "File not found\n").into_response()
        };
        // Other methods reach Python's static mount there, which answers this 405
        router.route(path, get(trap.clone()).post(trap).fallback(|| async { detail(StatusCode::METHOD_NOT_ALLOWED, "Method Not Allowed") }))
    })
}

/// `CanaryHoneyManager.trigger_trap`
async fn trigger(ctx: &AppContext, path: &str, peer: SocketAddr, headers: &HeaderMap) {
    let ip = client_ip(peer.ip(), headers);
    let user_agent = headers.get(header::USER_AGENT).and_then(|v| v.to_str().ok()).unwrap_or("unknown").to_string();
    let code = DECOY_PATHS.iter().find(|(p, _)| *p == path).map(|(_, i)| *i).unwrap_or(UNKNOWN_INTENT);
    let intent = intent_text(code);
    let intel = threat_intel::check_ip_details(&ip);
    let severity = if intel.is_some() { "CRITICAL" } else { "HIGH" };
    TRAPS.push(json!({
        "timestamp": now_secs(),
        "source_ip": ip,
        "path": path,
        "user_agent": user_agent,
        "intent": intent,
        "intent_code": code,
        "threat_intel": intel,
        "severity": severity,
    }));

    let mut details = format!("Canary decoy '{path}' triggered by IP {ip} ({intent})");
    let mut details_msg = Msg::new("canary.triggered").with("path", path).with("ip", ip.as_str()).with("intent", intent_msg(code));
    if let Some(hit) = &intel {
        let field = |name: &str| hit[name].as_str().unwrap_or("None").to_string();
        details.push_str(&format!(" | CTI-Feed: {} ({})", field("feed"), field("threat")));
        details_msg = Msg::new("canary.triggered_cti").with("details", details_msg).with("feed", field("feed")).with("threat", field("threat"));
    }
    ctx.threats
        .record_quietly(NewThreat {
            threat_type: "CANARY_TRAP_TRIGGERED".into(),
            source_ip: ip.clone(),
            details,
            details_msg: Some(details_msg),
            severity: severity.into(),
            ..Default::default()
        })
        .await;

    // Active defence: contain the prober unless it is on the safe-list or blocking is switched off
    // (self_defense_traps.rs: the hit above is recorded either way)
    if !ctx.traps.canary_block_enabled(&ctx.pool).await {
        tracing::warn!("[CANARY HONEY-TRAP] Decoy '{path}' probe from IP: {ip} (automatic block switched off)");
        return;
    }
    let safe = ctx.threats.is_safe_target(Some(&ip), None).await.0;
    // a device of a sensitive network is never contained automatically (sessions 19b, 19e): the threat stays for a person
    let sensitive = crate::sensitive_networks::load(&ctx.pool).await.contains(&ip);
    if !safe && !sensitive && !ip.is_empty() && !ip.starts_with("127.") {
        let reason = format!("{AUTO_CONTAINMENT_REASON}'{path}' triggered ({intent})");
        // behind a trusted proxy the address may come from X-Forwarded-For: anyone could get any
        // address dropped by the host firewall, so the quarantine is recorded only (B10)
        let use_firewall = crate::firewall::host_firewall_bans_allowed();
        isolate_with(ctx, &ip, "", &reason, "firewall_drop", None, "admin", use_firewall).await;
    }
    tracing::warn!("[CANARY HONEY-TRAP] Decoy '{path}' probe from IP: {ip} | UA: {user_agent} | Threat: {intent}");
}

pub async fn stats() -> Response {
    Json(json!({ "status": "success", "canary": TRAPS.stats() })).into_response()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn every_decoy_has_its_own_intent_text_and_code() {
        for (path, code) in DECOY_PATHS {
            assert_ne!(intent_text(code), intent_text(UNKNOWN_INTENT), "{path}");
            assert_eq!(intent_msg(code).to_value()["code"], json!(format!("canary.intent.{code}")), "{path}");
            assert!(intent_text(code).is_ascii(), "English text: {path}");
        }
        assert_eq!(intent_msg("nope").to_value()["code"], json!("canary.intent.decoy_probe"));
    }

    #[test]
    fn stats_keep_the_last_200_and_show_the_newest_ten_first() {
        let log = TrapLog::default();
        let empty = log.stats();
        assert_eq!(empty["total_triggers"], 0);
        assert_eq!(empty["active_honey_routes"][0], "/.env");
        assert_eq!(empty["active_honey_routes"].as_array().unwrap().len(), 9);
        for n in 0..205 {
            log.push(json!({ "n": n }));
        }
        let stats = log.stats();
        assert_eq!(stats["total_triggers"], 205);
        let recent = stats["recent_incidents"].as_array().unwrap();
        assert_eq!(recent.len(), 10);
        assert_eq!((recent[0]["n"].clone(), recent[9]["n"].clone()), (json!(204), json!(195)));
        assert_eq!(log.state.lock().unwrap().0.len(), 200);
    }
}
