// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Salvatore Lombardo (TerraSource)
//! Threat list, containment and alert handling (`/api/security/*`), ported from
//! src/routers/security_threats.py and the matching ThreatDetector methods.
//! Posture score, cable tests, DGA checks, IoC statistics and remediation are in
//! security_tools_routes.rs, the AI explanation in threat_explainer.rs and the anomalies in
//! anomaly_detector.rs; reports, voice and canaries stay in Python.

use crate::access_control::{self, Access};
use crate::auth_routes::detail;
use crate::context::AppContext;
use crate::db_json::row_to_object;
use crate::host_firewall;
use crate::py_compat::internal_server_error;
use crate::scope::Scope;
use crate::threat_intel;
use crate::threats::NewThreat;
use crate::validation::{optional, parse_body, required, text, Field};
use axum::body::Bytes;
use axum::extract::{ConnectInfo, Query, State};
use axum::http::{HeaderMap, StatusCode};
use axum::response::{IntoResponse, Response};
use axum::Json;
use serde_json::{json, Map, Value};
use std::collections::HashMap;
use std::net::SocketAddr;

/// Active threats: the old unpaged call lists the newest 50; a page holds at most 200.
const THREATS_UNPAGED: i64 = 50;
const THREATS_PAGE_MAX: i64 = 200;

/// Who `current_user` names when the request carries no session (the trusted local console):
/// a role, never a person's name.
pub(crate) const CONSOLE_USER: &str = "local console";

const ISOLATE_FIELDS: [Field; 5] = [
    required("ip"),
    optional("mac"),
    required("reason").or("\"Rilevata attività di rete malevola\"").nullable(),
    required("action_type").or("\"firewall_drop\"").nullable(),
    optional("switch_port"),
];
const SIMULATE_FIELDS: [Field; 5] = [
    required("threat_type"),
    // an RFC 5737 documentation address: a simulation never names a real home network (session 20c)
    required("source_ip").or("\"203.0.113.188\""),
    required("source_mac").or("\"00:0C:29:AA:BB:CC\"").nullable(),
    optional("details"),
    required("severity").or("\"CRITICAL\"").nullable(),
];

/// Who `get_current_user` returns: the session's user, or the local console's.
pub(crate) async fn current_user(ctx: &AppContext, peer: SocketAddr, headers: &HeaderMap, path: &str) -> String {
    match access_control::check(&ctx.pool, &ctx.settings, &axum::http::Method::POST, path, peer.ip(), headers).await {
        Access::Allowed(Some(session)) => session.username,
        _ => CONSOLE_USER.into(),
    }
}

/// Adds `Quarantined_Devices.enforcement` (what the isolation really did, session 19l) when it is
/// missing; rows written before it have none. Two requests racing here are fine.
async fn has_enforcement_column(pool: &sqlx::SqlitePool) -> Result<bool, sqlx::Error> {
    let found: Option<i64> = sqlx::query_scalar("SELECT 1 FROM pragma_table_info('Quarantined_Devices') WHERE name = 'enforcement'").fetch_optional(pool).await?;
    Ok(found.is_some())
}

async fn ensure_enforcement_column(pool: &sqlx::SqlitePool) -> Result<(), sqlx::Error> {
    if has_enforcement_column(pool).await? {
        return Ok(());
    }
    if let Err(e) = sqlx::query("ALTER TABLE Quarantined_Devices ADD COLUMN enforcement TEXT").execute(pool).await {
        if !has_enforcement_column(pool).await? {
            return Err(e);
        }
    }
    Ok(())
}

/// What a quarantine row blocks now: `firewall` only when the isolation applied the rules and this
/// host's firewall can still be changed; `recorded_only` when either is not so; `unknown` for rows
/// from before the column (never claimed as blocked).
pub fn shown_enforcement(stored: Option<&str>, firewall_available: bool) -> &'static str {
    match stored {
        Some(ENFORCEMENT_FIREWALL) if firewall_available => ENFORCEMENT_FIREWALL,
        Some(ENFORCEMENT_FIREWALL | ENFORCEMENT_RECORDED_ONLY) => ENFORCEMENT_RECORDED_ONLY,
        _ => "unknown",
    }
}

async fn quarantined(ctx: &AppContext, scope: &Scope) -> Result<Vec<Value>, sqlx::Error> {
    ensure_enforcement_column(&ctx.pool).await?;
    let in_scope = scope.by_mac_or_ip("mac_address", "ip_address");
    let sql = format!(
        "SELECT mac_address, ip_address, hostname, vendor, reason, action_type, switch_port, isolated_at, isolated_by, enforcement \
         FROM Quarantined_Devices WHERE 1=1{} ORDER BY isolated_at DESC",
        in_scope.sql
    );
    let rows = in_scope.bind(sqlx::query(&sql)).fetch_all(&ctx.pool).await?;
    let (available, _) = if rows.is_empty() { (false, "") } else { host_firewall::probe().await };
    Ok(rows
        .iter()
        .map(|r| {
            let mut row = row_to_object(r);
            let stored = row.get("enforcement").and_then(Value::as_str).map(str::to_string);
            row.insert("enforcement".into(), json!(shown_enforcement(stored.as_deref(), available)));
            Value::Object(row)
        })
        .collect())
}

pub async fn list_threats(State(ctx): State<AppContext>, scope: Scope, Query(params): Query<HashMap<String, String>>) -> Response {
    let page = match crate::paging::from_params(&params, THREATS_UNPAGED, THREATS_PAGE_MAX) {
        Ok(page) => page,
        Err(response) => return response,
    };
    let (limit, offset) = page.map_or((THREATS_UNPAGED, 0), |p| (p.limit, p.offset));
    crate::arp_guard::check_arp_integrity(&ctx).await;
    let result = async {
        ctx.threats.ensure_msg_column().await?;
        // a restricted scope sees the threats that name one of its devices
        let in_scope = scope.by_mac_or_ip("source_mac", "source_ip");
        let sql = format!(
            "SELECT id, threat_type, source_ip, source_mac, hostname, vendor, switch_port, severity, details, status, defense_action, \
             created_at, updated_at, details_msg FROM Network_Threats WHERE status = 'active'{} ORDER BY id DESC LIMIT ? OFFSET ?",
            in_scope.sql
        );
        let rows = in_scope.bind(sqlx::query(&sql)).bind(limit).bind(offset).fetch_all(&ctx.pool).await?;
        // every active threat (of the scope) is counted, not only the listed ones (the dashboard shows this number)
        let count = format!("SELECT COUNT(*) FROM Network_Threats WHERE status = 'active'{}", in_scope.sql);
        let active: i64 = sqlx::Row::try_get(&in_scope.bind(sqlx::query(&count)).fetch_one(&ctx.pool).await?, 0)?;
        Ok::<_, sqlx::Error>((rows, active, quarantined(&ctx, &scope).await?))
    }
    .await;
    let Ok((rows, active, quarantine)) = result else {
        return internal_server_error();
    };
    let threats: Vec<Value> = rows
        .iter()
        .map(|r| {
            let mut t = row_to_object(r);
            let kind = t.get("threat_type").and_then(Value::as_str).unwrap_or("").to_string();
            t.insert("attack".into(), crate::mitre::attack_technique(&kind));
            // the details as a code (new rows only), JSON instead of the stored text
            let msg = crate::server_msg::from_column(t.get("details_msg").and_then(Value::as_str));
            t.insert("details_msg".into(), msg);
            Value::Object(t)
        })
        .collect();
    let mut body = json!({
        "status": "success",
        "total_active": active,
        "threats": threats,
        "quarantined_count": quarantine.len(),
        "quarantined_devices": quarantine,
    });
    if page.is_some() {
        body["limit"] = json!(limit);
        body["offset"] = json!(offset);
    }
    Json(body).into_response()
}

pub async fn get_quarantined(State(ctx): State<AppContext>, scope: Scope) -> Response {
    match quarantined(&ctx, &scope).await {
        Ok(devices) => Json(json!({ "status": "success", "count": devices.len(), "devices": devices })).into_response(),
        Err(_) => internal_server_error(),
    }
}

/// `enforcement` of an isolation: the drop rules are in this host's firewall.
pub const ENFORCEMENT_FIREWALL: &str = "firewall";
/// `enforcement` of an isolation: only the quarantine row was written (no permission, iptables
/// missing or no valid IPv4 address); the device's traffic is not blocked.
pub const ENFORCEMENT_RECORDED_ONLY: &str = "recorded_only";

/// What an isolation answers: traffic is said to be blocked only when the firewall rule is in.
pub fn isolation_message(ip: &str, mac: &str, applied: bool) -> String {
    if applied {
        format!(
            "Dispositivo {ip} ({mac}) isolato: regola firewall applicata su questo server (catena OMNIA-INPUT). Il \
             traffico verso questo server è bloccato; il traffico instradato e i dispositivi che comunicano tra loro \
             sullo stesso switch non sono bloccati da Omnia."
        )
    } else {
        format!(
            "Quarantena registrata per {ip} ({mac}), ma il firewall NON è stato applicato: il traffico del dispositivo \
             non è bloccato. Bloccarlo sullo switch o concedere a Omnia il permesso firewall (CAP_NET_ADMIN)."
        )
    }
}

/// `isolate_device`: firewall drop rules, quarantine row, threats marked isolated, alert. The row
/// is written even when the firewall cannot be changed (the owner may block the device on the
/// switch); `enforcement` then says `recorded_only`.
pub(crate) async fn isolate(ctx: &AppContext, ip: &str, mac: &str, reason: &str, action: &str, switch_port: Option<&str>, admin: &str) -> Value {
    isolate_with(ctx, ip, mac, reason, action, switch_port, admin, true).await
}

/// [`isolate`]; with `use_firewall` false the quarantine is recorded only and the host firewall is
/// left alone (an address that may come from `X-Forwarded-For`, security test 2026-11-17, B10).
#[allow(clippy::too_many_arguments)]
pub(crate) async fn isolate_with(ctx: &AppContext, ip: &str, mac: &str, reason: &str, action: &str, switch_port: Option<&str>, admin: &str, use_firewall: bool) -> Value {
    let ip = ip.trim().to_string();
    let mut mac = mac.trim().to_uppercase();
    let (safe, why) = ctx.threats.is_safe_target(Some(&ip), Some(&mac)).await;
    if safe {
        return json!({
            "success": false,
            "error": format!("Azione di difesa bloccata dal Safe-List: {why}. Questo apparato non può essere isolato."),
        });
    }
    // neutral values when nothing is known (the old rows hold German words; the browser shows both as unknown)
    let vendor = if mac.is_empty() { "unknown".to_string() } else { ctx.threats.resolve_vendor(&mac).await };
    let mut hostname = String::new();
    let (mut applied, mut log, mut block) = (false, String::new(), None);
    // the one block path: one parsed unicast address (never a network, range or host name),
    // an app-level refusal, then by mode a proposal or a rule in Omnia's own chain; behind a
    // trusted proxy (`use_firewall` false) never the host firewall
    if !ip.is_empty() && ip != "0.0.0.0" {
        let source = if reason.starts_with(crate::canary::AUTO_CONTAINMENT_REASON) { host_firewall::Source::Canary } else { host_firewall::Source::Quarantine };
        let req = host_firewall::BlockRequest { ip: &ip, reason, source, expires_at: None, firewall_allowed: use_firewall };
        let outcome = host_firewall::block(&ctx.pool, req).await;
        (applied, log) = (outcome.in_chain, outcome.log.clone());
        block = Some(outcome);
    }
    let expires_at = block.as_ref().filter(|b| b.app_block).map(|b| b.expires_at);
    let saved = async {
        if mac.is_empty() && !ip.is_empty() {
            let row: Option<(Option<String>, Option<String>)> =
                sqlx::query_as("SELECT MAC_Address, Nome FROM Asset_Hardware WHERE IP_Address = ?").bind(&ip).fetch_optional(&ctx.pool).await?;
            if let Some((found_mac, name)) = row {
                mac = found_mac.unwrap_or_default().to_uppercase();
                hostname = name.unwrap_or_else(|| "None".into());
            }
        }
        let key = if mac.is_empty() { format!("IP-{ip}") } else { mac.clone() };
        ensure_enforcement_column(&ctx.pool).await?;
        host_firewall::blocks::ensure_quarantine_expiry(&ctx.pool).await?;
        let enforcement = if applied { ENFORCEMENT_FIREWALL } else { ENFORCEMENT_RECORDED_ONLY };
        // a quarantine ends with its block (default 24 h); one without an address ends then too
        let ends = expires_at.unwrap_or_else(|| crate::util_time::now_secs() + 3600.0 * f64::from(host_firewall::mode::DEFAULT_HOURS));
        let mut tx = ctx.pool.begin().await?;
        sqlx::query(
            "INSERT OR REPLACE INTO Quarantined_Devices (mac_address, ip_address, hostname, vendor, reason, action_type, switch_port, \
             isolated_at, isolated_by, enforcement, expires_at) VALUES (?, ?, ?, ?, ?, ?, ?, CURRENT_TIMESTAMP, ?, ?, ?)",
        )
        .bind(&key).bind(&ip).bind(&hostname).bind(&vendor).bind(reason).bind(action).bind(switch_port).bind(admin).bind(enforcement).bind(ends)
        .execute(&mut *tx)
        .await?;
        let update = "UPDATE Network_Threats SET status = 'isolated', defense_action = ?, updated_at = CURRENT_TIMESTAMP WHERE {col} = ? AND status = 'active'";
        if !ip.is_empty() {
            sqlx::query(&update.replace("{col}", "source_ip")).bind(action).bind(&ip).execute(&mut *tx).await?;
        }
        if !mac.is_empty() {
            sqlx::query(&update.replace("{col}", "source_mac")).bind(action).bind(&mac).execute(&mut *tx).await?;
        }
        tx.commit().await
    }
    .await;
    if let Err(e) = saved {
        tracing::error!("isolation could not be saved: {e}");
        return json!({ "success": false, "error": format!("{e}") });
    }
    let shown_mac = if mac.is_empty() { "N/A" } else { mac.as_str() };
    let result = json!({
        "success": true, "ip": ip, "mac": mac, "action_type": action, "firewall_applied": applied, "firewall_log": log,
        "enforcement": if applied { ENFORCEMENT_FIREWALL } else { ENFORCEMENT_RECORDED_ONLY },
        "firewall_mode": block.as_ref().map(|b| b.mode), "app_blocked": block.as_ref().is_some_and(|b| b.app_block),
        "proposal": block.as_ref().and_then(|b| b.proposal.clone()), "expires_at": expires_at,
        "message": isolation_message(&ip, shown_mac, applied),
    });
    ctx.threats.publish(&json!({ "event": "threat_isolated", "type": "threat_isolated", "data": &result, "device": &result }));
    tracing::info!("DEFENSE ACTION EXECUTED: isolated {ip} ({mac}) - reason: {reason}");
    result
}

pub async fn isolate_device(
    State(ctx): State<AppContext>,
    ConnectInfo(peer): ConnectInfo<SocketAddr>,
    headers: HeaderMap,
    body: Bytes,
) -> Response {
    let p = match parse_body(&body, &ISOLATE_FIELDS) {
        Ok(p) => p,
        Err(response) => return response,
    };
    let admin = current_user(&ctx, peer, &headers, "/api/security/threats/isolate").await;
    let reason = Some(text(&p, "reason")).filter(|r| !r.is_empty()).unwrap_or_else(|| "Attività malevola rilevata da Omnia Security".into());
    let action = Some(text(&p, "action_type")).filter(|a| !a.is_empty()).unwrap_or_else(|| "firewall_drop".into());
    let switch_port = p["switch_port"].as_str().map(str::to_string);
    let result = isolate(&ctx, &text(&p, "ip"), &text(&p, "mac"), &reason, &action, switch_port.as_deref(), &admin).await;
    if result["success"] != json!(true) {
        let error = result.get("error").and_then(Value::as_str).unwrap_or("Impossibile completare l'azione di difesa.");
        return detail(StatusCode::BAD_REQUEST, error);
    }
    Json(result).into_response()
}

/// Ends the block `isolate` recorded: the app-level refusal, the proposals and the chain rule.
/// Failures (no iptables, not root) are ignored, as in the manual unblock.
pub(crate) async fn remove_drop_rule(ctx: &AppContext, ip: &str) {
    host_firewall::unblock(&ctx.pool, ip).await;
}

pub async fn unblock_device(State(ctx): State<AppContext>, body: Bytes) -> Response {
    let p = match parse_body(&body, &[optional("ip"), optional("mac")]) {
        Ok(p) => p,
        Err(response) => return response,
    };
    let (ip, mac) = (text(&p, "ip").trim().to_string(), text(&p, "mac").trim().to_uppercase());
    if text(&p, "ip").is_empty() && text(&p, "mac").is_empty() {
        return detail(StatusCode::BAD_REQUEST, "Specificare almeno un indirizzo IP o MAC da sbloccare.");
    }
    if unblock(&ctx, &ip, &mac).await.is_err() {
        return internal_server_error();
    }
    let device = [ip.as_str(), mac.as_str()].iter().filter(|v| !v.is_empty()).copied().collect::<Vec<_>>().join(" / ");
    crate::audit_chain::record_here(&ctx.pool, "device_unblocked", &format!("Quarantine lifted for {device}: firewall drop rules removed, quarantine row closed")).await;
    Json(json!({ "success": true, "message": format!("Isolamento rimosso per {}.", if ip.is_empty() { &mac } else { &ip }) })).into_response()
}

/// Ends an isolation: the drop rules, the quarantine row (by MAC, else by IP) and the threats of
/// that IP/MAC, which become `resolved`. Shared with the MCP release request.
pub(crate) async fn unblock(ctx: &AppContext, ip: &str, mac: &str) -> Result<(), sqlx::Error> {
    remove_drop_rule(ctx, ip).await;
    let mut tx = ctx.pool.begin().await?;
    if !mac.is_empty() {
        sqlx::query("DELETE FROM Quarantined_Devices WHERE mac_address = ?").bind(mac).execute(&mut *tx).await?;
    } else if !ip.is_empty() {
        sqlx::query("DELETE FROM Quarantined_Devices WHERE ip_address = ? OR mac_address = ?").bind(ip).bind(format!("IP-{ip}")).execute(&mut *tx).await?;
    }
    if !ip.is_empty() {
        sqlx::query("UPDATE Network_Threats SET status = 'resolved' WHERE source_ip = ?").bind(ip).execute(&mut *tx).await?;
    }
    if !mac.is_empty() {
        sqlx::query("UPDATE Network_Threats SET status = 'resolved' WHERE source_mac = ?").bind(mac).execute(&mut *tx).await?;
    }
    tx.commit().await?;
    ctx.threats.publish(&json!({ "event": "device_unblocked", "type": "device_unblocked", "data": { "ip": ip, "mac": mac }, "ip": ip, "mac": mac }));
    Ok(())
}

pub async fn dismiss_threat(State(ctx): State<AppContext>, body: Bytes) -> Response {
    let p = match parse_body(&body, &[Field::int("threat_id").or("null").nullable(), optional("source_ip"), optional("source_mac")]) {
        Ok(p) => p,
        Err(response) => return response,
    };
    let ip = Some(text(&p, "source_ip")).filter(|s| !s.is_empty());
    let mac = Some(text(&p, "source_mac")).filter(|s| !s.is_empty());
    match dismiss(&ctx, p["threat_id"].as_i64(), ip, mac).await {
        Ok(()) => Json(json!({ "status": "success", "message": "Threat alert dismissed." })).into_response(),
        Err(_) => internal_server_error(),
    }
}

/// `ThreatDetector.dismiss_threat`: the threat and every alert from the same IP or MAC.
pub(crate) async fn dismiss(ctx: &AppContext, threat_id: Option<i64>, mut ip: Option<String>, mut mac: Option<String>) -> Result<(), sqlx::Error> {
    let mut tx = ctx.pool.begin().await?;
    if let Some(id) = threat_id.filter(|i| *i != 0) {
        let row: Option<(Option<String>, Option<String>)> =
            sqlx::query_as("SELECT source_ip, source_mac FROM Network_Threats WHERE id = ?").bind(id).fetch_optional(&mut *tx).await?;
        if let Some((row_ip, row_mac)) = row {
            ip = ip.or(row_ip.filter(|s| !s.is_empty()));
            mac = mac.or(row_mac.filter(|s| !s.is_empty()));
        }
        sqlx::query("UPDATE Network_Threats SET status = 'dismissed' WHERE id = ?").bind(id).execute(&mut *tx).await?;
    }
    if let Some(ip) = &ip {
        sqlx::query("UPDATE Network_Threats SET status = 'dismissed' WHERE source_ip = ?").bind(ip).execute(&mut *tx).await?;
    }
    if let Some(mac) = &mac {
        sqlx::query("UPDATE Network_Threats SET status = 'dismissed' WHERE source_mac = ?").bind(mac).execute(&mut *tx).await?;
    }
    tx.commit().await
}

pub async fn dismiss_all(State(ctx): State<AppContext>) -> Response {
    match sqlx::query("UPDATE Network_Threats SET status = 'dismissed' WHERE status IN ('active', 'isolated')").execute(&ctx.pool).await {
        Ok(done) => {
            let count = done.rows_affected();
            Json(json!({ "status": "success", "message": format!("{count} threat alerts dismissed."), "dismissed_count": count })).into_response()
        }
        Err(_) => internal_server_error(),
    }
}

pub async fn simulate_threat(State(ctx): State<AppContext>, body: Bytes) -> Response {
    // test hook: outside test runs it does not exist (docs/API_ROUTES_WITHOUT_UI.md)
    if !crate::threats::is_test_env() {
        return detail(StatusCode::NOT_FOUND, "Not Found");
    }
    let p = match parse_body(&body, &SIMULATE_FIELDS) {
        Ok(p) => p,
        Err(response) => return response,
    };
    let (kind, ip, mac) = (text(&p, "threat_type"), text(&p, "source_ip"), text(&p, "source_mac"));
    let details = Some(text(&p, "details")).filter(|d| !d.is_empty()).unwrap_or_else(|| match kind.as_str() {
        "ARP_SPOOFING" | "SPOOFING" | "MAC_SPOOFING" => format!(
            "Simulazione Spoofing: tentativo di falsificazione identità e manipolazione rete da IP {ip} ({}).",
            if p["source_mac"].is_null() { "None".to_string() } else { mac.clone() }
        ),
        "UNAUTHORIZED_SPEEDTEST" | "SPEEDTEST" => {
            format!("Simulazione Speedtest: lancio non autorizzato di test di velocità e assorbimento anomalo di banda da {ip}.")
        }
        "UNAUTHORIZED_ACCESS" | "ROGUE_DEVICE" => {
            format!("Simulazione Accesso Non Autorizzato: tentativo di connessione e manovra non permessa dall'host {ip}.")
        }
        "AGGRESSIVE_PORT_SCAN" => format!("Simulazione Port Scan rapido: oltre 200 tentativi di scansione SYN verso porte chiuse da {ip}."),
        "PROMISCUOUS_SNIFFING" => format!("Simulazione Sniffing: rilevata scheda in modalità promiscua (Wireshark attivo) sull'host {ip}."),
        _ => format!("Simulazione minaccia: {kind} da {ip}."),
    });
    let severity = Some(text(&p, "severity")).filter(|s| !s.is_empty()).unwrap_or_else(|| "CRITICAL".into());
    let threat = NewThreat {
        threat_type: kind,
        source_ip: ip,
        source_mac: Some(mac).filter(|m| !m.is_empty()),
        details,
        severity,
        ..Default::default()
    };
    match ctx.threats.record_threat(threat).await {
        Ok(record) => Json(json!({ "status": "success", "message": "Minaccia simulata registrata con successo.", "threat": record })).into_response(),
        Err(_) => internal_server_error(),
    }
}

pub async fn check_threat_intel(body: Bytes) -> Response {
    let p = match parse_body(&body, &[required("ip")]) {
        Ok(p) => p,
        Err(response) => return response,
    };
    let ip = text(&p, "ip");
    let hit = threat_intel::check_ip_details(&ip);
    let details = hit.clone().unwrap_or_else(|| {
        json!({ "message": "Keine Kompromittierungsindikatoren (IoC) erkannt oder sichere interne Adresse." })
    });
    Json(json!({ "status": "success", "ip": ip, "is_threat": hit.is_some(), "details": details })).into_response()
}

/// The main subnet: the configured scan filter, else the subnet of the latest LAN scan; "" when unknown.
async fn main_subnet(ctx: &AppContext) -> String {
    let configured: Option<String> = sqlx::query_scalar("SELECT value FROM system_settings WHERE key = 'scan_subnet_filter'")
        .fetch_optional(&ctx.pool)
        .await
        .ok()
        .flatten();
    if let Some(subnet) = configured.map(|s| s.trim().to_string()).filter(|s| !s.is_empty()) {
        return subnet;
    }
    sqlx::query_scalar::<_, Option<String>>("SELECT subnet FROM lan_scan_history ORDER BY id DESC LIMIT 1")
        .fetch_optional(&ctx.pool)
        .await
        .ok()
        .flatten()
        .flatten()
        .map(|s| s.trim().to_string())
        .unwrap_or_default()
}

pub async fn simulate_scan_complete(State(ctx): State<AppContext>) -> Response {
    // test hook: outside test runs it does not exist (docs/API_ROUTES_WITHOUT_UI.md)
    if !crate::threats::is_test_env() {
        return detail(StatusCode::NOT_FOUND, "Not Found");
    }
    let mut data = Map::new();
    data.insert("subnet".into(), json!(main_subnet(&ctx).await));
    data.insert("total_ips".into(), json!(254));
    data.insert("devices_found".into(), json!(6));
    data.insert("new_count".into(), json!(0));
    data.insert("threats_count".into(), json!(0));
    data.insert("timestamp".into(), json!(chrono::Local::now().format("%Y-%m-%d %H:%M:%S").to_string()));
    // Python broadcasts this one even under tests
    ctx.hub.publish(&json!({ "event": "scheduled_scan_completed", "type": "scheduled_scan_completed", "data": &data }).to_string());
    Json(json!({ "status": "success", "message": "Scheduled scan completed simulation dispatched", "data": data })).into_response()
}
