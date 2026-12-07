// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Salvatore Lombardo (TerraSource)
//! Threat recording, as `ThreatDetector` in src/core/threat_detector.py: safe-list,
//! IoC enrichment, asset correlation, suppression of threats the user already handled,
//! real-time alert and e-mail. Rows go to the same `Network_Threats` table.
//!
//! The details text stays as before; next to it a new row stores the same text as a code
//! (`details_msg`, JSON of a `server_msg::Msg`) in a nullable column added on first use, so the
//! screens show it in the user's language. Old rows keep only their text.

use crate::context::AppContext;
use crate::host_identity::{HostIdentityCache, SAFE_IPS};
use crate::notifier;
use crate::realtime::Hub;
use crate::server_msg::Msg;
use crate::threat_intel;
use crate::vendors::{VendorLookup, UNKNOWN};
use serde::Serialize;
use sqlx::SqlitePool;
use std::collections::HashMap;
use std::sync::{Mutex, OnceLock};

const AUTH_FAILURE_WINDOW_SECS: f64 = 30.0;
const AUTH_FAILURE_THRESHOLD: usize = 5;
/// A new critical attack of another kind re-arms an alert the user dismissed earlier.
const REARMING_ATTACKS: [&str; 4] = ["BRUTE_FORCE_ATTACK", "WEB_EXPLOIT_ATTEMPT", "ARP_SPOOFING", "LATERAL_MOVEMENT_SMB"];
const HANDLED_STATUSES: [&str; 3] = ["dismissed", "isolated", "resolved"];

/// What `record_threat` returns and broadcasts; same keys and order as the Python dict.
#[derive(Debug, Clone, Serialize, PartialEq)]
pub struct ThreatRecord {
    pub id: Option<i64>,
    pub threat_type: String,
    pub source_ip: String,
    pub source_mac: String,
    pub hostname: String,
    pub vendor: String,
    pub switch_port: Option<String>,
    pub severity: String,
    pub details: String,
    pub status: String,
    pub timestamp: String,
}

#[derive(Debug, Clone, Default)]
pub struct NewThreat {
    pub threat_type: String,
    pub source_ip: String,
    pub source_mac: Option<String>,
    pub details: String,
    /// `details` as a translatable code, stored next to the text.
    pub details_msg: Option<Msg>,
    pub severity: String,
    pub switch_port: Option<String>,
    pub hostname: Option<String>,
    /// `Some(false)` never alerts; `None` alerts unless running under tests.
    pub broadcast: Option<bool>,
    /// Only for the ARP gateway-impersonation check (arp_guard.rs): the safe-list holds the
    /// gateway itself, which is what is being impersonated, so it must not suppress the threat.
    pub skip_safe_list: bool,
    /// A finding of Omnia's own malware scan: the host is where the file was found, not an
    /// attacker. The safe-list (this server, the gateway, exceptions) does not suppress it, and
    /// it merges only with an earlier threat of the same type for that host, never into another
    /// kind of threat where it would go unseen.
    pub scan_finding: bool,
    /// The source address can be forged (it was read from a log line): a CTI match still tags
    /// the details but never raises the severity to CRITICAL (which would start a quarantine
    /// proposal).
    pub no_cti_escalation: bool,
    /// A finding that is re-armed: an earlier threat the user handled (dismissed, isolated,
    /// resolved) and left untouched for this many seconds no longer suppresses it, so a condition
    /// that is still there is reported again (Omnia IoT policy, session 15).
    pub rearm_after_secs: Option<i64>,
}

pub struct ThreatEngine {
    pool: SqlitePool,
    hub: Hub,
    vendors: VendorLookup,
    host: HostIdentityCache,
    auth_failures: Mutex<HashMap<String, Vec<f64>>>,
    /// The context this engine belongs to, set once by `app::context`; the Autopilot hooks need
    /// it. It holds the engine itself (a reference cycle), which is fine for a context that lives
    /// as long as the process.
    ctx: OnceLock<AppContext>,
}

use crate::util_time::now_secs;

fn timestamp() -> String {
    chrono::Local::now().format("%Y-%m-%d %H:%M:%S").to_string()
}

fn non_empty(value: Option<String>) -> Option<String> {
    value.map(|v| v.trim().to_string()).filter(|v| !v.is_empty())
}

/// Python formats NULL columns in f-strings as "None".
fn py_text(value: &Option<String>) -> String {
    value.clone().unwrap_or_else(|| "None".to_string())
}

/// Python skips alerts and e-mails while its test suite runs.
pub fn is_test_env() -> bool {
    std::env::var_os("PYTEST_CURRENT_TEST").is_some() || std::env::var("OMNIA_TESTING").as_deref() == Ok("1")
}

impl ThreatEngine {
    pub fn new(pool: SqlitePool, hub: Hub, vendors: VendorLookup) -> Self {
        Self { pool, hub, vendors, host: HostIdentityCache::default(), auth_failures: Mutex::new(HashMap::new()), ctx: OnceLock::new() }
    }

    /// Adds the nullable `Network_Threats.details_msg` column when it is missing (Rust-only, no
    /// rewrite of old rows). Readers of the column call it too. Checked on every call, not cached:
    /// a backup restore can swap in a database file without the column.
    pub async fn ensure_msg_column(&self) -> Result<(), sqlx::Error> {
        let columns: Vec<(String,)> = sqlx::query_as("SELECT name FROM pragma_table_info('Network_Threats')").fetch_all(&self.pool).await?;
        if columns.iter().any(|(name,)| name == "details_msg") {
            return Ok(());
        }
        match sqlx::query("ALTER TABLE Network_Threats ADD COLUMN details_msg TEXT").execute(&self.pool).await {
            Ok(_) => tracing::info!("Network_Threats: added the details_msg column"),
            // another request or process added it meanwhile
            Err(e) if e.to_string().contains("duplicate column") => {}
            Err(e) => return Err(e),
        }
        Ok(())
    }

    /// Gives the engine its context (only the first call counts).
    pub fn attach_context(&self, ctx: AppContext) {
        let _ = self.ctx.set(ctx);
    }

    pub async fn resolve_vendor(&self, mac: &str) -> String {
        self.vendors.resolve(mac).await
    }

    pub fn vendors(&self) -> &VendorLookup {
        &self.vendors
    }

    pub async fn host_identity(&self) -> crate::host_identity::HostIdentity {
        self.host.get().await
    }

    pub fn publish(&self, event: &serde_json::Value) {
        if !is_test_env() {
            self.hub.publish(&event.to_string());
        }
    }

    /// The Omnia server itself, the default gateway and administrator exceptions are never threats.
    pub async fn is_safe_target(&self, ip: Option<&str>, mac: Option<&str>) -> (bool, String) {
        let host = self.host.get().await;
        let mut ip = ip.map(str::trim).filter(|s| !s.is_empty()).map(str::to_string);
        let mut mac = mac.map(|m| m.trim().to_uppercase()).filter(|s| !s.is_empty());
        if let Some(ip) = &ip {
            if host.local_ips.contains(ip) {
                return (true, "IP des Omnia-Servers (Lokaler Host)".into());
            }
            if *ip == host.gateway_ip {
                return (true, "IP des Unternehmens-Default-Gateways".into());
            }
        }
        if let Some(mac) = &mac {
            if host.local_macs.contains(mac) {
                return (true, "MAC-Adresse des Omnia-Servers".into());
            }
            if host.gateway_mac.as_deref().map(str::to_uppercase).as_deref() == Some(mac.as_str()) {
                return (true, "MAC-Adresse des Unternehmens-Default-Gateways".into());
            }
        }
        match self.admin_exception(&mut ip, &mut mac).await {
            Ok(Some((hostname, reason))) => {
                let hostname = non_empty(hostname).unwrap_or_else(|| "Administrator-Gerät".into());
                let reason = non_empty(reason)
                    .unwrap_or_else(|| "Software-Root Berechtigung (Sicherheits-Audit & Sniffing autorisiert)".into());
                (true, format!("Software-Root Administrator-Ausnahme ({hostname}: {reason})"))
            }
            Ok(None) => (false, String::new()),
            Err(e) => {
                tracing::debug!("exception lookup failed: {e}");
                (false, String::new())
            }
        }
    }

    async fn admin_exception(
        &self,
        ip: &mut Option<String>,
        mac: &mut Option<String>,
    ) -> Result<Option<(Option<String>, Option<String>)>, sqlx::Error> {
        if ip.is_some() && mac.is_none() {
            let row: Option<(Option<String>,)> = sqlx::query_as("SELECT MAC_Address FROM Asset_Hardware WHERE IP_Address = ? LIMIT 1")
                .bind(ip.as_deref())
                .fetch_optional(&self.pool)
                .await?;
            *mac = row.and_then(|(m,)| non_empty(m)).map(|m| m.to_uppercase());
        }
        if mac.is_some() && ip.is_none() {
            let row: Option<(Option<String>,)> = sqlx::query_as("SELECT IP_Address FROM Asset_Hardware WHERE MAC_Address = ? LIMIT 1")
                .bind(mac.as_deref())
                .fetch_optional(&self.pool)
                .await?;
            *ip = row.and_then(|(i,)| non_empty(i));
        }
        let query = match (ip.is_some(), mac.is_some()) {
            (true, true) => "SELECT Hostname, Motivo FROM Network_Exceptions WHERE IP_Address = ? OR MAC_Address = ? LIMIT 1",
            (true, false) => "SELECT Hostname, Motivo FROM Network_Exceptions WHERE IP_Address = ? LIMIT 1",
            (false, true) => "SELECT Hostname, Motivo FROM Network_Exceptions WHERE MAC_Address = ? LIMIT 1",
            (false, false) => return Ok(None),
        };
        let mut q = sqlx::query_as::<_, (Option<String>, Option<String>)>(query);
        for value in [ip.as_deref(), mac.as_deref()].into_iter().flatten() {
            q = q.bind(value.to_string());
        }
        q.fetch_optional(&self.pool).await
    }

    pub async fn record_threat(&self, input: NewThreat) -> Result<ThreatRecord, sqlx::Error> {
        let source_ip = input.source_ip.trim().to_string();
        let mut source_mac = input.source_mac.unwrap_or_default().trim().to_uppercase();
        let mut vendor = if source_mac.is_empty() { UNKNOWN.to_string() } else { self.vendors.resolve(&source_mac).await };
        let mut details = input.details;
        let mut details_msg = input.details_msg;
        let mut severity = input.severity;

        let (safe, reason) =
            if input.skip_safe_list || input.scan_finding { (false, String::new()) } else { self.is_safe_target(Some(&source_ip), Some(&source_mac)).await };
        if safe {
            tracing::info!("Threat {} from {source_ip} suppressed for an authorised device: {reason}", input.threat_type);
            return Ok(ThreatRecord {
                id: None,
                threat_type: input.threat_type,
                source_ip,
                source_mac,
                hostname: non_empty(input.hostname).unwrap_or_else(|| "Authorized IT Device".into()),
                vendor,
                switch_port: input.switch_port,
                severity: "INFO".into(),
                details: format!("Allarme soppresso (Dispositivo IT autorizzato: {reason})"),
                status: "whitelisted".into(),
                timestamp: timestamp(),
            });
        }

        if let Some(ioc) = threat_intel::check_ip(&source_ip) {
            let tag = format!(" [CTI-Abgleich: {} - {}]", ioc.feed, ioc.threat);
            if !details.contains(&tag) {
                details = format!("{details}{tag}").trim().to_string();
                details_msg = details_msg.map(|base| Msg::new("threat.cti_match").with("details", base).with("feed", ioc.feed.clone()).with("threat", ioc.threat.clone()));
            }
            if ioc.severity == "CRITICAL" && !input.no_cti_escalation {
                severity = "CRITICAL".into();
            }
        }

        let mut db_hostname = non_empty(input.hostname);
        if !source_mac.is_empty() {
            let row: Option<(Option<String>, Option<String>)> =
                sqlx::query_as("SELECT Nome, Reparto FROM Asset_Hardware WHERE MAC_Address = ?")
                    .bind(&source_mac)
                    .fetch_optional(&self.pool)
                    .await?;
            if let Some((name, dept)) = row {
                db_hostname = Some(format!("{} ({})", py_text(&name), py_text(&dept)));
            }
        } else if !source_ip.is_empty() {
            let row: Option<(Option<String>, Option<String>, Option<String>)> =
                sqlx::query_as("SELECT Nome, Reparto, MAC_Address FROM Asset_Hardware WHERE IP_Address = ?")
                    .bind(&source_ip)
                    .fetch_optional(&self.pool)
                    .await?;
            if let Some((name, dept, mac)) = row {
                db_hostname = Some(format!("{} ({})", py_text(&name), py_text(&dept)));
                if let Some(mac) = non_empty(mac) {
                    source_mac = mac.to_uppercase();
                    vendor = self.vendors.resolve(&source_mac).await;
                }
            }
        }

        let previous: Option<(i64, String, String, Option<bool>)> = sqlx::query_as(
            "SELECT id, threat_type, status, COALESCE(updated_at, created_at) <= datetime('now', ?) FROM Network_Threats \
             WHERE ((source_ip = ? AND source_ip != '' AND source_ip != '0.0.0.0') OR (source_mac = ? AND source_mac != '')) \
             AND (? = 0 OR threat_type = ?) \
             ORDER BY id DESC LIMIT 1",
        )
        .bind(input.rearm_after_secs.map(|secs| format!("-{secs} seconds")))
        .bind(&source_ip)
        .bind(&source_mac)
        .bind(input.scan_finding)
        .bind(&input.threat_type)
        .fetch_optional(&self.pool)
        .await?;
        // a handled threat left alone long enough no longer suppresses a re-armed finding
        let previous = previous.and_then(|(id, prev_type, status, stale)| {
            let rearmed = stale == Some(true) && HANDLED_STATUSES.contains(&status.as_str());
            (!rearmed).then_some((id, prev_type, status))
        });

        if let Some((id, prev_type, status)) = &previous {
            if HANDLED_STATUSES.contains(&status.as_str()) {
                let rearm = severity == "CRITICAL" && *prev_type != input.threat_type && REARMING_ATTACKS.contains(&input.threat_type.as_str());
                if !rearm {
                    tracing::info!("Threat {} from {source_ip} suppressed: already {status} by the user", input.threat_type);
                    return Ok(ThreatRecord {
                        id: Some(*id),
                        threat_type: input.threat_type,
                        source_ip,
                        source_mac,
                        hostname: db_hostname.unwrap_or_else(|| UNKNOWN.into()),
                        vendor,
                        switch_port: input.switch_port,
                        severity,
                        details,
                        status: status.clone(),
                        timestamp: timestamp(),
                    });
                }
            }
        }

        self.ensure_msg_column().await?;
        let stored_msg = details_msg.as_ref().map(Msg::to_json);
        let mut alert = input.broadcast != Some(false) && !is_test_env();
        let inserted = !matches!(&previous, Some((_, _, status)) if status == "active");
        let threat_id = match &previous {
            Some((id, _, status)) if status == "active" => {
                sqlx::query("UPDATE Network_Threats SET details = ?, details_msg = ?, updated_at = CURRENT_TIMESTAMP WHERE id = ?")
                    .bind(&details)
                    .bind(&stored_msg)
                    .bind(id)
                    .execute(&self.pool)
                    .await?;
                // Already on screen: no repeated alert
                alert = false;
                *id
            }
            _ => sqlx::query(
                "INSERT INTO Network_Threats \
                 (threat_type, source_ip, source_mac, hostname, vendor, switch_port, severity, details, status, defense_action, details_msg) \
                 VALUES (?, ?, ?, ?, ?, ?, ?, ?, 'active', 'none', ?)",
            )
            .bind(&input.threat_type)
            .bind(&source_ip)
            .bind(&source_mac)
            .bind(db_hostname.clone().unwrap_or_else(|| UNKNOWN.into()))
            .bind(&vendor)
            .bind(&input.switch_port)
            .bind(&severity)
            .bind(&details)
            .bind(&stored_msg)
            .execute(&self.pool)
            .await?
            .last_insert_rowid(),
        };

        let record = ThreatRecord {
            id: Some(threat_id),
            threat_type: input.threat_type,
            source_ip,
            source_mac,
            hostname: db_hostname.unwrap_or_else(|| "Unbekanntes Gerät".into()),
            vendor,
            switch_port: input.switch_port,
            severity,
            details,
            status: "active".into(),
            timestamp: timestamp(),
        };
        if alert {
            let mut shown = serde_json::json!(&record);
            shown["details_msg"] = details_msg.as_ref().map_or(serde_json::Value::Null, Msg::to_value);
            let event = serde_json::json!({
                "event": "security_threat_alert",
                "type": "security_threat_alert",
                "data": &shown,
                "threat": &shown,
            });
            self.hub.publish(&event.to_string());
            notifier::send_alert(self.pool.clone(), record.clone(), details_msg.clone());
        }
        if inserted && record.severity == "CRITICAL" {
            if let Some(ctx) = self.ctx.get() {
                // Autopilot `device_quarantine`: never blocks or fails the caller
                tokio::spawn(crate::quarantine_proposal::on_threat(ctx.clone(), threat_id));
            }
        }
        tracing::warn!(
            "SECURITY THREAT RECORDED [{}]: {} from {} ({}) - {}",
            record.severity, record.threat_type, record.source_ip, record.source_mac, record.details
        );
        Ok(record)
    }

    /// Five failed logins within 30 seconds from one address raise BRUTE_FORCE_ATTACK.
    pub async fn record_auth_failure(&self, ip: &str, username: &str, service: &str) -> Option<ThreatRecord> {
        let ip = ip.trim();
        if ip.is_empty() || ["127.0.0.1", "::1", "localhost"].contains(&ip) {
            return None;
        }
        if self.is_safe_target(Some(ip), None).await.0 {
            return None;
        }
        let triggered = {
            let mut failures = self.auth_failures.lock().unwrap_or_else(|e| e.into_inner());
            let now = now_secs();
            let list = failures.entry(ip.to_string()).or_default();
            list.retain(|t| now - t < AUTH_FAILURE_WINDOW_SECS);
            list.push(now);
            let triggered = list.len() >= AUTH_FAILURE_THRESHOLD;
            if triggered {
                list.clear();
            }
            triggered
        };
        if !triggered {
            return None;
        }
        let who = if username.is_empty() { "anonimo" } else { username };
        self.record_threat(NewThreat {
            threat_type: "BRUTE_FORCE_ATTACK".into(),
            source_ip: ip.to_string(),
            details: format!(
                "🚨 Attacco Brute Force rilevato su {service}: tentativi ripetuti di login falliti in rapida successione per l'utente '{who}'."
            ),
            details_msg: Some(if username.is_empty() {
                Msg::new("threat.brute_force_anonymous").with("service", service)
            } else {
                Msg::new("threat.brute_force").with("service", service).with("user", username)
            }),
            severity: "CRITICAL".into(),
            ..Default::default()
        })
        .await
        .map_err(|e| tracing::error!("could not record brute-force threat: {e}"))
        .ok()
    }

    /// Mobile hotspot subnets, or a phone user agent on a host registered as a PC or printer.
    pub async fn inspect_rogue_tethering(&self, ip: &str, user_agent: &str) {
        if ip.is_empty() || SAFE_IPS.contains(&ip) {
            return;
        }
        let hotspot = [
            ("192.168.137.", "Windows Mobile Hotspot (Hosted Network)"),
            ("192.168.43.", "Android Wi-Fi Hotspot / USB-Tethering"),
            ("172.20.10.", "Apple iOS Personal Hotspot"),
        ]
        .into_iter()
        .find(|(prefix, _)| ip.starts_with(prefix));
        if let Some((_, kind)) = hotspot {
            self.record_quietly(NewThreat {
                threat_type: "ROGUE_HOTSPOT_TETHERING".into(),
                source_ip: ip.to_string(),
                details: format!(
                    "Unerlaubtes mobiles Hotspot-/Tethering-Subnetz ({kind}) auf IP {ip} erkannt. Risiko: Umgehung der Unternehmens-Firewall."
                ),
                details_msg: Some(Msg::new("threat.hotspot_subnet").with("kind", kind).with("ip", ip)),
                severity: "HIGH".into(),
                ..Default::default()
            })
            .await;
            return;
        }
        let Some((device, device_msg)) = mobile_user_agent(user_agent) else {
            return;
        };
        let row: Option<(Option<String>, Option<String>, Option<String>)> =
            match sqlx::query_as("SELECT Nome, Tipo_Dispositivo, MAC_Address FROM Asset_Hardware WHERE IP_Address = ? LIMIT 1")
                .bind(ip)
                .fetch_optional(&self.pool)
                .await
            {
                Ok(row) => row,
                Err(e) => {
                    tracing::debug!("tethering lookup failed: {e}");
                    return;
                }
            };
        let Some((name, kind, mac)) = row else {
            return;
        };
        let kind = kind.unwrap_or_default().to_lowercase();
        if ["pc", "terminale", "workstation", "desktop", "server", "drucker", "scanner"].iter().any(|k| kind.contains(k)) {
            self.record_quietly(NewThreat {
                threat_type: "ROGUE_HOTSPOT_TETHERING".into(),
                source_ip: ip.to_string(),
                source_mac: mac,
                details: format!(
                    "Unerlaubter mobiler Hotspot / Tethering auf Firmen-Host '{}' ({ip}) erkannt! Ein privates {device} kommuniziert über diesen Unternehmens-PC. Risiko: Datenabfluss und nicht autorisierte Netzwerkbrücke.",
                    py_text(&name)
                ),
                details_msg: Some(
                    Msg::new("threat.tethering_host").with("host", py_text(&name)).with("ip", ip).with("device", device_msg),
                ),
                severity: "CRITICAL".into(),
                ..Default::default()
            })
            .await;
        }
    }

    /// For detectors that must never fail the request they inspect.
    pub async fn record_quietly(&self, threat: NewThreat) {
        if let Err(e) = self.record_threat(threat).await {
            tracing::error!("could not record threat: {e}");
        }
    }
}

/// The device a phone user agent names: the old (German) text and the same as a message.
fn mobile_user_agent(user_agent: &str) -> Option<(&'static str, Msg)> {
    let ua = user_agent.to_lowercase();
    if ua.contains("iphone") || ua.contains("ipad") || ua.contains("ipod") {
        Some(("Apple iOS Gerät (iPhone/iPad)", Msg::new("threat.device_ios")))
    } else if ua.contains("android") && ua.contains("mobile") {
        Some(("Android Smartphone", Msg::new("threat.device_android")))
    } else if ua.contains("dalvik/") {
        Some(("Android Systemdienst (Dalvik VM)", Msg::new("threat.device_dalvik")))
    } else if ua.contains("cfnetwork") {
        Some(("Apple iOS Systemdienst (CFNetwork)", Msg::new("threat.device_cfnetwork")))
    } else {
        None
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn mobile_user_agents_are_recognised_like_python() {
        let text = |ua: &str| mobile_user_agent(ua).map(|(text, _)| text);
        assert_eq!(text("Mozilla/5.0 (iPhone; CPU iPhone OS 17_0)"), Some("Apple iOS Gerät (iPhone/iPad)"));
        assert_eq!(text("Mozilla/5.0 (Linux; Android 14) Mobile Safari"), Some("Android Smartphone"));
        assert_eq!(text("Mozilla/5.0 (Linux; Android 14) Safari"), None);
        assert_eq!(text("Dalvik/2.1.0"), Some("Android Systemdienst (Dalvik VM)"));
        assert_eq!(mobile_user_agent("Dalvik/2.1.0").map(|(_, msg)| msg.code), Some("threat.device_dalvik"));
        assert_eq!(mobile_user_agent("Mozilla/5.0 (X11; Linux x86_64)"), None);
    }

    #[test]
    fn record_serialises_with_python_keys_in_order() {
        let record = ThreatRecord {
            id: Some(1),
            threat_type: "X".into(),
            source_ip: "1.2.3.4".into(),
            source_mac: String::new(),
            hostname: "h".into(),
            vendor: "v".into(),
            switch_port: None,
            severity: "HIGH".into(),
            details: "d".into(),
            status: "active".into(),
            timestamp: "t".into(),
        };
        let json = serde_json::to_string(&record).unwrap();
        assert!(json.starts_with(r#"{"id":1,"threat_type":"X","source_ip":"1.2.3.4","source_mac":"","hostname":"h""#));
        assert!(json.contains(r#""switch_port":null"#));
    }
}
