// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Salvatore Lombardo (TerraSource)
//! Server-side areas: which part of the app (`users.allowed_areas`) a route belongs to.
//! The access check (`access_control::check`) applies it after the role level: a session whose
//! user lacks the route's area gets 403 `area_not_allowed`. Admin-level roles have every area.
//!
//! The area ids are the ones user management has always stored (`settings_modals.js`), so the
//! users created before this check keep what they could open. The views added later belong to
//! one of them: Omnia Scan to `scanner-lan`, the server monitor to `infrastruttura-rete`, the
//! calendar to `manutenzione`, the action log and the log collector to `settings`. Data that
//! several views and the top bar read (devices, threats, sectors, departments, the assistant...)
//! is `COMMON`: every logged-in user reaches it, at the level of their role.

use sqlx::SqlitePool;

pub const MONITOR: &str = "monitor-struttura";
pub const SCANNER: &str = "scanner-lan";
pub const NETWORK: &str = "infrastruttura-rete";
pub const INVENTORY: &str = "inventario-hardware";
pub const DISCONNECTIONS: &str = "registro-disconnessioni";
pub const MAINTENANCE: &str = "manutenzione";
pub const SETTINGS: &str = "settings";

/// Every area id a user can be given.
pub const AREA_IDS: [&str; 7] = [MONITOR, SCANNER, NETWORK, INVENTORY, DISCONNECTIONS, MAINTENANCE, SETTINGS];

/// The mark of routes every logged-in user reaches (the role level still applies).
pub const COMMON: &str = "common";

/// What a refusal names when the path is in no area.
pub const UNLISTED: &str = "unlisted";

/// Path prefix -> area id or `COMMON`; the first matching prefix wins, so the narrower ones
/// come first. A path no prefix matches is open to Admin-level roles only (`area_of` None).
const ROUTE_AREAS: &[(&str, &str)] = &[
    // session, language, password check, login: always reachable
    ("/api/auth/", COMMON),
    ("/api/login", COMMON),
    ("/api/logout", COMMON),
    ("/api/setup/", COMMON),
    // accepting an invite (session 4j): no session yet
    ("/api/invite/", COMMON),
    ("/api/heartbeat", COMMON),
    ("/api/status", COMMON),
    ("/internal/", COMMON),
    // the MCP endpoint of external AI agents (session 19c): no session, its handler checks the bearer token
    ("/mcp", COMMON),
    ("/ws/", COMMON),
    // the assistant and its agents live in the top bar of every view
    ("/api/ai/", COMMON),
    // reference lists every form and the location switcher read
    ("/api/departments", COMMON),
    ("/api/warehouses", COMMON),
    ("/api/fleet/sectors", COMMON),
    ("/api/fleet/sector-rooms/", COMMON),
    ("/api/printers/", COMMON),
    // the shared device list (inventory, maintenance, notifications, IP context menu)
    ("/api/it-assets/devices", COMMON),
    // the technical card of a device and its kinds (session 4e A): read with the device list
    ("/api/asset-types", COMMON),
    ("/api/asset-profiles/", COMMON),
    ("/api/it-assets/overview", COMMON),
    ("/api/it-assets/exceptions", COMMON),
    ("/api/it-assets/unregistered-devices", COMMON),
    // sorting new hardware (session 19h): opened from the banner of every view; the target area's
    // own route (and its area) is checked by the assign handler
    ("/api/hardware/", COMMON),
    ("/api/it-assets/access-points", COMMON),
    ("/api/it-assets/ping-single/", COMMON),
    // machine pushes (agent token); with a session they are nothing to hide
    ("/api/fleet/probe-ingest", COMMON),
    ("/api/server/telemetry-push", COMMON),
    // structure monitor: presets, device templates, alarms
    ("/api/fleet/vertical-presets", MONITOR),
    ("/api/fleet/assets/", MONITOR),
    ("/api/fleet/pinger/", MONITOR),
    ("/api/it-assets/alarms", MONITOR),
    ("/api/it-assets/reliability", MONITOR),
    // the structure hierarchy (session 10): sites, buildings, floors, zones, device placement
    ("/api/structure/", MONITOR),
    // hospital structure: biomedical products, network cards, maintenance (session 19b)
    ("/api/biomed/", MONITOR),
    // disconnection log
    ("/api/fleet/muletti/", DISCONNECTIONS),
    ("/api/fleet/verbindungsabbrueche/", DISCONNECTIONS),
    // LAN scanner, crawler and Omnia Scan (files)
    ("/api/it-assets/scan-network", SCANNER),
    ("/api/it-assets/scan-subnets", SCANNER),
    ("/api/it-assets/scan-history", SCANNER),
    ("/api/it-assets/scan-config", SCANNER),
    ("/api/fleet/hardware-discovery-log", SCANNER),
    ("/api/crawler/", SCANNER),
    ("/api/security/scan-directory", SCANNER),
    ("/api/security/scan-url", SCANNER),
    ("/api/security/scan-uploaded-files", SCANNER),
    ("/api/security/quarantine-file", SCANNER),
    // files moved away by Omnia Scan (session 19l), listed, restored or deleted from the scan page
    ("/api/security/quarantined-files", SCANNER),
    // quarantined devices are listed in the Threat centre for everyone (the same rows are in the
    // COMMON /api/security/threats answer); lifting a quarantine stays Admin
    ("/api/security/quarantined", COMMON),
    ("/api/security/directory-extensions", SCANNER),
    ("/api/security/malware-engine", SCANNER),
    // network infrastructure and server monitoring
    ("/api/it-assets/ping-now", NETWORK),
    ("/api/it-assets/telemetry", NETWORK),
    ("/api/security/cable-test", NETWORK),
    ("/api/server/", NETWORK),
    // SNMP, flows (Traffic) and unauthorized devices: each page and its settings are one area (session 19l);
    // changing the settings stays Admin (access_control.rs)
    ("/api/snmp/", NETWORK),
    ("/api/flows/", NETWORK),
    ("/api/ot/", NETWORK),
    ("/api/metrics/", NETWORK),
    ("/api/triggers", NETWORK),
    ("/api/service-checks", NETWORK),
    // logs and file integrity (log_collector/): the whole page is configuration (session 19l), as its
    // stored lines must be: user names in failed logins are often mistyped passwords
    ("/api/logs/", SETTINGS),
    ("/api/rogue/", NETWORK),
    // endpoint agents and Windows PCs (session 8): settings are configuration, the rest is security (COMMON like /api/security/)
    ("/api/endpoint/settings", SETTINGS),
    ("/api/endpoint/", COMMON),
    // server inventory without an agent (session 19f): security, like the endpoint agents
    ("/api/host-inventory/", COMMON),
    ("/api/winrm/settings", SETTINGS),
    ("/api/winrm/", COMMON),
    // hardware inventory
    ("/api/it-assets/export-csv", INVENTORY),
    ("/api/fleet/inventory/", INVENTORY),
    ("/api/reports/fleet/inventory/", INVENTORY),
    // maintenance and its calendar
    ("/api/fleet/maintenance/", MAINTENANCE),
    ("/api/maintenance/", MAINTENANCE),
    ("/api/fleet/evaluations/", MAINTENANCE),
    ("/api/reports/fleet/evaluations/", MAINTENANCE),
    ("/api/calendar/", MAINTENANCE),
    // configuration: users, alerts, backups, automations and their log, licence
    ("/api/users", SETTINGS),
    ("/api/user-invites", SETTINGS),
    ("/api/notifications/", SETTINGS),
    ("/api/settings/", SETTINGS),
    ("/api/privacy/", SETTINGS),
    ("/api/automations", SETTINGS),
    ("/api/anomaly/", SETTINGS),
    ("/api/alerts/test/", SETTINGS),
    ("/api/digests/settings", SETTINGS),
    ("/api/digests/morning/", SETTINGS),
    ("/api/digests/weekly/", SETTINGS),
    ("/api/security/simulate-", SETTINGS),
    ("/api/system/branding", COMMON),
    ("/api/system/status", COMMON),
    ("/api/system/version", COMMON),
    // About Omnia and the lawful-use status of scans (session 20a): every logged-in user
    ("/api/system/about", COMMON),
    ("/api/system/scan-terms", COMMON),
    ("/api/system/", SETTINGS),
    // the outbound-traffic consent (ADR 0001, Admin only in access_control): configuration, in Settings
    ("/api/egress/", SETTINGS),
    // vulnerabilities per PC and device are network data (the download switch is configuration);
    // compliance evidence, reports and the incident response plan are configuration
    ("/api/vuln/settings", SETTINGS),
    ("/api/vuln/", NETWORK),
    ("/api/compliance/", SETTINGS),
    // NIS2 incidents (Admin only, see access_control): configuration like compliance
    ("/api/nis2/", SETTINGS),
    // the supplier register (session 8b) is configuration, like the compliance pack
    ("/api/suppliers", SETTINGS),
    // read across views and the top bar: threats, diagnostics, reports, digests, alert status
    ("/api/alerts/status", COMMON),
    ("/api/digests", COMMON),
    // self-defence switches and the security audit (session 19k): configuration, in Settings
    ("/api/security/self-defense/", SETTINGS),
    ("/api/security/audit", SETTINGS),
    ("/api/security/", COMMON),
    // threat and news centre (session 11): part of the security area, like /api/security/
    ("/api/threat-news", COMMON),
    // Omnia Shield (session 12): virtual patching, part of the security area
    ("/api/shield/", COMMON),
    // Agent Shield (session 14): runs code on this host, Admin only (access_control) and in Settings
    ("/api/agent-shield/", SETTINGS),
    // MCP access for external AI agents (session 19c): tokens and call log, Admin only, in Settings
    ("/api/mcp/", SETTINGS),
    // Omnia IoT (session 15): the smart devices are part of the hardware inventory
    ("/api/iot/", INVENTORY),
    // Omnia Cloud (session 16b): the cloud machines next to the hardware inventory
    ("/api/cloud/", INVENTORY),
    // Secure updates and housekeeping (session 19)
    ("/api/updates/", SETTINGS),
    ("/api/reports/security/", COMMON),
    // every server whatever its source (session 20b-srv): server monitoring, like /api/server/
    // server history, thresholds and uptime (session 20b-srv): server monitoring, like /api/server/
    ("/api/servers/", NETWORK),
];

/// The area of `path` (`COMMON` for every user), None when the table has no entry for it.
pub fn area_of(path: &str) -> Option<&'static str> {
    ROUTE_AREAS.iter().find(|(prefix, _)| path.starts_with(prefix)).map(|(_, area)| *area)
}

/// What a user's `allowed_areas` column grants. NULL, an empty text or an empty list grant
/// every area: accounts that never had areas set (and sessions of users not in the table) keep
/// what they had, and the profile has always shown an empty list as "all areas". A list grants
/// the known ids it names; anything that is not a list grants none.
#[derive(Debug, Clone, PartialEq)]
pub enum Grant {
    All,
    Only(Vec<String>),
}

impl Grant {
    pub fn parse(raw: Option<&str>) -> Grant {
        let Some(raw) = raw.map(str::trim).filter(|r| !r.is_empty()) else { return Grant::All };
        let Ok(items) = serde_json::from_str::<Vec<serde_json::Value>>(raw) else { return Grant::Only(Vec::new()) };
        if items.is_empty() {
            return Grant::All;
        }
        let listed: Vec<String> = items
            .iter()
            .filter_map(|v| v.as_str())
            .filter(|id| AREA_IDS.contains(id))
            .map(str::to_string)
            .collect();
        Grant::Only(listed)
    }

    pub fn allows(&self, area: &str) -> bool {
        match self {
            Grant::All => true,
            Grant::Only(ids) => ids.iter().any(|id| id == area),
        }
    }
}

/// The areas of `username` as stored now (not cached in the session: an Admin who removes an
/// area takes effect on the next request).
pub async fn grant_of(pool: &SqlitePool, username: &str) -> Result<Grant, sqlx::Error> {
    let raw: Option<Option<String>> = sqlx::query_scalar("SELECT allowed_areas FROM users WHERE LOWER(username) = LOWER(?) LIMIT 1")
        .bind(username)
        .fetch_optional(pool)
        .await?;
    Ok(Grant::parse(raw.flatten().as_deref()))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn narrower_prefixes_win() {
        assert_eq!(area_of("/api/system/branding"), Some(COMMON));
        assert_eq!(area_of("/api/system/backup/list"), Some(SETTINGS));
        assert_eq!(area_of("/api/system/status"), Some(COMMON));
        assert_eq!(area_of("/api/digests/7/pdf"), Some(COMMON));
        assert_eq!(area_of("/api/digests/settings"), Some(SETTINGS));
        assert_eq!(area_of("/api/security/threats"), Some(COMMON));
        assert_eq!(area_of("/api/security/malware-engine"), Some(SCANNER));
        assert_eq!(area_of("/api/automations/log"), Some(SETTINGS));
        assert_eq!(area_of("/api/calendar/items"), Some(MAINTENANCE));
        assert_eq!(area_of("/api/brand-new-route"), None);
    }

    #[test]
    fn each_monitoring_page_and_its_settings_share_one_area() {
        for path in ["/api/snmp/devices", "/api/snmp/settings", "/api/flows/summary", "/api/flows/settings", "/api/rogue/devices", "/api/rogue/settings"] {
            assert_eq!(area_of(path), Some(NETWORK), "{path}");
        }
        for path in ["/api/logs/status", "/api/logs/events", "/api/logs/settings", "/api/logs/fim/agents", "/api/logs/fim/agents/1/paths", "/api/logs/wazuh"] {
            assert_eq!(area_of(path), Some(SETTINGS), "{path}");
        }
    }

    #[test]
    fn every_area_in_the_table_is_known() {
        for (prefix, area) in ROUTE_AREAS {
            assert!(*area == COMMON || AREA_IDS.contains(area), "{prefix}: {area}");
        }
    }

    #[test]
    fn grants_follow_the_stored_list() {
        assert_eq!(Grant::parse(None), Grant::All);
        assert!(Grant::parse(None).allows(SETTINGS));
        let only = Grant::parse(Some(r#"["scanner-lan", "Città", 3]"#));
        assert_eq!(only, Grant::Only(vec![SCANNER.to_string()]));
        assert!(only.allows(SCANNER) && !only.allows(SETTINGS));
        assert_eq!(Grant::parse(Some("[]")), Grant::All);
        assert_eq!(Grant::parse(Some(" ")), Grant::All);
        assert!(!Grant::parse(Some(r#"["Città"]"#)).allows(MONITOR));
        assert!(!Grant::parse(Some("not json")).allows(MONITOR));
        assert!(!Grant::parse(Some(r#"{"a": 1}"#)).allows(MONITOR));
    }
}
