// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Salvatore Lombardo (TerraSource)
//! Which routes a restricted scope (a `Local` user, see `scope.rs`) may open. Everything not
//! listed here answers 403 `scope_not_allowed` to such a user, so a route added later starts
//! closed until someone decides how it is scoped. Admin-level routes are not listed: an
//! Admin-level role is never restricted, and the others never reach them.
//!
//! The test `every_route_below_admin_is_classified` (tests/scope_filtering.rs) keeps the lists
//! in step with app.rs: each route below Admin is FILTERED, FREE or NETWORK_WIDE, never two.

use axum::http::Method;

/// The handler narrows its SQL to the scope (`crate::scope::Scope` extractor).
pub const FILTERED: &[(&str, &str)] = &[
    ("GET", "/api/it-assets/overview"),
    ("GET", "/api/it-assets/devices"),
    ("PUT", "/api/it-assets/devices/:mac_or_id"),
    // the room of a device (session 19b): only a device the scope reaches
    ("PUT", "/api/it-assets/devices/:mac_or_id/room"),
    ("DELETE", "/api/it-assets/devices/:mac_or_id"),
    // the technical card of a device (session 4e A): only a device the scope reaches
    ("GET", "/api/asset-profiles/lifecycle"),
    ("GET", "/api/asset-profiles/:asset_id"),
    ("PUT", "/api/asset-profiles/:asset_id"),
    ("POST", "/api/asset-profiles/:asset_id/autofill"),
    ("GET", "/api/it-assets/export-csv"),
    ("GET", "/api/it-assets/alarms"),
    // an alarm only for a device the scope reaches, named as registered; a new device's MAC
    // address of another site is not confirmed (s20o B8)
    ("POST", "/api/it-assets/alarms"),
    ("POST", "/api/it-assets/devices"),
    // batch onboarding and the CSV import write only devices of the scope's site and department (s20t M7)
    ("POST", "/api/fleet/assets/batch-create"),
    ("POST", "/api/fleet/assets/import-csv"),
    ("POST", "/api/it-assets/alarms/:alarm_id/resolve"),
    ("GET", "/api/it-assets/reliability"),
    ("GET", "/api/it-assets/access-points"),
    ("GET", "/api/fleet/muletti/disconnections"),
    ("GET", "/api/fleet/maintenance/evaluations"),
    ("DELETE", "/api/fleet/maintenance/evaluations/:eval_id"),
    // maintenance due items (session 20a-man B): only the devices the scope reaches
    ("GET", "/api/maintenance/due"),
    // maintenance checks (session 20a-man): only checks of inventory devices the scope reaches
    ("GET", "/api/maintenance/checks"),
    ("POST", "/api/maintenance/checks"),
    ("PUT", "/api/maintenance/checks/:id"),
    // automatic maintenance (session 20a-man): devices placed in the user's site, and their signals
    ("GET", "/api/maintenance/assets"),
    ("GET", "/api/maintenance/signals"),
    ("GET", "/api/maintenance/signals/summary"),
    ("GET", "/api/fleet/sectors"),
    ("GET", "/api/fleet/inventory/export/pdf"),
    ("GET", "/api/reports/fleet/inventory/pdf"),
    ("GET", "/api/fleet/evaluations/export/pdf"),
    ("GET", "/api/fleet/evaluations/pdf"),
    ("GET", "/api/reports/fleet/evaluations/pdf"),
    ("GET", "/api/printers/list"),
    ("GET", "/api/printers/jobs/recent"),
    ("GET", "/api/printers/pairing/:terminal_identifier"),
    ("POST", "/api/printers/pairing"),
    ("POST", "/api/printers/network-print"),
    ("GET", "/api/calendar/items"),
    ("POST", "/api/calendar/schedule"),
    ("GET", "/api/calendar/items/:item_id"),
    ("PUT", "/api/calendar/items/:item_id"),
    ("DELETE", "/api/calendar/items/:item_id"),
    ("POST", "/api/calendar/items/:item_id/reschedule"),
    ("GET", "/api/calendar/results"),
    ("GET", "/api/calendar/results/compare"),
    ("GET", "/api/calendar/results/:result_id"),
    ("DELETE", "/api/calendar/results/:result_id"),
    ("GET", "/api/calendar/export/ical"),
    ("GET", "/api/calendar/export/csv"),
    ("GET", "/api/security/threats"),
    ("GET", "/api/security/quarantined"),
    ("GET", "/api/ot/assets"),
    ("GET", "/api/warehouses"),
    // the WebSocket forwards only events about reached devices (realtime.rs)
    ("GET", "/ws/it-assets"),
    // the structure hierarchy cuts its answers to the scope itself (structure::routes)
    ("GET", "/api/structure/tree"),
    ("GET", "/api/structure/legacy-locations"),
    ("GET", "/api/structure/zones/:id/devices"),
    ("GET", "/api/structure/sites/:id/devices"),
    // answers only Management roles that see every site (refused to a restricted scope)
    ("GET", "/api/structure/unplaced"),
    // biomedical card (session 19b B): networked products by their device, manual ones by department (biomed::routes::store)
    ("GET", "/api/biomed/assets"),
    ("POST", "/api/biomed/assets"),
    ("GET", "/api/biomed/assets/:id"),
    ("PUT", "/api/biomed/assets/:id"),
    ("DELETE", "/api/biomed/assets/:id"),
    ("POST", "/api/biomed/assets/:id/nics"),
    ("PUT", "/api/biomed/nics/:id"),
    ("DELETE", "/api/biomed/nics/:id"),
    ("GET", "/api/biomed/maintenance"),
    ("POST", "/api/biomed/assets/:id/maintenance"),
    ("PUT", "/api/biomed/maintenance/:id"),
    ("DELETE", "/api/biomed/maintenance/:id"),
    ("GET", "/api/biomed/report/pdf"),
    // threat center (session 11): matched devices narrowed by their address (threat_news::relevance),
    // detections as /api/security/threats (the ones naming a device of the scope)
    ("GET", "/api/threat-news/relevant"),
    ("GET", "/api/threat-news/:id/devices"),
    ("GET", "/api/threat-news/attacks"),
    // Omnia Shield (session 12): findings narrowed by the device address (shield::findings)
    ("GET", "/api/shield/candidates"),
    // Omnia Shield protections (session 12 B): narrowed by the protected device's address
    ("GET", "/api/shield/protections"),
    // Omnia Shield re-checks (session 12 D): narrowed like the protections they belong to
    ("GET", "/api/shield/checks"),
    // Omnia Shield (session 12 C): exploitation attempts narrowed to the scope's devices by target address
    ("GET", "/api/shield/attempts"),
    // endpoint agents' inventory, status and posture (session 13b): the agent by its last address
    ("GET", "/api/endpoint/agents/:id/inventory"),
    ("GET", "/api/endpoint/agents/:id/status"),
    ("GET", "/api/endpoint/agents/:id/posture"),
    // server details of an agent (session 20b-srv C): reached like the agent's status
    ("GET", "/api/endpoint/agents/:id/details"),
    // biomedical product vulnerabilities (session 19b C): a networked product through its device,
    // a manual one (no address) as shared master data (biomed::vulns)
    ("GET", "/api/biomed/assets/:id/vulns"),
    // OT asset vulnerabilities (session 19e C): the asset placed in the scope's site (ot_vulns)
    ("GET", "/api/ot/assets/:asset_id/vulns"),
];

/// Holds no site or department data: the user's own account, reference lists, settings and
/// engine status without device rows.
pub const FREE: &[(&str, &str)] = &[
    ("GET", "/api/auth/session"),
    ("POST", "/api/auth/session/keepalive"),
    ("GET", "/api/auth/me/language"),
    ("PUT", "/api/auth/me/language"),
    ("GET", "/api/auth/me/theme"),
    ("PUT", "/api/auth/me/theme"),
    ("GET", "/api/auth/me/menu"),
    ("PUT", "/api/auth/me/menu"),
    // the user's own password (session 19l): only their own account
    ("POST", "/api/auth/me/password"),
    ("GET", "/api/auth/2fa/status"),
    ("GET", "/api/auth/2fa/policy"),
    ("POST", "/api/auth/2fa/setup"),
    ("POST", "/api/auth/2fa/enable"),
    ("POST", "/api/auth/2fa/disable"),
    ("POST", "/api/auth/verify-password"),
    ("GET", "/api/system/status"),
    ("GET", "/api/system/version"),
    // About Omnia and whether scans were confirmed lawful (session 20a): no site data
    ("GET", "/api/system/about"),
    ("GET", "/api/system/about/license"),
    ("GET", "/api/system/about/notices"),
    ("GET", "/api/system/about/terms"),
    ("GET", "/api/system/scan-terms"),
    // the first steps after the setup (session 4j): which steps are done, no rows of any site
    ("GET", "/api/system/first-steps"),
    ("GET", "/api/security/stack-ack"),
    // built-in HTTPS (session 4n B): the certificate of this server, no site data (Admin by access_control)
    ("GET", "/api/system/https"),
    ("GET", "/api/system/https/ca.crt"),
    ("GET", "/api/settings/session-timeout"),
    ("GET", "/api/departments"),
    ("GET", "/api/fleet/vertical-presets"),
    // the built-in sector templates and the rooms of a department: master data, no device rows (sessions 19b, 19e)
    ("GET", "/api/fleet/vertical-presets/hospital/template"),
    ("GET", "/api/fleet/vertical-presets/logistics/template"),
    ("GET", "/api/fleet/vertical-presets/manufacturing/template"),
    ("GET", "/api/fleet/vertical-presets/corporate/template"),
    ("GET", "/api/fleet/sectors/:sector_id/rooms"),
    ("GET", "/api/fleet/assets/template-csv"),
    ("GET", "/api/calendar/holidays"),
    ("GET", "/api/printers/status"),
    // sorting a new device (session 19h) as creating one; the type catalogue is reference data
    ("POST", "/api/hardware/new/:mac/assign"),
    ("GET", "/api/hardware/types"),
    // the kinds of technical card and their fields (session 4e A): built-in reference data
    ("GET", "/api/asset-types"),
    ("POST", "/api/fleet/maintenance/evaluations"),
    ("GET", "/api/alerts/status"),
    ("GET", "/api/automations"),
    ("GET", "/api/automations/nightly-scan"),
    ("GET", "/api/automations/network-check"),
    ("GET", "/api/digests/settings"),
    ("GET", "/api/endpoint/settings"),
    // agent groups: names and file paths of the groups, no site rows
    ("GET", "/api/endpoint/groups"),
    ("GET", "/api/endpoint/rules"),
    ("GET", "/api/endpoint/signing-key"),
    // the agent package and its install scripts (session 20d): files, no site data
    ("GET", "/api/endpoint/install/:script"),
    ("GET", "/api/endpoint/install/package/:platform"),
    ("GET", "/api/endpoint/install/package/:platform/sha256"),
    ("GET", "/api/endpoint/fim-paths"),
    // an agent's signed configuration (session 20b-conn B): agent token only, no site data
    ("GET", "/api/endpoint/config"),
    ("GET", "/api/logs/settings"),
    ("GET", "/api/flows/settings"),
    ("GET", "/api/flows/status"),
    ("GET", "/api/vuln/settings"),
    ("GET", "/api/vuln/status"),
    ("GET", "/api/winrm/settings"),
    ("GET", "/api/rogue/settings"),
    ("GET", "/api/snmp/settings"),
    ("GET", "/api/snmp/templates"),
    ("GET", "/api/security/directory-extensions"),
    ("GET", "/api/security/malware-engine"),
    ("GET", "/api/security/threat-intel/status"),
    ("GET", "/api/security/enforcement"),
    ("GET", "/api/system/cache/status"),
    ("GET", "/api/server/agent/script"),
    ("GET", "/api/compliance/incident-plan"),
    ("GET", "/api/ai/guardrails/status"),
    // structure kit templates (session 10): built-in data files, no site data
    ("GET", "/api/structure/kits"),
    // threat news (session 11): public advisories and the source registry, no site data
    ("GET", "/api/threat-news"),
    ("GET", "/api/threat-news/sources"),
    // Omnia Shield (session 12): the built-in catalogue, no site data
    ("GET", "/api/shield/catalogue"),
];

/// Data of the whole network with no site attribution (scans, flows, logs, metrics, reports,
/// network-wide summaries) or writes to master data every site shares: refused to a
/// restricted scope. Listed so the classification test sees the decision was made.
pub const NETWORK_WIDE: &[(&str, &str)] = &[
    // server inventory (session 19f): packages, ports and connections of servers with no site attribution
    ("GET", "/api/host-inventory/hosts"),
    ("GET", "/api/host-inventory/hosts/:kind/:id"),
    ("GET", "/api/ai/agents"),
    ("GET", "/api/ai/cve/audit"),
    ("GET", "/api/ai/incident/reports"),
    ("GET", "/api/ai/netops/compliance"),
    ("GET", "/api/ai/predictive-threat-score"),
    ("GET", "/api/ai/proactive-alerts"),
    ("GET", "/api/ai/roaming/predictions"),
    ("GET", "/api/ai/sla/probes"),
    ("POST", "/api/ai/ask"),
    ("POST", "/api/ai/stream"),
    ("POST", "/api/ai/troubleshoot"),
    ("POST", "/api/ai/incident/generate"),
    ("POST", "/api/security/threats/explain"),
    ("GET", "/api/anomaly/baseline"),
    ("GET", "/api/automations/assignment-rules"),
    ("GET", "/api/automations/log"),
    ("GET", "/api/compliance/evidence"),
    ("GET", "/api/compliance/report/:framework/pdf"),
    ("GET", "/api/crawler/results"),
    ("GET", "/api/crawler/stats"),
    ("GET", "/api/digests"),
    ("GET", "/api/digests/:id"),
    ("GET", "/api/digests/:id/pdf"),
    ("GET", "/api/endpoint/scan-hits"),
    ("GET", "/api/fleet/hardware-discovery-log"),
    ("GET", "/api/fleet/verbindungsabbrueche/log-file"),
    ("GET", "/api/flows/history"),
    ("GET", "/api/flows/summary"),
    ("GET", "/api/flows/threat-hits"),
    ("GET", "/api/it-assets/exceptions"),
    ("GET", "/api/it-assets/ping-single/:target"),
    ("GET", "/api/it-assets/scan-config"),
    ("GET", "/api/it-assets/scan-config/sensitive-networks"),
    ("GET", "/api/it-assets/scan-history"),
    ("GET", "/api/it-assets/scan-history/:scan_id"),
    ("GET", "/api/it-assets/scan-history/:scan_id/export"),
    ("GET", "/api/it-assets/scan-history/latest"),
    ("GET", "/api/it-assets/scan-subnets"),
    ("GET", "/api/it-assets/scan-subnets/status"),
    ("GET", "/api/it-assets/unregistered-devices"),
    // the new hardware list (session 19h): the same network-wide data as unregistered-devices
    ("GET", "/api/hardware/new"),
    // IoT and OT devices of the whole network (routes listed in the route-level test since s20t)
    ("GET", "/api/iot/devices"),
    ("GET", "/api/iot/devices/:mac"),
    ("GET", "/api/logs/events"),
    ("GET", "/api/logs/fim/agents"),
    ("GET", "/api/logs/status"),
    ("GET", "/api/metrics/list"),
    ("GET", "/api/metrics/series"),
    ("GET", "/api/metrics/targets"),
    ("GET", "/api/rogue/devices"),
    ("GET", "/api/security/anomalies"),
    ("GET", "/api/security/cable-diagnostics"),
    ("GET", "/api/security/canary/stats"),
    ("GET", "/api/security/report/pdf"),
    ("GET", "/api/security/score"),
    ("GET", "/api/security/threat-intel/stats"),
    ("POST", "/api/security/nis2/report/pdf"),
    ("POST", "/api/reports/security/nis2/pdf"),
    ("GET", "/api/server/metrics"),
    ("GET", "/api/server/nodes"),
    ("GET", "/api/service-checks"),
    ("GET", "/api/snmp/devices"),
    ("GET", "/api/snmp/mac-ports"),
    ("GET", "/api/snmp/traps"),
    ("GET", "/api/triggers"),
    ("GET", "/api/vuln/assets"),
    ("GET", "/api/vuln/assets/:kind/:id"),
    // master data shared by every site
    ("POST", "/api/departments"),
    ("DELETE", "/api/departments/:name"),
    ("POST", "/api/warehouses"),
    ("PUT", "/api/warehouses/:warehouse_id"),
    ("DELETE", "/api/warehouses/:warehouse_id"),
    ("POST", "/api/fleet/sectors"),
    ("PUT", "/api/fleet/sectors/:sector_id"),
    ("DELETE", "/api/fleet/sectors/:sector_id"),
    ("POST", "/api/fleet/vertical-presets/apply"),
    ("POST", "/api/fleet/vertical-presets/hospital/apply"),
    ("POST", "/api/fleet/vertical-presets/logistics/apply"),
    ("POST", "/api/fleet/vertical-presets/manufacturing/apply"),
    ("POST", "/api/fleet/vertical-presets/corporate/apply"),
    ("POST", "/api/fleet/sectors/:sector_id/rooms"),
    ("PUT", "/api/fleet/sector-rooms/:id"),
    ("DELETE", "/api/fleet/sector-rooms/:id"),
    // rooms and device placements (session 4p, Management level): a room's department or a
    // placement changes what the Local users of other sites see, so a restricted scope never writes them
    ("POST", "/api/structure/sites/:id/zones"),
    ("PUT", "/api/structure/zones/:id"),
    ("DELETE", "/api/structure/zones/:id"),
    ("POST", "/api/structure/zones/:id/move"),
    ("PUT", "/api/structure/devices"),
    ("PUT", "/api/structure/devices/:kind/:id"),
    ("POST", "/api/it-assets/access-points"),
    ("PUT", "/api/it-assets/access-points/*mac_ap"),
    ("DELETE", "/api/it-assets/access-points/*mac_ap"),
    // every server whatever its source (session 20b-srv B), as /api/server/nodes
    ("GET", "/api/servers/overview"),
    // server history, uptime and thresholds (session 20b-srv A) and SSH host extras (D): servers
    // have no site attribution
    ("GET", "/api/servers/:source/:id/history"),
    ("GET", "/api/servers/:source/:id/uptime"),
    ("GET", "/api/servers/:source/:id/thresholds"),
    ("GET", "/api/servers/thresholds"),
    ("GET", "/api/host-inventory/hosts/:kind/:id/extras"),
    // services found on servers and scanned devices (session 20b-conn D): network-wide data
    ("GET", "/api/host-inventory/hosts/:kind/:id/services"),
    ("GET", "/api/servers/services"),
];

/// Whether `path` matches the route `pattern` (`:name` one segment, `*name` the rest).
pub fn matches(pattern: &str, path: &str) -> bool {
    let mut path_parts = path.trim_end_matches('/').split('/');
    for part in pattern.split('/') {
        if part.starts_with('*') {
            return path_parts.next().is_some_and(|p| !p.is_empty());
        }
        match path_parts.next() {
            Some(p) if part.starts_with(':') && !p.is_empty() => {}
            Some(p) if p == part => {}
            _ => return false,
        }
    }
    path_parts.next().is_none()
}

fn listed(list: &[(&str, &str)], method: &Method, path: &str) -> bool {
    // HEAD is answered by the GET handler
    let method = if method == Method::HEAD { "GET" } else { method.as_str() };
    list.iter().any(|(m, pattern)| *m == method && matches(pattern, path))
}

/// Whether a restricted scope may open `method path`: filtered or free of site data.
pub fn open_to_restricted(method: &Method, path: &str) -> bool {
    listed(FILTERED, method, path) || listed(FREE, method, path)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn patterns_match_whole_segments() {
        assert!(matches("/api/it-assets/devices/:mac_or_id", "/api/it-assets/devices/AA:BB"));
        assert!(!matches("/api/it-assets/devices/:mac_or_id", "/api/it-assets/devices"));
        assert!(!matches("/api/it-assets/devices", "/api/it-assets/devices/7"));
        assert!(!matches("/api/it-assets/devices", "/api/it-assets/devicesX"));
        assert!(matches("/api/it-assets/devices", "/api/it-assets/devices/"));
        assert!(matches("/api/it-assets/access-points/*mac_ap", "/api/it-assets/access-points/aa/bb"));
        assert!(!matches("/api/calendar/items/:item_id", "/api/calendar/items/1/reschedule"));
    }

    #[test]
    fn unknown_and_network_wide_routes_are_closed() {
        assert!(open_to_restricted(&Method::GET, "/api/it-assets/devices"));
        assert!(open_to_restricted(&Method::HEAD, "/api/it-assets/devices"));
        assert!(!open_to_restricted(&Method::GET, "/api/logs/events"));
        assert!(!open_to_restricted(&Method::GET, "/api/some/new/route"));
        assert!(!open_to_restricted(&Method::POST, "/api/it-assets/devices/7"));
    }

    #[test]
    fn no_route_is_in_two_lists() {
        for (m, p) in FILTERED.iter().chain(FREE) {
            assert!(!NETWORK_WIDE.contains(&(m, p)), "{m} {p}");
        }
        for entry in FILTERED {
            assert!(!FREE.contains(entry), "{entry:?}");
        }
    }
}
