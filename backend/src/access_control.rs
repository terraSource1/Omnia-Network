// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Salvatore Lombardo (TerraSource)
//! Access rules for routes served natively by Rust. Sessions, public paths, the agent
//! token and the local console work as the Python `SessionAuthMiddleware` did; what a role
//! may do is stricter (`required_level`). Routes still forwarded to Python are checked there.

use crate::areas;
use crate::config::Settings;
use crate::sessions::{self, Session, Validation};
use axum::http::{header, HeaderMap, Method};
use sqlx::SqlitePool;
use std::net::IpAddr;

/// Reachable without a session.
/// `/api/heartbeat` is the external liveness check (answers only `{ok, ts}`, rate limited).
/// `/api/login/2fa` takes the code of a login challenge (the password was checked already).
/// `/api/security/password-policy` is the password rule the setup page shows while typing (session 19k).
const PUBLIC_PATHS: [&str; 9] = ["/api/login", "/api/login/2fa", "/api/logout", "/api/status", "/api/heartbeat", "/api/system/branding", "/api/v1/debug/sql_dump", "/api/security/password-policy", "/api/system/https/hint"];
/// `/api/invite/` takes an invite link's token (session 4j): checked and rate limited by its handlers.
const PUBLIC_PREFIXES: [&str; 2] = ["/api/setup/", "/api/invite/"];
/// Telemetry pushed by remote agents with the shared token.
const AGENT_PATHS: [&str; 2] = ["/api/server/telemetry-push", "/api/fleet/probe-ingest"];
/// Reports how long the session has left without counting as activity.
pub const SESSION_STATUS_PATH: &str = "/api/auth/session";
/// Marks a request the browser makes on its own (polling), which must not keep a session alive.
const BACKGROUND_HEADER: &str = "x-omnia-background";
/// What a request may do, lowest first. A session's role grants one level and every
/// level below it.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum Level {
    /// Look at anything: dashboards, lists, reports, exports.
    Read,
    /// Day-to-day work on the floor: evaluations, labels, alarms, the assistant.
    Operational,
    /// Master data: inventory, sectors, warehouses, departments, the calendar.
    Management,
    /// Security, network scans, users and the system itself.
    Admin,
}

pub fn role_level(role: &str) -> Level {
    match role {
        "Administrator" | "IT Manager" => Level::Admin,
        "Manager" => Level::Management,
        "Worker" => Level::Operational,
        _ => Level::Read,
    }
}

/// The roles a user account may be given (`role_level` maps each one; "Viewer" reads only).
pub const KNOWN_ROLES: [&str; 5] = ["Administrator", "IT Manager", "Manager", "Worker", "Viewer"];
/// The values of a user's `scope`: the assigned location only, or every location.
pub const KNOWN_SCOPES: [&str; 2] = ["Local", "Global"];

/// Paths that need their level whatever the method, reads included (prefix match).
const ANY_METHOD: [(&str, Level); 36] = [
    // outbound consent and its groups (release 0.3.0): Admin only, reads included
    ("/api/egress/", Level::Admin),
    // maintenance plans (session 20a-man B): Admin, reads included; the due items: Operator+
    ("/api/maintenance/plans", Level::Admin),
    ("/api/maintenance/due", Level::Operational),
    ("/api/users", Level::Admin),
    // invitations of colleagues (session 4j): pending names and roles, links handed out
    ("/api/user-invites", Level::Admin),
    // self-defence settings, bans and locked accounts (session 19k): Admin only, reads included
    ("/api/security/self-defense/", Level::Admin),
    // the host firewall mode, its blocks and proposals, and the host's security tools (0.3.0): Admin only
    ("/api/security/firewall", Level::Admin),
    ("/api/security/stack", Level::Admin),
    // tokens of external AI agents and their call log (session 19c): Admin only, reads included
    ("/api/mcp/", Level::Admin),
    // Agent Shield runs the company's AI agents on this host: Admin only, reads included
    ("/api/agent-shield/", Level::Admin),
    // Omnia IoT advice and settings: which devices are vulnerable and where alerts go (session 15)
    ("/api/iot/advice", Level::Admin),
    ("/api/iot/settings", Level::Admin),
    // Omnia Cloud: cloud credentials, inventory and findings of the company (session 16b)
    ("/api/cloud/", Level::Admin),
    // Secure updates: installing a new version and housekeeping (session 19)
    ("/api/updates/", Level::Admin),
    // the endpoint agent registry and the Windows PC list (accounts, addresses) are Admin only
    ("/api/endpoint/agents", Level::Admin),
    // "Server on the internet" (session 20a-net A): the tunnel to a rented server, Admin only
    ("/api/endpoint/server-tunnel", Level::Admin),
    ("/api/winrm/hosts", Level::Admin),
    // "Prepare a PC" (session 20a-ssh): the scripts that make a PC's account a local administrator
    ("/api/winrm/prepare", Level::Admin),
    // server inventory (session 19f): SSH hosts, credentials and Omnia's key, and what Omnia reads
    // from the servers (packages, ports, connections, security updates, vulnerabilities, hardening
    // checks) map the servers' weak points: Admin only, reads included (decided 2026-11-17)
    ("/api/host-inventory/", Level::Admin),
    // network device configurations (session 4e B): device credentials and configurations, Admin only
    ("/api/netconfig/", Level::Admin),
    ("/api/system/backup", Level::Admin),
    // built-in HTTPS (session 4n B): certificate state and the local CA, Admin only, reads included
    ("/api/system/https", Level::Admin),
    ("/api/system/database", Level::Admin),
    ("/api/server/actions", Level::Admin),
    // per-server tokens of the Python server agent (T-013): Admin only, reads included
    ("/api/server/agent-tokens", Level::Admin),
    ("/api/notifications", Level::Admin),
    // the Wazuh connector names its indexer URL and account, like the other connector settings
    // (security test 2026-11-17): Admin, reads included
    ("/api/logs/wazuh", Level::Admin),
    // NIS2 incidents and their drafts may hold personal data (session 8b)
    ("/api/nis2/", Level::Admin),
    // the supplier register may hold personal data (contacts): Admin only, reads included
    ("/api/suppliers", Level::Admin),
    // the security audit trail (session 19k): Admin only, reads included
    ("/api/security/audit", Level::Admin),
    // files Omnia Scan moved to quarantine: their original paths and hashes are Admin only (session 19l)
    ("/api/security/quarantined-files", Level::Admin),
    // personal data (session 20a): retention, one person's export and erasure, the monitoring notice
    ("/api/privacy/", Level::Admin),
    // automatic maintenance (session 20a-man): the device list and its signals from Operational up
    ("/api/maintenance/assets", Level::Operational),
    ("/api/maintenance/signals", Level::Operational),
    // services found on the servers (session 20b-conn D): ports and processes, like the host detail
    ("/api/servers/services", Level::Admin),
    // the vulnerabilities of each PC, server and device (decided 2026-11-17, need to know): Admin
    // only, reads included; the switches and totals of /api/vuln/status stay readable
    ("/api/vuln/assets", Level::Admin),
];
/// Writes below Admin (prefix match); every other write needs Admin, so a route added
/// without a rule here starts closed.
const WRITES: [(&str, Level); 34] = [
    ("/api/auth/session/keepalive", Level::Read),
    // every user picks their own interface language
    ("/api/auth/me/", Level::Read),
    // every user manages their own second factor; resetting someone else's and the policy are Admin
    ("/api/auth/2fa/setup", Level::Read),
    ("/api/auth/2fa/enable", Level::Read),
    ("/api/auth/2fa/disable", Level::Read),
    ("/api/auth/verify-password", Level::Operational),
    ("/api/printers/network-print", Level::Operational),
    ("/api/printers/pairing", Level::Operational),
    ("/api/it-assets/alarms", Level::Operational),
    ("/api/ai/ask", Level::Operational),
    ("/api/ai/stream", Level::Operational),
    ("/api/ai/troubleshoot", Level::Operational),
    ("/api/security/threats/explain", Level::Operational),
    ("/api/it-assets/devices", Level::Management),
    // the technical card of a device (session 4e A): written like the device itself
    ("/api/asset-profiles/", Level::Management),
    // sorting a new device (session 19h): the target area's own route level is checked by the handler too
    ("/api/hardware/new/", Level::Management),
    ("/api/it-assets/access-points", Level::Management),
    ("/api/fleet/sectors", Level::Management),
    // rooms of a department and the sector templates (sessions 19b, 19e), master data like the sectors
    ("/api/fleet/sector-rooms/", Level::Management),
    ("/api/fleet/vertical-presets/hospital/apply", Level::Management),
    ("/api/fleet/vertical-presets/logistics/apply", Level::Management),
    ("/api/fleet/vertical-presets/manufacturing/apply", Level::Management),
    ("/api/fleet/vertical-presets/corporate/apply", Level::Management),
    // biomedical products, their network cards and maintenance (session 19b)
    ("/api/biomed/", Level::Management),
    ("/api/fleet/maintenance/evaluations", Level::Management),
    ("/api/warehouses", Level::Management),
    ("/api/departments", Level::Management),
    ("/api/calendar/", Level::Management),
    ("/api/fleet/vertical-presets/apply", Level::Management),
    // probes an address on the network: a scan, not master data
    ("/api/fleet/assets/fingerprint-ip", Level::Admin),
    ("/api/fleet/assets/", Level::Management),
    ("/api/security/nis2/report/pdf", Level::Management),
    ("/api/reports/security/nis2/pdf", Level::Management),
    ("/api/ai/incident/generate", Level::Management),
];

/// The level `method` on `path` needs from a session.
pub fn required_level(method: &Method, path: &str) -> Level {
    // an agent's inventory, status and posture are readable below the Admin-only registry (session 13b)
    if crate::endpoint_inventory::is_detail_read(method, path) {
        return Level::Read;
    }
    // maintenance checks (session 20a-man): read and record Operational, delete Admin
    if let Some(level) = crate::maintenance::checks::required_level(method, path) {
        return level;
    }
    if let Some((_, level)) = ANY_METHOD.iter().find(|(prefix, _)| path.starts_with(prefix)) {
        return *level;
    }
    // the list of new hardware with its proposals is day-to-day work (session 19h)
    if (method == Method::GET || method == Method::HEAD) && (path == "/api/hardware/new" || path.starts_with("/api/hardware/new/")) {
        return Level::Operational;
    }
    // a decoy must trip on any method, not answer 403
    if method == Method::GET || method == Method::HEAD || crate::canary::DECOY_PATHS.iter().any(|(decoy, _)| *decoy == path) {
        return Level::Read;
    }
    // rooms and device placements are master data (session 4p, decision 4A); places, kits stay Admin
    if crate::structure::routes::is_room_write(method, path) {
        return Level::Management;
    }
    // the operators record evaluations; deleting them is master data
    if method == Method::POST && path == "/api/fleet/maintenance/evaluations" {
        return Level::Operational;
    }
    // starts a network scan now, which the calendar otherwise leaves to its schedule
    if path.starts_with("/api/calendar/items/") && path.ends_with("/run-now") {
        return Level::Admin;
    }
    WRITES.iter().find(|(prefix, _)| path.starts_with(prefix)).map_or(Level::Admin, |(_, level)| *level)
}

#[derive(Debug, Clone, PartialEq)]
pub enum Access {
    /// Public path, local console, agent token or valid session (when one was presented).
    Allowed(Option<Session>),
    /// No valid session (HTTP 401).
    Unauthenticated,
    /// The session ended by the idle timeout (HTTP 401 marked `X-Omnia-Session: expired`).
    Expired,
    /// Session without the required role (HTTP 403).
    Forbidden,
    /// The role is enough but the user was not given the route's area (HTTP 403 `area_not_allowed`).
    AreaNotAllowed(&'static str),
    /// Admin-level session of an account that has not enrolled in 2FA while the policy requires
    /// it (HTTP 403 `two_factor_required`); only the enrolment routes are open.
    TwoFactorRequired,
}

/// A request made directly on this machine. It is only a label (the audit actor): it grants no
/// access, loopback needs a login like every client (ADR 0001, section 8). Anything carrying X-Forwarded-For or Forwarded
/// came through a proxy on behalf of someone else and is never the local console. The Host
/// must name the loopback too: a web page the operator opens on this machine can point its
/// own domain at 127.0.0.1 (DNS rebinding), and its requests then arrive from loopback
/// with that domain as Host.
pub fn is_local_console(peer: IpAddr, headers: &HeaderMap) -> bool {
    peer.to_canonical().is_loopback()
        && !headers.contains_key("x-forwarded-for")
        && !headers.contains_key(header::FORWARDED)
        && headers.get(header::HOST).and_then(|v| v.to_str().ok()).is_some_and(is_loopback_host)
}

fn is_loopback_host(host: &str) -> bool {
    let name = match host.rsplit_once(':') {
        Some((name, port)) if !port.is_empty() && port.bytes().all(|b| b.is_ascii_digit()) => name,
        _ => host,
    };
    let name = name.trim_start_matches('[').trim_end_matches(']');
    name.eq_ignore_ascii_case("localhost") || name.parse::<IpAddr>().is_ok_and(|ip| ip.to_canonical().is_loopback())
}

pub fn requires_session(path: &str) -> bool {
    let protected = path == "/api" || path.starts_with("/api/") || path.starts_with("/ws/");
    protected && !PUBLIC_PATHS.contains(&path) && !PUBLIC_PREFIXES.iter().any(|p| path.starts_with(p))
}

/// The session cookie over plain HTTP (and the only name before 2026-11-17).
pub const SESSION_COOKIE: &str = "omnia_session";
/// The session cookie over HTTPS. A browser keeps a `__Host-` cookie only when this very host set
/// it with `Secure`, `Path=/` and no `Domain`, so a sibling host or a plain-HTTP page cannot plant
/// one next to it (security test 2026-11-17, B16, cookie tossing).
pub const HOST_SESSION_COOKIE: &str = "__Host-omnia_session";

/// The non-empty values of every cookie called `name`, in the order the browser sent them.
fn cookie_values(headers: &HeaderMap, name: &str) -> Vec<String> {
    headers
        .get_all(header::COOKIE)
        .iter()
        .filter_map(|v| v.to_str().ok())
        .flat_map(|v| v.split(';'))
        .filter_map(|pair| pair.trim().strip_prefix(name)?.strip_prefix('='))
        .map(|t| t.trim_matches('"').to_string())
        .filter(|t| !t.is_empty())
        .collect()
}

/// Session token from the HttpOnly session cookie, the only place a user session is read from: a
/// token sent as `Authorization: Bearer` is not a user session (security test 2026-11-16, M1/B6;
/// the agent, MCP and server-agent tokens have their own checks). The `__Host-` cookie wins when
/// present; the plain one is still read (plain HTTP, and sessions opened before the HTTPS name).
/// Several different values of the cookie in use mean one was planted next to the real one (a
/// sibling host or a narrower path sends its own first): none of them is used (B16).
pub fn session_token(headers: &HeaderMap) -> Option<String> {
    let secure = cookie_values(headers, HOST_SESSION_COOKIE);
    let values = if secure.is_empty() { cookie_values(headers, SESSION_COOKIE) } else { secure };
    let first = values.first()?.clone();
    values.iter().all(|v| *v == first).then_some(first)
}

/// Whether the request carries a session cookie at all (valid or not, possibly several).
pub fn carries_session_cookie(headers: &HeaderMap) -> bool {
    !cookie_values(headers, HOST_SESSION_COOKIE).is_empty() || !cookie_values(headers, SESSION_COOKIE).is_empty()
}

/// The `Set-Cookie` values of a login: over HTTPS the `__Host-` cookie, and the plain one of an
/// earlier session cleared; over plain HTTP the plain one.
pub fn login_cookies(token: &str, max_age: u64, https: bool) -> Vec<String> {
    if https {
        vec![
            format!("{HOST_SESSION_COOKIE}={token}; HttpOnly; Max-Age={max_age}; Path=/; SameSite=lax; Secure"),
            cleared_cookie(SESSION_COOKIE, true),
        ]
    } else {
        vec![format!("{SESSION_COOKIE}={token}; HttpOnly; Max-Age={max_age}; Path=/; SameSite=lax")]
    }
}

/// The `Set-Cookie` values of a logout: every session cookie this scheme can hold, cleared.
pub fn logout_cookies(https: bool) -> Vec<String> {
    let mut cookies = vec![cleared_cookie(SESSION_COOKIE, https)];
    if https {
        cookies.push(cleared_cookie(HOST_SESSION_COOKIE, true));
    }
    cookies
}

/// Starlette's `delete_cookie`: expires is "now", Max-Age 0.
fn cleared_cookie(name: &str, https: bool) -> String {
    let now = chrono::Utc::now().format("%a, %d %b %Y %H:%M:%S GMT");
    format!("{name}=\"\"; expires={now}; Max-Age=0; Path=/; SameSite=lax{}", if https { "; Secure" } else { "" })
}

/// Wrong shared agent tokens per source address and minute before that address is refused for the
/// rest of the minute, the right token included (security test 2026-11-17, B13).
const AGENT_TOKEN_FAILURES_PER_MINUTE: u32 = 10;
/// Source addresses tracked at most.
const AGENT_TOKEN_IPS_CAP: usize = 4096;
static AGENT_TOKEN_FAILURES: std::sync::Mutex<Option<std::collections::HashMap<IpAddr, (u64, u32)>>> = std::sync::Mutex::new(None);

fn agent_token_blocked(ip: IpAddr, minute: u64) -> bool {
    let guard = AGENT_TOKEN_FAILURES.lock().unwrap_or_else(|e| e.into_inner());
    guard.as_ref().and_then(|m| m.get(&ip)).is_some_and(|(w, n)| *w == minute && *n >= AGENT_TOKEN_FAILURES_PER_MINUTE)
}

fn record_agent_token_failure(ip: IpAddr, minute: u64) {
    let mut guard = AGENT_TOKEN_FAILURES.lock().unwrap_or_else(|e| e.into_inner());
    let map = guard.get_or_insert_with(std::collections::HashMap::new);
    if !map.contains_key(&ip) && map.len() >= AGENT_TOKEN_IPS_CAP {
        map.retain(|_, (w, _)| *w == minute);
        if map.len() >= AGENT_TOKEN_IPS_CAP {
            return;
        }
    }
    let entry = map.entry(ip).or_insert((minute, 0));
    if entry.0 != minute {
        *entry = (minute, 0);
    }
    entry.1 = entry.1.saturating_add(1);
}

/// The shared agent token check of the agent paths, limited per real client: a wrong token counts
/// against its address and, past the limit, even the right one is refused for the minute.
fn agent_token_allowed(settings: &Settings, peer: IpAddr, headers: &HeaderMap) -> bool {
    let supplied = supplied_agent_token(headers);
    if settings.agent_token.is_empty() || supplied.is_empty() {
        return false;
    }
    let ip = crate::firewall::client_ip(peer, headers).parse::<IpAddr>().unwrap_or(peer);
    let minute = crate::util_time::now_secs() as u64 / 60;
    if agent_token_blocked(ip, minute) {
        return false;
    }
    if has_agent_token(settings, headers) {
        return true;
    }
    record_agent_token_failure(ip, minute);
    tracing::warn!("wrong shared agent token from {ip}");
    false
}

/// The token a server agent sent (`X-Server-Token`, else `Authorization: Bearer`): the shared
/// `AGENT_TOKEN` or a per-server token (`server_agent_tokens`).
pub fn supplied_agent_token(headers: &HeaderMap) -> String {
    headers
        .get("x-server-token")
        .and_then(|v| v.to_str().ok())
        .map(str::to_string)
        .or_else(|| {
            headers
                .get(header::AUTHORIZATION)
                .and_then(|v| v.to_str().ok())
                .and_then(|v| v.strip_prefix("Bearer "))
                .map(|t| t.trim().to_string())
        })
        .unwrap_or_default()
}

/// Whether the request carries the shared `AGENT_TOKEN` (configured and equal).
pub fn has_agent_token(settings: &Settings, headers: &HeaderMap) -> bool {
    if settings.agent_token.is_empty() {
        return false;
    }
    let supplied = supplied_agent_token(headers);
    !supplied.is_empty() && constant_time_eq(supplied.as_bytes(), settings.agent_token.as_bytes())
}

fn constant_time_eq(a: &[u8], b: &[u8]) -> bool {
    a.len() == b.len() && a.iter().zip(b).fold(0u8, |acc, (x, y)| acc | (x ^ y)) == 0
}

/// Whether a request shows the user is there. Polling marked as background, the session status
/// and WebSocket handshakes (browsers reconnect them on their own and cannot mark them) are not.
fn counts_as_activity(path: &str, headers: &HeaderMap) -> bool {
    let background = headers.get(BACKGROUND_HEADER).is_some_and(|v| v.as_bytes() == b"1");
    !background && path != SESSION_STATUS_PATH && !path.starts_with("/ws/")
}

pub async fn check(pool: &SqlitePool, settings: &Settings, method: &Method, path: &str, peer: IpAddr, headers: &HeaderMap) -> Access {
    if !requires_session(path) {
        return Access::Allowed(None);
    }
    // a per-server token of the Python server agent (T-013): the handler checks which server it writes
    if path == AGENT_PATHS[0] && crate::server_agent_tokens::find(pool, &supplied_agent_token(headers)).await.is_some() {
        return Access::Allowed(None);
    }
    if AGENT_PATHS.contains(&path) && agent_token_allowed(settings, peer, headers) {
        return Access::Allowed(None);
    }
    // endpoint agents: enrolment by code, ingest routes by the agent's own token (checked by the
    // handler). Only while the agents are switched on: otherwise these paths need a session too.
    if crate::endpoint_agents::agent_may_call(method, path, headers) && crate::endpoint_agents::enabled(pool).await {
        return Access::Allowed(None);
    }
    // one-command agent install (session 20d): GET on the scripts and packages, same switch
    if crate::agent_install::is_public(method, path) && crate::endpoint_agents::enabled(pool).await {
        return Access::Allowed(None);
    }
    let refresh = counts_as_activity(path, headers);
    let validation = match session_token(headers) {
        Some(token) => sessions::validate(pool, &token, refresh).await.unwrap_or_else(|e| {
            tracing::error!("session lookup failed: {e}");
            Validation::Unknown
        }),
        None => Validation::Unknown,
    };
    let session = match validation {
        Validation::Active(session) => session,
        Validation::Expired => return Access::Expired,
        Validation::Unknown => return Access::Unauthenticated,
    };
    if role_level(&session.role) < required_level(method, path) {
        return Access::Forbidden;
    }
    if role_level(&session.role) >= Level::Admin && crate::two_factor::enrolment_missing(pool, &session.username, path).await {
        return Access::TwoFactorRequired;
    }
    area_check(pool, session, path).await
}

/// Admin-level roles have every area; for the others the route's area must be in the user's
/// `allowed_areas` (a route missing from the area table counts as an area nobody listed).
async fn area_check(pool: &SqlitePool, session: Session, path: &str) -> Access {
    let area = areas::area_of(path);
    if area == Some(areas::COMMON) || role_level(&session.role) >= Level::Admin {
        return Access::Allowed(Some(session));
    }
    let grant = match areas::grant_of(pool, &session.username).await {
        Ok(grant) => grant,
        Err(e) => {
            tracing::error!("area lookup failed: {e}");
            return Access::AreaNotAllowed(area.unwrap_or(areas::UNLISTED));
        }
    };
    match area {
        Some(area) if grant.allows(area) => Access::Allowed(Some(session)),
        None if grant == areas::Grant::All => Access::Allowed(Some(session)),
        _ => Access::AreaNotAllowed(area.unwrap_or(areas::UNLISTED)),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use axum::http::HeaderValue;

    fn headers(pairs: &[(&'static str, &str)]) -> HeaderMap {
        let mut map = HeaderMap::new();
        for (name, value) in pairs {
            map.append(*name, HeaderValue::from_str(value).unwrap());
        }
        map
    }

    #[test]
    fn public_and_protected_paths_match_python() {
        assert!(!requires_session("/api/login"));
        assert!(!requires_session("/api/setup/status"));
        assert!(!requires_session("/login.html"));
        assert!(requires_session("/api"));
        assert!(requires_session("/api/security/threats"));
        assert!(requires_session("/ws/it-assets"));
    }

    #[test]
    fn local_console_requires_loopback_without_forwarded_for() {
        let local: IpAddr = "127.0.0.1".parse().unwrap();
        let lan: IpAddr = "192.168.50.40".parse().unwrap();
        assert!(is_local_console(local, &headers(&[("host", "127.0.0.1:8000")])));
        assert!(!is_local_console(local, &headers(&[("host", "127.0.0.1:8000"), ("x-forwarded-for", "192.168.50.40")])));
        assert!(!is_local_console(local, &headers(&[("host", "127.0.0.1:8000"), ("forwarded", "for=192.168.50.40")])));
        assert!(!is_local_console(lan, &headers(&[("host", "127.0.0.1:8000")])));
    }

    #[test]
    fn local_console_requires_a_loopback_host() {
        let local: IpAddr = "127.0.0.1".parse().unwrap();
        for ok in ["localhost", "LOCALHOST:8000", "127.0.0.1", "127.0.0.1:8000", "[::1]:8000", "[::1]"] {
            assert!(is_local_console(local, &headers(&[("host", ok)])), "{ok}");
        }
        // DNS rebinding: an outside domain resolved to 127.0.0.1 keeps its own name as Host
        for refused in ["evil.example", "evil.example:8000", "192.168.50.10:8000", "localhost.evil.example", ""] {
            assert!(!is_local_console(local, &headers(&[("host", refused)])), "{refused}");
        }
        assert!(!is_local_console(local, &HeaderMap::new()));
    }

    #[test]
    fn roles_reach_their_level_and_those_below() {
        let post = Method::POST;
        let cases = [
            ("/api/fleet/maintenance/evaluations", Level::Operational),
            ("/api/printers/network-print", Level::Operational),
            ("/api/it-assets/devices", Level::Management),
            ("/api/calendar/schedule", Level::Management),
            ("/api/calendar/items/7/run-now", Level::Admin),
            ("/api/security/threats/isolate", Level::Admin),
            ("/api/notifications/email", Level::Admin),
            ("/api/users", Level::Admin),
            ("/api/system/backup/restore", Level::Admin),
            ("/api/fleet/assets/fingerprint-ip", Level::Admin),
            ("/api/fleet/assets/import-csv", Level::Management),
            ("/api/brand-new-route", Level::Admin),
        ];
        for (path, level) in cases {
            assert_eq!(required_level(&post, path), level, "{path}");
        }
        assert_eq!(required_level(&Method::DELETE, "/api/fleet/maintenance/evaluations/3"), Level::Management);
        assert_eq!(required_level(&Method::GET, "/api/security/threats"), Level::Read);
        assert_eq!(required_level(&Method::GET, "/api/notifications/email"), Level::Admin);
        assert_eq!(required_level(&Method::GET, "/api/users"), Level::Admin);
        assert!(role_level("Worker") >= Level::Operational && role_level("Worker") < Level::Management);
        assert!(role_level("Manager") >= Level::Management && role_level("Manager") < Level::Admin);
        assert_eq!(role_level("IT Manager"), Level::Admin);
        assert_eq!(role_level("Administrator"), Level::Admin);
        assert_eq!(role_level("someone else"), Level::Read);
    }

    /// Every route mounted in app.rs (and the routers it merges) with the level it needs, as listed in
    /// tests/route_levels.txt: a new route or a changed level fails here until the list is
    /// reviewed. `OMNIA_BLESS_ROUTE_LEVELS=1 cargo test route_levels` rewrites the list.
    #[test]
    fn known_roles_are_mapped_on_purpose() {
        // only "Viewer" falls to Read
        for role in KNOWN_ROLES {
            assert!(role == "Viewer" || role_level(role) > Level::Read, "{role}");
        }
    }

    #[test]
    fn route_levels_match_the_reviewed_list() {
        let route = regex::Regex::new(r#"\.route\("([^"]+)",\s*([^\n]+)"#).unwrap();
        let handler = regex::Regex::new(r"\b(get|post|put|delete)\(").unwrap();
        let param = regex::Regex::new(r"[:*][a-z_]+").unwrap();
        let mut lines: Vec<String> = route
            .captures_iter(concat!(include_str!("app.rs"), include_str!("canary.rs"), include_str!("host_inventory/routes.rs"), include_str!("netconfig/routes.rs"), include_str!("updates/import.rs"), include_str!("updates/rules_bundle/routes.rs"), include_str!("vuln/import_routes.rs"), include_str!("packs/routes.rs"), include_str!("hardware_triage/routes.rs"), include_str!("iot/manual.rs"), include_str!("login_defense/routes.rs"), include_str!("password_policy.rs"), include_str!("rate_limit.rs"), include_str!("integrity_routes.rs"), include_str!("maintenance/plans.rs"), include_str!("maintenance/checks.rs"), include_str!("maintenance/assets.rs"), include_str!("maintenance/signals.rs"), include_str!("agent_shield/routes_guard.rs"), include_str!("agent_shield/routes_inventory.rs"), include_str!("agent_shield/routes_runs.rs"), include_str!("biomed/routes.rs"), include_str!("biomed/vulns.rs"), include_str!("cloud/routes.rs"), include_str!("housekeeping/mod.rs"), include_str!("iot/routes.rs"), include_str!("iot/routes_advice.rs"), include_str!("mcp/routes.rs"), include_str!("updates/routes.rs")))
            .flat_map(|c| {
                let (path, rest) = (c[1].to_string(), c[2].to_string());
                handler
                    .captures_iter(&rest)
                    .map(|m| {
                        let method: Method = m[1].to_uppercase().parse().unwrap();
                        let level = if requires_session(&path) { format!("{:?}", required_level(&method, &param.replace_all(&path, "1"))) } else { "Public".into() };
                        format!("{method} {path} {level}")
                    })
                    .collect::<Vec<_>>()
            })
            .collect();
        lines.sort();
        lines.dedup();
        let actual = lines.join("\n") + "\n";
        let listed = concat!(env!("CARGO_MANIFEST_DIR"), "/tests/route_levels.txt");
        if std::env::var_os("OMNIA_BLESS_ROUTE_LEVELS").is_some() {
            std::fs::write(listed, &actual).unwrap();
        }
        assert_eq!(std::fs::read_to_string(listed).unwrap_or_default(), actual, "route levels changed: review tests/route_levels.txt");
    }

    #[test]
    fn only_requests_made_by_the_user_count_as_activity() {
        assert!(counts_as_activity("/api/it-assets/devices", &HeaderMap::new()));
        assert!(counts_as_activity("/api/auth/session/keepalive", &HeaderMap::new()));
        assert!(counts_as_activity("/api/it-assets/devices", &headers(&[("x-omnia-background", "0")])));
        assert!(!counts_as_activity("/api/it-assets/devices", &headers(&[("x-omnia-background", "1")])));
        assert!(!counts_as_activity("/api/auth/session", &HeaderMap::new()));
        assert!(!counts_as_activity("/ws/it-assets", &HeaderMap::new()));
    }

    #[test]
    fn token_comes_only_from_the_cookie() {
        assert_eq!(session_token(&headers(&[("authorization", "Bearer abc")])), None);
        assert_eq!(session_token(&headers(&[("cookie", "theme=dark; omnia_session=xyz")])), Some("xyz".into()));
        assert_eq!(
            session_token(&headers(&[("authorization", "Bearer abc"), ("cookie", "omnia_session=xyz")])),
            Some("xyz".into())
        );
        assert_eq!(session_token(&headers(&[("cookie", "omnia_sessionx=1")])), None);
        assert_eq!(session_token(&HeaderMap::new()), None);
    }

    #[test]
    fn a_planted_session_cookie_is_never_used() {
        // security test 2026-11-17, B16: a sibling host or a narrower path sends its cookie first
        assert_eq!(session_token(&headers(&[("cookie", "omnia_session=planted; omnia_session=mine")])), None);
        assert_eq!(session_token(&headers(&[("cookie", "omnia_session=planted"), ("cookie", "omnia_session=mine")])), None);
        assert_eq!(session_token(&headers(&[("cookie", "omnia_session=same; omnia_session=same")])), Some("same".into()));
        assert_eq!(session_token(&headers(&[("cookie", "omnia_session=; omnia_session=mine")])), Some("mine".into()));
        // over HTTPS the __Host- cookie (only this host can set it) wins over any plain one
        assert_eq!(session_token(&headers(&[("cookie", "omnia_session=planted; __Host-omnia_session=mine")])), Some("mine".into()));
        assert_eq!(session_token(&headers(&[("cookie", "__Host-omnia_session=mine; omnia_session=a; omnia_session=b")])), Some("mine".into()));
        // a plain cookie of an earlier session still works (migration)
        assert_eq!(session_token(&headers(&[("cookie", "omnia_session=old")])), Some("old".into()));
        assert!(carries_session_cookie(&headers(&[("cookie", "omnia_session=a; omnia_session=b")])));
        assert!(carries_session_cookie(&headers(&[("cookie", "__Host-omnia_session=a")])));
        assert!(!carries_session_cookie(&headers(&[("cookie", "theme=dark; omnia_session=")])));
    }

    #[test]
    fn login_and_logout_cookies_follow_the_scheme() {
        let plain = login_cookies("tok", 60, false);
        assert_eq!(plain, ["omnia_session=tok; HttpOnly; Max-Age=60; Path=/; SameSite=lax"]);
        let secure = login_cookies("tok", 60, true);
        assert_eq!(secure[0], "__Host-omnia_session=tok; HttpOnly; Max-Age=60; Path=/; SameSite=lax; Secure");
        assert!(secure[1].starts_with("omnia_session=\"\"; expires=") && secure[1].ends_with("; Max-Age=0; Path=/; SameSite=lax; Secure"), "{}", secure[1]);
        assert_eq!(logout_cookies(false).len(), 1);
        assert!(!logout_cookies(false)[0].contains("Secure"));
        let out = logout_cookies(true);
        assert!(out[0].starts_with("omnia_session=\"\";") && out[1].starts_with("__Host-omnia_session=\"\";") && out.iter().all(|c| c.contains("Max-Age=0")));
    }

    #[test]
    fn wrong_shared_agent_tokens_block_the_source_for_the_minute() {
        let settings = Settings {
            project_root: ".".into(),
            db_path: ":memory:".into(),
            agent_token: "k".repeat(40),
            cors_origins: vec![],
            web_dir: ".".into(),
            lite: false,
            wol_broadcast: String::new(),
        };
        let right = "k".repeat(40);
        let attacker: IpAddr = "192.0.2.77".parse().unwrap();
        let other: IpAddr = "192.0.2.78".parse().unwrap();
        for n in 0..AGENT_TOKEN_FAILURES_PER_MINUTE {
            assert!(!agent_token_allowed(&settings, attacker, &headers(&[("x-server-token", &format!("guess-{n}"))])));
        }
        // past the limit even the right token is refused for this address, not for the others
        assert!(!agent_token_allowed(&settings, attacker, &headers(&[("x-server-token", &right)])));
        assert!(agent_token_allowed(&settings, other, &headers(&[("x-server-token", &right)])));
        // no token at all is not a guess
        assert!(!agent_token_allowed(&settings, other, &HeaderMap::new()));
        assert!(agent_token_allowed(&settings, other, &headers(&[("authorization", &format!("Bearer {right}"))])));
    }

    #[test]
    fn agent_token_is_compared_exactly() {
        let settings =
            Settings {
                project_root: ".".into(),
                db_path: ":memory:".into(),
                agent_token: "s3cret".into(),
                cors_origins: vec![],
                web_dir: ".".into(),
                lite: false,
                wol_broadcast: String::new(),
            };
        assert!(has_agent_token(&settings, &headers(&[("x-server-token", "s3cret")])));
        assert!(has_agent_token(&settings, &headers(&[("authorization", "Bearer s3cret")])));
        assert!(!has_agent_token(&settings, &headers(&[("x-server-token", "s3cre")])));
        let disabled = Settings { agent_token: String::new(), ..settings };
        assert!(!has_agent_token(&disabled, &headers(&[("x-server-token", "")])));
    }

    #[tokio::test]
    async fn the_local_console_needs_a_login() {
        let pool = sqlx::SqlitePool::connect_lazy("sqlite::memory:").unwrap();
        let strict = Settings {
            project_root: ".".into(),
            db_path: ":memory:".into(),
            agent_token: String::new(),
            cors_origins: vec![],
            web_dir: ".".into(),
            lite: false,
            wol_broadcast: String::new(),
        };
        let local: IpAddr = "127.0.0.1".parse().unwrap();
        let host = headers(&[("host", "127.0.0.1:8000")]);
        assert!(matches!(check(&pool, &strict, &Method::GET, "/api/users", local, &host).await, Access::Unauthenticated));
        // public paths stay open either way
        assert!(matches!(check(&pool, &strict, &Method::GET, "/api/setup/status", local, &host).await, Access::Allowed(None)));
    }
}
