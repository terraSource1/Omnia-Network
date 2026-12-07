// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Salvatore Lombardo (TerraSource)
//! The request checks Python's `create_app` (src/main.py) wraps around every HTTP route,
//! applied in the same order to the routes Rust serves: scanner-probe and tethering
//! detection, then the WAF, then the security headers on the response.

use crate::access_control;
use crate::context::AppContext;
use crate::server_msg::Msg;
use crate::threats::NewThreat;
use axum::body::Body;
use axum::extract::{ConnectInfo, Request, State};
use axum::http::{header, HeaderMap, HeaderName, HeaderValue, StatusCode};
use axum::middleware::Next;
use axum::response::{IntoResponse, Response};
use axum::Json;
use percent_encoding::percent_decode_str;
use regex::Regex;
use ipnet::IpNet;
use std::net::{IpAddr, Ipv6Addr, SocketAddr};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{LazyLock, RwLock};

const SCANNER_TOOLS: [&str; 5] = ["nmap", "masscan", "nikto", "zgrab", "sqlmap"];

// Patterns of `WebApplicationFirewall` in src/core/security.py
static PATH_TRAVERSAL: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"(?i)(\.\./|\.\.\\|%2e%2e%2f|%2e%2e/|\.\.%2f)").unwrap());
static SQLI: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"(?i)(\b(union\s+select|select\s+.*\s+from|insert\s+into|drop\s+table|update\s+.*\s+set)\b|'(\s*or\s*'1'\s*=\s*'1'|\s*or\s*1\s*=\s*1|;--))").unwrap()
});
static CMD_INJECTION: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"(?i)([;&|`]\s*(sh|bash|curl|wget|nc|netcat|ncat|python|perl|whoami|cat\s+/etc/|rm\s+-rf)|(\$\([a-zA-Z0-9_\-\s]+\))|(`[a-zA-Z0-9_\-\s]+`))").unwrap()
});
static XSS: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"(?i)(<script\b|javascript:\s*|onload\s*=|onerror\s*=|document\.cookie)").unwrap());

/// Reverse proxies whose `X-Forwarded-For` is believed (`OMNIA_TRUSTED_PROXY`, set by
/// [`set_trusted_proxies`] from `Settings::load`). Process-wide because [`client_ip`] is called
/// from many places without the app context. Empty (the default): the header is never read.
static TRUSTED_PROXIES: RwLock<Vec<IpNet>> = RwLock::new(Vec::new());
/// The warning about a header from an untrusted loopback peer is logged once per process.
static UNTRUSTED_HEADER_WARNED: AtomicBool = AtomicBool::new(false);

/// `OMNIA_TRUSTED_PROXY`: IP addresses or CIDR networks separated by commas or spaces
/// (e.g. `127.0.0.1` for Caddy on this machine, `127.0.0.1, ::1`, `10.0.0.0/30`). The valid
/// entries and the ones that are not.
pub fn parse_trusted_proxies(spec: &str) -> (Vec<IpNet>, Vec<String>) {
    let mut nets = Vec::new();
    let mut invalid = Vec::new();
    for entry in spec.split(|c: char| c == ',' || c.is_whitespace()).filter(|e| !e.is_empty()) {
        match entry.parse::<IpNet>().ok().or_else(|| entry.parse::<IpAddr>().ok().map(IpNet::from)) {
            Some(net) => nets.push(net.trunc()),
            None => invalid.push(entry.to_string()),
        }
    }
    (nets, invalid)
}

/// Replaces the trusted proxies (see [`parse_trusted_proxies`]); invalid entries are logged and skipped.
pub fn set_trusted_proxies(spec: &str) {
    let (nets, invalid) = parse_trusted_proxies(spec);
    if !invalid.is_empty() {
        tracing::warn!("OMNIA_TRUSTED_PROXY: entries that are not an IP address or network ignored: {invalid:?}");
    }
    if !nets.is_empty() {
        tracing::info!("X-Forwarded-For is read only from the trusted proxies {nets:?}");
    }
    *TRUSTED_PROXIES.write().unwrap_or_else(|e| e.into_inner()) = nets;
}

/// Whether a ban may also go into this host's firewall: false once a trusted proxy is configured,
/// since a client address may then come from `X-Forwarded-For` (security test 2026-11-16, B1).
/// Omnia's own refusal of a banned address applies either way.
pub fn host_firewall_bans_allowed() -> bool {
    TRUSTED_PROXIES.read().unwrap_or_else(|e| e.into_inner()).is_empty()
}

/// The client address of a request whose trusted proxy named none that can be believed in
/// `X-Forwarded-For` (not an address, unreadable bytes, a loopback or unspecified address): one
/// shared address of the IPv6 discard prefix (RFC 6666). Unlike the proxy's own address it is never
/// exempt from limits and bans (security test 2026-11-17, info on `firewall.rs`).
pub const UNKNOWN_CLIENT: IpAddr = IpAddr::V6(Ipv6Addr::new(0x100, 0, 0, 0, 0, 0, 0, 0));

/// The client address: from a trusted proxy (`OMNIA_TRUSTED_PROXY`) the last `X-Forwarded-For`
/// entry, the one that proxy appended, when it is a usable IP address, else [`UNKNOWN_CLIENT`];
/// otherwise the peer. The header of any other peer (a LAN client, a local process) is ignored.
pub fn client_ip(peer: IpAddr, headers: &HeaderMap) -> String {
    let trusted = TRUSTED_PROXIES.read().unwrap_or_else(|e| e.into_inner());
    client_ip_with(peer, headers, &trusted).to_string()
}

/// Whether `peer` is one of the trusted reverse proxies (`OMNIA_TRUSTED_PROXY`): only then are its
/// forwarding headers (`X-Forwarded-For`, `X-Forwarded-Proto`) believed.
pub fn is_trusted_proxy(peer: IpAddr) -> bool {
    let trusted = TRUSTED_PROXIES.read().unwrap_or_else(|e| e.into_inner());
    is_trusted_with(peer, &trusted)
}

fn is_trusted_with(peer: IpAddr, trusted: &[IpNet]) -> bool {
    let peer = peer.to_canonical();
    trusted.iter().any(|net| net.contains(&peer))
}

fn client_ip_with(peer: IpAddr, headers: &HeaderMap, trusted: &[IpNet]) -> IpAddr {
    let peer = peer.to_canonical();
    let lines = headers.get_all("x-forwarded-for");
    if lines.iter().next().is_none() {
        return peer;
    }
    if !is_trusted_with(peer, trusted) {
        if peer.is_loopback() && !UNTRUSTED_HEADER_WARNED.swap(true, Ordering::Relaxed) {
            tracing::warn!("X-Forwarded-For from {peer} ignored: not a trusted proxy. Behind a reverse proxy on this machine set OMNIA_TRUSTED_PROXY=127.0.0.1 in .env");
        }
        return peer;
    }
    // bytes that are not UTF-8 are read leniently: the entry the proxy appended stays readable
    // (an unreadable line must not fall back to the proxy's own, exempt, address)
    let lines: Vec<String> = lines.iter().map(|v| String::from_utf8_lossy(v.as_bytes()).into_owned()).collect();
    let last = lines.iter().flat_map(|v| v.split(',')).map(str::trim).filter(|v| !v.is_empty()).last();
    match last.and_then(|v| v.parse::<IpAddr>().ok()).map(|ip| ip.to_canonical()) {
        // loopback and 0.0.0.0 are exempt from bans: never taken from a header
        Some(ip) if !ip.is_loopback() && !ip.is_unspecified() => ip,
        _ => UNKNOWN_CLIENT,
    }
}

fn unquote(text: &str) -> String {
    percent_decode_str(text).decode_utf8_lossy().into_owned()
}

/// `WebApplicationFirewall.inspect_request(path, query)`; `path` is already decoded
/// once, as Starlette's `request.url.path`.
pub fn waf_violation(path: &str, query: &str) -> Option<&'static str> {
    let decoded_path = unquote(path);
    let decoded_query = unquote(query);
    let combined = format!("{decoded_path} ? {decoded_query}");
    if PATH_TRAVERSAL.is_match(path) || PATH_TRAVERSAL.is_match(&decoded_path) {
        Some("Path Traversal / Directory Climbing Attack")
    } else if CMD_INJECTION.is_match(&combined) {
        Some("Remote Command Injection (RCE) Exploit")
    } else if SQLI.is_match(&combined) {
        Some("SQL Injection Exploit Pattern")
    } else if XSS.is_match(&decoded_query) {
        Some("Cross-Site Scripting (XSS) Attack Vector")
    } else {
        None
    }
}

pub async fn request_guard(
    State(ctx): State<AppContext>,
    ConnectInfo(peer): ConnectInfo<SocketAddr>,
    req: Request,
    next: Next,
) -> Response {
    let ip = client_ip(peer.ip(), req.headers());
    let path = unquote(req.uri().path());
    let query = req.uri().query().unwrap_or("").to_string();
    let user_agent = req.headers().get(header::USER_AGENT).and_then(|v| v.to_str().ok()).unwrap_or("").to_string();

    if SCANNER_TOOLS.iter().any(|tool| user_agent.to_lowercase().contains(tool)) {
        ctx.threats
            .record_quietly(NewThreat {
                threat_type: "AGGRESSIVE_PORT_SCAN".into(),
                source_ip: ip.clone(),
                details: format!("Automatisierte Nmap/Security Probe auf Pfad {path} erkannt (User-Agent: {user_agent})"),
                details_msg: Some(Msg::new("firewall.scanner_probe").with("path", path.as_str()).with("agent", user_agent.as_str())),
                severity: "HIGH".into(),
                ..Default::default()
            })
            .await;
    }
    ctx.threats.inspect_rogue_tethering(&ip, &user_agent).await;

    // the WAF has a switch (self_defense_traps.rs), read from memory
    if ctx.traps.waf_enabled(&ctx.pool).await && !ctx.threats.is_safe_target(Some(&ip), None).await.0 {
        if let Some(reason) = waf_violation(&path, &query) {
            ctx.audit.record("WAF_BLOCKED", &format!("Threat={reason} on {path}?{query}"), &ip);
            ctx.threats
                .record_quietly(NewThreat {
                    threat_type: "WEB_EXPLOIT_ATTEMPT".into(),
                    source_ip: ip.clone(),
                    details: format!("🚨 Omnia WAF hat Exploit abgewehrt: {reason} auf Pfad '{path}'."),
                    details_msg: Some(Msg::new("firewall.waf_blocked").with("reason", reason.to_string()).with("path", path.as_str())),
                    severity: "CRITICAL".into(),
                    ..Default::default()
                })
                .await;
            // Returned before the security-header layer, as in Python
            let body = serde_json::json!({
                "error": "Forbidden: Request blocked by Omnia WAF Security Core",
                "violation": reason,
                "client_ip": ip,
            });
            return (StatusCode::FORBIDDEN, Json(body)).into_response();
        }
    }

    let mut response = next.run(req).await;
    add_security_headers(&path, &mut response);
    response
}

/// `add_security_headers` in src/main.py.
pub fn add_security_headers(path: &str, response: &mut Response<Body>) {
    let headers = response.headers_mut();
    let set = |headers: &mut HeaderMap, name: &'static str, value: &'static str| {
        headers.insert(name, HeaderValue::from_static(value));
    };
    set(headers, "x-content-type-options", "nosniff");
    set(headers, "x-frame-options", "DENY");
    set(headers, "x-xss-protection", "1; mode=block");
    set(headers, "referrer-policy", "strict-origin-when-cross-origin");
    set(headers, "permissions-policy", "camera=(), microphone=(self), geolocation=(), payment=()");
    set(headers, "cross-origin-opener-policy", "same-origin");
    set(
        headers,
        "content-security-policy",
        // No inline <style> elements: the hashes are the three blocks vendor/3d-force-graph.min.js injects,
        // plus the empty one it appends before filling it (checked by backend/tests/test_inline_styles.js);
        // no style attributes either (session 4n): computed styles go through the CSSOM (js/core_dyn_style.js).
        concat!(
            "default-src 'self'; script-src 'self'; style-src 'self'; ",
            "style-src-elem 'self' 'sha256-0/4q5IwejFb2zgHlQwwtwmGHS8ZbXE1kmz/TkRFlZ7M=' ",
            "'sha256-9xjtvxMT1ApHlgn9ohbh2FNfvK5Tqtzy94BjfXBeMSY=' 'sha256-yfc2FhpkFR0EAy3T+zDsaAFGXSP9B3ELNvaJKDzNhkk=' ",
            "'sha256-47DEQpj8HBSa+/TImW+5JCeuQeRkm5NMpJWZG3hSuFU='; ",
            "style-src-attr 'none'; font-src 'self' data:; img-src 'self' data: blob:; ",
            "connect-src 'self' ws: wss:; object-src 'none'; base-uri 'self'; form-action 'self'; frame-ancestors 'none';"
        ),
    );
    if ["/login.html", "/api/login", "/api/login/2fa", "/api/logout", "/"].contains(&path) {
        set(headers, "cache-control", "no-store, no-cache, must-revalidate, max-age=0");
        set(headers, "pragma", "no-cache");
        set(headers, "expires", "0");
    } else if !path.starts_with("/api/") && !headers.contains_key(header::CACHE_CONTROL) {
        set(headers, "cache-control", "no-cache");
    }
}

/// `SessionAuthMiddleware` for the HTTP routes Rust serves (innermost layer).
pub async fn require_access(
    State(ctx): State<AppContext>,
    ConnectInfo(peer): ConnectInfo<SocketAddr>,
    mut req: Request,
    next: Next,
) -> Response {
    if req.method() == axum::http::Method::OPTIONS {
        return next.run(req).await;
    }
    let path = req.uri().path().to_string();
    match access_control::check(&ctx.pool, &ctx.settings, req.method(), &path, peer.ip(), req.headers()).await {
        // the session's site scope (session 10): handlers of filtered routes read it, others refuse it
        access_control::Access::Allowed(session) => match crate::scope::gate(&ctx, req.method(), &path, session.as_ref()).await {
            Ok(scope) => {
                req.extensions_mut().insert(scope);
                next.run(req).await
            }
            Err(refusal) => refusal,
        },
        access_control::Access::Unauthenticated => {
            let body = Json(serde_json::json!({ "detail": "Sessione non autenticata o scaduta. Effettuare il login." }));
            (StatusCode::UNAUTHORIZED, [(header::WWW_AUTHENTICATE, "Bearer")], body).into_response()
        }
        access_control::Access::Expired => {
            let body = Json(serde_json::json!({ "detail": "Session expired" }));
            (StatusCode::UNAUTHORIZED, [(header::WWW_AUTHENTICATE, "Bearer"), (HeaderName::from_static("x-omnia-session"), "expired")], body).into_response()
        }
        access_control::Access::Forbidden => {
            let body = Json(serde_json::json!({ "detail": "Permessi insufficienti per questa operazione." }));
            (StatusCode::FORBIDDEN, body).into_response()
        }
        access_control::Access::AreaNotAllowed(area) => {
            (StatusCode::FORBIDDEN, Json(serde_json::json!({ "detail": "area_not_allowed", "area": area }))).into_response()
        }
        access_control::Access::TwoFactorRequired => {
            (StatusCode::FORBIDDEN, Json(serde_json::json!({ "detail": "two_factor_required" }))).into_response()
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn xff(lines: &[&'static str]) -> HeaderMap {
        let mut headers = HeaderMap::new();
        for line in lines {
            headers.append("x-forwarded-for", HeaderValue::from_static(line));
        }
        headers
    }

    #[test]
    fn client_ip_reads_forwarded_for_only_from_a_trusted_proxy() {
        let ip = |s: &str| s.parse::<IpAddr>().unwrap();
        let (proxy, _) = parse_trusted_proxies("127.0.0.1");
        let headers = xff(&["203.0.113.9, 192.168.50.40"]);
        // no trusted proxy: the header of a loopback peer is ignored
        assert_eq!(client_ip_with(ip("127.0.0.1"), &headers, &[]), ip("127.0.0.1"));
        // the trusted proxy: the last entry (the one it appended)
        assert_eq!(client_ip_with(ip("127.0.0.1"), &headers, &proxy), ip("192.168.50.40"));
        assert_eq!(client_ip_with(ip("::ffff:127.0.0.1"), &headers, &proxy), ip("192.168.50.40"));
        assert_eq!(client_ip_with(ip("127.0.0.1"), &xff(&["192.168.50.40", "192.168.50.41"]), &proxy), ip("192.168.50.41"));
        assert_eq!(client_ip_with(ip("127.0.0.1"), &xff(&["::ffff:192.168.50.42"]), &proxy), ip("192.168.50.42"));
        // not an IP address: an unknown client, never an earlier entry nor the (exempt) proxy
        for junk in ["192.168.50.40, <script>", "unknown", "192.168.50.40:5000", ", "] {
            assert_eq!(client_ip_with(ip("127.0.0.1"), &xff(&[junk]), &proxy), UNKNOWN_CLIENT, "{junk}");
        }
        // loopback and unspecified addresses are exempt from bans: never believed from the header
        for exempt in ["127.0.0.1", "127.8.9.1", "0.0.0.0", "::1", "::", "::ffff:127.0.0.1", "192.168.50.40, 127.0.0.1"] {
            assert_eq!(client_ip_with(ip("127.0.0.1"), &xff(&[exempt]), &proxy), UNKNOWN_CLIENT, "{exempt}");
        }
        assert!(!UNKNOWN_CLIENT.is_loopback() && !UNKNOWN_CLIENT.is_unspecified());
        // other peers: the header is ignored
        assert_eq!(client_ip_with(ip("127.0.0.2"), &headers, &proxy), ip("127.0.0.2"));
        assert_eq!(client_ip_with(ip("192.168.50.9"), &headers, &proxy), ip("192.168.50.9"));
        assert_eq!(client_ip_with(ip("127.0.0.1"), &HeaderMap::new(), &proxy), ip("127.0.0.1"));
        // the public function: no proxy configured in the lib tests
        assert_eq!(client_ip(ip("127.0.0.1"), &headers), "127.0.0.1");
    }

    #[test]
    fn a_forwarded_for_line_that_is_not_utf8_never_falls_back_to_the_proxy() {
        let ip = |s: &str| s.parse::<IpAddr>().unwrap();
        let (proxy, _) = parse_trusted_proxies("127.0.0.1");
        let mut headers = HeaderMap::new();
        // the client's own bytes, then the address the proxy appended on the same line
        headers.append("x-forwarded-for", HeaderValue::from_bytes(b"\xff\xfe, 198.51.100.23").unwrap());
        assert_eq!(client_ip_with(ip("127.0.0.1"), &headers, &proxy), ip("198.51.100.23"));
        let mut headers = HeaderMap::new();
        headers.append("x-forwarded-for", HeaderValue::from_bytes(b"\xff\xfe").unwrap());
        assert_eq!(client_ip_with(ip("127.0.0.1"), &headers, &proxy), UNKNOWN_CLIENT);
        let mut headers = HeaderMap::new();
        headers.append("x-forwarded-for", HeaderValue::from_static("198.51.100.24"));
        headers.append("x-forwarded-for", HeaderValue::from_bytes(b"\xff").unwrap());
        assert_eq!(client_ip_with(ip("127.0.0.1"), &headers, &proxy), UNKNOWN_CLIENT, "never an earlier line");
        assert!(is_trusted_with(ip("::ffff:127.0.0.1"), &proxy) && !is_trusted_with(ip("127.0.0.2"), &proxy));
    }

    #[test]
    fn trusted_proxies_take_addresses_and_networks() {
        let (nets, invalid) = parse_trusted_proxies(" 127.0.0.1, ::1 10.0.0.7/30,proxy.lan ,");
        let shown: Vec<String> = nets.iter().map(ToString::to_string).collect();
        assert_eq!(shown, ["127.0.0.1/32", "::1/128", "10.0.0.4/30"]);
        assert_eq!(invalid, ["proxy.lan"]);
        assert!(parse_trusted_proxies("").0.is_empty());
        let peer = "10.0.0.6".parse::<IpAddr>().unwrap();
        assert_eq!(client_ip_with(peer, &xff(&["192.168.50.50"]), &nets), "192.168.50.50".parse::<IpAddr>().unwrap());
    }

    #[test]
    fn the_csp_keeps_forms_on_omnia() {
        let mut response = Response::new(Body::empty());
        add_security_headers("/", &mut response);
        let csp = response.headers()["content-security-policy"].to_str().unwrap();
        assert!(csp.contains("form-action 'self';"), "{csp}");
    }

    // Expected values computed with src.core.security.waf.inspect_request on the same input
    #[test]
    fn waf_matches_python_decisions() {
        let cases: &[(&str, &str, Option<&str>)] = &[
            ("/api/download/../../etc/shadow", "", Some("Path Traversal / Directory Climbing Attack")),
            ("/api/x/%2e%2e%2fsecret", "", Some("Path Traversal / Directory Climbing Attack")),
            ("/api/system", "ip=127.0.0.1;%20cat%20/etc/passwd", Some("Remote Command Injection (RCE) Exploit")),
            ("/api/system", "cmd=$(whoami)", Some("Remote Command Injection (RCE) Exploit")),
            ("/api/search", "param=admin'%20OR%201=1;--", Some("SQL Injection Exploit Pattern")),
            ("/api/search", "q=union%20select%20password%20from%20users", Some("SQL Injection Exploit Pattern")),
            ("/api/search", "q=%3Cscript%3Ealert(1)%3C/script%3E", Some("Cross-Site Scripting (XSS) Attack Vector")),
            ("/api/it-assets/devices", "search=printer&reparto=IT", None),
            ("/api/login", "", None),
            ("/api/search", "q=select%20a%20b", None),
        ];
        for (path, query, expected) in cases {
            assert_eq!(waf_violation(path, query), *expected, "{path}?{query}");
        }
    }
}
