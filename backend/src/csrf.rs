// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Salvatore Lombardo (TerraSource)
//! Cross-site request guard (security test 2026-11-16, B2). `SameSite=Lax` keeps the session
//! cookie away from other sites, but not from a "same-site" page: another port of this host, a
//! sibling intranet name, `localhost:8080`. A browser names the page that makes a request in
//! `Origin` (or at least in `Referer`), so a state-changing request from a page that is neither
//! this server is refused. Host and port are compared, not the scheme: behind the HTTPS proxy the
//! Host has no port and the page is `https://` on 443.
//! A write that carries the session cookie is accepted from this server's own pages only: the
//! configured CORS origins (`CORS_ORIGINS`, none by default) may read with credentials and send
//! writes authenticated otherwise (a token), never a cookie write (security test 2026-11-17, M5:
//! with `localhost:8080` trusted by default, any program on that port could act as the user).
//! A write that carries the session cookie must name its page: neither `Origin` nor `Referer`
//! is refused (threat model 2026-12-10, T-015), as a browser always sends `Origin` on a write.
//! Clients without the cookie that send neither header (endpoint agents, the Python server agent,
//! the edge probe, MCP clients, curl) authenticate with a token and are left to its check.
//! Behind a trusted reverse proxy (`OMNIA_TRUSTED_PROXY`) the address the browser used is the
//! proxy's `X-Forwarded-Host` and `X-Forwarded-Proto`; from any other peer those are ignored.
//! The `/api` writes also refuse the bodies an HTML form can send without a CORS preflight:
//! `application/x-www-form-urlencoded`, `text/plain`, and `multipart/form-data` outside the
//! routes that take a file.

use crate::auth_routes::detail;
use crate::context::AppContext;
use axum::extract::{ConnectInfo, Request, State};
use axum::http::{header, HeaderMap, Method, StatusCode, Uri};
use axum::middleware::Next;
use axum::response::Response;
use std::net::{IpAddr, SocketAddr};

/// The routes that take a file as `multipart/form-data`.
const UPLOAD_ROUTES: [&str; 3] = ["/api/system/backup/upload", "/api/security/scan-uploaded-files", "/api/fleet/assets/import-csv"];
/// `POST /api/agent-shield/agents/:id/versions` (an agent's archive)
const AGENT_VERSIONS: (&str, &str) = ("/api/agent-shield/agents/", "/versions");

pub async fn guard(State(ctx): State<AppContext>, ConnectInfo(peer): ConnectInfo<SocketAddr>, request: Request, next: Next) -> Response {
    if changes_state(request.method()) {
        let served = Served::of(peer.ip(), request.headers(), request.uri());
        if let Err(response) = check(&ctx.settings.cors_origins, &served, request.uri().path(), request.headers()) {
            return response;
        }
    }
    next.run(request).await
}

/// The address the browser sent the request to: host (and port) and, when known, the scheme.
#[derive(Debug, Clone, PartialEq)]
pub struct Served {
    authority: Option<String>,
    /// Known on Omnia's own TLS and from a trusted proxy; otherwise the page's scheme is assumed.
    scheme: Option<&'static str>,
}

impl Served {
    /// From the request: a trusted proxy's `X-Forwarded-Host` and `X-Forwarded-Proto`, else the
    /// Host (HTTP/1.1) or the URI's authority (HTTP/2).
    pub fn of(peer: IpAddr, headers: &HeaderMap, uri: &Uri) -> Self {
        Self::read(crate::firewall::is_trusted_proxy(peer), crate::https::request_is_direct_tls(), headers, uri)
    }

    fn read(trusted_proxy: bool, direct_tls: bool, headers: &HeaderMap, uri: &Uri) -> Self {
        let first = |name: &str| {
            let value = headers.get(name)?.to_str().ok()?.split(',').next()?.trim();
            (!value.is_empty()).then(|| value.to_string())
        };
        let forwarded_host = if trusted_proxy { first("x-forwarded-host") } else { None };
        let authority = forwarded_host.or_else(|| first(header::HOST.as_str())).or_else(|| uri.authority().map(|a| a.to_string()));
        let forwarded_proto = if trusted_proxy { first("x-forwarded-proto").map(|p| p.to_ascii_lowercase()) } else { None };
        let scheme = match forwarded_proto.as_deref() {
            Some("https") => Some("https"),
            Some("http") => Some("http"),
            _ if direct_tls => Some("https"),
            _ => None,
        };
        Self { authority, scheme }
    }
}

/// The page that made the request: `Origin`, or `Referer` when the browser sent no `Origin`.
fn page_of(headers: &HeaderMap) -> Option<String> {
    let page = headers.get(header::ORIGIN).or_else(|| headers.get(header::REFERER))?;
    Some(String::from_utf8_lossy(page.as_bytes()).trim().to_string())
}

/// The WebSocket handshake (`/ws/it-assets`): its page must be this server, never a CORS origin,
/// and a handshake that names no page is refused (T-015): every browser sends `Origin` on it.
pub fn websocket_page_allowed(served: &Served, headers: &HeaderMap) -> bool {
    match page_of(headers) {
        Some(page) if trusted(&page, served, &[]) => true,
        page => {
            let shown = page.map(|p| p.chars().take(200).collect::<String>()).unwrap_or_else(|| "none".into());
            tracing::warn!("WebSocket handshake refused: page {shown}");
            false
        }
    }
}

fn changes_state(method: &Method) -> bool {
    matches!(*method, Method::POST | Method::PUT | Method::PATCH | Method::DELETE)
}

fn check(cors_origins: &[String], served: &Served, path: &str, headers: &HeaderMap) -> Result<(), Response> {
    // a cookie write is trusted from this server's own pages only, never from a CORS origin
    let cookie = crate::access_control::carries_session_cookie(headers);
    let others: &[String] = if cookie { &[] } else { cors_origins };
    match page_of(headers) {
        Some(page) if !trusted(&page, served, others) => {
            tracing::warn!("cross-site request refused: {path} from page {}", page.chars().take(200).collect::<String>());
            return Err(detail(StatusCode::FORBIDDEN, "Cross-site request refused."));
        }
        // a browser names its page on every write: a cookie write without one is not trusted (T-015)
        None if cookie => {
            tracing::warn!("request with the session cookie refused: {path} names no page (no Origin or Referer)");
            return Err(detail(StatusCode::FORBIDDEN, "Cross-site request refused: the request names no page (Origin)."));
        }
        _ => {}
    }
    if path.starts_with("/api/") && form_body(headers, path) {
        return Err(detail(StatusCode::UNSUPPORTED_MEDIA_TYPE, "Unsupported Content-Type: send JSON."));
    }
    Ok(())
}

/// `(scheme, host, port)` of an http(s) URL, the port filled in from the scheme.
fn endpoint(url: &str) -> Option<(String, String, u16)> {
    let url = url::Url::parse(url).ok()?;
    if !matches!(url.scheme(), "http" | "https") {
        return None;
    }
    Some((url.scheme().to_string(), url.host_str()?.to_ascii_lowercase(), url.port_or_known_default()?))
}

/// Whether the page is this server (same host and port as `served`, with the served scheme when
/// known, else the page's, for a missing port) or one of the configured CORS origins.
fn trusted(page: &str, served: &Served, cors_origins: &[String]) -> bool {
    let Some((scheme, host, port)) = endpoint(page) else { return false };
    let same = |(_, h, p): (String, String, u16)| h == host && p == port;
    let this_server = match (&served.authority, served.scheme) {
        (None, _) => false,
        (Some(_), Some(known)) if known != scheme => false,
        (Some(authority), known) => endpoint(&format!("{}://{authority}", known.map_or(scheme.as_str(), |k| k))).is_some_and(same),
    };
    this_server || cors_origins.iter().filter_map(|o| endpoint(o)).any(same)
}

/// A body type a plain HTML form can send, on a route that does not take it.
fn form_body(headers: &HeaderMap, path: &str) -> bool {
    let Some(value) = headers.get(header::CONTENT_TYPE) else { return false };
    let media = String::from_utf8_lossy(value.as_bytes()).split(';').next().unwrap_or_default().trim().to_ascii_lowercase();
    match media.as_str() {
        "application/x-www-form-urlencoded" | "text/plain" => true,
        "multipart/form-data" => !takes_upload(path),
        _ => false,
    }
}

fn takes_upload(path: &str) -> bool {
    let agent_version = path
        .strip_prefix(AGENT_VERSIONS.0)
        .and_then(|rest| rest.strip_suffix(AGENT_VERSIONS.1))
        .is_some_and(|id| !id.is_empty() && !id.contains('/'));
    UPLOAD_ROUTES.contains(&path) || agent_version
}

#[cfg(test)]
mod tests {
    use super::*;

    fn cors() -> Vec<String> {
        vec!["http://localhost:8080".into(), "not a url".into()]
    }

    /// What a direct request names: its Host, the scheme left to the page.
    fn direct(host: &str) -> Served {
        Served { authority: Some(host.into()), scheme: None }
    }

    fn with(pairs: &[(&str, &str)]) -> HeaderMap {
        let mut headers = HeaderMap::new();
        for (name, value) in pairs {
            headers.append(header::HeaderName::from_bytes(name.as_bytes()).unwrap(), value.parse().unwrap());
        }
        headers
    }

    #[test]
    fn the_page_must_be_this_server_or_a_cors_origin() {
        let none = Served { authority: None, scheme: None };
        let cases = [
            ("http://omnia.lan:8000", direct("omnia.lan:8000"), true),
            ("https://OMNIA.LAN:8000/x", direct("omnia.lan:8000"), true),
            ("https://192.0.2.251", direct("192.0.2.251"), true),
            ("http://192.0.2.251", direct("192.0.2.251"), true),
            ("https://192.0.2.251:8443", direct("192.0.2.251"), false),
            ("http://[::1]:8000", direct("[::1]:8000"), true),
            ("http://omnia.lan:9000", direct("omnia.lan:8000"), false),
            ("http://localhost:8080/page", direct("omnia.lan:8000"), true),
            ("http://evil.example", direct("omnia.lan:8000"), false),
            ("null", direct("omnia.lan:8000"), false),
            ("file:///etc/passwd", direct("omnia.lan:8000"), false),
            ("http://omnia.lan:8000", none, false),
            // a known scheme (own TLS, trusted proxy) must match the page's
            ("https://192.0.2.251", Served { authority: Some("192.0.2.251".into()), scheme: Some("https") }, true),
            ("http://192.0.2.251:443", Served { authority: Some("192.0.2.251".into()), scheme: Some("https") }, false),
            ("http://192.0.2.251", Served { authority: Some("192.0.2.251".into()), scheme: Some("https") }, false),
        ];
        for (page, served, expected) in cases {
            assert_eq!(trusted(page, &served, &cors()), expected, "{page} on {served:?}");
        }
    }

    #[test]
    fn the_forwarded_address_is_believed_only_from_a_trusted_proxy() {
        let uri: Uri = "/api/x".parse().unwrap();
        let caddy = with(&[("host", "127.0.0.1:8000"), ("x-forwarded-host", "192.0.2.251"), ("x-forwarded-proto", "https")]);
        // Caddy on this machine, configured as trusted: the browser's address
        let proxied = Served::read(true, false, &caddy, &uri);
        assert_eq!(proxied, Served { authority: Some("192.0.2.251".into()), scheme: Some("https") });
        assert!(trusted("https://192.0.2.251", &proxied, &[]));
        assert!(!trusted("http://127.0.0.1:8000", &proxied, &[]));
        // the same headers from any other peer are ignored: the Host counts
        let ignored = Served::read(false, false, &caddy, &uri);
        assert_eq!(ignored, direct("127.0.0.1:8000"));
        assert!(!trusted("https://192.0.2.251", &ignored, &[]));
        // a trusted proxy that sends no X-Forwarded-Host: its Host (Caddy passes the browser's)
        let host_only = Served::read(true, false, &with(&[("host", "192.0.2.251"), ("x-forwarded-proto", "https")]), &uri);
        assert!(trusted("https://192.0.2.251", &host_only, &[]));
        // Omnia's own TLS, and HTTP/2 without a Host
        let tls = Served::read(false, true, &with(&[("host", "omnia.lan:8000")]), &uri);
        assert!(trusted("https://omnia.lan:8000", &tls, &[]) && !trusted("http://omnia.lan:8000", &tls, &[]));
        let h2 = Served::read(false, false, &HeaderMap::new(), &"https://omnia.lan:8000/api/x".parse().unwrap());
        assert_eq!(h2, direct("omnia.lan:8000"));
    }

    #[test]
    fn a_cookie_write_from_a_cors_origin_is_refused() {
        let served = direct("omnia.lan:8000");
        let cookie = ("cookie", "omnia_session=abc");
        let from_cors = ("origin", "http://localhost:8080");
        let from_self = ("origin", "http://omnia.lan:8000");
        // security test 2026-11-17, M5: a page on a CORS origin cannot write with the user's cookie
        assert!(check(&cors(), &served, "/api/calendar/schedule", &with(&[cookie, from_cors])).is_err());
        assert!(check(&cors(), &served, "/api/calendar/schedule", &with(&[("cookie", "__Host-omnia_session=abc"), from_cors])).is_err());
        assert!(check(&cors(), &served, "/api/calendar/schedule", &with(&[cookie, from_self])).is_ok());
        // without the cookie the request is authenticated otherwise (a token): the CORS origin may send it
        assert!(check(&cors(), &served, "/api/calendar/schedule", &with(&[from_cors, ("cookie", "theme=dark")])).is_ok());
        // nothing configured: only this server
        assert!(check(&[], &served, "/api/calendar/schedule", &with(&[from_cors])).is_err());
    }

    #[test]
    fn a_cookie_write_must_name_its_page() {
        let served = direct("omnia.lan:8000");
        // T-015: the session cookie without Origin or Referer is refused
        assert!(check(&[], &served, "/api/x", &with(&[("cookie", "omnia_session=abc")])).is_err());
        assert!(check(&[], &served, "/api/x", &with(&[("cookie", "__Host-omnia_session=abc")])).is_err());
        // Referer when the browser sent no Origin
        assert!(check(&[], &served, "/api/x", &with(&[("cookie", "omnia_session=abc"), ("referer", "http://omnia.lan:8000/index.html")])).is_ok());
        // a token client (no session cookie) sends neither header
        assert!(check(&[], &served, "/api/x", &HeaderMap::new()).is_ok());
        assert!(check(&[], &served, "/api/x", &with(&[("authorization", "Bearer t"), ("cookie", "theme=dark")])).is_ok());
    }

    #[test]
    fn a_websocket_handshake_must_come_from_this_server() {
        let served = direct("omnia.lan:8000");
        assert!(websocket_page_allowed(&served, &with(&[("origin", "http://omnia.lan:8000")])));
        assert!(websocket_page_allowed(&served, &with(&[("referer", "http://omnia.lan:8000/")])));
        assert!(!websocket_page_allowed(&served, &HeaderMap::new()), "no page named");
        assert!(!websocket_page_allowed(&served, &with(&[("origin", "http://evil.example")])));
        assert!(!websocket_page_allowed(&served, &with(&[("origin", "http://omnia.lan:9000")])));
    }

    #[test]
    fn form_types_are_refused_except_files_on_upload_routes() {
        let with = |value: &str| {
            let mut headers = HeaderMap::new();
            headers.insert(header::CONTENT_TYPE, value.parse().unwrap());
            headers
        };
        assert!(form_body(&with("application/x-www-form-urlencoded"), "/api/x"));
        assert!(form_body(&with("Text/Plain; charset=UTF-8"), "/api/x"));
        assert!(form_body(&with("multipart/form-data; boundary=a"), "/api/x"));
        assert!(!form_body(&with("multipart/form-data; boundary=a"), "/api/system/backup/upload"));
        assert!(form_body(&with("multipart/form-data; boundary=a"), "/api/system/branding/logo"), "no logo upload any more");
        assert!(!form_body(&with("multipart/form-data; boundary=a"), "/api/agent-shield/agents/7/versions"));
        assert!(form_body(&with("multipart/form-data; boundary=a"), "/api/agent-shield/agents/7/x/versions"));
        assert!(form_body(&with("text/plain"), "/api/system/backup/upload"));
        assert!(!form_body(&with("application/json"), "/api/x"));
        assert!(!form_body(&with("application/octet-stream"), "/api/updates/packs/import"));
        assert!(!form_body(&HeaderMap::new(), "/api/x"));
    }
}
