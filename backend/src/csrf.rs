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
//! Clients that send neither header (endpoint agents, the Python server agent, the edge probe,
//! MCP clients, curl) are not browsers and are left to the session and token checks.
//! The `/api` writes also refuse the bodies an HTML form can send without a CORS preflight:
//! `application/x-www-form-urlencoded`, `text/plain`, and `multipart/form-data` outside the
//! routes that take a file.

use crate::auth_routes::detail;
use crate::context::AppContext;
use axum::extract::{Request, State};
use axum::http::{header, HeaderMap, Method, StatusCode};
use axum::middleware::Next;
use axum::response::Response;

/// The routes that take a file as `multipart/form-data`.
const UPLOAD_ROUTES: [&str; 3] = ["/api/system/backup/upload", "/api/security/scan-uploaded-files", "/api/fleet/assets/import-csv"];
/// `POST /api/agent-shield/agents/:id/versions` (an agent's archive)
const AGENT_VERSIONS: (&str, &str) = ("/api/agent-shield/agents/", "/versions");

pub async fn guard(State(ctx): State<AppContext>, request: Request, next: Next) -> Response {
    if changes_state(request.method()) {
        // HTTP/1.1 sends Host; an HTTP/2 request names the server in the URI instead
        let served = request
            .headers()
            .get(header::HOST)
            .and_then(|h| h.to_str().ok())
            .map(str::to_string)
            .or_else(|| request.uri().authority().map(|a| a.to_string()));
        if let Err(response) = check(&ctx.settings.cors_origins, served.as_deref(), request.uri().path(), request.headers()) {
            return response;
        }
    }
    next.run(request).await
}

fn changes_state(method: &Method) -> bool {
    matches!(*method, Method::POST | Method::PUT | Method::PATCH | Method::DELETE)
}

fn check(cors_origins: &[String], served: Option<&str>, path: &str, headers: &HeaderMap) -> Result<(), Response> {
    // a cookie write is trusted from this server's own pages only, never from a CORS origin
    let others: &[String] = if crate::access_control::carries_session_cookie(headers) { &[] } else { cors_origins };
    // Origin when the browser sends it, otherwise Referer; neither: not a browser
    if let Some(page) = headers.get(header::ORIGIN).or_else(|| headers.get(header::REFERER)) {
        let page = String::from_utf8_lossy(page.as_bytes());
        if !trusted(page.trim(), served, others) {
            tracing::warn!("cross-site request refused: {path} from page {}", page.chars().take(200).collect::<String>());
            return Err(detail(StatusCode::FORBIDDEN, "Cross-site request refused."));
        }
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

/// Whether the page is this server (same host and port as `served`, the request's Host, read
/// with the page's scheme for a missing port) or one of the configured CORS origins.
fn trusted(page: &str, served: Option<&str>, cors_origins: &[String]) -> bool {
    let Some((scheme, host, port)) = endpoint(page) else { return false };
    let same = |(_, h, p): (String, String, u16)| h == host && p == port;
    served.and_then(|s| endpoint(&format!("{scheme}://{s}"))).is_some_and(same) || cors_origins.iter().filter_map(|o| endpoint(o)).any(same)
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

    #[test]
    fn the_page_must_be_this_server_or_a_cors_origin() {
        let cases = [
            ("http://omnia.lan:8000", Some("omnia.lan:8000"), true),
            ("https://OMNIA.LAN:8000/x", Some("omnia.lan:8000"), true),
            ("https://192.0.2.251", Some("192.0.2.251"), true),
            ("http://192.0.2.251", Some("192.0.2.251"), true),
            ("https://192.0.2.251:8443", Some("192.0.2.251"), false),
            ("http://[::1]:8000", Some("[::1]:8000"), true),
            ("http://omnia.lan:9000", Some("omnia.lan:8000"), false),
            ("http://localhost:8080/page", Some("omnia.lan:8000"), true),
            ("http://evil.example", Some("omnia.lan:8000"), false),
            ("null", Some("omnia.lan:8000"), false),
            ("file:///etc/passwd", Some("omnia.lan:8000"), false),
            ("http://omnia.lan:8000", None, false),
        ];
        for (page, served, expected) in cases {
            assert_eq!(trusted(page, served, &cors()), expected, "{page} on {served:?}");
        }
    }

    #[test]
    fn a_cookie_write_from_a_cors_origin_is_refused() {
        let with = |pairs: &[(header::HeaderName, &str)]| {
            let mut headers = HeaderMap::new();
            for (name, value) in pairs {
                headers.insert(name.clone(), value.parse().unwrap());
            }
            headers
        };
        let served = Some("omnia.lan:8000");
        let cookie = (header::COOKIE, "omnia_session=abc");
        let from_cors = (header::ORIGIN, "http://localhost:8080");
        let from_self = (header::ORIGIN, "http://omnia.lan:8000");
        // security test 2026-11-17, M5: a page on a CORS origin cannot write with the user's cookie
        assert!(check(&cors(), served, "/api/calendar/schedule", &with(&[cookie.clone(), from_cors.clone()])).is_err());
        assert!(check(&cors(), served, "/api/calendar/schedule", &with(&[(header::COOKIE, "__Host-omnia_session=abc"), from_cors.clone()])).is_err());
        assert!(check(&cors(), served, "/api/calendar/schedule", &with(&[cookie, from_self])).is_ok());
        // without the cookie the request is authenticated otherwise (a token): the CORS origin may send it
        assert!(check(&cors(), served, "/api/calendar/schedule", &with(&[from_cors.clone(), (header::COOKIE, "theme=dark")])).is_ok());
        // nothing configured: only this server
        assert!(check(&[], served, "/api/calendar/schedule", &with(&[from_cors])).is_err());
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
