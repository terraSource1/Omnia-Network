// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Salvatore Lombardo (TerraSource)
//! Plain HTTP from another machine while the built-in HTTPS is on (session 4n B).
//!
//! - `GET`/`HEAD` of a page or file (not `/api/`, not `/ws`, not `/mcp`): `308` to the same address
//!   with `https://` on the same port, the Host checked like the agent scripts check it
//!   (`agent_install::valid_host`), else `400`.
//! - `/api/` stays served in plain HTTP, so agents and probes installed with an `http://` address
//!   keep working, except the routes that receive a password or another secret ([`requires_https`]):
//!   `403 {"code": "https_required"}`, before the body is read.
//! - Loopback clients (this machine, a local reverse proxy, the tests) are never sent here.

use axum::body::Body;
use axum::http::{header, HeaderMap, HeaderValue, Method, StatusCode, Uri};
use axum::response::{IntoResponse, Response};
use axum::Json;

/// Routes refused in plain HTTP for every method but GET/HEAD/OPTIONS: the path itself or anything
/// below it. Each one receives a password, a second factor, a recovery key or another secret, or
/// answers with one (MCP tokens, invite links).
pub const HTTPS_ONLY_WRITES: [&str; 20] = [
    // sign-in, second factor, re-authentication, own password
    "/api/login",
    "/api/auth/verify-password",
    "/api/auth/me/password",
    "/api/auth/2fa",
    // first start (the Administrator's password) and the rescue key
    "/api/setup",
    // invite links: the invited person's password and 2FA; new invites carry the link token
    "/api/invite",
    "/api/user-invites",
    // accounts created or changed with a password by an Administrator
    "/api/users",
    // stored credentials: SMTP, SSH, network devices, SNMP, WinRM, cloud, Wazuh
    "/api/notifications/email",
    "/api/host-inventory/ssh-hosts",
    "/api/host-inventory/ssh-settings",
    "/api/netconfig/devices",
    "/api/netconfig/settings",
    "/api/snmp/devices",
    "/api/snmp/settings",
    "/api/winrm/hosts",
    "/api/winrm/settings",
    "/api/cloud/accounts",
    "/api/logs/wazuh",
    // MCP access tokens are shown once in the answer
    "/api/mcp/tokens",
];

/// The JSON code of the refusal (the pages translate it).
pub const HTTPS_REQUIRED: &str = "https_required";

fn under(path: &str, prefix: &str) -> bool {
    path == prefix || path.strip_prefix(prefix).is_some_and(|rest| rest.starts_with('/'))
}

/// True when `method path` must not travel in plain HTTP.
pub fn requires_https(method: &Method, path: &str) -> bool {
    let path = path.trim_end_matches('/');
    let reads = matches!(*method, Method::GET | Method::HEAD | Method::OPTIONS);
    !reads && HTTPS_ONLY_WRITES.iter().any(|prefix| under(path, prefix))
}

/// Served in plain HTTP as they are: the API, the WebSocket and the MCP endpoint.
fn is_api(path: &str) -> bool {
    under(path, "/api") || under(path, "/ws") || under(path, "/mcp")
}

fn refused() -> Response {
    let body = serde_json::json!({
        "detail": "HTTPS required: open Omnia with its https:// address.",
        "code": HTTPS_REQUIRED,
    });
    (StatusCode::FORBIDDEN, Json(body)).into_response()
}

fn bad_host() -> Response {
    (StatusCode::BAD_REQUEST, Json(serde_json::json!({ "detail": "invalid_host" }))).into_response()
}

/// `https://<host>:<port><path?query>` for a Host header Omnia accepts (port 443 left out).
pub fn https_location(host: &str, port: u16, uri: &Uri) -> Option<String> {
    let host = host.trim();
    if !crate::agent_install::valid_host(host) {
        return None;
    }
    let name = if host.starts_with('[') {
        &host[..=host.find(']')?]
    } else {
        host.rsplit_once(':').map_or(host, |(name, _)| name)
    };
    let target = uri.path_and_query().map_or("/", |pq| pq.as_str());
    let target = if target.starts_with('/') { target } else { "/" };
    // `//evil` would make the location protocol-relative to another host
    let target = if target.starts_with("//") { "/" } else { target };
    let port = if port == 443 { String::new() } else { format!(":{port}") };
    Some(format!("https://{name}{port}{target}"))
}

/// The answer to a plain HTTP request from another machine while HTTPS is on, or None to serve it.
pub fn plain_http_answer(method: &Method, uri: &Uri, headers: &HeaderMap, port: u16) -> Option<Response<Body>> {
    let path = uri.path();
    if is_api(path) {
        return requires_https(method, path).then(refused);
    }
    if !matches!(*method, Method::GET | Method::HEAD) {
        return None;
    }
    let host = headers.get(header::HOST).and_then(|v| v.to_str().ok()).unwrap_or_default();
    let Some(location) = https_location(host, port, uri) else { return Some(bad_host()) };
    let Ok(value) = HeaderValue::from_str(&location) else { return Some(bad_host()) };
    let mut response = StatusCode::PERMANENT_REDIRECT.into_response();
    response.headers_mut().insert(header::LOCATION, value);
    response.headers_mut().insert(header::CACHE_CONTROL, HeaderValue::from_static("no-store"));
    Some(response)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn host(h: &str) -> HeaderMap {
        let mut headers = HeaderMap::new();
        headers.insert(header::HOST, HeaderValue::from_str(h).unwrap());
        headers
    }

    #[test]
    fn pages_are_redirected_to_https_on_the_same_port() {
        let uri: Uri = "/index.html?x=1".parse().unwrap();
        let answer = plain_http_answer(&Method::GET, &uri, &host("192.0.2.4:8000"), 8000).unwrap();
        assert_eq!(answer.status(), StatusCode::PERMANENT_REDIRECT);
        assert_eq!(answer.headers()[header::LOCATION], "https://192.0.2.4:8000/index.html?x=1");
        let root = plain_http_answer(&Method::HEAD, &"/".parse().unwrap(), &host("omnia.lan"), 8000).unwrap();
        assert_eq!(root.headers()[header::LOCATION], "https://omnia.lan:8000/", "a Host without port: the listening port");
        let v6 = plain_http_answer(&Method::GET, &"/login.html".parse().unwrap(), &host("[fd00::5]:8000"), 8000).unwrap();
        assert_eq!(v6.headers()[header::LOCATION], "https://[fd00::5]:8000/login.html");
        assert_eq!(https_location("omnia.lan", 443, &"/a".parse().unwrap()).unwrap(), "https://omnia.lan/a");
    }

    #[test]
    fn a_bad_host_gets_400_and_never_a_redirect() {
        for bad in ["evil.com/x", "a b", "omnia.lan:99999", "", "x\"y"] {
            let answer = plain_http_answer(&Method::GET, &"/".parse().unwrap(), &host(bad), 8000).unwrap();
            assert_eq!(answer.status(), StatusCode::BAD_REQUEST, "{bad}");
        }
        assert_eq!(plain_http_answer(&Method::GET, &"/".parse().unwrap(), &HeaderMap::new(), 8000).unwrap().status(), StatusCode::BAD_REQUEST);
    }

    #[test]
    fn the_api_stays_plain_except_the_password_routes() {
        let lan = host("192.0.2.4:8000");
        let plain = |m: Method, p: &str| plain_http_answer(&m, &p.parse().unwrap(), &lan, 8000).map(|r| r.status());
        assert_eq!(plain(Method::POST, "/api/server/telemetry-push"), None, "old agents keep working");
        assert_eq!(plain(Method::GET, "/api/status"), None);
        assert_eq!(plain(Method::GET, "/ws/live"), None);
        assert_eq!(plain(Method::POST, "/api/login"), Some(StatusCode::FORBIDDEN));
        assert_eq!(plain(Method::POST, "/api/login/2fa"), Some(StatusCode::FORBIDDEN));
        assert_eq!(plain(Method::POST, "/api/setup/initialize"), Some(StatusCode::FORBIDDEN));
        assert_eq!(plain(Method::POST, "/api/invite/accept"), Some(StatusCode::FORBIDDEN));
        assert_eq!(plain(Method::PUT, "/api/auth/me/password/"), Some(StatusCode::FORBIDDEN));
        assert_eq!(plain(Method::PUT, "/api/users/mario"), Some(StatusCode::FORBIDDEN));
        assert_eq!(plain(Method::GET, "/api/users"), None, "reads carry no password");
        assert_eq!(plain(Method::PUT, "/api/auth/me/language"), None);
        assert_eq!(plain(Method::POST, "/api/usersx"), None, "a prefix is a whole path segment");
        assert_eq!(plain(Method::POST, "/index.html"), None, "only GET and HEAD of pages move");
    }

    #[test]
    fn the_refusal_names_its_code() {
        let answer = plain_http_answer(&Method::POST, &"/api/login".parse().unwrap(), &HeaderMap::new(), 8000).unwrap();
        assert_eq!(answer.status(), StatusCode::FORBIDDEN);
        let body = futures_body(answer);
        assert!(body.contains("\"code\":\"https_required\""), "{body}");
    }

    fn futures_body(response: Response) -> String {
        let bytes = tokio::runtime::Builder::new_current_thread().build().unwrap().block_on(axum::body::to_bytes(response.into_body(), 4096)).unwrap();
        String::from_utf8_lossy(&bytes).into_owned()
    }

    #[test]
    fn a_protocol_relative_target_never_leaves_the_host() {
        assert_eq!(https_location("omnia.lan:8000", 8000, &"//evil.example/x".parse().unwrap()).unwrap(), "https://omnia.lan:8000/");
    }
}
