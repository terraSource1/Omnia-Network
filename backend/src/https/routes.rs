// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Salvatore Lombardo (TerraSource)
//! Routes of the built-in HTTPS (session 4n B).
//!
//! - `GET /api/system/https` (Admin): state for the "HTTPS" card of Configurazione: on in Omnia,
//!   through a proxy, or off; the CA fingerprint and the expiry dates.
//! - `GET /api/system/https/ca.crt` (Admin): Omnia's local CA, to install on PCs and phones. The
//!   certificate is public, the route stays behind the login anyway.
//! - `GET /api/system/https/hint` (public): whether HTTPS is on in Omnia and on which port, for the
//!   "Unencrypted connection" notice of the login page (nothing else).

use super::{certs, request_is_direct_tls, status, Decision};
use axum::extract::ConnectInfo;
use axum::http::{header, HeaderMap, HeaderValue, StatusCode};
use axum::response::{IntoResponse, Response};
use axum::Json;
use serde_json::{json, Value};
use std::net::SocketAddr;

/// The page asking came through a trusted reverse proxy that answered in HTTPS.
fn through_https_proxy(peer: SocketAddr, headers: &HeaderMap) -> bool {
    crate::firewall::is_trusted_proxy(peer.ip())
        && headers.get("x-forwarded-proto").and_then(|v| v.to_str().ok()).is_some_and(|v| v.trim().eq_ignore_ascii_case("https"))
}

fn decision_name(decision: Decision) -> &'static str {
    match decision {
        Decision::OnByAddress => "on_by_address",
        Decision::OnForced => "on_forced",
        Decision::OffLoopback => "off_loopback",
        Decision::OffForced => "off_forced",
    }
}

/// `AB:CD:...` as certificate viewers print a fingerprint.
pub fn colon_hex(hex: &str) -> String {
    hex.as_bytes().chunks(2).map(|pair| String::from_utf8_lossy(pair).to_ascii_uppercase()).collect::<Vec<_>>().join(":")
}

/// The body of `GET /api/system/https` (`proxied`: the asking page came through an HTTPS proxy).
pub fn status_json(proxied: bool) -> Value {
    let Some(s) = status() else {
        return json!({ "state": "off", "decision": null, "port": null, "certificate": null, "ca": null, "error": null });
    };
    let state = if s.active() {
        "native"
    } else if s.error.is_some() {
        "error"
    } else if proxied {
        "proxy"
    } else {
        "off"
    };
    let certificate = s.info.as_ref().map(|i| {
        json!({
            "source": if i.source == certs::Source::Omnia { "omnia" } else { "user" },
            "not_after": i.cert_not_after,
            "names": i.names,
        })
    });
    let ca = s.info.as_ref().filter(|i| i.ca_pem.is_some()).map(|i| {
        json!({
            "sha256": i.ca_der_sha256.as_deref().map(colon_hex),
            "file_sha256": i.ca_sha256,
            "not_after": i.ca_not_after,
        })
    });
    json!({
        "state": state,
        "decision": decision_name(s.decision),
        "port": s.port,
        "certificate": certificate,
        "ca": ca,
        "error": s.error,
    })
}

/// `GET /api/system/https` (Admin).
pub async fn get_status(ConnectInfo(peer): ConnectInfo<SocketAddr>, headers: HeaderMap) -> Response {
    let proxied = through_https_proxy(peer, &headers);
    let mut body = status_json(proxied);
    body["request_https"] = json!(request_is_direct_tls() || proxied);
    Json(body).into_response()
}

/// `GET /api/system/https/ca.crt` (Admin): the local CA as a PEM file.
pub async fn ca_certificate() -> Response {
    let Some((pem, _)) = super::local_ca() else {
        return (StatusCode::NOT_FOUND, Json(json!({ "detail": "https_ca_not_available" }))).into_response();
    };
    let mut response = (StatusCode::OK, pem).into_response();
    let h = response.headers_mut();
    h.insert(header::CONTENT_TYPE, HeaderValue::from_static("application/x-x509-ca-cert"));
    h.insert(header::CONTENT_DISPOSITION, HeaderValue::from_static("attachment; filename=\"omnia-ca.crt\""));
    h.insert(header::CACHE_CONTROL, HeaderValue::from_static("no-store"));
    response
}

/// `GET /api/system/https/hint` (public): `{native, port}`.
pub async fn hint() -> Response {
    let s = status();
    let native = s.as_ref().is_some_and(|s| s.active());
    Json(json!({ "native": native, "port": s.filter(|_| native).map(|s| s.port) })).into_response()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn fingerprints_read_like_certificate_viewers_print_them() {
        assert_eq!(colon_hex("ab01ff"), "AB:01:FF");
    }
}
