// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Salvatore Lombardo (TerraSource)
//! Two-step verification inside the first-run setup (session 4j).
//!
//! `POST /api/setup/two-factor {username, setup_code?}` (public, only while setup is open) hands
//! out a fresh TOTP secret for the future administrator: the secret as text, the `otpauth://` URI
//! and its QR code (drawn by `totp`, the same code as the enrolment at login), and `enrolment`, the
//! secret sealed with `secret_box` together with the username and an expiry. The QR carries the
//! secret for the authenticator app only: the route never receives the password.
//!
//! `POST /api/setup/initialize` then needs `totp_enrolment` and `totp_code`: the setup finishes
//! only with a valid 6-digit code of that secret ([`confirm`]), and the administrator is created
//! with 2FA already on (`two_factor::enrol_confirmed`), so the separate enrolment at the first
//! login does not come again.
//!
//! From another computer the route wants the installation code like the setup itself (same
//! brute-force counter), so a wrong code is told before the QR is scanned. Nothing is stored
//! before the setup finishes: an enrolment nobody completes simply expires.

use crate::context::AppContext;
use crate::firewall::client_ip;
use crate::setup_routes::{check_setup_code, is_initialized, refusal, sealed_refusal, valid_username};
use crate::totp;
use crate::validation::{optional, parse_body, required, text, Field};
use axum::body::Bytes;
use axum::extract::{ConnectInfo, State};
use axum::http::HeaderMap;
use axum::response::{IntoResponse, Response};
use axum::Json;
use serde_json::json;
use std::net::SocketAddr;

/// How long a QR handed out by the wizard stays usable.
pub const ENROLMENT_TTL_SECS: u64 = 30 * 60;
/// Marks (and versions) what is sealed in `enrolment`.
const TAG: &str = "omnia-setup-totp-v1";
/// The longest `enrolment` the setup accepts (a sealed payload is about 250 characters).
pub const ENROLMENT_MAX_CHARS: usize = 512;

const FIELDS: [Field; 2] = [required("username").max(64), optional("setup_code").max(64)];

/// A code checked against the wizard's secret: what the administrator's 2FA is created with.
#[derive(Debug, PartialEq)]
pub struct Confirmed {
    pub secret: Vec<u8>,
    /// the step of the accepted code: an older code is a replay at the first login
    pub step: u64,
}

/// The text sealed into `enrolment`.
fn payload(username: &str, expires_at: u64, secret: &[u8]) -> String {
    format!("{TAG}|{username}|{expires_at}|{}", totp::base32(secret))
}

/// The secret of a payload made for `username` and not expired at `now`.
fn parse_payload(plain: &str, username: &str, now: u64) -> Option<Vec<u8>> {
    let mut parts = plain.split('|');
    let (tag, user, expires, secret) = (parts.next()?, parts.next()?, parts.next()?, parts.next()?);
    if tag != TAG || parts.next().is_some() || user != username || expires.parse::<u64>().ok()? < now {
        return None;
    }
    totp::from_base32(secret).filter(|s| s.len() == totp::SECRET_BYTES)
}

/// Checks the wizard's code: `Err` carries the refusal code of the setup.
pub fn confirm(enrolment: &str, code: &str, username: &str, now: u64) -> Result<Confirmed, &'static str> {
    let (enrolment, code) = (enrolment.trim(), code.trim());
    if enrolment.is_empty() || code.is_empty() {
        return Err("totp_required");
    }
    let secret = crate::secret_box::open(enrolment).ok().and_then(|plain| parse_payload(&plain, username, now)).ok_or("totp_enrolment_invalid")?;
    let step = totp::matching_step(&secret, code, now).ok_or("totp_code_invalid")?;
    Ok(Confirmed { secret, step })
}

pub async fn enrolment(State(ctx): State<AppContext>, ConnectInfo(peer): ConnectInfo<SocketAddr>, headers: HeaderMap, body: Bytes) -> Response {
    let body = match parse_body(&body, &FIELDS) {
        Ok(body) => body,
        Err(response) => return response,
    };
    let ip = client_ip(peer.ip(), &headers);
    if is_initialized(&ctx.pool).await {
        return sealed_refusal(&ctx, &ip);
    }
    if !crate::access_control::is_local_console(peer.ip(), &headers) {
        if let Err(response) = check_setup_code(&ctx, &ip, &text(&body, "setup_code")) {
            return response;
        }
    }
    let username = text(&body, "username").trim().to_string();
    if !valid_username(&username) {
        return refusal("username_invalid");
    }
    let secret = totp::new_secret();
    let uri = totp::otpauth_uri(&username, &secret);
    let qr_svg = totp::qr_svg(&uri).unwrap_or_else(|e| {
        tracing::error!("setup QR code not drawn: {e}");
        String::new()
    });
    let token = crate::secret_box::seal(&payload(&username, totp::now_secs() + ENROLMENT_TTL_SECS, &secret));
    Json(json!({
        "secret": totp::base32(&secret),
        "otpauth_uri": uri,
        "qr_svg": qr_svg,
        "enrolment": token,
        "expires_in": ENROLMENT_TTL_SECS,
    }))
    .into_response()
}

#[cfg(test)]
mod tests {
    use super::*;

    const SECRET: &[u8] = b"12345678901234567890";

    #[test]
    fn a_payload_opens_only_for_its_user_before_it_expires() {
        let plain = payload("anna.rossi", 1_000, SECRET);
        assert_eq!(parse_payload(&plain, "anna.rossi", 1_000).as_deref(), Some(SECRET));
        assert_eq!(parse_payload(&plain, "anna.rossi", 1_001), None, "expired");
        assert_eq!(parse_payload(&plain, "boss", 10), None, "another username");
        assert_eq!(parse_payload(&plain.replace(TAG, "other-v1"), "anna.rossi", 10), None);
        assert_eq!(parse_payload(&format!("{plain}|x"), "anna.rossi", 10), None);
        assert_eq!(parse_payload(&payload("anna.rossi", 1_000, b"short"), "anna.rossi", 10), None, "a full-size secret only");
    }

    #[test]
    fn the_qr_holds_the_secret_and_never_the_password() {
        let uri = totp::otpauth_uri("anna.rossi", SECRET);
        assert!(uri.starts_with("otpauth://totp/") && uri.contains(&totp::base32(SECRET)));
        // the route reads no password: only the username and the secret make the URI
        assert!(FIELDS.iter().all(|field| field.name != "password"));
        assert!(!uri.contains("password") && !uri.to_lowercase().contains("pass"));
    }

    #[test]
    fn missing_parts_are_refused_before_any_check() {
        assert_eq!(confirm("", "123456", "anna", 0), Err("totp_required"));
        assert_eq!(confirm("sb1:x", " ", "anna", 0), Err("totp_required"));
    }
}
