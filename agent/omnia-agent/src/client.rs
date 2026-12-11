// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Salvatore Lombardo (TerraSource)
//! HTTP to the Omnia server (blocking, small: `ureq`). Every call carries the agent token; the
//! answer's status decides what the queue does with a message.

use crate::bundle::Envelope;
use crate::protocol::{self, TOKEN_HEADER};
use crate::queue::Sent;
use std::time::Duration;

const TIMEOUT: Duration = Duration::from_secs(30);
/// Bundle downloads may be large.
const RULES_TIMEOUT: Duration = Duration::from_secs(120);
const MAX_RESPONSE_BYTES: u64 = 32 * 1024 * 1024;
const ENROL_MAX_RESPONSE_BYTES: u64 = 64 * 1024;

pub struct Client {
    base: String,
    token: String,
    http: ureq::Agent,
}

/// What a status code means for a queued message.
pub fn classify(status: u16) -> Sent {
    match status {
        200..=299 => Sent::Delivered,
        401 | 403 => Sent::Unauthorized,
        400 | 404 | 405 | 413 | 422 => Sent::Rejected,
        429 | 500..=599 => Sent::Busy,
        _ => Sent::RetryLater,
    }
}

impl Client {
    /// `pin`: the server certificate's SHA-256; `ca_file`: private CA roots (see [`crate::tls`]).
    pub fn new(base: &str, token: &str, pin: Option<&str>, ca_file: Option<&std::path::Path>) -> Result<Client, String> {
        let ca = ca_file.map(crate::tls::load_ca_file).transpose()?;
        let http = crate::tls::agent_builder(TIMEOUT, pin, ca.as_deref())?.build();
        Ok(Client { base: base.trim_end_matches('/').to_string(), token: token.to_string(), http })
    }

    /// POSTs one JSON body; network errors are `RetryLater`.
    pub fn post(&self, route: &str, body: &serde_json::Value) -> Sent {
        let result = self.http.post(&format!("{}{route}", self.base)).set(TOKEN_HEADER, &self.token).send_json(body);
        match result {
            Ok(response) => classify(response.status()),
            Err(ureq::Error::Status(code, _)) => classify(code),
            Err(_) => Sent::RetryLater,
        }
    }

    /// Downloads the signed rule bundle (checked by the caller before any use).
    pub fn rules(&self) -> Result<Envelope, Sent> {
        let result = self.http.get(&format!("{}{}", self.base, protocol::ROUTE_RULES)).set(TOKEN_HEADER, &self.token).timeout(RULES_TIMEOUT).call();
        match result {
            Ok(response) => {
                let mut text = String::new();
                std::io::Read::read_to_string(&mut std::io::Read::take(response.into_reader(), MAX_RESPONSE_BYTES), &mut text).map_err(|_| Sent::RetryLater)?;
                serde_json::from_str(&text).map_err(|_| Sent::Rejected)
            }
            Err(ureq::Error::Status(code, _)) => Err(classify(code)),
            Err(_) => Err(Sent::RetryLater),
        }
    }
}

impl Client {
    /// The paths the server wants watched (FIM).
    pub fn fim_paths(&self) -> Result<protocol::FimPaths, Sent> {
        let result = self.http.get(&format!("{}{}", self.base, protocol::ROUTE_FIM_PATHS)).set(TOKEN_HEADER, &self.token).call();
        match result {
            Ok(response) => {
                let mut text = String::new();
                std::io::Read::read_to_string(&mut std::io::Read::take(response.into_reader(), MAX_RESPONSE_BYTES), &mut text).map_err(|_| Sent::RetryLater)?;
                serde_json::from_str(&text).map_err(|_| Sent::Rejected)
            }
            Err(ureq::Error::Status(code, _)) => Err(classify(code)),
            Err(_) => Err(Sent::RetryLater),
        }
    }
}

// agent updates from Omnia (session 20b-conn C, `update.rs`)
/// The update check's answer is a short JSON object.
const UPDATE_MAX_RESPONSE_BYTES: u64 = 64 * 1024;
/// A package download may take a while on a slow line.
const DOWNLOAD_TIMEOUT: Duration = Duration::from_secs(600);

impl Client {
    /// POSTs one JSON body and reads the JSON answer (64 KiB at most).
    pub fn post_for_answer(&self, route: &str, body: &serde_json::Value) -> Result<serde_json::Value, Sent> {
        let result = self.http.post(&format!("{}{route}", self.base)).set(TOKEN_HEADER, &self.token).send_json(body);
        match result {
            Ok(response) => {
                let mut text = String::new();
                std::io::Read::read_to_string(&mut std::io::Read::take(response.into_reader(), UPDATE_MAX_RESPONSE_BYTES), &mut text).map_err(|_| Sent::RetryLater)?;
                serde_json::from_str(&text).map_err(|_| Sent::Rejected)
            }
            Err(ureq::Error::Status(code, _)) => Err(classify(code)),
            Err(_) => Err(Sent::RetryLater),
        }
    }

    /// Downloads `path` (a path on the Omnia server, never another host) into memory: `max` bytes
    /// at most, a longer answer is refused.
    pub fn download(&self, path: &str, max: u64) -> Result<Vec<u8>, Sent> {
        if !path.starts_with('/') || path.starts_with("//") {
            return Err(Sent::Rejected);
        }
        let result = self.http.get(&format!("{}{path}", self.base)).set(TOKEN_HEADER, &self.token).timeout(DOWNLOAD_TIMEOUT).call();
        match result {
            Ok(response) => {
                let mut bytes = Vec::new();
                std::io::Read::read_to_end(&mut std::io::Read::take(response.into_reader(), max + 1), &mut bytes).map_err(|_| Sent::RetryLater)?;
                if bytes.len() as u64 > max {
                    return Err(Sent::Rejected);
                }
                Ok(bytes)
            }
            Err(ureq::Error::Status(code, _)) => Err(classify(code)),
            Err(_) => Err(Sent::RetryLater),
        }
    }
}
// end agent updates
// heartbeat hints and refused certificate (session 20m)
/// The heartbeat's answer is a short JSON object.
const HEARTBEAT_MAX_RESPONSE_BYTES: u64 = 16 * 1024;

/// What the server says is waiting for this agent (an older server sends neither: nothing to do).
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct Hints {
    /// A configuration change, token renewal or uninstall not yet fetched.
    pub config_pending: bool,
    /// An "update now" from the Admin.
    pub update_pending: bool,
}

impl Hints {
    pub fn from_answer(answer: &serde_json::Value) -> Hints {
        let flag = |name: &str| answer.get(name).and_then(serde_json::Value::as_bool).unwrap_or(false);
        Hints { config_pending: flag("config_pending"), update_pending: flag("update_pending") }
    }
}

/// A heartbeat's outcome: the status, the hints (2xx only) and whether the certificate was refused.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Heartbeat {
    pub sent: Sent,
    pub hints: Hints,
    pub certificate_refused: bool,
}

impl Client {
    /// POSTs the heartbeat and reads the hints in the answer.
    pub fn heartbeat(&self, body: &serde_json::Value) -> Heartbeat {
        let none = |sent| Heartbeat { sent, hints: Hints::default(), certificate_refused: false };
        match self.http.post(&format!("{}{}", self.base, protocol::ROUTE_HEARTBEAT)).set(TOKEN_HEADER, &self.token).send_json(body) {
            Ok(response) => {
                let sent = classify(response.status());
                let mut text = String::new();
                let _ = std::io::Read::read_to_string(&mut std::io::Read::take(response.into_reader(), HEARTBEAT_MAX_RESPONSE_BYTES), &mut text);
                let answer = serde_json::from_str(&text).unwrap_or(serde_json::Value::Null);
                let hints = if sent == Sent::Delivered { Hints::from_answer(&answer) } else { Hints::default() };
                Heartbeat { sent, hints, certificate_refused: false }
            }
            Err(ureq::Error::Status(code, _)) => none(classify(code)),
            Err(e) => Heartbeat { certificate_refused: crate::tls::is_certificate_refused(&e), ..none(Sent::RetryLater) },
        }
    }
}

#[cfg(test)]
mod heartbeat_tests {
    use super::*;

    #[test]
    fn missing_or_odd_hints_mean_nothing_to_do() {
        assert_eq!(Hints::from_answer(&serde_json::json!({ "status": "success", "agent_id": 3, "server_time": 1.0 })), Hints::default());
        assert_eq!(Hints::from_answer(&serde_json::Value::Null), Hints::default());
        assert_eq!(Hints::from_answer(&serde_json::json!({ "config_pending": "yes", "update_pending": 1 })), Hints::default());
        let both = Hints::from_answer(&serde_json::json!({ "config_pending": true, "update_pending": true }));
        assert!(both.config_pending && both.update_pending);
    }

    #[test]
    fn an_unreachable_server_is_not_a_refused_certificate() {
        let client = Client::new("http://127.0.0.1:9", "oat_x", None, None).unwrap();
        let beat = client.heartbeat(&serde_json::json!({}));
        assert_eq!((beat.sent, beat.certificate_refused, beat.hints), (Sent::RetryLater, false, Hints::default()));
    }
}
// end heartbeat hints
// central configuration and token renewal (session 20b-conn B)
impl Client {
    /// The signed configuration (checked by the caller before any use; small: 64 KiB at most).
    pub fn config(&self) -> Result<crate::remote::Envelope, Sent> {
        let result = self.http.get(&format!("{}{}", self.base, crate::remote::ROUTE_CONFIG)).set(TOKEN_HEADER, &self.token).call();
        match result {
            Ok(response) => {
                let mut text = String::new();
                let cap = crate::remote::MAX_DOCUMENT_BYTES as u64 * 2;
                std::io::Read::read_to_string(&mut std::io::Read::take(response.into_reader(), cap), &mut text).map_err(|_| Sent::RetryLater)?;
                serde_json::from_str(&text).map_err(|_| Sent::Rejected)
            }
            Err(ureq::Error::Status(code, _)) => Err(classify(code)),
            Err(_) => Err(Sent::RetryLater),
        }
    }

    /// POSTs one JSON body and returns the status code (None: the server was not reached).
    pub fn post_status(&self, route: &str, body: &serde_json::Value) -> Option<u16> {
        match self.http.post(&format!("{}{route}", self.base)).set(TOKEN_HEADER, &self.token).send_json(body) {
            Ok(response) => Some(response.status()),
            Err(ureq::Error::Status(code, _)) => Some(code),
            Err(_) => None,
        }
    }

    /// Every later request carries `token` (a renewed token, already saved by the caller).
    pub fn set_token(&mut self, token: &str) {
        self.token = token.to_string();
    }
}

/// The enrolment request. `previous_token`: the token of the agent this install replaces (still in
/// its folder when the install command runs again), the proof that lets Omnia retire that agent's
/// row; the one-time code stays the only authorisation.
pub fn enrol_body(code: &str, hostname: &str, previous_token: Option<&str>) -> serde_json::Value {
    let mut body = serde_json::json!({ "code": code, "hostname": hostname, "os": std::env::consts::OS, "version": crate::AGENT_VERSION });
    if let Some(token) = previous_token.map(str::trim).filter(|t| !t.is_empty()) {
        body["previous_token"] = serde_json::Value::from(token);
    }
    body
}

/// The answer to an enrolment: the new token and what Omnia did with the earlier agent's token.
#[derive(Debug, PartialEq)]
pub struct Enrolled {
    pub token: String,
    pub agent_id: Option<i64>,
    /// the earlier agent Omnia retired because this enrolment presented its token
    pub replaced_agent: Option<i64>,
    /// `None`: no earlier token was sent (or an older Omnia did not say); `Some(false)`: sent, but no
    /// active agent of this OS holds it
    pub previous_token_matched: Option<bool>,
}

/// The first 12 hex characters of the token's SHA-256: names a token in messages (Omnia stores
/// the same hash) without showing it.
pub fn token_fingerprint(token: &str) -> String {
    use sha2::Digest;
    hex::encode(sha2::Sha256::digest(token.trim().as_bytes()))[..12].to_string()
}

pub fn parse_enrol_answer(value: &serde_json::Value) -> Result<Enrolled, String> {
    let token = value["token"].as_str().map(str::to_string).ok_or_else(|| "no token in the answer".to_string())?;
    Ok(Enrolled { token, agent_id: value["agent_id"].as_i64(), replaced_agent: value["replaced_agent"].as_i64(), previous_token_matched: value["previous_token_matched"].as_bool() })
}

/// One line for the installer's output: the new agent and, after a re-install, whether Omnia
/// retired the earlier registration.
pub fn enrolment_report(enrolled: &Enrolled) -> String {
    let agent = enrolled.agent_id.map(|id| format!("agent {id}")).unwrap_or_else(|| "agent".to_string());
    match (enrolled.replaced_agent, enrolled.previous_token_matched) {
        (Some(old), _) => format!("Omnia registered this PC as {agent} and retired the earlier registration (agent {old})"),
        (None, Some(false)) => format!("Omnia registered this PC as {agent}; the earlier token matched no active agent, so no earlier registration was retired"),
        _ => format!("Omnia registered this PC as {agent}"),
    }
}

/// The error text for a refused enrolment. An invalid code usually means something else was pasted
/// into OMNIA_ENROL_CODE (the sudo password, for example), so the message says what the code looks like.
pub fn refusal_message(status: u16, detail: &str) -> String {
    let plain = format!("enrolment refused ({status} {detail})");
    if detail == "enrolment_code_invalid" {
        format!("{plain}: check OMNIA_ENROL_CODE: the one-time code from Omnia > Endpoint (Admin) has 24 characters in four groups of six (ABCDEF-GHIJKL-...), is used once and expires; create a new one if in doubt")
    } else {
        plain
    }
}

/// `POST /api/endpoint/enrol` with a one-time code: returns the agent token and the server's report.
/// `ca`: private CA roots (see [`crate::tls::load_ca_file`]); `previous_token`: see [`enrol_body`].
pub fn enrol(base: &str, pin: Option<&str>, ca: Option<&[rustls::pki_types::CertificateDer<'static>]>, code: &str, hostname: &str, previous_token: Option<&str>) -> Result<Enrolled, String> {
    let body = enrol_body(code, hostname, previous_token);
    let http = crate::tls::agent_builder(TIMEOUT, pin, ca)?.build();
    match http.post(&format!("{}{}", base.trim_end_matches('/'), protocol::ROUTE_ENROL)).send_json(body) {
        Ok(response) => {
            // the answer is a short JSON object: read 64 KiB at most
            let mut text = String::new();
            std::io::Read::read_to_string(&mut std::io::Read::take(response.into_reader(), ENROL_MAX_RESPONSE_BYTES), &mut text).map_err(|e| format!("answer not readable: {e}"))?;
            let value: serde_json::Value = serde_json::from_str(&text).map_err(|e| format!("answer not readable: {e}"))?;
            parse_enrol_answer(&value)
        }
        Err(ureq::Error::Status(code, response)) => {
            let detail = response.into_json::<serde_json::Value>().ok().and_then(|v| v["detail"].as_str().map(str::to_string)).unwrap_or_default();
            Err(refusal_message(code, &detail))
        }
        Err(e) => Err(format!("server not reachable: {e}")),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn an_invalid_enrolment_code_gets_a_hint_about_the_code() {
        let message = refusal_message(401, "enrolment_code_invalid");
        assert!(message.starts_with("enrolment refused (401 enrolment_code_invalid): check OMNIA_ENROL_CODE"), "{message}");
        assert!(message.contains("24 characters in four groups of six"));
    }

    #[test]
    fn other_refusals_keep_the_plain_message() {
        assert_eq!(refusal_message(429, "rate_limited"), "enrolment refused (429 rate_limited)");
        assert_eq!(refusal_message(403, ""), "enrolment refused (403 )");
    }

    #[test]
    fn status_codes_decide_retry_or_drop() {
        assert_eq!(classify(200), Sent::Delivered);
        assert_eq!(classify(401), Sent::Unauthorized);
        assert_eq!(classify(403), Sent::Unauthorized);
        assert_eq!(classify(422), Sent::Rejected);
        assert_eq!(classify(429), Sent::Busy);
        assert_eq!(classify(503), Sent::Busy, "agents or log collection switched off: keep the results");
        assert_eq!(classify(500), Sent::Busy);
    }

    #[test]
    fn the_enrolment_carries_the_previous_token_only_when_there_is_one() {
        let first = enrol_body("ABCD-EFGH", "pc-1", None);
        assert_eq!((first["code"].as_str(), first["hostname"].as_str()), (Some("ABCD-EFGH"), Some("pc-1")));
        assert_eq!(first["os"].as_str(), Some(std::env::consts::OS));
        assert!(first.get("previous_token").is_none(), "a first install sends no token");
        assert!(enrol_body("ABCD-EFGH", "pc-1", Some("  ")).get("previous_token").is_none());
        let again = enrol_body("ABCD-EFGH", "pc-1", Some("oat_old\n"));
        assert_eq!(again["previous_token"].as_str(), Some("oat_old"), "the earlier agent's token is the proof");
    }

    #[test]
    fn the_enrolment_answer_says_whether_the_earlier_agent_was_retired() {
        let replaced = parse_enrol_answer(&serde_json::json!({"status": "success", "agent_id": 5, "token": "oat_n", "replaced_agent": 4, "previous_token_matched": true})).unwrap();
        assert_eq!(replaced, Enrolled { token: "oat_n".into(), agent_id: Some(5), replaced_agent: Some(4), previous_token_matched: Some(true) });
        assert!(enrolment_report(&replaced).contains("as agent 5 and retired the earlier registration (agent 4)"));
        let unmatched = parse_enrol_answer(&serde_json::json!({"agent_id": 6, "token": "oat_n", "replaced_agent": null, "previous_token_matched": false})).unwrap();
        assert!(enrolment_report(&unmatched).contains("matched no active agent"));
        // an older Omnia answers only the token
        let old = parse_enrol_answer(&serde_json::json!({"token": "oat_n"})).unwrap();
        assert_eq!(enrolment_report(&old), "Omnia registered this PC as agent");
        assert!(parse_enrol_answer(&serde_json::json!({"agent_id": 1})).is_err());
    }

    #[test]
    fn a_token_is_named_by_its_hash_prefix_only() {
        let fp = token_fingerprint("oat_abc\n");
        assert_eq!(fp.len(), 12);
        assert_eq!(fp, token_fingerprint("oat_abc"), "the stored token is trimmed, like the one sent");
        assert!(!fp.contains("oat_"));
    }

    #[test]
    fn an_unreachable_server_keeps_messages_for_later() {
        // nothing listens on port 9 of loopback
        let client = Client::new("http://127.0.0.1:9", "oat_x", None, None).unwrap();
        assert_eq!(client.post(protocol::ROUTE_HEARTBEAT, &serde_json::json!({})), Sent::RetryLater);
        assert!(matches!(client.rules(), Err(Sent::RetryLater)));
    }
}
