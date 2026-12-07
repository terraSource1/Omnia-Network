// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Salvatore Lombardo (TerraSource)
//! Optional Wazuh connector: reads the alerts a Wazuh indexer already holds
//! (`POST <url>/wazuh-alerts-*/_search`, HTTP Basic over HTTPS) and imports them as
//! `log_events` (origin `wazuh`, rule id `wazuh.<number>`). No Wazuh code is in Omnia and nothing
//! is sent to Wazuh but the search. Off by default; `OMNIA_WAZUH=off` (or `OMNIA_LOGS=off`) stops it.
//!
//! Settings row `wazuh_connector` in `system_settings`: URL (https only, host and port, no path),
//! user, password sealed with `secret_box` (never returned: `{"set": true}`), optional SHA-256
//! fingerprint of the indexer's certificate (pinned: then only that certificate is accepted,
//! the usual case for a self-signed indexer; without it the public roots are used).
//!
//! Anti-SSRF like `service_checks`: the host is resolved once, every address must pass
//! `service_checks::address_allowed` (no loopback, link-local/metadata, multicast...), the
//! connection is pinned to those addresses, no proxy, no redirects, 15 s, at most 1 MiB of answer
//! (512 KiB in Lite), 200 alerts per run (100 in Lite). Alert text is attacker data: cleaned and
//! capped; only the numeric level decides the severity. Wazuh alerts are not counted for the
//! brute-force threat (Wazuh has its own rules for that).

use super::store::{self, NewEvent, Origin};
use super::{clean, MAX_FIELD_CHARS};
use crate::context::AppContext;
use crate::secret_box;
use crate::service_checks::{resolve_pinned, Policy};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use sqlx::SqlitePool;
use std::net::IpAddr;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, LazyLock};
use std::time::Duration;

pub const KEY: &str = "wazuh_connector";
pub const DEFAULT_PORT: u16 = 9200;
const MAX_URL_CHARS: usize = 253;
const MAX_USER_CHARS: usize = 128;
const MAX_PASSWORD_CHARS: usize = 256;
const MAX_BODY: usize = 1024 * 1024;
const MAX_ALERTS: usize = 200;
const TOTAL_TIMEOUT: Duration = Duration::from_secs(15);
const CONNECT_TIMEOUT: Duration = Duration::from_secs(5);
const TICK: Duration = Duration::from_secs(60);
const FIRST_LOOKBACK: &str = "now-1h";
const INDEX_PATH: &str = "/wazuh-alerts-*/_search";

pub static WAKE: LazyLock<tokio::sync::Notify> = LazyLock::new(tokio::sync::Notify::new);

pub fn limits(lite: bool) -> (usize, usize) {
    if lite { (MAX_BODY / 2, MAX_ALERTS / 2) } else { (MAX_BODY, MAX_ALERTS) }
}

#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
pub struct WazuhSettings {
    #[serde(default)]
    pub enabled: bool,
    #[serde(default)]
    pub url: String,
    #[serde(default)]
    pub username: String,
    #[serde(default)]
    pub password_enc: String,
    /// 64 lowercase hex characters, or empty.
    #[serde(default)]
    pub fingerprint: String,
    #[serde(default = "default_interval")]
    pub interval_minutes: i64,
    /// RFC 3339 time of the newest imported alert.
    #[serde(default)]
    pub cursor: String,
    #[serde(default)]
    pub last_run: f64,
    #[serde(default)]
    pub last_status: String,
    #[serde(default)]
    pub imported_total: i64,
}

fn default_interval() -> i64 {
    5
}

/// The parts of a valid URL: (host, port).
pub fn parse_url(url: &str) -> Result<(String, u16), &'static str> {
    if url.len() > MAX_URL_CHARS {
        return Err("bad_url");
    }
    let parsed = reqwest::Url::parse(url.trim()).map_err(|_| "bad_url")?;
    let path_ok = matches!(parsed.path(), "" | "/");
    if parsed.scheme() != "https" || !parsed.username().is_empty() || parsed.password().is_some() || parsed.query().is_some() || parsed.fragment().is_some() || !path_ok {
        return Err("bad_url");
    }
    let host = parsed.host_str().ok_or("bad_url")?.trim_start_matches('[').trim_end_matches(']').to_string();
    Ok((host, parsed.port().unwrap_or(DEFAULT_PORT)))
}

pub fn normalize_fingerprint(text: &str) -> Result<String, &'static str> {
    let hex: String = text.chars().filter(|c| !matches!(c, ':' | ' ')).collect::<String>().to_ascii_lowercase();
    if hex.is_empty() {
        return Ok(String::new());
    }
    if hex.len() == 64 && hex.bytes().all(|b| b.is_ascii_hexdigit()) { Ok(hex) } else { Err("bad_fingerprint") }
}

impl WazuhSettings {
    pub async fn load(pool: &SqlitePool) -> Self {
        let mut s: Self = store::get_setting(pool, KEY).await.and_then(|r| serde_json::from_str(&r).ok()).unwrap_or_else(|| Self { interval_minutes: 5, ..Self::default() });
        s.interval_minutes = s.interval_minutes.clamp(1, 60);
        s
    }

    pub async fn save(&self, pool: &SqlitePool) -> Result<(), sqlx::Error> {
        store::set_setting(pool, KEY, &serde_json::to_string(self).unwrap_or_else(|_| "{}".into())).await
    }

    /// What the API shows: never the password, only whether one is set.
    pub fn public(&self) -> Value {
        json!({
            "enabled": self.enabled,
            "url": self.url,
            "username": self.username,
            "password": { "set": !self.password_enc.is_empty() },
            "fingerprint": self.fingerprint,
            "interval_minutes": self.interval_minutes,
            "cursor": self.cursor,
            "last_run": self.last_run,
            "last_status": self.last_status,
            "imported_total": self.imported_total,
        })
    }

    /// Applies a PUT body. A missing or empty `password` keeps the stored one; `clear_password` drops it.
    /// When the URL now points at another host or port, the stored password and fingerprint are
    /// dropped unless the same body gives new ones: the secret meant for one indexer is never
    /// sent to another (the "Test" button would do just that).
    pub fn apply(&self, body: &Value) -> Result<Self, &'static str> {
        let mut s = self.apply_fields(body)?;
        let target_changed = !self.url.is_empty() && parse_url(&self.url).ok() != parse_url(&s.url).ok();
        if target_changed {
            let o = body.as_object().ok_or("invalid_body")?;
            let new_password = o.get("password").and_then(Value::as_str).is_some_and(|p| !p.is_empty());
            if !new_password {
                s.password_enc.clear();
            }
            if s.fingerprint == self.fingerprint {
                s.fingerprint.clear();
            }
        }
        if s.enabled && (s.url.is_empty() || s.username.is_empty() || s.password_enc.is_empty()) {
            return Err("incomplete");
        }
        Ok(s)
    }

    fn apply_fields(&self, body: &Value) -> Result<Self, &'static str> {
        let o = body.as_object().ok_or("invalid_body")?;
        let mut s = self.clone();
        if let Some(v) = o.get("enabled") {
            s.enabled = v.as_bool().ok_or("bad_bool")?;
        }
        if let Some(v) = o.get("url") {
            let url = v.as_str().ok_or("bad_url")?.trim().to_string();
            if !url.is_empty() {
                parse_url(&url)?;
            }
            if url != s.url {
                s.cursor.clear();
            }
            s.url = url;
        }
        if let Some(v) = o.get("username") {
            let user = v.as_str().ok_or("bad_username")?.trim();
            if user.chars().count() > MAX_USER_CHARS || user.chars().any(char::is_control) {
                return Err("bad_username");
            }
            s.username = user.to_string();
        }
        if let Some(v) = o.get("password") {
            let password = v.as_str().ok_or("bad_password")?;
            if password.chars().count() > MAX_PASSWORD_CHARS || password.chars().any(char::is_control) {
                return Err("bad_password");
            }
            if !password.is_empty() {
                s.password_enc = secret_box::seal(password);
            }
        }
        if o.get("clear_password").and_then(Value::as_bool) == Some(true) {
            s.password_enc.clear();
        }
        if let Some(v) = o.get("fingerprint") {
            s.fingerprint = normalize_fingerprint(v.as_str().ok_or("bad_fingerprint")?)?;
        }
        if let Some(v) = o.get("interval_minutes") {
            s.interval_minutes = v.as_i64().filter(|n| (1..=60).contains(n)).ok_or("bad_interval")?;
        }
        Ok(s)
    }
}

// ---------- TLS: pinned certificate ----------

#[derive(Debug)]
struct PinnedCertificate {
    provider: Arc<rustls::crypto::CryptoProvider>,
    sha256: [u8; 32],
    mismatch: Arc<AtomicBool>,
}

impl rustls::client::danger::ServerCertVerifier for PinnedCertificate {
    fn verify_server_cert(
        &self,
        end_entity: &rustls::pki_types::CertificateDer<'_>,
        _: &[rustls::pki_types::CertificateDer<'_>],
        _: &rustls::pki_types::ServerName<'_>,
        _: &[u8],
        _: rustls::pki_types::UnixTime,
    ) -> Result<rustls::client::danger::ServerCertVerified, rustls::Error> {
        let digest: [u8; 32] = Sha256::digest(end_entity.as_ref()).into();
        if digest == self.sha256 {
            Ok(rustls::client::danger::ServerCertVerified::assertion())
        } else {
            self.mismatch.store(true, Ordering::Relaxed);
            Err(rustls::Error::InvalidCertificate(rustls::CertificateError::ApplicationVerificationFailure))
        }
    }

    // the handshake signatures are still checked: holding the certificate is not enough
    fn verify_tls12_signature(
        &self,
        message: &[u8],
        cert: &rustls::pki_types::CertificateDer<'_>,
        dss: &rustls::DigitallySignedStruct,
    ) -> Result<rustls::client::danger::HandshakeSignatureValid, rustls::Error> {
        rustls::crypto::verify_tls12_signature(message, cert, dss, &self.provider.signature_verification_algorithms)
    }

    fn verify_tls13_signature(
        &self,
        message: &[u8],
        cert: &rustls::pki_types::CertificateDer<'_>,
        dss: &rustls::DigitallySignedStruct,
    ) -> Result<rustls::client::danger::HandshakeSignatureValid, rustls::Error> {
        rustls::crypto::verify_tls13_signature(message, cert, dss, &self.provider.signature_verification_algorithms)
    }

    fn supported_verify_schemes(&self) -> Vec<rustls::SignatureScheme> {
        self.provider.signature_verification_algorithms.supported_schemes()
    }
}

// ---------- fetching ----------

#[derive(Debug, Clone, PartialEq)]
pub struct Alert {
    pub ts: f64,
    pub cursor: String,
    pub rule_number: Option<u64>,
    pub level: u8,
    pub description: String,
    pub agent: String,
    pub src_ip: Option<IpAddr>,
    pub user: Option<String>,
}

fn parse_time(text: &str) -> Option<chrono::DateTime<chrono::Utc>> {
    chrono::DateTime::parse_from_rfc3339(text)
        .or_else(|_| chrono::DateTime::parse_from_str(text, "%Y-%m-%dT%H:%M:%S%.f%z"))
        .ok()
        .map(|t| t.with_timezone(&chrono::Utc))
}

/// The alerts of a search answer; malformed hits are skipped.
pub fn parse_alerts(answer: &Value, max: usize, max_message: usize) -> Vec<Alert> {
    let hits = answer.pointer("/hits/hits").and_then(Value::as_array).cloned().unwrap_or_default();
    hits.iter()
        .take(max)
        .filter_map(|hit| {
            let src = hit.get("_source")?;
            let time = parse_time(src.get("timestamp")?.as_str()?)?;
            let rule_number = src.pointer("/rule/id").and_then(Value::as_str).filter(|s| !s.is_empty() && s.len() <= 10 && s.bytes().all(|b| b.is_ascii_digit())).and_then(|s| s.parse().ok());
            let level = src.pointer("/rule/level").and_then(Value::as_u64).unwrap_or(0).min(16) as u8;
            let text = |p: &str, max: usize| src.pointer(p).and_then(Value::as_str).map(|s| clean(s, max)).unwrap_or_default();
            let user = Some(text("/data/srcuser", 64)).filter(|u| !u.is_empty()).or_else(|| Some(text("/data/dstuser", 64)).filter(|u| !u.is_empty()));
            Some(Alert {
                ts: time.timestamp_millis() as f64 / 1000.0,
                cursor: time.to_rfc3339_opts(chrono::SecondsFormat::Millis, true),
                rule_number,
                level,
                description: text("/rule/description", max_message),
                agent: text("/agent/name", MAX_FIELD_CHARS),
                src_ip: src.pointer("/data/srcip").and_then(Value::as_str).and_then(|s| s.trim().parse::<IpAddr>().ok()),
                user,
            })
        })
        .collect()
}

/// Wazuh levels 0-15 as syslog severities.
pub fn severity_of(level: u8) -> u8 {
    match level {
        12.. => 2,
        8..=11 => 3,
        5..=7 => 4,
        3..=4 => 5,
        _ => 6,
    }
}

pub fn event_of(alert: &Alert, now: f64) -> NewEvent {
    let mut event = NewEvent::new(Origin::Wazuh, now, alert.agent.clone(), alert.description.clone());
    event.event_ts = Some(alert.ts);
    event.app = "wazuh".into();
    event.severity = severity_of(alert.level);
    event.rule_id = alert.rule_number.map(|n| format!("wazuh.{n}"));
    event.src_ip = alert.src_ip;
    event.user_name = alert.user.clone();
    event
}

fn search_body(cursor: &str, size: usize) -> Value {
    let gt = if cursor.is_empty() { FIRST_LOOKBACK } else { cursor };
    json!({
        "size": size,
        "sort": [{ "timestamp": { "order": "asc" } }],
        "query": { "range": { "timestamp": { "gt": gt } } },
        "_source": ["timestamp", "rule.id", "rule.level", "rule.description", "agent.name", "data.srcip", "data.srcuser", "data.dstuser"],
    })
}

fn is_tls_error(e: &reqwest::Error) -> bool {
    let mut source: Option<&dyn std::error::Error> = Some(e);
    while let Some(err) = source {
        if err.downcast_ref::<rustls::Error>().is_some() {
            return true;
        }
        let text = err.to_string().to_lowercase();
        if text.contains("certificate") || text.contains("tls") || text.contains("handshake") {
            return true;
        }
        source = err.source();
    }
    false
}

/// One search. Err is a fixed code (`wazuh.status.<code>` in the UI).
pub async fn fetch(settings: &WazuhSettings, size: usize, lite: bool, policy: Policy) -> Result<Vec<Alert>, &'static str> {
    let (host, port) = parse_url(&settings.url)?;
    if settings.username.is_empty() || settings.password_enc.is_empty() {
        return Err("incomplete");
    }
    let password = secret_box::open(&settings.password_enc).map_err(|_| "secret_unreadable")?;
    let addrs = resolve_pinned(&host, port, policy).await?;
    let mismatch = Arc::new(AtomicBool::new(false));
    let mut builder = reqwest::Client::builder().timeout(TOTAL_TIMEOUT).connect_timeout(CONNECT_TIMEOUT).redirect(reqwest::redirect::Policy::none()).no_proxy();
    if !settings.fingerprint.is_empty() {
        let mut sha256 = [0u8; 32];
        hex::decode_to_slice(&settings.fingerprint, &mut sha256).map_err(|_| "bad_fingerprint")?;
        let provider = Arc::new(rustls::crypto::ring::default_provider());
        let tls = rustls::ClientConfig::builder_with_provider(provider.clone())
            .with_safe_default_protocol_versions()
            .map_err(|_| "tls_failed")?
            .dangerous()
            .with_custom_certificate_verifier(Arc::new(PinnedCertificate { provider, sha256, mismatch: mismatch.clone() }))
            .with_no_client_auth();
        builder = builder.use_preconfigured_tls(tls);
    }
    if host.parse::<IpAddr>().is_err() {
        builder = builder.resolve_to_addrs(&host, &addrs);
    }
    let client = builder.build().map_err(|_| "connect_failed")?;
    let base = settings.url.trim().trim_end_matches('/');
    let response = client.post(format!("{base}{INDEX_PATH}")).basic_auth(&settings.username, Some(password)).json(&search_body(&settings.cursor, size)).send().await;
    let mut response = match response {
        Ok(r) => r,
        Err(_) if mismatch.load(Ordering::Relaxed) => return Err("fingerprint_mismatch"),
        Err(e) if e.is_timeout() => return Err("timeout"),
        Err(e) if is_tls_error(&e) => return Err("tls_failed"),
        Err(_) => return Err("connect_failed"),
    };
    match response.status().as_u16() {
        200..=299 => {}
        401 | 403 => return Err("auth_failed"),
        404 => return Err("index_missing"),
        _ => return Err("bad_status"),
    }
    let (max_body, _) = limits(lite);
    let mut body: Vec<u8> = Vec::new();
    loop {
        match response.chunk().await {
            Ok(Some(chunk)) => {
                if body.len() + chunk.len() > max_body {
                    return Err("too_large");
                }
                body.extend_from_slice(&chunk);
            }
            Ok(None) => break,
            Err(e) if e.is_timeout() => return Err("timeout"),
            Err(_) => return Err("bad_response"),
        }
    }
    let answer: Value = serde_json::from_slice(&body).map_err(|_| "bad_response")?;
    if answer.pointer("/hits/hits").is_none() {
        return Err("bad_response");
    }
    Ok(parse_alerts(&answer, size, super::max_message_chars(lite)))
}

/// One import run: fetch, store, move the cursor, record the outcome.
pub async fn run_once(ctx: &AppContext) -> &'static str {
    let mut settings = WazuhSettings::load(&ctx.pool).await;
    let (_, max_alerts) = limits(ctx.settings.lite);
    let status = match fetch(&settings, max_alerts, ctx.settings.lite, Policy::from_env()).await {
        Ok(alerts) => {
            let now = crate::util_time::now_secs();
            let events: Vec<NewEvent> = alerts.iter().map(|a| event_of(a, now)).collect();
            match super::rules::accept(ctx, events).await {
                Ok(n) => {
                    if let Some(last) = alerts.iter().map(|a| a.cursor.clone()).max() {
                        settings.cursor = last;
                    }
                    settings.imported_total = settings.imported_total.saturating_add(n as i64);
                    "ok"
                }
                Err(e) => {
                    tracing::error!("Wazuh alerts not stored: {e}");
                    "store_failed"
                }
            }
        }
        Err(code) => code,
    };
    // the settings may have changed meanwhile: keep them, write only the run's outcome
    let mut current = WazuhSettings::load(&ctx.pool).await;
    if current.url == settings.url {
        current.cursor = settings.cursor;
        current.imported_total = settings.imported_total;
    }
    current.last_run = crate::util_time::now_secs();
    current.last_status = status.to_string();
    if let Err(e) = current.save(&ctx.pool).await {
        tracing::warn!("Wazuh status not saved: {e}");
    }
    status
}

pub fn spawn(ctx: AppContext) {
    if !super::wazuh_env_on() {
        tracing::info!("Wazuh connector off ({}=off)", super::WAZUH_ENV);
        return;
    }
    tokio::spawn(async move {
        loop {
            let settings = WazuhSettings::load(&ctx.pool).await;
            let due = settings.enabled && crate::util_time::now_secs() - settings.last_run >= settings.interval_minutes as f64 * 60.0;
            if due {
                let status = run_once(&ctx).await;
                if status != "ok" {
                    tracing::warn!("Wazuh import: {status}");
                }
            }
            tokio::select! {
                _ = tokio::time::sleep(TICK) => {}
                _ = WAKE.notified() => {}
            }
        }
    });
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn urls_and_fingerprints_are_strict() {
        assert_eq!(parse_url("https://wazuh.lan:9200").unwrap(), ("wazuh.lan".into(), 9200));
        assert_eq!(parse_url("https://10.0.0.5/").unwrap(), ("10.0.0.5".into(), 9200));
        assert_eq!(parse_url("https://[fd00::5]:9201").unwrap(), ("fd00::5".into(), 9201));
        for bad in ["http://wazuh.lan:9200", "https://u:p@wazuh.lan", "https://wazuh.lan/x", "https://wazuh.lan/?a=1", "ftp://x", "wazuh.lan"] {
            assert_eq!(parse_url(bad), Err("bad_url"), "{bad}");
        }
        let fp = "AB:".repeat(31) + "AB";
        assert_eq!(normalize_fingerprint(&fp).unwrap(), "ab".repeat(32));
        assert_eq!(normalize_fingerprint("").unwrap(), "");
        assert_eq!(normalize_fingerprint("abc"), Err("bad_fingerprint"));
    }

    #[test]
    fn settings_keep_the_password_sealed_and_hidden() {
        let s = WazuhSettings { interval_minutes: 5, ..WazuhSettings::default() };
        let s = s.apply(&json!({ "url": "https://10.0.0.5:9200", "username": "omnia", "password": "Wz-s3cret!", "enabled": true })).unwrap();
        assert!(secret_box::is_sealed(&s.password_enc));
        assert!(!s.public().to_string().contains("Wz-s3cret"));
        assert_eq!(s.public()["password"], json!({ "set": true }));
        let kept = s.apply(&json!({ "password": "" })).unwrap();
        assert_eq!(kept.password_enc, s.password_enc);
        assert_eq!(s.apply(&json!({ "clear_password": true })), Err("incomplete"));
        assert_eq!(s.apply(&json!({ "interval_minutes": 0 })), Err("bad_interval"));
        assert_eq!(s.apply(&json!({ "url": "http://x" })), Err("bad_url"));
        assert_eq!(WazuhSettings::default().apply(&json!({ "enabled": true })), Err("incomplete"));
    }

    #[test]
    fn another_host_never_gets_the_stored_password() {
        let fp = "ab".repeat(32);
        let s = WazuhSettings { interval_minutes: 5, ..WazuhSettings::default() };
        let s = s.apply(&json!({ "url": "https://10.0.0.5:9200", "username": "omnia", "password": "Wz-s3cret!", "fingerprint": fp })).unwrap();
        // the same indexer written differently keeps both
        let same = s.apply(&json!({ "url": "https://10.0.0.5/", "password": "" })).unwrap();
        assert_eq!((same.password_enc.as_str(), same.fingerprint.as_str()), (s.password_enc.as_str(), fp.as_str()));
        // another host (or port): password and fingerprint dropped, even if the UI resends the old fingerprint
        for url in ["https://203.0.113.9:9200", "https://10.0.0.5:9201"] {
            let moved = s.apply(&json!({ "url": url, "password": "", "fingerprint": fp })).unwrap();
            assert!(moved.password_enc.is_empty() && moved.fingerprint.is_empty(), "{url}");
            assert_eq!(moved.public()["password"], json!({ "set": false }));
        }
        assert_eq!(s.apply(&json!({ "url": "https://203.0.113.9:9200", "enabled": true })), Err("incomplete"));
        // with a new password in the same body the move is accepted
        let fp2 = "cd".repeat(32);
        let moved = s.apply(&json!({ "url": "https://203.0.113.9:9200", "password": "other", "fingerprint": fp2, "enabled": true })).unwrap();
        assert!(!moved.password_enc.is_empty() && moved.password_enc != s.password_enc);
        assert_eq!(moved.fingerprint, fp2);
    }

    #[test]
    fn alerts_parse_with_capped_text_and_numeric_rules() {
        let answer = json!({ "hits": { "hits": [
            { "_source": { "timestamp": "2026-11-05T10:00:00.123+0000", "rule": { "id": "5710", "level": 5, "description": "sshd: attempt to login using a non-existent user\u{1b}[31m" },
                "agent": { "name": "web<01>" }, "data": { "srcip": "203.0.113.4", "srcuser": "admin" } } },
            { "_source": { "timestamp": "not a time", "rule": { "id": "1" } } },
            { "_source": { "timestamp": "2026-11-05T10:00:01Z", "rule": { "id": "1; DROP", "level": 99 } } }
        ] } });
        let alerts = parse_alerts(&answer, 10, 1024);
        assert_eq!(alerts.len(), 2);
        let e = event_of(&alerts[0], 1.0);
        assert_eq!(e.rule_id.as_deref(), Some("wazuh.5710"));
        assert_eq!((e.severity, e.host.as_str()), (4, "web<01>"));
        assert!(!e.message.contains('\u{1b}'));
        assert_eq!(e.src_ip, Some("203.0.113.4".parse().unwrap()));
        assert!(!e.failure);
        assert_eq!(alerts[0].cursor, "2026-11-05T10:00:00.123Z");
        assert_eq!((alerts[1].rule_number, severity_of(alerts[1].level)), (None, 2));
        assert_eq!(parse_alerts(&json!({}), 10, 10).len(), 0);
    }

    #[tokio::test]
    async fn refused_targets_and_a_plain_tcp_server_give_clear_codes() {
        let base = WazuhSettings { username: "u".into(), password_enc: secret_box::seal("p"), interval_minutes: 5, ..WazuhSettings::default() };
        let strict = Policy { allow_loopback: false };
        let meta = WazuhSettings { url: "https://169.254.169.254:9200".into(), ..base.clone() };
        assert_eq!(fetch(&meta, 1, false, strict).await, Err("target_not_allowed"));
        let local = WazuhSettings { url: "https://127.0.0.1:9200".into(), ..base.clone() };
        assert_eq!(fetch(&local, 1, false, strict).await, Err("target_not_allowed"));
        // something that is not TLS on the port
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        tokio::spawn(async move {
            while let Ok((mut s, _)) = listener.accept().await {
                use tokio::io::AsyncWriteExt;
                let _ = s.write_all(b"HTTP/1.1 200 OK\r\n\r\nhello").await;
            }
        });
        let plain = WazuhSettings { url: format!("https://127.0.0.1:{port}"), fingerprint: "ab".repeat(32), ..base.clone() };
        let got = fetch(&plain, 1, false, Policy { allow_loopback: true }).await;
        assert!(matches!(got, Err("tls_failed" | "connect_failed")), "{got:?}");
        assert_eq!(fetch(&WazuhSettings { password_enc: String::new(), ..plain }, 1, false, Policy { allow_loopback: true }).await, Err("incomplete"));
    }
}
