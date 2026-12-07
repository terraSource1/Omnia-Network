// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Salvatore Lombardo (TerraSource)
//! Alert channels besides e-mail: a signed webhook and a Telegram bot. Both are reached through
//! `notifier`, so every alert that goes out by e-mail goes out here too (same severity filter,
//! same per-threat deduplication upstream, plus a per-channel flood cap).
//!
//! Settings live in `system_settings` (`webhook_alert_config`, `telegram_alert_config`). The
//! webhook secret and the bot token are secrets: answers show `MASKED_PASSWORD` in their place,
//! a save with an empty or masked value keeps the stored one, and neither is ever logged.
//!
//! Webhook targets: `https://` to any address that is not loopback, link-local (cloud metadata
//! included) or unspecified; plain `http://` only when every address of the host is a private LAN
//! address (RFC 1918, IPv6 ULA), for on-premise receivers without a certificate. The name is
//! resolved once, checked, and the connection pinned to the checked addresses (no DNS rebinding);
//! no proxy, no redirects, 5 s timeout. Under `threats::is_test_env()` only, a loopback receiver
//! on the port named by `OMNIA_TEST_WEBHOOK_PORT` is allowed, for the tests.

use crate::network_audit::forbidden_target;
use crate::notifier::MASKED_PASSWORD;
use hmac::{Hmac, Mac};
use serde_json::{json, Map, Value};
use sha2::Sha256;
use sqlx::SqlitePool;
use std::collections::{HashMap, VecDeque};
use std::net::{IpAddr, Ipv6Addr, SocketAddr};
use std::sync::{LazyLock, Mutex};
use std::time::{Duration, Instant};

pub const WEBHOOK_KEY: &str = "webhook_alert_config";
pub const TELEGRAM_KEY: &str = "telegram_alert_config";
const SEND_TIMEOUT: Duration = Duration::from_secs(5);
const USER_AGENT: &str = "Omnia-Network-Alerts/1.0";
const TELEGRAM_API: &str = "https://api.telegram.org";
/// Telegram refuses messages above 4096 characters.
const TELEGRAM_MAX_CHARS: usize = 4000;
/// Start of the error of a refused Telegram request (read back by [`telegram_hint`]).
const TELEGRAM_HTTP_PREFIX: &str = "Telegram answered HTTP ";
/// Telegram's error answer is read up to this size, its description shown up to this length.
const TELEGRAM_ERROR_MAX_BYTES: usize = 16 * 1024;
const TELEGRAM_DESCRIPTION_MAX_CHARS: usize = 200;
const MAX_URL_LEN: usize = 2048;
const MAX_SECRET_LEN: usize = 512;
/// At most this many alerts per channel per minute; the rest are dropped and logged.
const FLOOD_CAP_PER_MINUTE: usize = 20;
const FLOOD_WINDOW: Duration = Duration::from_secs(60);

/// What an alert channel sends: the webhook JSON body and the Telegram text.
#[derive(Debug, Clone, PartialEq)]
pub struct ChannelMessage {
    pub event: String,
    pub severity: String,
    pub title: String,
    pub details: String,
    pub timestamp: String,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Channel {
    Webhook,
    Telegram,
}

impl Channel {
    pub fn parse(name: &str) -> Option<Self> {
        match name {
            "webhook" => Some(Self::Webhook),
            "telegram" => Some(Self::Telegram),
            _ => None,
        }
    }

    pub fn as_str(self) -> &'static str {
        match self {
            Self::Webhook => "webhook",
            Self::Telegram => "telegram",
        }
    }

    fn key(self) -> &'static str {
        match self {
            Self::Webhook => WEBHOOK_KEY,
            Self::Telegram => TELEGRAM_KEY,
        }
    }

    fn secret_field(self) -> &'static str {
        match self {
            Self::Webhook => "secret",
            Self::Telegram => "bot_token",
        }
    }
}

/// A channel's stored settings. No `Debug`: it holds the secret.
#[derive(Clone, PartialEq)]
pub struct ChannelConfig {
    pub channel: Channel,
    pub enabled: bool,
    /// Webhook URL, or Telegram chat id.
    pub target: String,
    /// Webhook HMAC secret, or Telegram bot token.
    pub secret: String,
    pub min_severity: String,
}

impl ChannelConfig {
    fn from_map(channel: Channel, map: &Map<String, Value>) -> Self {
        let text = |key: &str| map.get(key).and_then(Value::as_str).unwrap_or("").trim().to_string();
        let target = match channel {
            Channel::Webhook => text("url"),
            Channel::Telegram => text("chat_id"),
        };
        Self {
            channel,
            enabled: map.get("enabled").and_then(Value::as_bool).unwrap_or(false),
            target,
            secret: text(channel.secret_field()),
            min_severity: normalize_severity(&text("min_severity")),
        }
    }

    pub fn is_configured(&self) -> bool {
        !self.target.is_empty() && !self.secret.is_empty()
    }

    /// Channel state without anything secret (no URL, chat id, token or secret).
    pub fn status_json(&self) -> Value {
        json!({ "configured": self.is_configured(), "enabled": self.enabled, "min_severity": self.min_severity })
    }

    /// The settings as the Admin sees them: the secret masked.
    pub fn public_json(&self) -> Value {
        let secret = if self.secret.is_empty() { "" } else { MASKED_PASSWORD };
        let mut map = Map::new();
        map.insert("enabled".into(), json!(self.enabled));
        match self.channel {
            Channel::Webhook => map.insert("url".into(), json!(self.target)),
            Channel::Telegram => map.insert("chat_id".into(), json!(self.target)),
        };
        map.insert(self.channel.secret_field().into(), json!(secret));
        map.insert("min_severity".into(), json!(self.min_severity));
        Value::Object(map)
    }

    /// What goes into `system_settings`: the secret sealed by `secret_box`, never in clear.
    fn stored_json(&self) -> Value {
        let mut value = self.public_json();
        value[self.channel.secret_field()] = json!(crate::secret_box::seal_if_plain(&self.secret));
        value
    }

    fn wants(&self, severity: &str) -> bool {
        self.enabled && self.is_configured() && severity_rank(severity) >= severity_rank(&self.min_severity)
    }
}

pub fn normalize_severity(severity: &str) -> String {
    match severity.trim().to_uppercase().as_str() {
        s @ ("LOW" | "MEDIUM" | "HIGH" | "CRITICAL") => s.to_string(),
        _ => "MEDIUM".to_string(),
    }
}

fn severity_rank(severity: &str) -> u8 {
    match severity.to_uppercase().as_str() {
        "LOW" => 1,
        "HIGH" => 3,
        "CRITICAL" => 4,
        _ => 2,
    }
}

pub async fn load(pool: &SqlitePool, channel: Channel) -> ChannelConfig {
    let row: Option<String> = sqlx::query_scalar("SELECT value FROM system_settings WHERE key = ?")
        .bind(channel.key())
        .fetch_optional(pool)
        .await
        .unwrap_or_else(|e| {
            tracing::warn!("{} alert settings unreadable: {e}", channel.as_str());
            None
        });
    let map = row.and_then(|json| serde_json::from_str::<Value>(&json).ok()).and_then(|v| v.as_object().cloned()).unwrap_or_default();
    let mut config = ChannelConfig::from_map(channel, &map);
    // stored sealed (`secret_box`); a plaintext value from before the migration is read as is
    config.secret = crate::secret_box::open_or_plain(&config.secret).unwrap_or_else(|e| {
        tracing::warn!("{} alert secret unreadable ({e}): re-enter it in the settings", channel.as_str());
        String::new()
    });
    config
}

/// Startup migration: plaintext webhook secret / bot token left by an older version are sealed.
pub async fn seal_stored_secrets(pool: &SqlitePool) -> Result<usize, sqlx::Error> {
    let mut sealed = 0;
    for channel in [Channel::Webhook, Channel::Telegram] {
        let raw: Option<String> = sqlx::query_scalar("SELECT value FROM system_settings WHERE key = ?")
            .bind(channel.key())
            .fetch_optional(pool)
            .await?;
        let Some(Value::Object(mut map)) = raw.and_then(|json| serde_json::from_str::<Value>(&json).ok()) else {
            continue;
        };
        let field = channel.secret_field();
        let Some(plain) = map.get(field).and_then(Value::as_str).filter(|v| !v.is_empty() && !crate::secret_box::is_sealed(v)) else {
            continue;
        };
        let value = crate::secret_box::seal(plain);
        map.insert(field.into(), json!(value));
        sqlx::query("UPDATE system_settings SET value = ? WHERE key = ?")
            .bind(crate::py_json::dumps(&Value::Object(map)))
            .bind(channel.key())
            .execute(pool)
            .await?;
        sealed += 1;
    }
    Ok(sealed)
}

/// Validates a settings body against the stored settings and returns what to store. An empty
/// or masked secret keeps the stored one. Enabling needs a target and a secret.
pub async fn validate_update(current: &ChannelConfig, body: &Map<String, Value>) -> Result<ChannelConfig, String> {
    let channel = current.channel;
    let mut next = ChannelConfig::from_map(channel, body);
    if next.secret.is_empty() || next.secret == MASKED_PASSWORD {
        next.secret = current.secret.clone();
    }
    if next.secret.len() > MAX_SECRET_LEN {
        return Err(format!("{} too long", channel.secret_field()));
    }
    match channel {
        Channel::Webhook if !next.target.is_empty() => {
            check_webhook_url(&next.target).await?;
        }
        Channel::Telegram => {
            if !next.target.is_empty() && !valid_chat_id(&next.target) {
                return Err("chat_id must be a numeric chat id or @channelname".into());
            }
            if !next.secret.is_empty() && !valid_bot_token(&next.secret) {
                return Err("bot_token is not a Telegram bot token".into());
            }
        }
        Channel::Webhook => {}
    }
    if next.enabled && !next.is_configured() {
        return Err(match channel {
            Channel::Webhook => "an enabled webhook needs a URL and a secret".into(),
            Channel::Telegram => "an enabled Telegram channel needs a bot token and a chat id".into(),
        });
    }
    Ok(next)
}

pub async fn save(pool: &SqlitePool, config: &ChannelConfig) -> Result<(), sqlx::Error> {
    sqlx::query("INSERT INTO system_settings (key, value) VALUES (?, ?) ON CONFLICT(key) DO UPDATE SET value = excluded.value")
        .bind(config.channel.key())
        .bind(crate::py_json::dumps(&config.stored_json()))
        .execute(pool)
        .await
        .map(|_| ())
}

fn valid_chat_id(chat_id: &str) -> bool {
    let digits = chat_id.strip_prefix('-').unwrap_or(chat_id);
    let numeric = (1..=20).contains(&digits.len()) && digits.bytes().all(|b| b.is_ascii_digit());
    let name = chat_id
        .strip_prefix('@')
        .is_some_and(|n| (5..=32).contains(&n.len()) && n.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'_'));
    numeric || name
}

/// `<bot id>:<key>`: only these characters, so the token cannot change the fixed API URL.
pub fn valid_bot_token(token: &str) -> bool {
    let Some((id, key)) = token.split_once(':') else {
        return false;
    };
    (5..=15).contains(&id.len())
        && id.bytes().all(|b| b.is_ascii_digit())
        && (30..=64).contains(&key.len())
        && key.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'_' || b == b'-')
}

// ---------- webhook target checks ----------

/// Addresses that must never receive a webhook, besides `forbidden_target` (loopback,
/// link-local with 169.254.169.254, unspecified): multicast, broadcast and the cloud metadata
/// addresses outside link-local.
pub fn refused_address(ip: &IpAddr) -> bool {
    const AWS_V6_METADATA: Ipv6Addr = Ipv6Addr::new(0xfd00, 0x0ec2, 0, 0, 0, 0, 0, 0x0254);
    if forbidden_target(ip) || ip.is_multicast() {
        return true;
    }
    match ip {
        IpAddr::V4(v4) => v4.is_broadcast() || v4.octets() == [100, 100, 100, 200],
        IpAddr::V6(v6) => *v6 == AWS_V6_METADATA,
    }
}

fn private_lan(ip: &IpAddr) -> bool {
    match ip {
        IpAddr::V4(v4) => v4.is_private(),
        IpAddr::V6(v6) => (v6.segments()[0] & 0xfe00) == 0xfc00 || v6.to_ipv4_mapped().is_some_and(|v4| v4.is_private()),
    }
}

/// The test receiver: loopback on `OMNIA_TEST_WEBHOOK_PORT`, and only in a test run.
fn test_receiver(port: u16, addrs: &[IpAddr]) -> bool {
    crate::threats::is_test_env()
        && std::env::var("OMNIA_TEST_WEBHOOK_PORT").ok().and_then(|p| p.trim().parse::<u16>().ok()) == Some(port)
        && !addrs.is_empty()
        && addrs.iter().all(|ip| ip.to_canonical().is_loopback())
}

/// The pure decision on resolved addresses: refused addresses never, plain http only to the LAN.
pub fn check_addresses(https: bool, port: u16, addrs: &[IpAddr]) -> Result<(), String> {
    if test_receiver(port, addrs) {
        return Ok(());
    }
    if addrs.is_empty() {
        return Err("the webhook host has no address".into());
    }
    if addrs.iter().any(refused_address) {
        return Err("webhook target not allowed (loopback, link-local, metadata or broadcast address)".into());
    }
    if !https && !addrs.iter().all(private_lan) {
        return Err("plain http is allowed only to a private LAN address; use https".into());
    }
    Ok(())
}

/// Parses, resolves and checks a webhook URL; returns the URL and the addresses to pin.
pub async fn check_webhook_url(raw: &str) -> Result<(reqwest::Url, Vec<SocketAddr>), String> {
    if raw.len() > MAX_URL_LEN {
        return Err("webhook URL too long".into());
    }
    let url = reqwest::Url::parse(raw).map_err(|_| "webhook URL is not a valid URL".to_string())?;
    let https = match url.scheme() {
        "https" => true,
        "http" => false,
        _ => return Err("webhook URL must start with https://".into()),
    };
    if !url.username().is_empty() || url.password().is_some() {
        return Err("webhook URL must not carry credentials; use the secret".into());
    }
    let port = url.port_or_known_default().ok_or("webhook URL has no port")?;
    let addrs: Vec<SocketAddr> = match url.host() {
        Some(url::Host::Ipv4(ip)) => vec![SocketAddr::new(IpAddr::V4(ip), port)],
        Some(url::Host::Ipv6(ip)) => vec![SocketAddr::new(IpAddr::V6(ip), port)],
        Some(url::Host::Domain(name)) => tokio::net::lookup_host((name, port))
            .await
            .map_err(|_| "webhook host name does not resolve".to_string())?
            .collect(),
        None => return Err("webhook URL has no host".into()),
    };
    let ips: Vec<IpAddr> = addrs.iter().map(|a| a.ip().to_canonical()).collect();
    check_addresses(https, port, &ips)?;
    Ok((url, addrs))
}

// ---------- sending ----------

/// The webhook body, keys in a fixed order so receivers can log it as sent.
pub fn webhook_body(message: &ChannelMessage) -> Vec<u8> {
    let body = json!({
        "event": message.event,
        "severity": message.severity,
        "title": message.title,
        "details": message.details,
        "timestamp": message.timestamp,
    });
    serde_json::to_vec(&body).unwrap_or_default()
}

/// `sha256=<hex HMAC-SHA256 of the body>`, the `X-Omnia-Signature` header.
pub fn signature(secret: &str, body: &[u8]) -> String {
    let mut mac = <Hmac<Sha256> as Mac>::new_from_slice(secret.as_bytes()).expect("HMAC takes any key length");
    mac.update(body);
    format!("sha256={}", hex::encode(mac.finalize().into_bytes()))
}

/// Plain text for Telegram (no parse_mode), cut to the API limit.
pub fn telegram_text(message: &ChannelMessage) -> String {
    let text = format!("[{}] {}\n\n{}\n\n{}", message.severity, message.title, message.details, message.timestamp);
    text.chars().take(TELEGRAM_MAX_CHARS).collect()
}

/// Error text without the URL: the Telegram URL holds the bot token.
fn describe(e: reqwest::Error) -> String {
    let e = e.without_url();
    if e.is_timeout() {
        "timed out".into()
    } else if e.is_connect() {
        "connection failed".into()
    } else {
        e.to_string()
    }
}

async fn send_webhook(config: &ChannelConfig, message: &ChannelMessage) -> Result<(), String> {
    let (url, addrs) = check_webhook_url(&config.target).await?;
    let mut builder = reqwest::Client::builder().timeout(SEND_TIMEOUT).redirect(reqwest::redirect::Policy::none()).no_proxy().user_agent(USER_AGENT);
    if let Some(url::Host::Domain(name)) = url.host() {
        builder = builder.resolve_to_addrs(name, &addrs);
    }
    let client = builder.build().map_err(describe)?;
    let body = webhook_body(message);
    let response = client
        .post(url)
        .header("content-type", "application/json")
        .header("x-omnia-signature", signature(&config.secret, &body))
        .body(body)
        .send()
        .await
        .map_err(describe)?;
    let status = response.status();
    if status.is_success() {
        Ok(())
    } else {
        Err(format!("receiver answered HTTP {}", status.as_u16()))
    }
}

async fn send_telegram(config: &ChannelConfig, message: &ChannelMessage) -> Result<(), String> {
    if !valid_bot_token(&config.secret) {
        return Err("bot token is not valid".into());
    }
    // straight to Telegram, as the webhook: no proxy from the environment sees the bot token's URL
    let client =
        reqwest::Client::builder().timeout(SEND_TIMEOUT).redirect(reqwest::redirect::Policy::none()).no_proxy().user_agent(USER_AGENT).build().map_err(describe)?;
    let url = format!("{TELEGRAM_API}/bot{}/sendMessage", config.secret);
    let body = json!({ "chat_id": config.target, "text": telegram_text(message), "disable_web_page_preview": true });
    let response = client.post(url).json(&body).send().await.map_err(describe)?;
    let status = response.status();
    if status.is_success() {
        return Ok(());
    }
    // Telegram's JSON error is short; a larger or unreadable body adds nothing (read no further)
    let text = read_capped(response, TELEGRAM_ERROR_MAX_BYTES).await.map(|b| String::from_utf8_lossy(&b).into_owned()).unwrap_or_default();
    Err(telegram_failure(status.as_u16(), &text, &config.secret))
}

/// The body when it is at most `max` bytes; reading stops at the first chunk past the limit.
async fn read_capped(mut response: reqwest::Response, max: usize) -> Option<Vec<u8>> {
    let mut body = Vec::new();
    while let Some(chunk) = response.chunk().await.ok()? {
        if body.len() + chunk.len() > max {
            return None;
        }
        body.extend_from_slice(&chunk);
    }
    Some(body)
}

/// The error of a refused Telegram request: the HTTP status and Telegram's own explanation (the
/// `description` of its JSON answer, e.g. "Bad Request: chat not found"), single-line, cut, and
/// with the bot token (and its secret half) removed. Shown in the UI as text, never as HTML.
pub fn telegram_failure(status: u16, body: &str, token: &str) -> String {
    let head = format!("{TELEGRAM_HTTP_PREFIX}{status}");
    let description = serde_json::from_str::<Value>(body).ok().and_then(|v| v.get("description").and_then(Value::as_str).map(str::to_string));
    let Some(mut description) = description else { return head };
    let secret_half = token.split_once(':').map(|(_, secret)| secret).filter(|s| !s.is_empty());
    for secret in [Some(token), secret_half].into_iter().flatten() {
        description = description.replace(secret, "***");
    }
    let clean: String = description.chars().map(|c| if c.is_control() { ' ' } else { c }).take(TELEGRAM_DESCRIPTION_MAX_CHARS).collect();
    let clean = clean.trim();
    if clean.is_empty() {
        head
    } else {
        format!("{head}: {clean}")
    }
}

/// A fixed hint code for the common Telegram refusals of [`telegram_failure`] (the UI turns it
/// into a translated tip): 400 wrong chat id or chat never started, 401 wrong or revoked token,
/// 403 bot blocked, removed or writing to another bot.
pub fn telegram_hint(error: &str) -> Option<&'static str> {
    let status = error.strip_prefix(TELEGRAM_HTTP_PREFIX)?.get(..3)?;
    match status {
        "400" => Some("bad_request"),
        "401" => Some("unauthorized"),
        "403" => Some("forbidden"),
        _ => None,
    }
}

/// Sends through one channel now, whatever its `enabled` flag (tests and farewell messages).
pub async fn send_now(config: &ChannelConfig, message: &ChannelMessage) -> Result<(), String> {
    if !config.is_configured() {
        return Err(format!("{} channel not configured", config.channel.as_str()));
    }
    match config.channel {
        Channel::Webhook => send_webhook(config, message).await,
        Channel::Telegram => send_telegram(config, message).await,
    }
}

static SENT: LazyLock<Mutex<HashMap<&'static str, VecDeque<Instant>>>> = LazyLock::new(|| Mutex::new(HashMap::new()));

/// True when the channel is still under its flood cap for the last minute (and counts it).
fn take_slot(channel: Channel) -> bool {
    let now = Instant::now();
    let mut sent = SENT.lock().unwrap_or_else(|poisoned| poisoned.into_inner());
    let times = sent.entry(channel.as_str()).or_default();
    while times.front().is_some_and(|t| now.duration_since(*t) > FLOOD_WINDOW) {
        times.pop_front();
    }
    if times.len() >= FLOOD_CAP_PER_MINUTE {
        return false;
    }
    times.push_back(now);
    true
}

/// Sends `message` through every enabled channel whose minimum severity it reaches. Failures
/// are only logged, without URL, token or secret.
pub async fn dispatch(pool: &SqlitePool, message: &ChannelMessage) {
    dispatch_to(pool, message, &[Channel::Webhook, Channel::Telegram]).await;
}

/// `dispatch` limited to `channels` (a metric trigger names the channels it alerts).
pub async fn dispatch_to(pool: &SqlitePool, message: &ChannelMessage, channels: &[Channel]) {
    for &channel in channels {
        let config = load(pool, channel).await;
        if !config.wants(&message.severity) {
            continue;
        }
        if !take_slot(channel) {
            tracing::warn!("{} alert dropped: more than {FLOOD_CAP_PER_MINUTE} alerts in a minute", channel.as_str());
            continue;
        }
        match send_now(&config, message).await {
            Ok(()) => tracing::info!("{} alert sent for {}", channel.as_str(), message.event),
            Err(e) => tracing::warn!("{} alert for {} not sent: {e}", channel.as_str(), message.event),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::Ipv4Addr;

    fn ip(text: &str) -> IpAddr {
        text.parse().unwrap()
    }

    #[test]
    fn signature_is_hmac_sha256_of_the_body() {
        // RFC 4231 test case 2
        assert_eq!(signature("Jefe", b"what do ya want for nothing?"), "sha256=5bdcc146bf60754e6a042426089575c75a003f089d2739839dec58b964ec3843");
    }

    #[test]
    fn refused_and_lan_addresses() {
        for bad in ["127.0.0.1", "169.254.169.254", "0.0.0.0", "::1", "fe80::1", "::ffff:127.0.0.1", "224.0.0.1", "255.255.255.255", "100.100.100.200", "fd00:ec2::254"] {
            assert!(check_addresses(true, 443, &[ip(bad)]).is_err(), "{bad}");
        }
        assert!(check_addresses(true, 443, &[ip("93.184.216.34")]).is_ok());
        assert!(check_addresses(true, 443, &[ip("192.168.1.10")]).is_ok());
        assert!(check_addresses(false, 80, &[ip("192.168.1.10"), ip("fd12::5")]).is_ok());
        assert!(check_addresses(false, 80, &[ip("93.184.216.34")]).is_err());
        assert!(check_addresses(false, 80, &[ip("192.168.1.10"), ip("93.184.216.34")]).is_err());
        assert!(check_addresses(true, 443, &[]).is_err());
        assert!(check_addresses(true, 443, &[IpAddr::V4(Ipv4Addr::new(10, 0, 0, 1)), ip("127.0.0.1")]).is_err());
    }

    #[test]
    fn telegram_identifiers() {
        assert!(valid_bot_token("123456789:AAHdqTcvCH1vGWJxfSeofSAs0K5PALDsawQ"));
        for bad in ["", "123:abc", "123456789:AAHdqTcvCH1vGWJxfSeofSAs0K5PALDsaw/../x", "abc:AAHdqTcvCH1vGWJxfSeofSAs0K5PALDsawQ", "123456789AAHdqTcvCH1vGWJxfSeofSAs0K5PALDsawQ"] {
            assert!(!valid_bot_token(bad), "{bad}");
        }
        for good in ["123456", "-1001234567890", "@omnia_alerts"] {
            assert!(valid_chat_id(good), "{good}");
        }
        for bad in ["", "-", "@ab", "12 34", "@bad-name", "abc"] {
            assert!(!valid_chat_id(bad), "{bad}");
        }
    }

    #[test]
    fn telegram_text_is_cut_to_the_limit() {
        let message = ChannelMessage { event: "X".into(), severity: "HIGH".into(), title: "t".into(), details: "é".repeat(5000), timestamp: "now".into() };
        let text = telegram_text(&message);
        assert_eq!(text.chars().count(), TELEGRAM_MAX_CHARS);
        assert!(text.starts_with("[HIGH] t\n\n"));
    }

    #[test]
    fn a_telegram_refusal_carries_its_description_never_the_token() {
        let token = "123456789:AAHdqTcvCH1vGWJxfSeofSAs0K5PALDsawQ";
        let body = r#"{"ok":false,"error_code":400,"description":"Bad Request: chat not found"}"#;
        let error = telegram_failure(400, body, token);
        assert_eq!(error, "Telegram answered HTTP 400: Bad Request: chat not found");
        assert_eq!(telegram_hint(&error), Some("bad_request"));
        // a description quoting the token (or its secret half) is redacted; control characters go
        let echo = format!(r#"{{"ok":false,"description":"Unauthorized for bot{token} and AAHdqTcvCH1vGWJxfSeofSAs0K5PALDsawQ\n<b>x</b>"}}"#);
        let error = telegram_failure(401, &echo, token);
        assert!(!error.contains("AAHdq"), "{error}");
        assert!(!error.contains('\n'), "{error}");
        assert!(error.starts_with("Telegram answered HTTP 401: Unauthorized for bot"), "{error}");
        assert_eq!(telegram_hint(&error), Some("unauthorized"));
        // long descriptions are cut; a body that is not Telegram's JSON adds nothing
        let long = format!(r#"{{"description":"Forbidden: {}"}}"#, "x".repeat(1000));
        assert!(telegram_failure(403, &long, token).chars().count() <= 260);
        assert_eq!(telegram_hint(&telegram_failure(403, &long, token)), Some("forbidden"));
        assert_eq!(telegram_failure(502, "<html>Bad gateway</html>", token), "Telegram answered HTTP 502");
        assert_eq!(telegram_hint("Telegram answered HTTP 502"), None);
        assert_eq!(telegram_hint("receiver answered HTTP 400"), None);
    }

    #[test]
    fn severity_filter_and_status_hide_secrets() {
        let config = ChannelConfig { channel: Channel::Telegram, enabled: true, target: "@omnia_alerts".into(), secret: "123456789:AAHdqTcvCH1vGWJxfSeofSAs0K5PALDsawQ".into(), min_severity: "HIGH".into() };
        assert!(!config.wants("MEDIUM"));
        assert!(config.wants("critical"));
        let shown = format!("{}{}", config.public_json(), config.status_json());
        assert!(!shown.contains("AAHdq"), "{shown}");
        assert!(!config.status_json().to_string().contains("omnia_alerts"));
    }

    #[tokio::test]
    async fn an_error_body_is_read_only_up_to_the_limit() {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        tokio::spawn(async move {
            for size in [10usize, 64 * 1024] {
                let (mut socket, _) = listener.accept().await.unwrap();
                let mut request = [0u8; 4096];
                let _ = socket.read(&mut request).await;
                let head = format!("HTTP/1.1 400 Bad Request\r\ncontent-length: {size}\r\nconnection: close\r\n\r\n");
                let _ = socket.write_all(head.as_bytes()).await;
                let _ = socket.write_all(&vec![b'x'; size]).await;
            }
        });
        let client = reqwest::Client::builder().no_proxy().build().unwrap();
        let url = format!("http://127.0.0.1:{port}/");
        let small = client.get(&url).send().await.unwrap();
        assert_eq!(read_capped(small, 1024).await.as_deref(), Some(&b"xxxxxxxxxx"[..]));
        let large = client.get(&url).send().await.unwrap();
        assert_eq!(read_capped(large, 1024).await, None);
    }
}
