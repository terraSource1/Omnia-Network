// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Salvatore Lombardo (TerraSource)
//! Threat alert and scheduled-scan e-mails, as `EmailNotifier.send_threat_alert_async`
//! and `send_scan_completed_async` (src/core/notifier.py). The configuration is the same `email_alert_config`
//! JSON in `system_settings`, edited from the settings page. The fixed texts follow the
//! installation's language (`words`). Server status alerts (offline, silent agent, CPU/RAM/disk,
//! new port, recovery) have their own e-mail and channel text (`server_status`).

mod server_status;
mod words;

use crate::context::AppContext;
use crate::iot::advice::Lang;
use crate::server_msg::Msg;
use crate::threats::ThreatRecord;
use axum::extract::State;
use axum::response::{IntoResponse, Response};
use axum::Json;
use lettre::message::{header::ContentType, Mailbox, MultiPart, SinglePart};
use lettre::transport::smtp::authentication::Credentials;
use lettre::{AsyncSmtpTransport, AsyncTransport, Message, Tokio1Executor};
use serde_json::{json, Map, Value};
use sqlx::SqlitePool;
use std::time::Duration;

const SMTP_TIMEOUT: Duration = Duration::from_secs(10);

#[derive(Debug, Clone, PartialEq)]
pub struct EmailConfig {
    pub enabled: bool,
    pub smtp_server: String,
    pub smtp_port: u16,
    pub smtp_user: String,
    pub smtp_password: String,
    pub use_tls: bool,
    pub use_ssl: bool,
    pub sender_name: String,
    pub sender_email: String,
    pub recipients: Vec<String>,
    pub min_severity: String,
}

/// `EmailNotifier.get_config` defaults, in Python's key order.
pub fn default_config() -> Map<String, Value> {
    let defaults = json!({
        "enabled": false,
        "smtp_server": "",
        "smtp_port": 587,
        "smtp_user": "",
        "smtp_password": "",
        "use_tls": true,
        "use_ssl": false,
        "sender_name": "Omnia-Network Security",
        "sender_email": "",
        "recipient_emails": [],
        "min_severity": "MEDIUM",
    });
    match defaults {
        Value::Object(map) => map,
        _ => unreachable!(),
    }
}

/// Defaults overlaid with the saved JSON, like `default_config.update(saved)`.
pub async fn load_config_map(pool: &SqlitePool) -> Map<String, Value> {
    let mut config = default_config();
    let row: Option<(String,)> = sqlx::query_as("SELECT value FROM system_settings WHERE key = 'email_alert_config'")
        .fetch_optional(pool)
        .await
        .unwrap_or(None);
    if let Some(Value::Object(saved)) = row.and_then(|(json,)| serde_json::from_str::<Value>(&json).ok()) {
        for (key, value) in saved {
            config.insert(key, value);
        }
    }
    // stored sealed (`secret_box`); a plaintext value from before the migration is read as is
    if let Some(stored) = config.get("smtp_password").and_then(Value::as_str).map(str::to_string) {
        let plain = crate::secret_box::open_or_plain(&stored).unwrap_or_else(|e| {
            tracing::warn!("SMTP password unreadable ({e}): re-enter it in the settings");
            String::new()
        });
        config.insert("smtp_password".into(), json!(plain));
    }
    config
}

/// Startup migration: a plaintext SMTP password left by an older version is sealed in place.
pub async fn seal_stored_password(pool: &SqlitePool) -> Result<bool, sqlx::Error> {
    let raw: Option<String> = sqlx::query_scalar("SELECT value FROM system_settings WHERE key = 'email_alert_config'")
        .fetch_optional(pool)
        .await?;
    let Some(Value::Object(mut saved)) = raw.and_then(|json| serde_json::from_str::<Value>(&json).ok()) else {
        return Ok(false);
    };
    let Some(plain) = saved.get("smtp_password").and_then(Value::as_str).filter(|p| !p.is_empty() && !crate::secret_box::is_sealed(p)) else {
        return Ok(false);
    };
    let sealed = crate::secret_box::seal(plain);
    saved.insert("smtp_password".into(), json!(sealed));
    sqlx::query("UPDATE system_settings SET value = ? WHERE key = 'email_alert_config'")
        .bind(crate::py_json::dumps(&Value::Object(saved)))
        .execute(pool)
        .await?;
    Ok(true)
}

/// `EmailNotifier.save_config`: an empty or masked password keeps the stored one.
pub async fn save_config(pool: &SqlitePool, mut config: Map<String, Value>) -> Result<(), sqlx::Error> {
    let password = config.get("smtp_password").and_then(Value::as_str).unwrap_or("");
    if password.is_empty() || password == MASKED_PASSWORD {
        let current = load_config_map(pool).await;
        config.insert("smtp_password".into(), current.get("smtp_password").cloned().unwrap_or(json!("")));
    }
    // the password is stored sealed, never in clear
    if let Some(plain) = config.get("smtp_password").and_then(Value::as_str).map(str::to_string) {
        config.insert("smtp_password".into(), json!(crate::secret_box::seal_if_plain(&plain)));
    }
    sqlx::query(
        "INSERT INTO system_settings (key, value) VALUES ('email_alert_config', ?) \
         ON CONFLICT(key) DO UPDATE SET value = excluded.value",
    )
    .bind(crate::py_json::dumps(&Value::Object(config)))
    .execute(pool)
    .await?;
    Ok(())
}

pub const MASKED_PASSWORD: &str = "********";

impl EmailConfig {
    /// Typed view of the merged configuration.
    pub fn from_saved(saved: Option<&Value>) -> Self {
        let get = |key: &str| saved.and_then(|v| v.get(key));
        let text = |key: &str, default: &str| get(key).and_then(Value::as_str).unwrap_or(default).to_string();
        let flag = |key: &str, default: bool| get(key).and_then(Value::as_bool).unwrap_or(default);
        let port = get("smtp_port")
            .and_then(|v| v.as_u64().or_else(|| v.as_str().and_then(|s| s.trim().parse().ok())))
            .and_then(|p| u16::try_from(p).ok())
            .unwrap_or(587);
        let recipients = get("recipient_emails")
            .and_then(Value::as_array)
            .map(|list| list.iter().filter_map(Value::as_str).map(str::to_string).collect())
            .unwrap_or_default();
        Self {
            enabled: flag("enabled", false),
            smtp_server: text("smtp_server", ""),
            smtp_port: port,
            smtp_user: text("smtp_user", ""),
            smtp_password: text("smtp_password", ""),
            use_tls: flag("use_tls", true),
            use_ssl: flag("use_ssl", false),
            sender_name: text("sender_name", "Omnia-Network Security"),
            sender_email: text("sender_email", ""),
            recipients,
            min_severity: text("min_severity", "MEDIUM"),
        }
    }

    /// Recipients of reports (digests): alerts enabled, a real SMTP server, placeholder
    /// addresses left out. Unlike alerts, no severity filter.
    pub fn report_recipients(&self) -> Vec<String> {
        let server = self.smtp_server.trim().to_lowercase();
        if !self.enabled || server.is_empty() || server.contains("example.com") || server.contains("example.org") {
            return Vec::new();
        }
        self.recipients.iter().filter(|r| !r.is_empty() && !r.contains("example.com")).map(|r| r.trim().to_string()).collect()
    }

    /// Recipients the alert goes to, or none when Python would not send it.
    pub fn recipients_for(&self, severity: &str) -> Vec<String> {
        let server = self.smtp_server.trim().to_lowercase();
        if !self.enabled || server.is_empty() || server.contains("example.com") || server.contains("example.org") {
            return Vec::new();
        }
        if severity_rank(severity) < severity_rank(&self.min_severity) {
            return Vec::new();
        }
        self.recipients
            .iter()
            .filter(|r| !r.is_empty() && !r.contains("example.com"))
            .map(|r| r.trim().to_string())
            .collect()
    }
}

impl EmailConfig {
    /// A real SMTP server and at least one real recipient: what alerts need besides `enabled`.
    pub fn is_configured(&self) -> bool {
        let server = self.smtp_server.trim().to_lowercase();
        let real_server = !server.is_empty() && !server.contains("example.com") && !server.contains("example.org");
        real_server && self.recipients.iter().any(|r| !r.trim().is_empty() && !r.contains("example.com"))
    }

    /// Channel state without anything secret: no server, user, password or address.
    pub fn status_json(&self) -> Value {
        let min_severity = match self.min_severity.to_uppercase().as_str() {
            s @ ("LOW" | "MEDIUM" | "HIGH" | "CRITICAL") => s.to_string(),
            _ => "MEDIUM".to_string(),
        };
        json!({ "configured": self.is_configured(), "enabled": self.enabled, "min_severity": min_severity })
    }
}

/// `GET /api/alerts/status`: which alert channels reach someone. E-mail, webhook and Telegram
/// depend on the settings; the realtime channel (WebSocket toast) is always on for open browsers.
pub async fn alerts_status(State(ctx): State<AppContext>) -> Response {
    let config = load_config(&ctx.pool).await;
    let webhook = crate::alert_channels::load(&ctx.pool, crate::alert_channels::Channel::Webhook).await;
    let telegram = crate::alert_channels::load(&ctx.pool, crate::alert_channels::Channel::Telegram).await;
    Json(json!({
        "email": config.status_json(),
        "webhook": webhook.status_json(),
        "telegram": telegram.status_json(),
        "realtime": true,
    }))
    .into_response()
}

fn severity_rank(severity: &str) -> u8 {
    match severity.to_uppercase().as_str() {
        "LOW" => 1,
        "HIGH" => 3,
        "CRITICAL" => 4,
        _ => 2,
    }
}

pub(crate) fn escape(text: &str) -> String {
    text.replace('&', "&amp;").replace('<', "&lt;").replace('>', "&gt;").replace('"', "&quot;")
}

async fn load_config(pool: &SqlitePool) -> EmailConfig {
    EmailConfig::from_saved(Some(&Value::Object(load_config_map(pool).await)))
}

/// Sends the alert in the background by e-mail, webhook and Telegram (each with its own
/// minimum severity); failures are only logged, like in Python.
pub fn send_threat_alert(pool: SqlitePool, threat: ThreatRecord) {
    send_alert(pool, threat, None);
}

/// `send_threat_alert` with the threat's message (`details_msg`): a server status reads its
/// numbers from it.
pub fn send_alert(pool: SqlitePool, threat: ThreatRecord, msg: Option<Msg>) {
    tokio::spawn(async move { alert_everywhere(&pool, &threat, msg.as_ref()).await });
}

/// The server status of a threat with the server's name resolved, or `None` for an attack.
async fn server_status_of(pool: &SqlitePool, threat: &ThreatRecord, msg: Option<&Msg>) -> Option<server_status::ServerStatus> {
    let mut status = server_status::from_threat(threat, msg)?;
    status.server = server_status::display_name(pool, &status.server).await;
    Some(status)
}

async fn alert_everywhere(pool: &SqlitePool, threat: &ThreatRecord, msg: Option<&Msg>) {
    let config = load_config(pool).await;
    let status = server_status_of(pool, threat, msg).await;
    let recipients = config.recipients_for(&threat.severity);
    if !recipients.is_empty() {
        email_alert(pool, &config, &recipients, threat, status.as_ref()).await;
    }
    let message = match &status {
        Some(s) => s.channel_message(threat, crate::digests::notification_lang(pool).await),
        None => channel_message(threat),
    };
    crate::alert_channels::dispatch(pool, &message).await;
}

/// The e-mail part of `send_threat_alert` alone (same recipients and minimum severity), for
/// metric triggers that name their channels. Awaits the delivery; failures are only logged.
pub async fn email_only_alert(pool: &SqlitePool, threat: &ThreatRecord) {
    let config = load_config(pool).await;
    let recipients = config.recipients_for(&threat.severity);
    if !recipients.is_empty() {
        let status = server_status_of(pool, threat, None).await;
        email_alert(pool, &config, &recipients, threat, status.as_ref()).await;
    }
}

async fn email_alert(pool: &SqlitePool, config: &EmailConfig, recipients: &[String], threat: &ThreatRecord, status: Option<&server_status::ServerStatus>) {
    let lang = crate::digests::notification_lang(pool).await;
    match deliver(config, recipients, threat, status, lang).await {
        Ok(()) => tracing::info!("Threat alert email sent to {recipients:?} for {}", threat.threat_type),
        Err(e) => tracing::warn!("Failed to dispatch threat alert email: {e}"),
    }
}

/// A `POLICY_CHANGED` alert: like a threat alert, plus one message through the channel that
/// was just switched off (`farewell`), whatever its minimum severity.
pub fn send_policy_alert(pool: SqlitePool, record: ThreatRecord, farewell: Option<crate::alert_channel_routes::Farewell>) {
    use crate::alert_channel_routes::Farewell;
    tokio::spawn(async move {
        alert_everywhere(&pool, &record, None).await;
        match farewell {
            Some(Farewell::Email(old)) => {
                let old = EmailConfig { enabled: true, ..old };
                let recipients = old.report_recipients();
                if !recipients.is_empty() {
                    email_alert(&pool, &old, &recipients, &record, None).await;
                }
            }
            Some(Farewell::Channel(old)) => {
                if let Err(e) = crate::alert_channels::send_now(&old, &channel_message(&record)).await {
                    tracing::warn!("{} farewell alert not sent: {e}", old.channel.as_str());
                }
            }
            None => {}
        }
    });
}

/// The webhook / Telegram form of a threat alert.
pub fn channel_message(t: &ThreatRecord) -> crate::alert_channels::ChannelMessage {
    let mut details = t.details.clone();
    for (label, value) in [("Host", &t.hostname), ("IP", &t.source_ip), ("MAC", &t.source_mac)] {
        if !value.trim().is_empty() {
            details.push_str(&format!("\n{label}: {value}"));
        }
    }
    let title = if t.source_ip.trim().is_empty() { t.threat_type.clone() } else { format!("{} ({})", t.threat_type, t.source_ip) };
    crate::alert_channels::ChannelMessage {
        event: t.threat_type.clone(),
        severity: t.severity.to_uppercase(),
        title,
        details,
        timestamp: t.timestamp.clone(),
    }
}

/// What `send_scan_completed_async` puts in the e-mail of a finished scheduled scan.
pub struct ScanCompleted {
    pub title: String,
    pub scan_type: String,
    pub timestamp: String,
    pub target: String,
    pub location: String,
    pub total_devices: usize,
    pub new_devices: usize,
    pub duration: String,
}

/// Sends the scan report in the background. An explicit recipient gets it even with
/// alerts switched off, as long as SMTP is configured; failures are only logged.
pub fn send_scan_completed(pool: SqlitePool, scan: ScanCompleted, recipient: Option<String>) {
    tokio::spawn(async move {
        let config = load_config(&pool).await;
        let recipients = match recipient.map(|r| r.trim().to_string()).filter(|r| !r.is_empty()) {
            Some(r) => vec![r],
            None if config.enabled => {
                config.recipients.iter().filter(|r| !r.is_empty() && !r.contains("example.com")).map(|r| r.trim().to_string()).collect()
            }
            None => Vec::new(),
        };
        let server = config.smtp_server.trim().to_lowercase();
        if recipients.is_empty() || server.is_empty() || server.contains("example.com") {
            tracing::info!("Scan completion email not sent: no recipient or no SMTP server configured.");
            return;
        }
        let lang = crate::digests::notification_lang(&pool).await;
        let w = words::scan(lang);
        let subject = format!("✅ [{}] {}: {} ({})", w.subject_tag, w.subject, scan.title, scan.scan_type);
        match send(&config, &recipients, &subject, scan_html(&scan, lang)).await {
            Ok(()) => tracing::info!("Scan completion notification email sent to {recipients:?} for {}", scan.title),
            Err(e) => tracing::warn!("Could not dispatch scan completion email: {e}"),
        }
    });
}

/// Same layout as the Python template, with every value escaped: titles, targets and
/// locations are text users typed into the calendar. The fixed words are escaped too.
fn scan_html(s: &ScanCompleted, lang: Lang) -> String {
    let w = words::scan(lang);
    let row = |label: &str, style: &str, value: &str| {
        format!(r#"<tr style="border-bottom: 1px solid #1e293b;"><td style="padding: 10px 0; color: #94a3b8; width: 150px;">{}</td><td style="padding: 10px 0; {style}">{value}</td></tr>"#, escape(label))
    };
    let devices = w.devices_count.replace("{total}", &s.total_devices.to_string()).replace("{new}", &s.new_devices.to_string());
    format!(
        r#"<html><body style="font-family: Arial, sans-serif; color: #1e293b; background: #0b1120; padding: 20px;">
<div style="max-width: 600px; margin: auto; background: #0f172a; border: 1px solid #1e293b; border-radius: 12px; overflow: hidden; box-shadow: 0 10px 25px rgba(0,0,0,0.5);">
<div style="background: linear-gradient(135deg, #0284c7, #0369a1); padding: 20px; color: #ffffff;"><h2 style="margin: 0; font-size: 19px;">📅 {heading}</h2><span style="font-size: 12px; opacity: 0.85;">{tagline}</span></div>
<div style="padding: 24px; color: #e2e8f0;">
<div style="background: rgba(16, 185, 129, 0.1); border-left: 4px solid #10b981; padding: 14px; margin-bottom: 20px; border-radius: 4px;"><strong style="color: #34d399; font-size: 15px;">✓ {ok_title}</strong><div style="color: #94a3b8; font-size: 13px; margin-top: 4px;">{ok_text}</div></div>
<table style="width: 100%; border-collapse: collapse; font-size: 13.5px; margin-bottom: 20px;">{rows}</table>
<div style="background: #1e293b; border: 1px solid #334155; border-radius: 8px; padding: 14px; font-size: 13px; text-align: center;">📊 {portal_hint}<br><strong style="color: #38bdf8;">{portal_path}</strong></div>
<div style="margin-top: 24px; text-align: center; font-size: 11px; color: #64748b;">{footer}</div>
</div></div></body></html>"#,
        heading = escape(w.heading),
        tagline = escape(w.tagline),
        ok_title = escape(w.ok_title),
        ok_text = escape(w.ok_text),
        portal_hint = escape(w.portal_hint),
        portal_path = escape(w.portal_path),
        footer = escape(w.footer),
        rows = [
            row(w.name, "font-weight: bold; color: #38bdf8;", &escape(&s.title)),
            row(w.scan_type, "color: #f1f5f9; text-transform: capitalize;", &escape(&s.scan_type)),
            row(w.target, "color: #cbd5e1;", &escape(&s.target)),
            row(w.location, "color: #cbd5e1;", &escape(&s.location)),
            row(w.time, "color: #cbd5e1;", &escape(&s.timestamp)),
            row(w.devices, "font-weight: bold; color: #34d399;", &escape(&devices)),
            row(w.duration, "color: #94a3b8;", &format!("{}s", escape(&s.duration))),
        ]
        .concat(),
    )
}

/// `EmailNotifier.send_test_email`: (sent, message shown to the user).
pub async fn send_test_email(pool: &SqlitePool, target: Option<String>) -> (bool, String) {
    let config = load_config(pool).await;
    let Some(recipient) = target.filter(|t| !t.is_empty()).or_else(|| config.recipients.first().cloned()) else {
        return (false, "No recipient email address specified.".into());
    };
    if config.smtp_server.is_empty() {
        return (false, "SMTP server not configured.".into());
    }
    let w = words::test(crate::digests::notification_lang(pool).await);
    match send(&config, &[recipient], &format!("🧪 [TEST] {}", w.subject), test_html(&w, &chrono::Local::now().format("%Y-%m-%d %H:%M:%S").to_string())).await {
        Ok(()) => (true, "Email sent successfully.".into()),
        Err(e) => (false, e),
    }
}

fn test_html(w: &words::Test, time: &str) -> String {
    format!(
        r#"<html><body style="font-family: Arial, sans-serif; color: #1e293b; background: #f8fafc; padding: 20px;">
<div style="max-width: 600px; margin: auto; background: #ffffff; border: 1px solid #e2e8f0; border-radius: 8px; padding: 24px;">
<h2 style="color: #0284c7; margin-top: 0;">Omnia-Network Security</h2>
<p>{sent_by} <strong>Omnia-Network</strong>.</p>
<div style="background: #f0fdf4; border-left: 4px solid #16a34a; padding: 12px; margin: 16px 0; border-radius: 4px;"><strong style="color: #166534;">✓ {ok}</strong>
<p style="margin: 4px 0 0 0; font-size: 13px; color: #15803d;">{ready}</p></div>
<p style="font-size: 12px; color: #64748b; margin-top: 24px; border-top: 1px solid #e2e8f0; padding-top: 12px;">{label}: {time} • Omnia Core Notifier v1.0</p>
</div></body></html>"#,
        sent_by = escape(w.sent_by),
        ok = escape(w.ok),
        ready = escape(w.ready),
        label = escape(w.time),
        time = escape(time),
    )
}

async fn deliver(config: &EmailConfig, recipients: &[String], threat: &ThreatRecord, status: Option<&server_status::ServerStatus>, lang: Lang) -> Result<(), String> {
    let (subject, html) = alert_email(threat, status, lang);
    send(config, recipients, &subject, html).await
}

/// Subject and body of an alert e-mail: the server status template, else the attack template.
fn alert_email(threat: &ThreatRecord, status: Option<&server_status::ServerStatus>, lang: Lang) -> (String, String) {
    if let Some(status) = status {
        return (status.subject(lang), status.html(lang));
    }
    let subject = format!(
        "🚨 [{}] {}: {} ({})",
        threat.severity.to_uppercase(),
        words::alert(lang).subject,
        threat.threat_type,
        threat.source_ip
    );
    (subject, alert_html(threat, lang))
}

/// A file attached to an e-mail.
pub struct Attachment {
    pub filename: String,
    pub content_type: String,
    pub bytes: Vec<u8>,
}

/// Sends a report to `EmailConfig::report_recipients`, with an optional attachment. Returns how
/// many recipients it went to; no recipient or no SMTP server is an error.
pub async fn send_report(pool: &SqlitePool, subject: &str, html: String, attachment: Option<Attachment>) -> Result<usize, String> {
    let config = load_config(pool).await;
    let recipients = config.report_recipients();
    if recipients.is_empty() {
        return Err("no e-mail recipients or SMTP server configured".into());
    }
    let message = build_message(&config, &recipients, subject, html, attachment.as_ref())?;
    deliver_message(&config, message).await.map(|()| recipients.len())
}

/// `_send_smtp_message`, with Python's error wording.
async fn send(config: &EmailConfig, recipients: &[String], subject: &str, html: String) -> Result<(), String> {
    let message = build_message(config, recipients, subject, html, None)?;
    deliver_message(config, message).await
}

/// An HTML message, or `multipart/mixed` (HTML + file) when there is an attachment.
fn build_message(config: &EmailConfig, recipients: &[String], subject: &str, html: String, attachment: Option<&Attachment>) -> Result<Message, String> {
    let sender_email = [config.sender_email.as_str(), config.smtp_user.as_str()]
        .into_iter()
        .find(|s| !s.is_empty())
        .unwrap_or("alert@omnia-network.local");
    let from: Mailbox = format!("{} <{}>", config.sender_name, sender_email).parse().map_err(|e| format!("{e}"))?;
    let mut builder = Message::builder().from(from).subject(subject);
    for recipient in recipients {
        builder = builder.to(recipient.parse().map_err(|e| format!("{recipient}: {e}"))?);
    }
    match attachment {
        None => builder.header(ContentType::TEXT_HTML).body(html),
        Some(file) => {
            let content_type = ContentType::parse(&file.content_type).map_err(|e| e.to_string())?;
            let part = lettre::message::Attachment::new(file.filename.clone()).body(file.bytes.clone(), content_type);
            builder.multipart(MultiPart::mixed().singlepart(SinglePart::html(html)).singlepart(part))
        }
    }
    .map_err(|e| e.to_string())
}

async fn deliver_message(config: &EmailConfig, message: Message) -> Result<(), String> {
    let server = config.smtp_server.as_str();
    let mut transport = if config.use_ssl {
        AsyncSmtpTransport::<Tokio1Executor>::relay(server)
    } else if config.use_tls {
        AsyncSmtpTransport::<Tokio1Executor>::starttls_relay(server)
    } else {
        Ok(AsyncSmtpTransport::<Tokio1Executor>::builder_dangerous(server))
    }
    .map_err(|e| e.to_string())?
    .port(config.smtp_port)
    .timeout(Some(SMTP_TIMEOUT));
    if !config.smtp_user.is_empty() && !config.smtp_password.is_empty() {
        transport = transport.credentials(Credentials::new(config.smtp_user.clone(), config.smtp_password.clone()));
    }
    transport.build().send(message).await.map(|_| ()).map_err(|e| {
        let text = e.to_string();
        if e.is_permanent() && text.contains("535") {
            format!("SMTP authentication error (Invalid Username or Password): {text}")
        } else if !e.is_response() && !e.is_tls() {
            format!("Unable to connect to SMTP server {server}:{}: {text}", config.smtp_port)
        } else {
            format!("Error during SMTP delivery: {text}")
        }
    })
}

/// Same layout as the Python template. Values are escaped: details and hostnames
/// can contain text chosen by an attacker (request paths, user agents). The fixed words are
/// escaped too.
fn alert_html(t: &ThreatRecord, lang: Lang) -> String {
    let w = words::alert(lang);
    let host = if t.hostname.is_empty() { w.unknown_device } else { &t.hostname };
    let mac = if t.source_mac.is_empty() { w.unknown } else { &t.source_mac };
    format!(
        r#"<html><body style="font-family: Arial, sans-serif; color: #1e293b; background: #f8fafc; padding: 20px;">
<div style="max-width: 600px; margin: auto; background: #ffffff; border: 1px solid #cbd5e1; border-radius: 8px; overflow: hidden;">
<div style="background: #0f172a; padding: 16px 20px; color: #ffffff;"><h2 style="margin: 0; font-size: 18px; color: #38bdf8;">{heading}</h2><span style="font-size: 12px; color: #94a3b8;">{tagline}</span></div>
<div style="padding: 20px;">
<div style="background: #fef2f2; border-left: 4px solid #ef4444; padding: 12px; margin-bottom: 20px; border-radius: 0 4px 4px 0;"><strong style="color: #991b1b; font-size: 15px;">{l_kind}: {kind}</strong><div style="color: #b91c1c; font-size: 13px; margin-top: 4px;">{l_sev}: <strong>{sev}</strong></div></div>
<table style="width: 100%; border-collapse: collapse; font-size: 13px;">
<tr style="border-bottom: 1px solid #f1f5f9;"><td style="padding: 8px 0; color: #64748b; width: 140px;">{l_ip}</td><td style="padding: 8px 0; font-weight: bold; color: #0f172a;">{ip}</td></tr>
<tr style="border-bottom: 1px solid #f1f5f9;"><td style="padding: 8px 0; color: #64748b;">{l_mac}</td><td style="padding: 8px 0; font-family: monospace;">{mac}</td></tr>
<tr style="border-bottom: 1px solid #f1f5f9;"><td style="padding: 8px 0; color: #64748b;">{l_host}</td><td style="padding: 8px 0;">{host}</td></tr>
<tr style="border-bottom: 1px solid #f1f5f9;"><td style="padding: 8px 0; color: #64748b;">{l_time}</td><td style="padding: 8px 0;">{time}</td></tr>
</table>
<div style="margin-top: 16px; background: #f8fafc; border: 1px solid #e2e8f0; border-radius: 6px; padding: 12px; font-size: 12.5px;"><strong>{l_details}</strong><br><span style="color: #334155;">{details}</span></div>
<div style="margin-top: 24px; text-align: center;"><span style="font-size: 11.5px; color: #64748b;">{footer}</span></div>
</div></div></body></html>"#,
        heading = escape(w.heading),
        tagline = escape(w.tagline),
        l_kind = escape(w.threat_type),
        l_sev = escape(w.severity),
        l_ip = escape(w.ip),
        l_mac = escape(w.mac),
        l_host = escape(w.host),
        l_time = escape(w.time),
        l_details = escape(w.details),
        footer = escape(w.footer),
        kind = escape(&t.threat_type),
        sev = escape(&t.severity.to_uppercase()),
        ip = escape(&t.source_ip),
        mac = escape(mac),
        host = escape(host),
        time = escape(&t.timestamp),
        details = escape(&t.details),
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn defaults_and_overrides_match_python() {
        let default = EmailConfig::from_saved(None);
        assert!(!default.enabled && default.smtp_port == 587 && default.use_tls && default.min_severity == "MEDIUM");
        let saved = json!({"enabled": true, "smtp_server": "smtp.acme.it", "smtp_port": "465",
                           "recipient_emails": ["it@acme.it", "x@example.com", 5], "min_severity": "HIGH"});
        let config = EmailConfig::from_saved(Some(&saved));
        assert_eq!(config.smtp_port, 465);
        assert_eq!(config.recipients_for("CRITICAL"), vec!["it@acme.it"]);
        assert!(config.recipients_for("MEDIUM").is_empty());
    }

    #[test]
    fn disabled_or_placeholder_servers_send_nothing() {
        let off = EmailConfig::from_saved(Some(&json!({"smtp_server": "smtp.acme.it", "recipient_emails": ["a@acme.it"]})));
        assert!(off.recipients_for("CRITICAL").is_empty());
        let placeholder = EmailConfig::from_saved(Some(&json!({"enabled": true, "smtp_server": "smtp.example.com", "recipient_emails": ["a@acme.it"]})));
        assert!(placeholder.recipients_for("CRITICAL").is_empty());
    }

    #[test]
    fn report_recipients_need_enabled_alerts_and_a_real_server() {
        let saved = json!({"enabled": true, "smtp_server": "smtp.acme.it", "recipient_emails": ["it@acme.it", "x@example.com", ""], "min_severity": "CRITICAL"});
        assert_eq!(EmailConfig::from_saved(Some(&saved)).report_recipients(), vec!["it@acme.it"]);
        let off = json!({"enabled": false, "smtp_server": "smtp.acme.it", "recipient_emails": ["it@acme.it"]});
        assert!(EmailConfig::from_saved(Some(&off)).report_recipients().is_empty());
    }

    #[test]
    fn an_attachment_makes_a_multipart_message() {
        let config = EmailConfig::from_saved(Some(&json!({"smtp_server": "smtp.acme.it", "sender_email": "omnia@acme.it"})));
        let to = vec!["it@acme.it".to_string()];
        let file = Attachment { filename: "report.pdf".into(), content_type: "application/pdf".into(), bytes: b"%PDF-1.7 test".to_vec() };
        let raw = String::from_utf8(build_message(&config, &to, "Weekly", "<p>hi</p>".into(), Some(&file)).unwrap().formatted()).unwrap();
        assert!(raw.contains("multipart/mixed") && raw.contains("report.pdf") && raw.contains("application/pdf"), "{raw}");
        let plain = String::from_utf8(build_message(&config, &to, "Weekly", "<p>hi</p>".into(), None).unwrap().formatted()).unwrap();
        assert!(!plain.contains("multipart") && plain.contains("text/html"));
    }

    #[test]
    fn attacker_text_is_escaped() {
        assert_eq!(escape("<script>&\""), "&lt;script&gt;&amp;&quot;");
    }

    #[test]
    fn scan_report_escapes_calendar_text() {
        let scan = ScanCompleted {
            title: "<img src=x onerror=alert(1)>".into(),
            scan_type: "globale".into(),
            timestamp: "2026-10-29 10:00:00".into(),
            target: "Rete Locale".into(),
            location: "A&B".into(),
            total_devices: 3,
            new_devices: 1,
            duration: "6.4".into(),
        };
        let html = scan_html(&scan, Lang::It);
        assert!(html.contains("&lt;img src=x onerror=alert(1)&gt;") && !html.contains("<img"));
        assert!(html.contains("A&amp;B") && html.contains("3 totali (1 nuovi)") && html.contains("6.4s"));
        let english = scan_html(&scan, Lang::En);
        assert!(english.contains("&lt;img src=x onerror=alert(1)&gt;") && !english.contains("<img"));
        assert!(english.contains("3 total (1 new)") && english.contains("Scheduled scan finished"), "{english}");
    }

    const LANGS: [Lang; 5] = [Lang::It, Lang::De, Lang::En, Lang::Fr, Lang::Es];

    #[test]
    fn every_language_has_all_the_e_mail_words() {
        for lang in LANGS {
            let a = words::alert(lang);
            let s = words::scan(lang);
            let t = words::test(lang);
            let all = [
                a.subject, a.heading, a.tagline, a.threat_type, a.severity, a.ip, a.mac, a.host, a.time, a.details, a.footer, a.unknown_device, a.unknown,
                s.subject_tag, s.subject, s.heading, s.tagline, s.ok_title, s.ok_text, s.portal_hint, s.portal_path, s.footer, s.name, s.scan_type,
                s.target, s.location, s.time, s.devices, s.devices_count, s.duration, t.subject, t.sent_by, t.ok, t.ready, t.time,
            ];
            assert!(all.iter().all(|w| !w.trim().is_empty()), "{lang:?}");
            assert!(s.devices_count.contains("{total}") && s.devices_count.contains("{new}"), "{lang:?}");
        }
        assert_ne!(words::alert(Lang::It).heading, words::alert(Lang::En).heading);
        assert_ne!(words::scan(Lang::It).heading, words::scan(Lang::En).heading);
        assert_ne!(words::test(Lang::It).subject, words::test(Lang::En).subject);
    }

    #[test]
    fn alert_e_mail_follows_the_language_and_escapes_values() {
        let threat = ThreatRecord {
            id: None,
            threat_type: "PORT_SCAN".into(),
            source_ip: "192.0.2.7".into(),
            source_mac: String::new(),
            hostname: "<b>cam</b>".into(),
            vendor: String::new(),
            switch_port: None,
            severity: "high".into(),
            details: "GET /<script>".into(),
            status: "active".into(),
            timestamp: "2026-11-16 10:00:00".into(),
        };
        let it = alert_html(&threat, Lang::It);
        let de = alert_html(&threat, Lang::De);
        assert!(it.contains("Dettagli Tecnici dell'Evento") && it.contains("Sconosciuto"), "{it}");
        assert!(de.contains("Technische Details des Ereignisses") && !de.contains("Dettagli"), "{de}");
        for html in [it, de] {
            assert!(html.contains("&lt;b&gt;cam&lt;/b&gt;") && html.contains("GET /&lt;script&gt;") && !html.contains("<script>"));
        }
        let test = test_html(&words::test(Lang::Fr), "2026-11-16 10:00:00");
        assert!(test.contains("Connexion SMTP") && test.contains("<strong>Omnia-Network</strong>"), "{test}");
    }

    #[test]
    fn attacks_keep_the_attack_e_mail_and_servers_get_the_status_e_mail() {
        let mut attack = ThreatRecord {
            id: None,
            threat_type: "PORT_SCAN".into(),
            source_ip: "192.0.2.7".into(),
            source_mac: "AA:BB:CC:DD:EE:FF".into(),
            hostname: "cam".into(),
            vendor: String::new(),
            switch_port: None,
            severity: "high".into(),
            details: "ports 1-1024".into(),
            status: "active".into(),
            timestamp: "2026-11-19 10:00:00".into(),
        };
        let status = server_status::from_threat(&attack, None);
        assert!(status.is_none());
        let (subject, html) = alert_email(&attack, status.as_ref(), Lang::It);
        assert_eq!(subject, "🚨 [HIGH] Allarme Sicurezza Omnia: PORT_SCAN (192.0.2.7)");
        assert_eq!(html, alert_html(&attack, Lang::It), "the attack template, unchanged");
        assert!(html.contains("allarme intrusione") && html.contains("Tipo Minaccia"));

        attack.threat_type = "SERVER_AGENT_SILENT".into();
        attack.source_ip = String::new();
        attack.source_mac = String::new();
        let msg = Msg::new("server_history.threat.agent_silent").with("host", "WIN-X").with("minutes", 3);
        let status = server_status::from_threat(&attack, Some(&msg));
        let (subject, html) = alert_email(&attack, status.as_ref(), Lang::It);
        assert_eq!(subject, "⚠️ Omnia: il server WIN-X non contatta Omnia da 3 min");
        assert!(!html.contains("intrusione") && !html.contains("Tipo Minaccia") && !html.contains("MAC"), "{html}");
        // the Telegram / webhook form of an attack is unchanged too
        assert_eq!(channel_message(&ThreatRecord { threat_type: "PORT_SCAN".into(), source_ip: "192.0.2.7".into(), ..attack.clone() }).title, "PORT_SCAN (192.0.2.7)");
    }
}
