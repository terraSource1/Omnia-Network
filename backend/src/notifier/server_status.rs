// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Salvatore Lombardo (TerraSource)
//! Server status messages (session 4g): an offline server, a silent Omnia agent, high CPU / RAM /
//! disk, a new open port and the recovery are not attacks, so they get their own e-mail (orange
//! box for a problem, green for a recovery, a short "what to check" line, no empty IP/MAC rows)
//! and a readable Telegram / webhook title and text in the installation's language. Real attack
//! alerts keep `alert_html`.
//!
//! The numbers come from the threat's `Msg` (`server_history::alerts`, `host_inventory::port_watch`),
//! never parsed from the English details. A history target `srv:<source>:<id>` is shown by the
//! server's name. Every value is cleaned of control characters (it goes into the subject too) and
//! escaped in the HTML: hostnames come from the devices.

use super::{escape, words};
use crate::alert_channels::ChannelMessage;
use crate::iot::advice::Lang;
use crate::server_msg::Msg;
use crate::threats::ThreatRecord;
use serde_json::{Map, Value};
use sqlx::SqlitePool;

/// Threat type of the recovery message (`server_history::alerts::notify_resolved`).
pub const RECOVERED: &str = "SERVER_RECOVERED";
/// Longest server name or port list shown, in characters.
const MAX_VALUE_CHARS: usize = 200;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Metric {
    Cpu,
    Mem,
    Disk,
}

impl Metric {
    fn parse(raw: &str) -> Option<Self> {
        match raw {
            "cpu" => Some(Self::Cpu),
            "mem" => Some(Self::Mem),
            "disk" => Some(Self::Disk),
            _ => None,
        }
    }
}

#[derive(Debug, Clone, PartialEq)]
pub(crate) enum Event {
    Silent { minutes: Option<i64> },
    Offline { since: String },
    High { metric: Metric, value: Option<f64>, threshold: Option<f64>, minutes: Option<i64> },
    NewPort { ports: String },
    BackOnline,
    BackToNormal { metric: Metric, value: Option<f64> },
}

impl Event {
    fn is_problem(&self) -> bool {
        !matches!(self, Self::BackOnline | Self::BackToNormal { .. })
    }
}

/// One server status message.
#[derive(Debug, Clone, PartialEq)]
pub(crate) struct ServerStatus {
    pub event: Event,
    pub server: String,
    pub ip: String,
    pub timestamp: String,
}

/// The parameters of a threat message, also inside a CTI wrapper (`threat.cti_match`).
fn params_of(msg: Option<&Msg>) -> Map<String, Value> {
    let Some(msg) = msg else { return Map::new() };
    if msg.code == "threat.cti_match" {
        if let Some(inner) = msg.params.get("details").and_then(|d| d.get("params")).and_then(Value::as_object) {
            return inner.clone();
        }
    }
    msg.params.clone()
}

/// Text without control characters (no header or line injection), capped.
fn clean(raw: &str) -> String {
    raw.chars().map(|c| if c.is_control() { ' ' } else { c }).take(MAX_VALUE_CHARS).collect::<String>().trim().to_string()
}

fn number(params: &Map<String, Value>, key: &str) -> Option<f64> {
    params.get(key).and_then(|v| v.as_f64().or_else(|| v.as_str().and_then(|s| s.trim().parse().ok()))).filter(|v| v.is_finite())
}

fn text(params: &Map<String, Value>, key: &str) -> String {
    params.get(key).and_then(Value::as_str).map(clean).unwrap_or_default()
}

/// The server status of a threat, or `None` for every other threat (attacks keep their e-mail).
pub(crate) fn from_threat(t: &ThreatRecord, msg: Option<&Msg>) -> Option<ServerStatus> {
    let p = params_of(msg);
    let high = |metric| Event::High { metric, value: number(&p, "value"), threshold: number(&p, "threshold"), minutes: number(&p, "minutes").map(|m| m as i64) };
    let event = match t.threat_type.as_str() {
        crate::server_history::SILENT_THREAT => Event::Silent { minutes: number(&p, "minutes").map(|m| m as i64) },
        "SERVER_OFFLINE" => Event::Offline { since: text(&p, "since") },
        "SERVER_CPU_HIGH" => high(Metric::Cpu),
        "SERVER_MEMORY_HIGH" => high(Metric::Mem),
        "SERVER_DISK_FULL" => high(Metric::Disk),
        crate::host_inventory::port_watch::THREAT_TYPE => Event::NewPort { ports: text(&p, "ports") },
        RECOVERED => match Metric::parse(&text(&p, "kind")) {
            Some(metric) => Event::BackToNormal { metric, value: number(&p, "value") },
            None => Event::BackOnline,
        },
        _ => return None,
    };
    // the message names the server (`host` of a silent agent, `server` of the others)
    let named = [text(&p, "host"), text(&p, "server")].into_iter().find(|s| !s.is_empty());
    Some(ServerStatus { event, server: named.unwrap_or_else(|| clean(&t.hostname)), ip: clean(&t.source_ip), timestamp: clean(&t.timestamp) })
}

/// The name of a history target `srv:<source>:<id>` (the agent's hostname, the SSH host's or the
/// node's name); any other text, or a server no longer known, is kept as it is.
pub(crate) async fn display_name(pool: &SqlitePool, server: &str) -> String {
    let Some((source, id)) = server.strip_prefix("srv:").and_then(|rest| rest.split_once(':')) else {
        return server.to_string();
    };
    let sql = match source {
        "agent" => "SELECT hostname FROM endpoint_agents WHERE id = ?",
        "ssh" => "SELECT name FROM ssh_hosts WHERE id = ?",
        "node" => "SELECT name FROM server_nodes WHERE id = ?",
        _ => return server.to_string(),
    };
    let query = sqlx::query_scalar::<_, Option<String>>(sql);
    let found = match id.parse::<i64>() {
        Ok(n) if source != "node" => query.bind(n).fetch_optional(pool).await,
        _ => query.bind(id).fetch_optional(pool).await,
    };
    match found {
        Ok(Some(Some(name))) if !clean(&name).is_empty() => clean(&name),
        _ => server.to_string(),
    }
}

/// `{value}` as written to people: no ".0" on whole numbers.
fn pct(value: f64) -> String {
    let rounded = (value * 10.0).round() / 10.0;
    if rounded.fract() == 0.0 { format!("{}", rounded as i64) } else { format!("{rounded}") }
}

fn capitalised(text: &str) -> String {
    let mut chars = text.chars();
    chars.next().map(|first| first.to_uppercase().chain(chars).collect()).unwrap_or_default()
}

impl ServerStatus {
    /// The sentence that says what happened (subject, title and headline).
    fn sentence(&self, w: &words::Server) -> String {
        let template = match &self.event {
            Event::Silent { minutes: Some(_) } => w.silent,
            Event::Silent { minutes: None } => w.silent_untimed,
            Event::Offline { .. } => w.offline,
            Event::High { metric: Metric::Cpu, .. } => w.cpu,
            Event::High { metric: Metric::Mem, .. } => w.mem,
            Event::High { metric: Metric::Disk, .. } => w.disk,
            Event::NewPort { .. } => w.new_port,
            Event::BackOnline => w.back_online,
            Event::BackToNormal { metric: Metric::Cpu, .. } => w.cpu_ok,
            Event::BackToNormal { metric: Metric::Mem, .. } => w.mem_ok,
            Event::BackToNormal { metric: Metric::Disk, .. } => w.disk_ok,
        };
        let minutes = match &self.event {
            Event::Silent { minutes: Some(m) } => m.to_string(),
            _ => String::new(),
        };
        let sentence = template.replace("{minutes}", &minutes).replace("{server}", &self.server);
        match &self.event {
            Event::High { value: Some(v), .. } | Event::BackToNormal { value: Some(v), .. } => format!("{sentence} ({}%)", pct(*v)),
            _ => sentence,
        }
    }

    fn icon(&self) -> &'static str {
        if self.event.is_problem() { "⚠️" } else { "✅" }
    }

    /// E-mail subject and channel title: "⚠️ Omnia: il server WIN-X non contatta Omnia da 3 min".
    pub(crate) fn subject(&self, lang: Lang) -> String {
        format!("{} Omnia: {}", self.icon(), self.sentence(&words::server(lang)))
    }

    /// The "what to check" text of a problem.
    fn advice(&self, w: &words::Server) -> &'static str {
        match &self.event {
            Event::Silent { .. } | Event::Offline { .. } => w.check_offline,
            Event::High { metric: Metric::Cpu, .. } => w.check_cpu,
            Event::High { metric: Metric::Mem, .. } => w.check_mem,
            Event::High { metric: Metric::Disk, .. } => w.check_disk,
            Event::NewPort { .. } => w.check_port,
            Event::BackOnline | Event::BackToNormal { .. } => w.all_good,
        }
    }

    /// (label, value) rows; empty values are left out.
    fn rows(&self, w: &words::Server) -> Vec<(&'static str, String)> {
        let measured = match &self.event {
            Event::High { value: Some(v), threshold: Some(t), minutes: Some(m), .. } => {
                w.threshold.replace("{value}", &pct(*v)).replace("{threshold}", &pct(*t)).replace("{minutes}", &m.to_string())
            }
            Event::High { value: Some(v), .. } | Event::BackToNormal { value: Some(v), .. } => format!("{}%", pct(*v)),
            _ => String::new(),
        };
        let since = match &self.event {
            Event::Offline { since } => since.clone(),
            _ => String::new(),
        };
        let ports = match &self.event {
            Event::NewPort { ports } => ports.clone(),
            _ => String::new(),
        };
        [(w.server, self.server.clone()), (w.ip, self.ip.clone()), (w.last_data, since), (w.measured, measured), (w.ports, ports), (w.time, self.timestamp.clone())]
            .into_iter()
            .filter(|(_, value)| !value.trim().is_empty())
            .collect()
    }

    pub(crate) fn html(&self, lang: Lang) -> String {
        let w = words::server(lang);
        let (bg, border, color) = if self.event.is_problem() { ("#fff7ed", "#f97316", "#9a3412") } else { ("#f0fdf4", "#16a34a", "#166534") };
        let rows: String = self
            .rows(&w)
            .iter()
            .map(|(label, value)| {
                format!(
                    r#"<tr style="border-bottom: 1px solid #f1f5f9;"><td style="padding: 8px 0; color: #64748b; width: 160px;">{}</td><td style="padding: 8px 0; color: #0f172a;">{}</td></tr>"#,
                    escape(label),
                    escape(value)
                )
            })
            .collect();
        let advice = if self.event.is_problem() {
            format!("<strong>{}</strong> {}", escape(w.check), escape(self.advice(&w)))
        } else {
            escape(self.advice(&w))
        };
        format!(
            r#"<html><body style="font-family: Arial, sans-serif; color: #1e293b; background: #f8fafc; padding: 20px;">
<div style="max-width: 600px; margin: auto; background: #ffffff; border: 1px solid #cbd5e1; border-radius: 8px; overflow: hidden;">
<div style="background: #0f172a; padding: 16px 20px; color: #ffffff;"><h2 style="margin: 0; font-size: 18px; color: #38bdf8;">{heading}</h2></div>
<div style="padding: 20px;">
<div style="background: {bg}; border-left: 4px solid {border}; padding: 12px; margin-bottom: 20px; border-radius: 0 4px 4px 0;"><strong style="color: {color}; font-size: 15px;">{icon} {headline}</strong></div>
<table style="width: 100%; border-collapse: collapse; font-size: 13px;">{rows}</table>
<div style="margin-top: 16px; background: #f8fafc; border: 1px solid #e2e8f0; border-radius: 6px; padding: 12px; font-size: 13px; color: #334155;">{advice}</div>
<div style="margin-top: 24px; text-align: center;"><span style="font-size: 11.5px; color: #64748b;">{footer}</span></div>
</div></div></body></html>"#,
            heading = escape(w.heading),
            icon = self.icon(),
            headline = escape(&capitalised(&self.sentence(&w))),
            footer = escape(w.footer),
        )
    }

    /// The webhook / Telegram form: the same title as the e-mail subject, plain text.
    pub(crate) fn channel_message(&self, t: &ThreatRecord, lang: Lang) -> ChannelMessage {
        let w = words::server(lang);
        let mut details = capitalised(&self.sentence(&w));
        details.push('.');
        for (label, value) in self.rows(&w).into_iter().filter(|(label, _)| *label != w.time) {
            details.push_str(&format!("\n{label} {value}"));
        }
        let advice = self.advice(&w);
        details.push_str(&if self.event.is_problem() { format!("\n\n{} {advice}", w.check) } else { format!("\n\n{advice}") });
        ChannelMessage { event: t.threat_type.clone(), severity: t.severity.to_uppercase(), title: self.subject(lang), details, timestamp: t.timestamp.clone() }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn record(threat_type: &str, hostname: &str) -> ThreatRecord {
        ThreatRecord {
            id: None,
            threat_type: threat_type.into(),
            source_ip: String::new(),
            source_mac: String::new(),
            hostname: hostname.into(),
            vendor: String::new(),
            switch_port: None,
            severity: "MEDIUM".into(),
            details: "Server x: English text".into(),
            status: "active".into(),
            timestamp: "2026-11-19 10:00:00".into(),
        }
    }

    fn status(threat_type: &str, msg: Msg) -> (ThreatRecord, ServerStatus) {
        let t = record(threat_type, "srv:agent:7");
        let s = from_threat(&t, Some(&msg)).expect("a server status");
        (t, s)
    }

    const LANGS: [Lang; 5] = [Lang::It, Lang::De, Lang::En, Lang::Fr, Lang::Es];
    const ATTACK_WORDS: [&str; 8] = ["intrusion", "Tipo Minaccia", "Threat type", "Bedrohung", "menace", "amenaza", "🚨", "allarme"];

    fn no_attack_words(text: &str) {
        for word in ATTACK_WORDS {
            assert!(!text.to_lowercase().contains(&word.to_lowercase()), "{word} in {text}");
        }
    }

    #[test]
    fn silent_agent_says_how_long_and_what_to_check() {
        let (t, s) = status(crate::server_history::SILENT_THREAT, Msg::new("server_history.threat.agent_silent").with("host", "WIN-X").with("minutes", 3));
        assert_eq!(s.subject(Lang::It), "⚠️ Omnia: il server WIN-X non contatta Omnia da 3 min");
        assert_eq!(s.subject(Lang::En), "⚠️ Omnia: server WIN-X has not contacted Omnia for 3 min");
        let html = s.html(Lang::It);
        assert!(html.contains("Il server WIN-X non contatta Omnia da 3 min") && html.contains("#f97316") && html.contains("Cosa controllare:"), "{html}");
        assert!(html.contains("l'alimentazione"));
        assert!(!html.contains("Indirizzo IP") && !html.contains("MAC"), "no empty address rows: {html}");
        let m = s.channel_message(&t, Lang::It);
        assert_eq!(m.title, "⚠️ Omnia: il server WIN-X non contatta Omnia da 3 min");
        assert!(m.details.starts_with("Il server WIN-X non contatta Omnia da 3 min.") && m.details.contains("servizio dell'agente Omnia"), "{}", m.details);
        assert_eq!(m.event, "SERVER_AGENT_SILENT");
        for lang in LANGS {
            no_attack_words(&s.html(lang));
            no_attack_words(&s.subject(lang));
        }
    }

    #[test]
    fn offline_shows_the_last_data_and_no_empty_rows() {
        let (_, s) = status("SERVER_OFFLINE", Msg::new("server_history.threat.offline").with("server", "srv:ssh:3").with("since", "2026-11-19 09:55:00"));
        assert_eq!(s.subject(Lang::It), "⚠️ Omnia: il server srv:ssh:3 non invia più dati (offline)");
        let html = s.html(Lang::De);
        assert!(html.contains("Letzte Daten:") && html.contains("2026-11-19 09:55:00") && html.contains("Bitte prüfen:"), "{html}");
        assert!(!html.contains("IP-Adresse"));
    }

    #[test]
    fn recovery_is_green_and_says_back_online() {
        let (t, s) = status(RECOVERED, Msg::new("server_history.recovered").with("kind", "silent").with("server", "WIN-X"));
        assert_eq!(s.event, Event::BackOnline);
        assert_eq!(s.subject(Lang::It), "✅ Omnia: il server WIN-X è di nuovo online");
        assert_eq!(s.subject(Lang::Fr), "✅ Omnia: le serveur WIN-X est de nouveau en ligne");
        let html = s.html(Lang::It);
        assert!(html.contains("#16a34a") && !html.contains("#f97316") && html.contains("Nessuna azione necessaria"), "{html}");
        assert!(!html.contains("Cosa controllare"));
        assert!(s.channel_message(&t, Lang::Es).title.contains("vuelve a estar en línea"));
        let (_, disk) = status(RECOVERED, Msg::new("server_history.recovered").with("kind", "disk").with("server", "db").with("value", 71.04));
        assert_eq!(disk.subject(Lang::En), "✅ Omnia: disk space back to normal on server db (71%)");
    }

    #[test]
    fn disk_subject_names_the_server_and_the_percent() {
        let msg = Msg::new("server_history.threat.disk").with("server", "srv:agent:7").with("value", 92.0).with("threshold", 90.0).with("minutes", 5);
        let (t, mut s) = status("SERVER_DISK_FULL", msg);
        s.server = "FILESRV".into();
        assert_eq!(s.subject(Lang::It), "⚠️ Omnia: disco quasi pieno sul server FILESRV (92%)");
        let html = s.html(Lang::It);
        assert!(html.contains("92% (soglia 90% per 5 min)") && html.contains("libera spazio"), "{html}");
        let m = s.channel_message(&t, Lang::En);
        assert_eq!(m.title, "⚠️ Omnia: disk almost full on server FILESRV (92%)");
        assert!(m.details.contains("Measured value: 92% (threshold 90% for 5 min)") && m.details.contains("What to check: log files"), "{}", m.details);
        let (_, cpu) = status("SERVER_CPU_HIGH", Msg::new("server_history.threat.cpu").with("server", "web").with("value", 97.5).with("threshold", 90.0).with("minutes", 5));
        assert_eq!(cpu.subject(Lang::De), "⚠️ Omnia: hohe CPU-Last auf dem Server web (97.5%)");
    }

    #[test]
    fn new_port_reads_its_message_also_inside_a_cti_wrapper() {
        let inner = Msg::new("server_extras.new_port").with("server", "web-1").with("ports", "tcp/8080 (java)");
        let mut t = record("SERVER_NEW_OPEN_PORT", "web-1 (IT)");
        t.source_ip = "10.0.0.5".into();
        let s = from_threat(&t, Some(&Msg::new("threat.cti_match").with("details", inner).with("feed", "x"))).unwrap();
        assert_eq!(s.event, Event::NewPort { ports: "tcp/8080 (java)".into() });
        let html = s.html(Lang::It);
        assert!(html.contains("10.0.0.5") && html.contains("tcp/8080 (java)") && html.contains("Nuova porta aperta sul server web-1"), "{html}");
    }

    #[test]
    fn device_text_is_escaped_and_cleaned() {
        let (t, s) = status(crate::server_history::SILENT_THREAT, Msg::new("server_history.threat.agent_silent").with("host", "<b>evil</b>\r\nBcc: x@y").with("minutes", 4));
        assert!(!s.subject(Lang::En).contains('\n') && !s.subject(Lang::En).contains('\r'));
        let html = s.html(Lang::En);
        assert!(html.contains("&lt;b&gt;evil&lt;/b&gt;") && !html.contains("<b>evil"), "{html}");
        assert!(!s.channel_message(&t, Lang::En).title.contains('\n'));
    }

    #[test]
    fn attacks_and_unknown_types_are_not_server_statuses() {
        for kind in ["PORT_SCAN", "BRUTE_FORCE_ATTACK", "ARP_SPOOFING", "DIAGNOSTIC_SERVER_ALERT", "METRIC_TRIGGER"] {
            assert!(from_threat(&record(kind, "x"), None).is_none(), "{kind}");
        }
        // no message: still a server status, with the record's host and no numbers
        let s = from_threat(&record("SERVER_AGENT_SILENT", "WIN-Y"), None).unwrap();
        assert_eq!(s.subject(Lang::It), "⚠️ Omnia: il server WIN-Y non contatta Omnia");
    }

    #[tokio::test]
    async fn history_targets_are_shown_by_the_server_name() {
        let pool = sqlx::sqlite::SqlitePoolOptions::new().max_connections(1).connect("sqlite::memory:").await.unwrap();
        for sql in [
            "CREATE TABLE endpoint_agents (id INTEGER PRIMARY KEY, hostname TEXT)",
            "INSERT INTO endpoint_agents VALUES (7, 'WIN-EXAMPLE0001')",
            "CREATE TABLE server_nodes (id TEXT PRIMARY KEY, name TEXT)",
            "INSERT INTO server_nodes VALUES ('web-1', 'Web server')",
        ] {
            sqlx::query(sql).execute(&pool).await.unwrap();
        }
        assert_eq!(display_name(&pool, "srv:agent:7").await, "WIN-EXAMPLE0001");
        assert_eq!(display_name(&pool, "srv:node:web-1").await, "Web server");
        assert_eq!(display_name(&pool, "srv:agent:8").await, "srv:agent:8", "unknown: kept");
        assert_eq!(display_name(&pool, "srv:ssh:3").await, "srv:ssh:3", "no table: kept");
        assert_eq!(display_name(&pool, "WIN-X").await, "WIN-X");
    }

    #[test]
    fn every_language_has_all_the_server_words() {
        for lang in LANGS {
            let w = words::server(lang);
            let sentences = [w.silent, w.silent_untimed, w.offline, w.cpu, w.mem, w.disk, w.new_port, w.back_online, w.cpu_ok, w.mem_ok, w.disk_ok];
            assert!(sentences.iter().all(|s| s.contains("{server}")), "{lang:?}");
            assert!(w.silent.contains("{minutes}") && w.threshold.contains("{value}") && w.threshold.contains("{threshold}") && w.threshold.contains("{minutes}"));
            let labels = [w.heading, w.server, w.ip, w.time, w.last_data, w.measured, w.ports, w.check, w.check_offline, w.check_cpu, w.check_mem, w.check_disk, w.check_port, w.all_good, w.footer];
            assert!(labels.iter().all(|l| !l.trim().is_empty()), "{lang:?}");
        }
    }
}
