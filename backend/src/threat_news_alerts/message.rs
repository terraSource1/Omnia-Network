// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Salvatore Lombardo (TerraSource)
//! The text of a threat news summary for each channel. Feed titles and source names are attacker
//! data: for Telegram (sent as plain text, no `parse_mode`) and the webhook (JSON) they are cut to
//! one line without control or bidi characters, so a title cannot fake extra lines or reorder
//! text; for e-mail they are also HTML-escaped. Links are kept only when they are `https://`.
//! Nothing about the company goes out: no device names, addresses or counts per device.
//! The fixed texts follow the installation's language (`Words`); feed content stays as fetched.

use crate::alert_channels::ChannelMessage;
use crate::iot::advice::Lang;
use crate::notifier::escape;

/// The fixed words of a summary; `{n}` is replaced by a number.
pub struct Words {
    pub exploited: &'static str,
    pub yours: &'static str,
    pub title: &'static str,
    pub more: &'static str,
    pub intro: &'static str,
    pub footer: &'static str,
}

pub fn words(lang: Lang) -> Words {
    match lang {
        Lang::It => Words {
            exploited: "[SFRUTTATA]",
            yours: "[TUOI DISPOSITIVI]",
            title: "Notizie minacce Omnia: {n} notizie sfruttate o che riguardano i tuoi dispositivi",
            more: "... e altre {n} in Omnia > Centro minacce.",
            intro: "Solo le notizie già sfruttate (CISA KEV) o che citano un prodotto o una CVE presente nel tuo inventario. Contenuti in inglese, dalle fonti attivate in Omnia.",
            footer: "Inviato automaticamente da Omnia-Network. Modifica o disattiva questi riepiloghi in Impostazioni > Notifiche.",
        },
        Lang::De => Words {
            exploited: "[AUSGENUTZT]",
            yours: "[IHRE GERÄTE]",
            title: "Omnia-Bedrohungsnews: {n} Meldung(en), ausgenutzt oder Ihre Geräte betreffend",
            more: "... und {n} weitere in Omnia > Bedrohungszentrum.",
            intro: "Nur Meldungen, die bereits ausgenutzt werden (CISA KEV) oder ein Produkt bzw. eine CVE aus Ihrem Inventar nennen. Inhalte auf Englisch, aus den in Omnia aktivierten Quellen.",
            footer: "Automatisch von Omnia-Network gesendet. Ändern oder beenden Sie diese Zusammenfassungen unter Einstellungen > Benachrichtigungen.",
        },
        Lang::En => Words {
            exploited: "[EXPLOITED]",
            yours: "[YOUR DEVICES]",
            title: "Omnia threat news: {n} item(s) exploited or touching your devices",
            more: "... and {n} more in Omnia > Threat center.",
            intro: "Only items that are already exploited (CISA KEV) or that name a product or CVE found in your inventory. Content in English, from the sources enabled in Omnia.",
            footer: "Sent automatically by Omnia-Network. Change or stop these summaries in Settings > Notifications.",
        },
        Lang::Fr => Words {
            exploited: "[EXPLOITÉE]",
            yours: "[VOS APPAREILS]",
            title: "Actualités menaces Omnia : {n} élément(s) exploité(s) ou touchant vos appareils",
            more: "... et {n} de plus dans Omnia > Centre des menaces.",
            intro: "Uniquement les éléments déjà exploités (CISA KEV) ou qui citent un produit ou une CVE de votre inventaire. Contenu en anglais, issu des sources activées dans Omnia.",
            footer: "Envoyé automatiquement par Omnia-Network. Modifiez ou arrêtez ces résumés dans Paramètres > Notifications.",
        },
        Lang::Es => Words {
            exploited: "[EXPLOTADA]",
            yours: "[SUS DISPOSITIVOS]",
            title: "Noticias de amenazas Omnia: {n} elemento(s) explotado(s) o que afectan a sus dispositivos",
            more: "... y {n} más en Omnia > Centro de amenazas.",
            intro: "Solo elementos ya explotados (CISA KEV) o que citan un producto o una CVE de su inventario. Contenido en inglés, de las fuentes activadas en Omnia.",
            footer: "Enviado automáticamente por Omnia-Network. Cambie o detenga estos resúmenes en Ajustes > Notificaciones.",
        },
    }
}

/// At most this many items are listed in one summary; the rest are counted.
pub const MAX_LISTED: usize = 25;
const MAX_TITLE_CHARS: usize = 200;
const MAX_SOURCE_CHARS: usize = 40;
const MAX_LINK_CHARS: usize = 500;
pub const EVENT: &str = "THREAT_NEWS";

/// One item as it goes into a summary, already cleaned.
#[derive(Debug, Clone, PartialEq)]
pub struct Entry {
    pub id: i64,
    pub title: String,
    pub source: String,
    pub published: String,
    /// Empty when the item's link is not `https://`.
    pub link: String,
    pub exploited: bool,
    pub relevant: bool,
}

impl Entry {
    pub fn new(id: i64, title: &str, source: &str, published: &str, link: &str, exploited: bool, relevant: bool) -> Self {
        let link = link.trim();
        let link = if link.starts_with("https://") && link.len() <= MAX_LINK_CHARS && !link.chars().any(unsafe_char) { link.to_string() } else { String::new() };
        Self {
            id,
            title: one_line(title, MAX_TITLE_CHARS),
            source: one_line(source, MAX_SOURCE_CHARS),
            published: one_line(published, 25),
            link,
            exploited,
            relevant,
        }
    }

    fn tags(&self, w: &Words) -> String {
        match (self.exploited, self.relevant) {
            (true, true) => format!("{} {}", w.exploited, w.yours),
            (true, false) => w.exploited.to_string(),
            _ => w.yours.to_string(),
        }
    }
}

/// The items of one summary: the first `MAX_LISTED` listed, `total` counted.
#[derive(Debug, Clone, PartialEq)]
pub struct Summary {
    pub entries: Vec<Entry>,
    pub total: usize,
}

impl Summary {
    pub fn new(mut entries: Vec<Entry>) -> Self {
        let total = entries.len();
        // exploited and relevant first, then exploited, then relevant; newest first inside each
        entries.sort_by(|a, b| (b.exploited && b.relevant, b.exploited, &b.published).cmp(&(a.exploited && a.relevant, a.exploited, &a.published)));
        entries.truncate(MAX_LISTED);
        Self { entries, total }
    }

    pub fn ids(&self) -> Vec<i64> {
        self.entries.iter().map(|e| e.id).collect()
    }

    fn severity(&self) -> &'static str {
        if self.entries.iter().any(|e| e.exploited && e.relevant) {
            "CRITICAL"
        } else {
            "HIGH"
        }
    }

    fn title(&self, w: &Words) -> String {
        w.title.replace("{n}", &self.total.to_string())
    }

    fn more(&self, w: &Words) -> Option<String> {
        let rest = self.total.saturating_sub(self.entries.len());
        (rest > 0).then(|| w.more.replace("{n}", &rest.to_string()))
    }
}

/// Control characters (newlines included), bidi overrides and zero-width characters.
fn unsafe_char(c: char) -> bool {
    c.is_control() || matches!(c, '\u{200B}'..='\u{200F}' | '\u{202A}'..='\u{202E}' | '\u{2066}'..='\u{2069}' | '\u{FEFF}')
}

/// One line: unsafe characters become spaces, runs of spaces one space, cut to `max` characters.
pub fn one_line(text: &str, max: usize) -> String {
    let cleaned: String = text.chars().map(|c| if unsafe_char(c) { ' ' } else { c }).collect();
    let joined = cleaned.split_whitespace().collect::<Vec<_>>().join(" ");
    if joined.chars().count() <= max {
        return joined;
    }
    let mut cut: String = joined.chars().take(max.saturating_sub(1)).collect();
    cut.push('…');
    cut
}

/// The webhook / Telegram form (plain text; Telegram is sent without `parse_mode`).
pub fn channel_message(summary: &Summary, timestamp: &str, lang: Lang) -> ChannelMessage {
    let w = words(lang);
    let mut lines: Vec<String> = summary
        .entries
        .iter()
        .map(|e| {
            let link = if e.link.is_empty() { String::new() } else { format!("\n  {}", e.link) };
            format!("- {} {} ({}, {}){link}", e.tags(&w), e.title, e.source, e.published)
        })
        .collect();
    lines.extend(summary.more(&w));
    ChannelMessage { event: EVENT.into(), severity: summary.severity().into(), title: summary.title(&w), details: lines.join("\n"), timestamp: timestamp.into() }
}

/// The e-mail subject: fixed text and a number, never feed text.
pub fn email_subject(summary: &Summary, lang: Lang) -> String {
    format!("[{}] {}", summary.severity(), summary.title(&words(lang)))
}

/// The e-mail body: every feed value escaped, links only `https://` (escaped in the attribute).
pub fn email_html(summary: &Summary, lang: Lang) -> String {
    let w = words(lang);
    let rows: String = summary
        .entries
        .iter()
        .map(|e| {
            let title = if e.link.is_empty() { escape(&e.title) } else { format!(r#"<a href="{}">{}</a>"#, escape(&e.link), escape(&e.title)) };
            format!(
                r#"<tr><td style="padding: 6px 8px; font-weight: bold; color: #b91c1c; white-space: nowrap;">{}</td><td style="padding: 6px 8px;">{title}</td><td style="padding: 6px 8px; color: #64748b;">{}</td><td style="padding: 6px 8px; color: #64748b; white-space: nowrap;">{}</td></tr>"#,
                escape(&e.tags(&w)),
                escape(&e.source),
                escape(&e.published),
            )
        })
        .collect();
    let more = summary.more(&w).map(|m| format!("<p>{}</p>", escape(&m))).unwrap_or_default();
    format!(
        r#"<html><body style="font-family: Arial, sans-serif; color: #1e293b; background: #f8fafc; padding: 20px;">
<div style="max-width: 760px; margin: auto; background: #ffffff; border: 1px solid #cbd5e1; border-radius: 8px; padding: 20px;">
<h2 style="margin-top: 0; color: #0f172a;">{title}</h2>
<p style="font-size: 13px; color: #475569;">{intro}</p>
<table style="width: 100%; border-collapse: collapse; font-size: 13px;">{rows}</table>
{more}
<p style="font-size: 11px; color: #64748b; margin-top: 20px;">{footer}</p>
</div></body></html>"#,
        title = escape(&summary.title(&w)),
        intro = escape(w.intro),
        footer = escape(w.footer),
    )
}
