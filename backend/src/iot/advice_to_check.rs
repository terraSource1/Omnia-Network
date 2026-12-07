// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Salvatore Lombardo (TerraSource)
//! Session 20a-ssh part C: the text of the daily "to check" summary of the advice job
//! (`advice_job::send_to_check`).
//!
//! A finding flagged `distro_may_have_patched` compares a Debian / Ubuntu package by its upstream
//! version: the distribution may already have fixed it (a possible false positive), so it is never
//! an immediate alarm. One summary a day counts them and names the most serious, in the language
//! of Omnia's other outgoing messages. Same privacy as the advice: the webhook / Telegram form names
//! no device unless "full details" is on for that channel; the e-mail to the company's own report
//! recipients names it, escaped. Every value is cut to one safe line.

use super::advice::{self, Lang};
use super::advice_job::Pending;
use crate::alert_channels::ChannelMessage;
use crate::notifier::escape;
use crate::threat_news_alerts::message::one_line;

pub const EVENT: &str = "VULN_ADVICE_TO_CHECK";
/// Findings named in the summary at most; the rest are counted.
pub const TOP_ITEMS: usize = 5;
const FIELD_CHARS: usize = 80;

/// What one summary covers: findings, devices, how many in the CISA KEV list.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Counts {
    pub findings: usize,
    pub devices: usize,
    pub exploited: usize,
}

fn title(lang: Lang) -> &'static str {
    match lang {
        Lang::It => "Omnia: vulnerabilità da verificare",
        Lang::De => "Omnia: zu prüfende Schwachstellen",
        Lang::En => "Omnia: vulnerabilities to check",
        Lang::Fr => "Omnia : vulnérabilités à vérifier",
        Lang::Es => "Omnia: vulnerabilidades por verificar",
    }
}

/// The counts, why these are not alarms, and what to do.
pub fn text(lang: Lang, c: Counts) -> String {
    let (n, m, k) = (c.findings, c.devices, c.exploited);
    match lang {
        Lang::It => format!(
            "{n} possibili vulnerabilità su {m} dispositivi potrebbero essere già corrette dagli aggiornamenti di sicurezza della distribuzione ({k} nell'elenco CISA delle vulnerabilità sfruttate). Omnia confronta la versione originale del programma: verifica il pacchetto installato prima di intervenire. Apri Omnia > Vulnerabilità."
        ),
        Lang::De => format!(
            "{n} mögliche Schwachstellen auf {m} Geräten sind vielleicht bereits durch Sicherheitsupdates der Distribution behoben ({k} in der CISA-Liste ausgenutzter Schwachstellen). Omnia vergleicht die ursprüngliche Version des Programms: Prüfen Sie das installierte Paket, bevor Sie handeln. Omnia > Schwachstellen öffnen."
        ),
        Lang::En => format!(
            "{n} possible vulnerabilities on {m} devices may already be fixed by the distribution's security updates ({k} in the CISA list of exploited vulnerabilities). Omnia compares the program's original version: check the installed package before acting. Open Omnia > Vulnerabilities."
        ),
        Lang::Fr => format!(
            "{n} vulnérabilités possibles sur {m} appareils sont peut-être déjà corrigées par les mises à jour de sécurité de la distribution ({k} dans la liste CISA des vulnérabilités exploitées). Omnia compare la version d'origine du programme : vérifiez le paquet installé avant d'agir. Ouvrez Omnia > Vulnérabilités."
        ),
        Lang::Es => format!(
            "{n} posibles vulnerabilidades en {m} dispositivos quizá ya estén corregidas por las actualizaciones de seguridad de la distribución ({k} en la lista CISA de vulnerabilidades explotadas). Omnia compara la versión original del programa: verifica el paquete instalado antes de actuar. Abre Omnia > Vulnerabilidades."
        ),
    }
}

/// The heading of the named findings and the word for a KEV finding.
fn item_words(lang: Lang) -> (&'static str, &'static str) {
    match lang {
        Lang::It => ("Le più gravi", "sfruttata (CISA KEV)"),
        Lang::De => ("Die schwersten", "ausgenutzt (CISA KEV)"),
        Lang::En => ("The most serious", "exploited (CISA KEV)"),
        Lang::Fr => ("Les plus graves", "exploitée (CISA KEV)"),
        Lang::Es => ("Las más graves", "explotada (CISA KEV)"),
    }
}

/// One named finding: CVE, product and version, severity, KEV, and the device when `with_device`.
fn item_line(lang: Lang, p: &Pending, with_device: bool) -> String {
    let mut parts = vec![one_line(&p.cve_id, 40)];
    let product = one_line(&format!("{} {}", p.product, p.version), FIELD_CHARS);
    if !product.is_empty() {
        parts.push(product);
    }
    parts.push(one_line(&p.severity, 10));
    if p.kev {
        parts.push(item_words(lang).1.to_string());
    }
    let name = one_line(&p.asset_name, FIELD_CHARS);
    if with_device && !name.is_empty() {
        parts.push(format!("{}: {name}", advice::device_words(lang).0));
    }
    parts.join(" · ")
}

/// Not an alarm: LOW, or MEDIUM when one of them is in the KEV list.
fn severity(c: Counts) -> &'static str {
    if c.exploited > 0 {
        "MEDIUM"
    } else {
        "LOW"
    }
}

/// The webhook / Telegram form (plain text).
pub fn channel_message(lang: Lang, c: Counts, top: &[Pending], full_details: bool, timestamp: &str) -> ChannelMessage {
    let mut lines = vec![text(lang, c), format!("{}:", item_words(lang).0)];
    lines.extend(top.iter().map(|p| format!("- {}", item_line(lang, p, full_details))));
    if !full_details {
        lines.push(advice::device_words(lang).1.to_string());
    }
    ChannelMessage { event: EVENT.into(), severity: severity(c).into(), title: title(lang).into(), details: lines.join("\n"), timestamp: timestamp.into() }
}

/// The e-mail subject: fixed words only.
pub fn subject(lang: Lang) -> String {
    title(lang).to_string()
}

/// The e-mail body for the company's report recipients: it names the devices; every value escaped.
pub fn email_html(lang: Lang, c: Counts, top: &[Pending]) -> String {
    let items: String = top.iter().map(|p| format!("<li>{}</li>", escape(&item_line(lang, p, true)))).collect();
    format!(
        r#"<html><body style="font-family: Arial, sans-serif; color: #1e293b; background: #f8fafc; padding: 20px;">
<div style="max-width: 760px; margin: auto; background: #ffffff; border: 1px solid #cbd5e1; border-radius: 8px; padding: 20px;">
<h2 style="margin-top: 0; color: #0f172a;">{}</h2>
<p style="font-size: 13px;">{}</p>
<h3 style="color: #0f172a;">{}</h3>
<ul style="font-size: 13px;">{items}</ul>
<p style="font-size: 11px; color: #64748b; margin-top: 20px;">{}</p>
</div></body></html>"#,
        escape(title(lang)),
        escape(&text(lang, c)),
        escape(item_words(lang).0),
        escape(advice::footer(lang)),
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    fn item() -> Pending {
        Pending {
            asset_kind: "ssh".into(),
            asset_id: 4,
            asset_name: "db\u{202E}-01\n<b>".into(),
            cve_id: "CVE-2024-6387".into(),
            product: "openssh".into(),
            version: "9.2p1".into(),
            severity: "HIGH".into(),
            kev: true,
            fixed: String::new(),
            aliases: String::new(),
        }
    }

    const ALL: [Lang; 5] = [Lang::It, Lang::De, Lang::En, Lang::Fr, Lang::Es];

    #[test]
    fn counts_and_items_in_every_language_devices_hidden_unless_full_details() {
        let c = Counts { findings: 81, devices: 1, exploited: 2 };
        for lang in ALL {
            let hidden = channel_message(lang, c, &[item()], false, "t");
            assert!(hidden.details.contains("81") && hidden.details.contains("(2 "), "{lang:?}: {}", hidden.details);
            assert!(hidden.details.contains("CVE-2024-6387 · openssh 9.2p1 · HIGH · "), "{lang:?}: {}", hidden.details);
            assert!(!hidden.details.contains("db"), "{lang:?}: the device is hidden");
            assert_eq!((hidden.event.as_str(), hidden.severity.as_str()), (EVENT, "MEDIUM"));
            let full = channel_message(lang, c, &[item()], true, "t");
            assert!(full.details.contains("db -01 <b>") && !full.details.contains('\u{202E}'), "{lang:?}: {}", full.details);
            assert!(!subject(lang).is_empty() && !text(lang, c).is_empty());
        }
        assert_eq!(channel_message(Lang::En, Counts { exploited: 0, ..c }, &[], false, "t").severity, "LOW", "not an alarm");
    }

    #[test]
    fn the_email_names_the_device_escaped() {
        let html = email_html(Lang::En, Counts { findings: 1, devices: 1, exploited: 1 }, &[item()]);
        assert!(html.contains("Device: db -01 &lt;b&gt;"), "{html}");
        assert!(!html.contains("<b>") && html.contains("The most serious"));
    }
}
