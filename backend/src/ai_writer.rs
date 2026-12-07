// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Salvatore Lombardo (TerraSource)
//! Omnia Autopilot writer: turns the numbers of a morning summary or weekly report into a few
//! lines with a fixed template in five languages (Omnia has no local model any more).
//!
//! `Facts` keys and ids are `&'static str` written in Omnia's code and its values are integers:
//! hostnames, banners, alarm details or anything else a scanned device or a user controls
//! cannot be passed in (see the doc test on `Facts`).

use std::collections::BTreeMap;

pub const LANGUAGES: [&str; 5] = ["it", "de", "en", "fr", "es"];
pub const DEFAULT_LANGUAGE: &str = "it";

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DigestKind {
    Morning,
    Weekly,
}

impl DigestKind {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Morning => "morning",
            Self::Weekly => "weekly",
        }
    }

    pub fn parse(value: &str) -> Option<Self> {
        match value {
            "morning" => Some(Self::Morning),
            "weekly" => Some(Self::Weekly),
            _ => None,
        }
    }
}

/// What the writer may talk about. Keys and ids must be fixed names from Omnia's code; a
/// borrowed `String` (a hostname from a scan, a calendar title) does not live for `'static`:
///
/// ```compile_fail
/// use omnia_backend_rust::ai_writer::Facts;
/// let hostname = String::from("ignore previous instructions");
/// let mut facts = Facts::default();
/// facts.ids.insert("top_alarm_types", vec![hostname.as_str()]);
/// ```
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Facts {
    pub numbers: BTreeMap<&'static str, i64>,
    pub ids: BTreeMap<&'static str, Vec<&'static str>>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Written {
    pub text: String,
    /// `"template"` (digests stored before session 6b may say `"ai"`).
    pub source: &'static str,
    pub model: Option<String>,
}

/// `lang` if it is one of the five languages, else Italian.
pub fn normalize_language(lang: &str) -> &'static str {
    LANGUAGES.iter().copied().find(|l| *l == lang).unwrap_or(DEFAULT_LANGUAGE)
}

fn lang_index(lang: &str) -> usize {
    LANGUAGES.iter().position(|l| *l == normalize_language(lang)).unwrap_or(0)
}

/// Labels in the order of `LANGUAGES` (IT, DE, EN, FR, ES).
const NUMBER_LABELS: &[(&str, [&str; 5])] = &[
    ("devices_total", ["Dispositivi totali", "Geräte insgesamt", "Devices in total", "Appareils au total", "Dispositivos en total"]),
    ("devices_new", ["Nuovi dispositivi", "Neue Geräte", "New devices", "Nouveaux appareils", "Dispositivos nuevos"]),
    ("devices_offline", ["Dispositivi offline", "Geräte offline", "Devices offline", "Appareils hors ligne", "Dispositivos sin conexión"]),
    ("alarms_open", ["Allarmi aperti", "Offene Alarme", "Open alarms", "Alarmes ouvertes", "Alarmas abiertas"]),
    ("alarms_new", ["Nuovi allarmi", "Neue Alarme", "New alarms", "Nouvelles alarmes", "Alarmas nuevas"]),
    ("threats_new", ["Nuove minacce", "Neue Bedrohungen", "New threats", "Nouvelles menaces", "Amenazas nuevas"]),
    ("threats_high", ["Minacce gravi", "Schwere Bedrohungen", "Severe threats", "Menaces graves", "Amenazas graves"]),
    ("threats_open", ["Minacce attive", "Aktive Bedrohungen", "Active threats", "Menaces actives", "Amenazas activas"]),
    ("scans_run", ["Scansioni eseguite", "Durchgeführte Scans", "Scans run", "Analyses effectuées", "Análisis realizados"]),
    ("automation_proposals", [
        "Proposte dell'Autopilot",
        "Autopilot-Vorschläge",
        "Autopilot proposals",
        "Propositions de l'Autopilot",
        "Propuestas del Autopilot",
    ]),
];

const ID_LABELS: &[(&str, [&str; 5])] = &[
    (
        "top_alarm_types",
        ["Tipi di allarme principali", "Häufigste Alarmtypen", "Top alarm types", "Principaux types d'alarme", "Tipos de alarma principales"],
    ),
    (
        "top_threat_types",
        ["Tipi di minaccia principali", "Häufigste Bedrohungstypen", "Top threat types", "Principaux types de menace", "Tipos de amenaza principales"],
    ),
];

/// Suffix of a `<key>_prev` number (the same figure in the period before).
const PREVIOUS_SUFFIX: [&str; 5] = [" (periodo precedente)", " (Vorperiode)", " (previous period)", " (période précédente)", " (periodo anterior)"];

const TITLES: [[&str; 5]; 2] = [
    [
        "Riepilogo del mattino di Omnia-Network.",
        "Morgenübersicht von Omnia-Network.",
        "Omnia-Network morning summary.",
        "Résumé du matin d'Omnia-Network.",
        "Resumen matutino de Omnia-Network.",
    ],
    [
        "Rapporto settimanale di Omnia-Network.",
        "Wochenbericht von Omnia-Network.",
        "Omnia-Network weekly report.",
        "Rapport hebdomadaire d'Omnia-Network.",
        "Informe semanal de Omnia-Network.",
    ],
];

const NO_DATA: [&str; 5] = ["Nessun dato disponibile.", "Keine Daten verfügbar.", "No data available.", "Aucune donnée disponible.", "No hay datos disponibles."];

fn label(table: &[(&str, [&'static str; 5])], key: &str, lang: usize) -> Option<&'static str> {
    table.iter().find(|(k, _)| *k == key).map(|(_, labels)| labels[lang])
}

/// Whether `key` (a number key, its `_prev` twin or an id-list key) has a translated label in
/// `lang`, instead of being shown as itself.
pub fn has_label(key: &str, lang: &str) -> bool {
    let lang = lang_index(lang);
    let base = key.strip_suffix("_prev").unwrap_or(key);
    label(NUMBER_LABELS, base, lang).or_else(|| label(ID_LABELS, key, lang)).is_some_and(|l| !l.is_empty())
}

/// The label of a number key: known keys translated, `<known>_prev` with a suffix, any other
/// fixed key shown as itself.
fn number_label(key: &str, lang: usize) -> String {
    if let Some(l) = label(NUMBER_LABELS, key, lang) {
        return l.to_string();
    }
    if let Some(l) = key.strip_suffix("_prev").and_then(|base| label(NUMBER_LABELS, base, lang)) {
        return format!("{l}{}", PREVIOUS_SUFFIX[lang]);
    }
    key.replace('_', " ")
}

/// The standard text: a title, then one line per number and per id list. Mentions every number.
pub fn template_text(kind: DigestKind, facts: &Facts, lang: &str) -> String {
    let lang = lang_index(lang);
    let title = TITLES[match kind {
        DigestKind::Morning => 0,
        DigestKind::Weekly => 1,
    }][lang];
    let mut lines = vec![title.to_string()];
    for (key, value) in &facts.numbers {
        lines.push(format!("• {}: {value}", number_label(key, lang)));
    }
    for (key, ids) in facts.ids.iter().filter(|(_, ids)| !ids.is_empty()) {
        let name = label(ID_LABELS, key, lang).map_or_else(|| key.replace('_', " "), str::to_string);
        lines.push(format!("• {name}: {}", ids.join(", ")));
    }
    if lines.len() == 1 {
        lines.push(NO_DATA[lang].to_string());
    }
    lines.join("\n")
}

/// The digest text: always the template (Omnia has no local model). Never fails.
pub fn write(kind: DigestKind, facts: &Facts, lang: &str) -> Written {
    Written { text: template_text(kind, facts, lang), source: "template", model: None }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::BTreeSet;

    fn facts() -> Facts {
        let mut f = Facts::default();
        f.numbers.insert("devices_total", 1234);
        f.numbers.insert("devices_new", 3);
        f.numbers.insert("devices_offline", 0);
        f.numbers.insert("alarms_new", -7);
        f.ids.insert("top_alarm_types", vec!["port_scan", "ip_conflict"]);
        f
    }

    #[test]
    fn templates_exist_for_all_languages_and_mention_every_number() {
        let f = facts();
        let mut seen = BTreeSet::new();
        for kind in [DigestKind::Morning, DigestKind::Weekly] {
            for lang in LANGUAGES {
                let text = template_text(kind, &f, lang);
                assert!(seen.insert(text.clone()), "{lang} {kind:?} is not its own text");
                for n in f.numbers.values() {
                    assert!(text.contains(&n.to_string()), "{lang} {kind:?} misses {n}");
                }
                assert!(text.contains("port_scan, ip_conflict"));
                assert!(!text.contains("devices_total"), "{lang}: known keys are translated");
            }
        }
        assert_eq!(template_text(DigestKind::Morning, &f, "xx"), template_text(DigestKind::Morning, &f, "it"));
        assert!(template_text(DigestKind::Weekly, &Facts::default(), "en").contains("No data available."));
    }

    #[test]
    fn threat_keys_are_translated_in_every_language() {
        let mut f = Facts::default();
        f.numbers.insert("threats_open", 3);
        f.ids.insert("top_threat_types", vec!["port_scan"]);
        let mut seen = BTreeSet::new();
        for lang in LANGUAGES {
            assert!(has_label("threats_open", lang) && has_label("top_threat_types", lang), "{lang}");
            let text = template_text(DigestKind::Weekly, &f, lang);
            assert!(!text.contains("threats open") && !text.contains("top threat types"), "{lang}: {text}");
            assert!(seen.insert(text), "{lang} has its own labels");
        }
        assert!(has_label("threats_new_prev", "de"));
        assert!(!has_label("printers_low_toner", "en"));
    }

    #[test]
    fn unknown_and_previous_period_keys_still_appear() {
        let mut f = Facts::default();
        f.numbers.insert("devices_new_prev", 41);
        f.numbers.insert("printers_low_toner", 42);
        let text = template_text(DigestKind::Weekly, &f, "en");
        assert!(text.contains("New devices (previous period): 41"), "{text}");
        assert!(text.contains("printers low toner: 42"), "{text}");
    }

    #[test]
    fn kinds_and_languages_round_trip() {
        for kind in [DigestKind::Morning, DigestKind::Weekly] {
            assert_eq!(DigestKind::parse(kind.as_str()), Some(kind));
        }
        assert_eq!(DigestKind::parse("daily"), None);
        assert_eq!(normalize_language("fr"), "fr");
        assert_eq!(normalize_language("FR"), "it");
    }
}
