// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Salvatore Lombardo (TerraSource)
//! What each NIS2 report stage asks, as fixed fields. The contents follow Directive (EU) 2022/2555
//! art. 23(4) (https://eur-lex.europa.eu/eli/dir/2022/2555/oj):
//! - (a) early warning: whether the incident is suspected of being caused by unlawful or malicious
//!   acts, and whether it could have a cross-border impact;
//! - (b) incident notification: updates (a), an initial assessment with severity and impact, and
//!   the indicators of compromise where available;
//! - (d) final report: a detailed description with severity and impact, the type of threat or root
//!   cause, the applied and ongoing mitigation measures, the cross-border impact where applicable.
//!
//! Deadlines and authorities are not here: they come from the country profile (`crate::nis2`).
//! Texts mirror `nis2.draft.*` in frontend/js/locales/.

pub const LANGS: [&str; 5] = ["it", "de", "en", "fr", "es"];
pub type T = [&'static str; 5];

pub fn lang_index(lang: &str) -> usize {
    LANGS.iter().position(|l| *l == lang).unwrap_or(0)
}

pub fn tr(lang: usize, texts: &T) -> &'static str {
    texts[lang.min(4)]
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Kind {
    /// Free text, several lines.
    Text,
    /// One of `CHOICES`.
    Choice,
}

pub const CHOICES: [&str; 3] = ["unknown", "yes", "no"];

pub struct Field {
    pub id: &'static str,
    pub kind: Kind,
    /// The article 23(4) point the field answers.
    pub basis: &'static str,
}

const fn text(id: &'static str, basis: &'static str) -> Field {
    Field { id, kind: Kind::Text, basis }
}
const fn choice(id: &'static str, basis: &'static str) -> Field {
    Field { id, kind: Kind::Choice, basis }
}

pub const STAGES: [&str; 3] = ["early_warning", "notification", "final_report"];

const EARLY_WARNING: &[Field] = &[
    text("summary", "art. 23(4)(a)"),
    choice("suspected_malicious", "art. 23(4)(a)"),
    choice("cross_border", "art. 23(4)(a)"),
    text("contact", "art. 23(4)(a)"),
];
const NOTIFICATION: &[Field] = &[
    text("summary", "art. 23(4)(b)"),
    choice("suspected_malicious", "art. 23(4)(b)"),
    choice("cross_border", "art. 23(4)(b)"),
    text("severity_impact", "art. 23(4)(b)"),
    text("affected_services", "art. 23(4)(b)"),
    text("indicators", "art. 23(4)(b)"),
    text("contact", "art. 23(4)(b)"),
];
const FINAL_REPORT: &[Field] = &[
    text("description", "art. 23(4)(d)(i)"),
    text("severity_impact", "art. 23(4)(d)(i)"),
    text("root_cause", "art. 23(4)(d)(ii)"),
    text("mitigation_applied", "art. 23(4)(d)(iii)"),
    text("mitigation_ongoing", "art. 23(4)(d)(iii)"),
    text("cross_border_impact", "art. 23(4)(d)(iv)"),
    text("contact", "art. 23(4)(d)"),
];

pub fn fields(stage: &str) -> Option<&'static [Field]> {
    match stage {
        "early_warning" => Some(EARLY_WARNING),
        "notification" => Some(NOTIFICATION),
        "final_report" => Some(FINAL_REPORT),
        _ => None,
    }
}

pub fn stage_title(stage: &str) -> &'static T {
    match stage {
        "early_warning" => &["Preallarme (24 ore)", "Frühwarnung (24 Stunden)", "Early warning (24 hours)", "Alerte précoce (24 heures)", "Alerta temprana (24 horas)"],
        "notification" => &["Notifica dell'incidente (72 ore)", "Meldung des Vorfalls (72 Stunden)", "Incident notification (72 hours)", "Notification d'incident (72 heures)", "Notificación del incidente (72 horas)"],
        _ => &["Relazione finale", "Abschlussbericht", "Final report", "Rapport final", "Informe final"],
    }
}

pub fn field_label(id: &str) -> &'static T {
    match id {
        "summary" => &["Descrizione sintetica", "Kurzbeschreibung", "Short description", "Description succincte", "Descripción breve"],
        "suspected_malicious" => &["Sospetto di atti illeciti o malevoli", "Verdacht auf rechtswidrige oder böswillige Handlungen", "Suspected unlawful or malicious acts", "Soupçon d'actes illicites ou malveillants", "Sospecha de actos ilícitos o malintencionados"],
        "cross_border" => &["Possibile impatto transfrontaliero", "Mögliche grenzüberschreitende Auswirkungen", "Possible cross-border impact", "Impact transfrontière possible", "Posible impacto transfronterizo"],
        "contact" => &["Referente da contattare", "Ansprechpartner", "Contact person", "Personne à contacter", "Persona de contacto"],
        "severity_impact" => &["Gravità e impatto", "Schweregrad und Auswirkungen", "Severity and impact", "Gravité et impact", "Gravedad e impacto"],
        "affected_services" => &["Servizi coinvolti", "Betroffene Dienste", "Services affected", "Services touchés", "Servicios afectados"],
        "indicators" => &["Indicatori di compromissione", "Kompromittierungsindikatoren", "Indicators of compromise", "Indicateurs de compromission", "Indicadores de compromiso"],
        "description" => &["Descrizione dettagliata", "Ausführliche Beschreibung", "Detailed description", "Description détaillée", "Descripción detallada"],
        "root_cause" => &["Tipo di minaccia o causa", "Art der Bedrohung oder Ursache", "Type of threat or root cause", "Type de menace ou cause", "Tipo de amenaza o causa"],
        "mitigation_applied" => &["Misure di mitigazione applicate", "Ergriffene Abhilfemaßnahmen", "Mitigation measures applied", "Mesures d'atténuation appliquées", "Medidas de mitigación aplicadas"],
        "mitigation_ongoing" => &["Misure di mitigazione in corso", "Laufende Abhilfemaßnahmen", "Mitigation measures ongoing", "Mesures d'atténuation en cours", "Medidas de mitigación en curso"],
        _ => &["Impatto transfrontaliero", "Grenzüberschreitende Auswirkungen", "Cross-border impact", "Impact transfrontière", "Impacto transfronterizo"],
    }
}

pub fn choice_label(value: &str) -> &'static T {
    match value {
        "yes" => &["Sì", "Ja", "Yes", "Oui", "Sí"],
        "no" => &["No", "Nein", "No", "Non", "No"],
        _ => &["Non ancora noto", "Noch nicht bekannt", "Not known yet", "Pas encore connu", "Aún no se sabe"],
    }
}

pub const NOTICE: T = [
    "Bozza preparata da Omnia con i dati che contiene. Omnia non invia nulla: verificate, completate e trasmettete voi la notifica all'autorità tramite il suo canale ufficiale.",
    "Von Omnia aus den vorhandenen Daten vorbereiteter Entwurf. Omnia sendet nichts: Prüfen, ergänzen und übermitteln Sie die Meldung selbst über den offiziellen Kanal der Behörde.",
    "Draft prepared by Omnia from the data it holds. Omnia sends nothing: check it, complete it and submit the report yourselves through the authority's official channel.",
    "Brouillon préparé par Omnia à partir des données qu'il détient. Omnia n'envoie rien : vérifiez, complétez et transmettez vous-mêmes la notification via le canal officiel de l'autorité.",
    "Borrador preparado por Omnia con los datos que contiene. Omnia no envía nada: revisen, completen y envíen ustedes la notificación por el canal oficial de la autoridad.",
];

pub const DRAFT: T = ["BOZZA", "ENTWURF", "DRAFT", "BROUILLON", "BORRADOR"];
pub const NOT_SENT: T = ["Non ancora inviata", "Noch nicht übermittelt", "Not sent yet", "Pas encore envoyé", "Aún no enviado"];
pub const SENT_AT: T = ["Inviata il {date}", "Übermittelt am {date}", "Sent on {date}", "Envoyé le {date}", "Enviado el {date}"];
pub const REFERENCE: T = ["Numero di riferimento", "Aktenzeichen", "Reference number", "Numéro de référence", "Número de referencia"];
pub const DEADLINE: T = ["Scadenza", "Frist", "Deadline", "Échéance", "Plazo"];
pub const UNVERIFIED: T = ["(non verificato sui testi ufficiali)", "(nicht anhand der amtlichen Texte geprüft)", "(not verified against the official texts)", "(non vérifié sur les textes officiels)", "(no verificado en los textos oficiales)"];
pub const PROVISIONAL: T = ["(provvisoria: conta dalla scadenza della notifica finché la notifica non è segnata come inviata)", "(vorläufig: ab der Meldefrist gerechnet, bis die Meldung als übermittelt markiert ist)", "(provisional: counted from the notification deadline until the notification is marked sent)", "(provisoire : comptée depuis l'échéance de la notification tant qu'elle n'est pas marquée comme envoyée)", "(provisional: contada desde el plazo de la notificación hasta que se marque como enviada)"];
pub const AUTHORITY: T = ["Autorità", "Behörde", "Authority", "Autorité", "Autoridad"];
pub const INCIDENT: T = ["Incidente", "Vorfall", "Incident", "Incident", "Incidente"];
pub const DETECTED: T = ["Rilevato", "Erkannt", "Detected", "Détecté", "Detectado"];
pub const CONFIRMED: T = ["Confermato come significativo", "Als erheblich bestätigt", "Confirmed as significant", "Confirmé comme important", "Confirmado como significativo"];
pub const SEVERITY: T = ["Gravità", "Schweregrad", "Severity", "Gravité", "Gravedad"];
pub const DEVICES: T = ["Dispositivi coinvolti", "Betroffene Geräte", "Devices involved", "Appareils concernés", "Dispositivos afectados"];
pub const THREATS: T = ["Minacce rilevate da Omnia", "Von Omnia erkannte Bedrohungen", "Threats detected by Omnia", "Menaces détectées par Omnia", "Amenazas detectadas por Omnia"];
pub const ACTIONS: T = ["Azioni registrate", "Protokollierte Maßnahmen", "Actions recorded", "Actions enregistrées", "Acciones registradas"];
pub const NONE: T = ["Nessuno", "Keine", "None", "Aucun", "Ninguno"];
pub const TIME: T = ["Ora", "Zeit", "Time", "Heure", "Hora"];
pub const NAME: T = ["Nome", "Name", "Name", "Nom", "Nombre"];
pub const ADDRESS: T = ["Indirizzo", "Adresse", "Address", "Adresse", "Dirección"];
pub const TYPE: T = ["Tipo", "Typ", "Type", "Type", "Tipo"];
pub const DETAIL: T = ["Dettaglio", "Details", "Detail", "Détail", "Detalle"];
pub const SOURCES: T = ["Fonti", "Quellen", "Sources", "Sources", "Fuentes"];

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn every_stage_has_fields_with_a_legal_basis() {
        for stage in STAGES {
            let list = fields(stage).unwrap();
            assert!(!list.is_empty());
            assert!(list.iter().all(|f| f.basis.starts_with("art. 23(4)")), "{stage}");
        }
        assert!(fields("intermediate").is_none());
    }

    #[test]
    fn no_text_claims_compliance() {
        for texts in [&NOTICE, &DRAFT, &NOT_SENT] {
            for text in texts {
                let lower = text.to_lowercase();
                assert!(!lower.contains("conform") && !lower.contains("compliant") && !lower.contains("konform"), "{text}");
            }
        }
    }
}
