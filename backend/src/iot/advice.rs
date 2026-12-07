// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Salvatore Lombardo (TerraSource)
//! Part C: the fixed advice rules per finding (`update_to_fixed`, `check_version`, `isolate_iot`, `close_exposed_service`,
//! `change_default_password`, `follow_kev_action`, `monitor`) and the message text.
//!
//! One message per asset and CVE, in the language of Omnia's other outgoing messages (IT, DE, EN,
//! FR, ES). Rules only: no text is generated. Device names, firmware strings and probe answers are
//! attacker data: every value is cut to one line without control, bidi or zero-width characters,
//! and HTML-escaped in the e-mail. Privacy: the webhook / Telegram form names no device, address or
//! MAC unless "full details" is on for that channel; the e-mail to the company's own report
//! recipients names the device. Omnia never tries passwords: `change_default_password` is advice.

use crate::alert_channels::ChannelMessage;
use crate::notifier::escape;
use crate::threat_news_alerts::message::one_line;

pub const UPDATE_TO_FIXED: &str = "update_to_fixed";
pub const CHECK_VERSION: &str = "check_version";
pub const ISOLATE_IOT: &str = "isolate_iot";
pub const CLOSE_EXPOSED_SERVICE: &str = "close_exposed_service";
pub const CHANGE_DEFAULT_PASSWORD: &str = "change_default_password";
pub const FOLLOW_KEV_ACTION: &str = "follow_kev_action";
pub const MONITOR: &str = "monitor";
/// Every advice rule id, in the order they are listed in a message.
pub const RULES: [&str; 7] = [FOLLOW_KEV_ACTION, UPDATE_TO_FIXED, CHECK_VERSION, CLOSE_EXPOSED_SERVICE, CHANGE_DEFAULT_PASSWORD, ISOLATE_IOT, MONITOR];

pub const EVENT: &str = "VULN_ADVICE";
/// Characters of the CISA required action quoted in a message.
pub const KEV_ACTION_CHARS: usize = 500;
/// Ports a recognised device should not expose (telnet, TR-069, unencrypted MQTT, UPnP).
pub const EXPOSED_PORTS: [u16; 5] = [23, 2323, 7547, 1883, 49152];
const NAME_CHARS: usize = 80;
const FIELD_CHARS: usize = 120;

/// `confirmed`: the version matches a listed range; `probable`: the product is listed, the
/// version is unknown (no digit in it: a CPU model, a device without firmware).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Level {
    Confirmed,
    Probable,
}

impl Level {
    pub fn of_version(version: &str) -> Self {
        if version.bytes().any(|b| b.is_ascii_digit()) {
            Self::Confirmed
        } else {
            Self::Probable
        }
    }

    pub fn as_str(self) -> &'static str {
        match self {
            Self::Confirmed => "confirmed",
            Self::Probable => "probable",
        }
    }
}

/// One finding on one asset, with what the rules need. Built with [`Case::cleaned`].
#[derive(Debug, Clone, PartialEq)]
pub struct Case {
    pub asset_kind: String,
    pub asset_id: i64,
    pub name: String,
    pub ip: String,
    pub mac: String,
    /// One of `iot::CATEGORIES`.
    pub category: String,
    pub is_iot: bool,
    pub cve_id: String,
    pub product: String,
    pub severity: String,
    pub kev: bool,
    pub fixed: String,
    pub level: Level,
    /// The CISA required action (empty when not in KEV or not known).
    pub kev_action: String,
    /// Open ports the probes saw among [`EXPOSED_PORTS`].
    pub open_ports: Vec<u16>,
}

impl Case {
    /// The same case with every text cut to one safe line.
    pub fn cleaned(self) -> Self {
        let category = if super::CATEGORIES.contains(&self.category.as_str()) { self.category } else { "unknown".into() };
        let mut open_ports: Vec<u16> = self.open_ports.into_iter().filter(|p| EXPOSED_PORTS.contains(p)).collect();
        open_ports.sort_unstable();
        open_ports.dedup();
        Self {
            name: one_line(&self.name, NAME_CHARS),
            ip: one_line(&self.ip, 45),
            mac: one_line(&self.mac, 17),
            category,
            cve_id: one_line(&self.cve_id, 40),
            product: one_line(&self.product, FIELD_CHARS),
            severity: one_line(&self.severity, 10),
            fixed: one_line(&self.fixed, 60),
            kev_action: one_line(&self.kev_action, KEV_ACTION_CHARS),
            open_ports,
            ..self
        }
    }

    /// Where the asset is in Omnia, relative to its address (no public URL is configured).
    pub fn link(&self) -> String {
        format!("/#vuln/{}/{}", self.asset_kind, self.asset_id)
    }

    fn device_line(&self) -> String {
        let extra: Vec<&str> = [self.ip.as_str(), self.mac.as_str()].into_iter().filter(|s| !s.is_empty()).collect();
        let name = if self.name.is_empty() { "-" } else { &self.name };
        if extra.is_empty() {
            name.to_string()
        } else {
            format!("{name} ({})", extra.join(", "))
        }
    }
}

/// The advice rule ids for `case`, in message order.
pub fn rules(case: &Case) -> Vec<&'static str> {
    let routerish = case.asset_kind == crate::vuln::matcher::SNMP || matches!(case.category.as_str(), "camera" | "router_ap" | "nas");
    let iot_asset = case.asset_kind == super::VULN_ASSET_KIND;
    RULES
        .into_iter()
        .filter(|rule| match *rule {
            FOLLOW_KEV_ACTION => case.kev && !case.kev_action.is_empty(),
            UPDATE_TO_FIXED => !case.fixed.is_empty(),
            CHECK_VERSION => case.level == Level::Probable,
            CLOSE_EXPOSED_SERVICE => iot_asset && (case.is_iot || !case.open_ports.is_empty()),
            CHANGE_DEFAULT_PASSWORD => case.is_iot || routerish,
            ISOLATE_IOT => iot_asset && case.is_iot,
            _ => true,
        })
        .collect()
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Lang {
    It,
    De,
    En,
    Fr,
    Es,
}

impl Lang {
    /// The language code Omnia writes its outgoing messages in (`digests::language`); unknown
    /// codes give English.
    pub fn parse(code: &str) -> Self {
        match code.trim().to_ascii_lowercase().as_str() {
            "it" => Self::It,
            "de" => Self::De,
            "fr" => Self::Fr,
            "es" => Self::Es,
            _ => Self::En,
        }
    }
}

/// The fixed words of one language.
struct Words {
    title: &'static str,
    device: &'static str,
    category: &'static str,
    product: &'static str,
    severity: &'static str,
    exploited: &'static str,
    yes: &'static str,
    no: &'static str,
    level: &'static str,
    confirmed: &'static str,
    probable: &'static str,
    what_to_do: &'static str,
    open: &'static str,
    hidden: &'static str,
    footer: &'static str,
}

fn words(lang: Lang) -> Words {
    match lang {
        Lang::It => Words {
            title: "Avviso Omnia",
            device: "Dispositivo",
            category: "Categoria",
            product: "Prodotto",
            severity: "Gravità",
            exploited: "Sfruttata attivamente (CISA KEV)",
            yes: "sì",
            no: "no",
            level: "Corrispondenza",
            confirmed: "confermata: la versione installata è vulnerabile",
            probable: "probabile: il prodotto è nell'elenco, verifica la versione",
            what_to_do: "Cosa fare",
            open: "Apri in Omnia",
            hidden: "I dettagli del dispositivo sono nascosti su questo canale (attiva i dettagli completi in Omnia per mostrarli).",
            footer: "Inviato automaticamente da Omnia-Network. Modifica o disattiva questi avvisi nelle impostazioni IoT.",
        },
        Lang::De => Words {
            title: "Omnia-Hinweis",
            device: "Gerät",
            category: "Kategorie",
            product: "Produkt",
            severity: "Schweregrad",
            exploited: "Aktiv ausgenutzt (CISA KEV)",
            yes: "ja",
            no: "nein",
            level: "Übereinstimmung",
            confirmed: "bestätigt: die installierte Version ist betroffen",
            probable: "wahrscheinlich: das Produkt ist gelistet, Version prüfen",
            what_to_do: "Was ist zu tun",
            open: "In Omnia öffnen",
            hidden: "Gerätedetails sind auf diesem Kanal ausgeblendet (in Omnia die vollständigen Details einschalten, um sie zu zeigen).",
            footer: "Automatisch gesendet von Omnia-Network. Diese Hinweise in den IoT-Einstellungen ändern oder abschalten.",
        },
        Lang::En => Words {
            title: "Omnia advice",
            device: "Device",
            category: "Category",
            product: "Product",
            severity: "Severity",
            exploited: "Exploited (CISA KEV)",
            yes: "yes",
            no: "no",
            level: "Match",
            confirmed: "confirmed: the installed version is affected",
            probable: "probable: the product is listed, check the version",
            what_to_do: "What to do",
            open: "Open in Omnia",
            hidden: "Device details are hidden on this channel (turn on full details in Omnia to show them).",
            footer: "Sent automatically by Omnia-Network. Change or stop this advice in the IoT settings.",
        },
        Lang::Fr => Words {
            title: "Conseil Omnia",
            device: "Appareil",
            category: "Catégorie",
            product: "Produit",
            severity: "Gravité",
            exploited: "Exploitée (CISA KEV)",
            yes: "oui",
            no: "non",
            level: "Correspondance",
            confirmed: "confirmée : la version installée est vulnérable",
            probable: "probable : le produit est listé, vérifiez la version",
            what_to_do: "Que faire",
            open: "Ouvrir dans Omnia",
            hidden: "Les détails de l'appareil sont masqués sur ce canal (activez les détails complets dans Omnia pour les afficher).",
            footer: "Envoyé automatiquement par Omnia-Network. Modifiez ou arrêtez ces conseils dans les réglages IoT.",
        },
        Lang::Es => Words {
            title: "Aviso de Omnia",
            device: "Dispositivo",
            category: "Categoría",
            product: "Producto",
            severity: "Gravedad",
            exploited: "Explotada activamente (CISA KEV)",
            yes: "sí",
            no: "no",
            level: "Coincidencia",
            confirmed: "confirmada: la versión instalada es vulnerable",
            probable: "probable: el producto figura en la lista, comprueba la versión",
            what_to_do: "Qué hacer",
            open: "Abrir en Omnia",
            hidden: "Los detalles del dispositivo están ocultos en este canal (activa los detalles completos en Omnia para mostrarlos).",
            footer: "Enviado automáticamente por Omnia-Network. Cambia o detén estos avisos en los ajustes IoT.",
        },
    }
}

/// The category name in `lang` (`id` one of `iot::CATEGORIES`).
pub fn category_name(lang: Lang, id: &str) -> &'static str {
    let [it, de, en, fr, es] = match id {
        "smart_appliance" => ["elettrodomestico smart", "smartes Haushaltsgerät", "smart appliance", "électroménager connecté", "electrodoméstico inteligente"],
        "camera" => ["telecamera", "Kamera", "camera", "caméra", "cámara"],
        "tv_media" => ["TV / lettore multimediale", "TV / Mediaplayer", "TV / media player", "TV / lecteur multimédia", "TV / reproductor multimedia"],
        "speaker" => ["altoparlante smart", "smarter Lautsprecher", "smart speaker", "enceinte connectée", "altavoz inteligente"],
        "smart_plug_light" => ["presa o luce smart", "smarte Steckdose oder Leuchte", "smart plug or light", "prise ou éclairage connecté", "enchufe o luz inteligente"],
        "hub" => ["hub domotico", "Smart-Home-Zentrale", "smart home hub", "passerelle domotique", "centro domótico"],
        "printer" => ["stampante", "Drucker", "printer", "imprimante", "impresora"],
        "router_ap" => ["router / access point", "Router / Access Point", "router / access point", "routeur / point d'accès", "router / punto de acceso"],
        "nas" => ["NAS", "NAS", "NAS", "NAS", "NAS"],
        "voip" => ["telefono VoIP", "VoIP-Telefon", "VoIP phone", "téléphone VoIP", "teléfono VoIP"],
        "game_console" => ["console di gioco", "Spielkonsole", "game console", "console de jeu", "videoconsola"],
        "computer" => ["computer", "Computer", "computer", "ordinateur", "ordenador"],
        "phone_tablet" => ["telefono / tablet", "Telefon / Tablet", "phone / tablet", "téléphone / tablette", "teléfono / tableta"],
        "medical" => ["dispositivo medico", "Medizingerät", "medical device", "dispositif médical", "equipo médico"],
        "industrial" => ["dispositivo industriale (OT)", "Industriegerät (OT)", "industrial device (OT)", "équipement industriel (OT)", "equipo industrial (OT)"],
        "logistics" => ["dispositivo di magazzino", "Lagergerät", "warehouse device", "équipement d'entrepôt", "equipo de almacén"],
        "access_control" => ["controllo accessi / citofono", "Zutrittskontrolle / Türsprechanlage", "access control / door intercom", "contrôle d'accès / interphone", "control de acceso / portero"],
        "av_conference" => ["videoconferenza / proiettore", "Konferenztechnik / Beamer", "conference system / projector", "visioconférence / vidéoprojecteur", "videoconferencia / proyector"],
        _ => ["dispositivo sconosciuto", "unbekanntes Gerät", "unknown device", "appareil inconnu", "dispositivo desconocido"],
    };
    match lang {
        Lang::It => it,
        Lang::De => de,
        Lang::En => en,
        Lang::Fr => fr,
        Lang::Es => es,
    }
}

/// The text of one advice rule for `case` in `lang`.
pub fn advice_text(lang: Lang, rule: &str, case: &Case) -> String {
    let ports = case.open_ports.iter().map(u16::to_string).collect::<Vec<_>>().join(", ");
    let [it, de, en, fr, es]: [String; 5] = match rule {
        UPDATE_TO_FIXED => {
            let x = &case.fixed;
            [
                format!("Aggiorna alla versione {x} o successiva."),
                format!("Auf Version {x} oder neuer aktualisieren."),
                format!("Update to {x} or later."),
                format!("Mettez à jour vers la version {x} ou ultérieure."),
                format!("Actualiza a la versión {x} o posterior."),
            ]
        }
        CHECK_VERSION => [
            "Verifica la versione installata con l'avviso del produttore: Omnia conosce il prodotto, non la versione esatta.".into(),
            "Die installierte Version mit dem Hinweis des Herstellers abgleichen: Omnia kennt das Produkt, nicht die genaue Version.".into(),
            "Check the installed version against the vendor's advisory: Omnia knows the product, not the exact version.".into(),
            "Comparez la version installée avec l'avis du fabricant : Omnia connaît le produit, pas la version exacte.".into(),
            "Compara la versión instalada con el aviso del fabricante: Omnia conoce el producto, no la versión exacta.".into(),
        ],
        ISOLATE_IOT => [
            "Sposta il dispositivo su una rete separata (VLAN IoT o rete ospiti), così non raggiunge i PC dell'ufficio.".into(),
            "Das Gerät in ein getrenntes Netz verschieben (IoT-VLAN oder Gastnetz), damit es die Büro-PCs nicht erreicht.".into(),
            "Move the device to a separate network (IoT VLAN or guest network) so it cannot reach the office PCs.".into(),
            "Placez l'appareil sur un réseau séparé (VLAN IoT ou réseau invité) pour qu'il n'atteigne pas les PC du bureau.".into(),
            "Mueve el dispositivo a una red separada (VLAN IoT o red de invitados) para que no alcance los PC de la oficina.".into(),
        ],
        CLOSE_EXPOSED_SERVICE if !ports.is_empty() => [
            format!("Disattiva o blocca i servizi esposti (porte {ports}) se non servono, e non esporli mai su Internet."),
            format!("Die offenen Dienste (Ports {ports}) abschalten oder sperren, wenn sie nicht gebraucht werden, und nie ins Internet freigeben."),
            format!("Turn off or block the exposed services (ports {ports}) if they are not needed, and never expose them to the Internet."),
            format!("Désactivez ou bloquez les services exposés (ports {ports}) s'ils ne sont pas utiles, et ne les exposez jamais sur Internet."),
            format!("Desactiva o bloquea los servicios expuestos (puertos {ports}) si no se necesitan, y nunca los expongas a Internet."),
        ],
        CLOSE_EXPOSED_SERVICE => [
            "Disattiva i servizi che il dispositivo non usa e non esporlo su Internet.".into(),
            "Nicht benötigte Dienste des Geräts abschalten und es nicht ins Internet freigeben.".into(),
            "Turn off the services the device does not need and do not expose it to the Internet.".into(),
            "Désactivez les services inutiles de l'appareil et ne l'exposez pas sur Internet.".into(),
            "Desactiva los servicios que el dispositivo no necesita y no lo expongas a Internet.".into(),
        ],
        CHANGE_DEFAULT_PASSWORD => [
            "Se il dispositivo usa ancora la password di fabbrica, cambiala (Omnia non prova mai password).".into(),
            "Falls das Gerät noch das Werkspasswort nutzt, dieses ändern (Omnia probiert nie Passwörter aus).".into(),
            "If the device still uses the factory password, change it (Omnia never tries passwords).".into(),
            "Si l'appareil utilise encore le mot de passe d'usine, changez-le (Omnia n'essaie jamais de mots de passe).".into(),
            "Si el dispositivo aún usa la contraseña de fábrica, cámbiala (Omnia nunca prueba contraseñas).".into(),
        ],
        FOLLOW_KEV_ACTION => {
            let a = &case.kev_action;
            [
                format!("Azione richiesta da CISA: {a}"),
                format!("Von CISA geforderte Maßnahme: {a}"),
                format!("CISA required action: {a}"),
                format!("Action requise par la CISA : {a}"),
                format!("Acción requerida por CISA: {a}"),
            ]
        }
        _ => [
            "Tieni il dispositivo sotto controllo in Omnia fino alla correzione.".into(),
            "Das Gerät in Omnia beobachten, bis es behoben ist.".into(),
            "Keep the device under watch in Omnia until it is fixed.".into(),
            "Gardez l'appareil sous surveillance dans Omnia jusqu'à la correction.".into(),
            "Mantén el dispositivo bajo vigilancia en Omnia hasta que se corrija.".into(),
        ],
    };
    match lang {
        Lang::It => it,
        Lang::De => de,
        Lang::En => en,
        Lang::Fr => fr,
        Lang::Es => es,
    }
}

/// The e-mail footer, shared with the "to check" summary (`advice_to_check`).
pub(super) fn footer(lang: Lang) -> &'static str {
    words(lang).footer
}

/// The "Device" label and the note of a channel that hides devices, shared with `advice_to_check`.
pub(super) fn device_words(lang: Lang) -> (&'static str, &'static str) {
    let w = words(lang);
    (w.device, w.hidden)
}

fn title(lang: Lang, case: &Case) -> String {
    format!("{}: {} ({})", words(lang).title, case.cve_id, category_name(lang, &case.category))
}

/// The severity of the message: the finding's, raised to CRITICAL when it is exploited.
fn message_severity(case: &Case) -> &str {
    if case.kev {
        "CRITICAL"
    } else {
        match case.severity.as_str() {
            "CRITICAL" | "HIGH" | "MEDIUM" | "LOW" => &case.severity,
            _ => "MEDIUM",
        }
    }
}

/// (label, value) rows shared by every form; the device row only when `with_device`.
fn rows(lang: Lang, case: &Case, with_device: bool) -> Vec<(&'static str, String)> {
    let w = words(lang);
    let mut out = Vec::new();
    if with_device {
        out.push((w.device, case.device_line()));
    }
    out.push((w.category, category_name(lang, &case.category).to_string()));
    if !case.product.is_empty() {
        out.push((w.product, case.product.clone()));
    }
    out.push(("CVE", case.cve_id.clone()));
    out.push((w.severity, case.severity.clone()));
    out.push((w.exploited, if case.kev { w.yes } else { w.no }.to_string()));
    out.push((w.level, if case.level == Level::Confirmed { w.confirmed } else { w.probable }.to_string()));
    out
}

/// The webhook / Telegram form (plain text). Without `full_details` it names no device, address
/// or MAC: only the category, product, CVE, severity, advice and where to look in Omnia.
pub fn channel_message(lang: Lang, case: &Case, full_details: bool, timestamp: &str) -> ChannelMessage {
    let w = words(lang);
    let mut lines: Vec<String> = rows(lang, case, full_details).into_iter().map(|(label, value)| format!("{label}: {value}")).collect();
    lines.push(format!("{}:", w.what_to_do));
    lines.extend(rules(case).into_iter().map(|rule| format!("- {}", advice_text(lang, rule, case))));
    lines.push(format!("{}: {}", w.open, case.link()));
    if !full_details {
        lines.push(w.hidden.to_string());
    }
    ChannelMessage { event: EVENT.into(), severity: message_severity(case).into(), title: title(lang, case), details: lines.join("\n"), timestamp: timestamp.into() }
}

/// The e-mail subject: fixed words, the CVE id and the category, never device text.
pub fn email_subject(lang: Lang, case: &Case) -> String {
    format!("[{}] {}", message_severity(case), title(lang, case))
}

/// The e-mail body for the company's report recipients: it names the device; every value escaped.
pub fn email_html(lang: Lang, case: &Case) -> String {
    let w = words(lang);
    let table: String = rows(lang, case, true)
        .into_iter()
        .map(|(label, value)| format!(r#"<tr><td style="padding: 4px 8px; color: #475569; white-space: nowrap;">{}</td><td style="padding: 4px 8px;">{}</td></tr>"#, escape(label), escape(&value)))
        .collect();
    let advice: String = rules(case).into_iter().map(|rule| format!("<li>{}</li>", escape(&advice_text(lang, rule, case)))).collect();
    format!(
        r#"<html><body style="font-family: Arial, sans-serif; color: #1e293b; background: #f8fafc; padding: 20px;">
<div style="max-width: 760px; margin: auto; background: #ffffff; border: 1px solid #cbd5e1; border-radius: 8px; padding: 20px;">
<h2 style="margin-top: 0; color: #0f172a;">{title}</h2>
<table style="border-collapse: collapse; font-size: 13px;">{table}</table>
<h3 style="color: #0f172a;">{what}</h3>
<ul style="font-size: 13px;">{advice}</ul>
<p style="font-size: 13px;">{open}: {link}</p>
<p style="font-size: 11px; color: #64748b; margin-top: 20px;">{footer}</p>
</div></body></html>"#,
        title = escape(&title(lang, case)),
        what = escape(w.what_to_do),
        open = escape(w.open),
        link = escape(&case.link()),
        footer = escape(w.footer),
    )
}

pub const SUMMARY_EVENT: &str = "VULN_ADVICE_SUMMARY";

fn summary_title(lang: Lang) -> &'static str {
    match lang {
        Lang::It => "Omnia: consigli per dispositivo attivi",
        Lang::De => "Omnia: Hinweise pro Gerät aktiv",
        Lang::En => "Omnia: advice per device is on",
        Lang::Fr => "Omnia : conseils par appareil activés",
        Lang::Es => "Omnia: avisos por dispositivo activados",
    }
}

/// The one-time text of the first run (and of the backlog when a channel becomes ready): counts
/// only, no device. `to_check` of the findings may already be fixed by the distribution.
pub fn summary_text(lang: Lang, findings: usize, devices: usize, exploited: usize, to_check: usize) -> String {
    let (n, m, k, p) = (findings, devices, exploited, to_check);
    let (listed, maybe, open) = match lang {
        Lang::It => (
            format!("Omnia ora invia consigli per dispositivo: {n} vulnerabilità note su {m} dispositivi sono già elencate ({k} già sfruttate)."),
            format!("Di queste, {p} potrebbero essere già corrette dagli aggiornamenti della distribuzione (da verificare)."),
            "Apri Omnia > Vulnerabilità.",
        ),
        Lang::De => (
            format!("Omnia sendet jetzt Hinweise pro Gerät: {n} bekannte Schwachstellen auf {m} Geräten sind bereits aufgeführt ({k} bereits ausgenutzt)."),
            format!("Davon sind {p} möglicherweise bereits durch Updates der Distribution behoben (zu prüfen)."),
            "Omnia > Schwachstellen öffnen.",
        ),
        Lang::En => (
            format!("Omnia now sends advice per device: {n} known vulnerabilities on {m} devices are already listed ({k} already exploited)."),
            format!("Of these, {p} may already be fixed by the distribution's updates (to check)."),
            "Open Omnia > Vulnerabilities.",
        ),
        Lang::Fr => (
            format!("Omnia envoie désormais des conseils par appareil : {n} vulnérabilités connues sur {m} appareils sont déjà répertoriées ({k} déjà exploitées)."),
            format!("Parmi elles, {p} sont peut-être déjà corrigées par les mises à jour de la distribution (à vérifier)."),
            "Ouvrez Omnia > Vulnérabilités.",
        ),
        Lang::Es => (
            format!("Omnia ahora envía avisos por dispositivo: {n} vulnerabilidades conocidas en {m} dispositivos ya están listadas ({k} ya explotadas)."),
            format!("De ellas, {p} quizá ya estén corregidas por las actualizaciones de la distribución (por verificar)."),
            "Abre Omnia > Vulnerabilidades.",
        ),
    };
    if p == 0 {
        format!("{listed} {open}")
    } else {
        format!("{listed} {maybe} {open}")
    }
}

pub fn summary_message(lang: Lang, findings: usize, devices: usize, exploited: usize, to_check: usize, timestamp: &str) -> ChannelMessage {
    let severity = if exploited > 0 { "HIGH" } else { "MEDIUM" };
    ChannelMessage {
        event: SUMMARY_EVENT.into(),
        severity: severity.into(),
        title: summary_title(lang).into(),
        details: summary_text(lang, findings, devices, exploited, to_check),
        timestamp: timestamp.into(),
    }
}

pub fn summary_subject(lang: Lang) -> String {
    summary_title(lang).to_string()
}

pub fn summary_html(lang: Lang, findings: usize, devices: usize, exploited: usize, to_check: usize) -> String {
    format!(
        r#"<html><body style="font-family: Arial, sans-serif; color: #1e293b; background: #f8fafc; padding: 20px;">
<div style="max-width: 760px; margin: auto; background: #ffffff; border: 1px solid #cbd5e1; border-radius: 8px; padding: 20px;">
<h2 style="margin-top: 0; color: #0f172a;">{}</h2>
<p style="font-size: 13px;">{}</p>
<p style="font-size: 11px; color: #64748b; margin-top: 20px;">{}</p>
</div></body></html>"#,
        escape(summary_title(lang)),
        escape(&summary_text(lang, findings, devices, exploited, to_check)),
        escape(words(lang).footer),
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    fn case() -> Case {
        Case {
            asset_kind: "iot".into(),
            asset_id: 7,
            name: "Fridge\u{202E}kitchen\n<b>".into(),
            ip: "192.168.1.20".into(),
            mac: "aa:bb:cc:dd:ee:ff".into(),
            category: "smart_appliance".into(),
            is_iot: true,
            cve_id: "CVE-2024-1111".into(),
            product: "samsung family_hub".into(),
            severity: "HIGH".into(),
            kev: true,
            fixed: "2.1".into(),
            level: Level::Confirmed,
            kev_action: format!("Apply mitigations per vendor instructions.\u{200B}{}", "x".repeat(900)),
            open_ports: vec![23, 80, 7547, 23],
        }
        .cleaned()
    }

    #[test]
    fn level_follows_the_version() {
        assert_eq!(Level::of_version("2.4.1"), Level::Confirmed);
        assert_eq!(Level::of_version("-"), Level::Probable);
        assert_eq!(Level::of_version(""), Level::Probable);
    }

    #[test]
    fn cleaning_strips_control_and_bidi_and_caps() {
        let c = case();
        assert_eq!(c.name, "Fridge kitchen <b>");
        assert_eq!(c.kev_action.chars().count(), KEV_ACTION_CHARS);
        assert!(!c.kev_action.contains('\u{200B}'));
        assert_eq!(c.open_ports, vec![23, 7547], "only the exposure ports, once each");
        assert_eq!(Case { category: "spaceship".into(), ..c }.cleaned().category, "unknown");
    }

    #[test]
    fn rules_per_kind_of_asset() {
        assert_eq!(rules(&case()), vec![FOLLOW_KEV_ACTION, UPDATE_TO_FIXED, CLOSE_EXPOSED_SERVICE, CHANGE_DEFAULT_PASSWORD, ISOLATE_IOT, MONITOR]);
        let pc = Case { asset_kind: "agent".into(), category: "computer".into(), is_iot: false, kev: false, fixed: String::new(), level: Level::Probable, open_ports: vec![], ..case() };
        assert_eq!(rules(&pc), vec![CHECK_VERSION, MONITOR]);
        let switch = Case { asset_kind: "snmp".into(), category: "router_ap".into(), is_iot: false, kev: false, open_ports: vec![], ..case() };
        assert_eq!(rules(&switch), vec![UPDATE_TO_FIXED, CHANGE_DEFAULT_PASSWORD, MONITOR]);
        // KEV without a known required action: no empty quote
        assert!(!rules(&Case { kev_action: String::new(), ..case() }).contains(&FOLLOW_KEV_ACTION));
    }

    #[test]
    fn channel_text_hides_the_device_unless_full_details() {
        let c = case();
        for lang in [Lang::It, Lang::De, Lang::En, Lang::Fr, Lang::Es] {
            let hidden = channel_message(lang, &c, false, "2026-11-09 08:00:00");
            let text = format!("{} {}", hidden.title, hidden.details);
            for secret in ["Fridge", "192.168.1.20", "aa:bb:cc:dd:ee:ff"] {
                assert!(!text.contains(secret), "{lang:?}: {secret} in {text}");
            }
            assert!(text.contains("CVE-2024-1111") && text.contains("/#vuln/iot/7") && text.contains("23, 7547"), "{text}");
            assert_eq!(hidden.severity, "CRITICAL", "exploited");
            let full = channel_message(lang, &c, true, "t");
            assert!(full.details.contains("Fridge kitchen <b> (192.168.1.20, aa:bb:cc:dd:ee:ff)"), "{}", full.details);
            assert!(!full.details.chars().any(|ch| ch == '\u{202E}'));
        }
        let en = channel_message(Lang::En, &c, false, "t");
        assert_eq!(en.title, "Omnia advice: CVE-2024-1111 (smart appliance)");
        assert!(en.details.contains("- Update to 2.1 or later."));
        assert!(en.details.contains("- CISA required action: Apply mitigations per vendor instructions."));
        let it = channel_message(Lang::It, &Case { level: Level::Probable, ..c }, false, "t");
        assert!(it.details.contains("probabile: il prodotto è nell'elenco, verifica la versione"));
        assert!(it.details.contains("Verifica la versione installata"));
    }

    #[test]
    fn email_names_the_device_escaped_and_the_subject_never() {
        let c = case();
        let html = email_html(Lang::De, &c);
        assert!(html.contains("Fridge kitchen &lt;b&gt; (192.168.1.20, aa:bb:cc:dd:ee:ff)"));
        assert!(!html.contains("<b>"));
        assert!(html.contains("Was ist zu tun"));
        let subject = email_subject(Lang::Fr, &c);
        assert_eq!(subject, "[CRITICAL] Conseil Omnia: CVE-2024-1111 (électroménager connecté)");
    }

    #[test]
    fn every_language_has_every_text() {
        let c = case();
        for lang in [Lang::It, Lang::De, Lang::En, Lang::Fr, Lang::Es] {
            for rule in RULES {
                assert!(!advice_text(lang, rule, &c).is_empty());
            }
            for id in super::super::CATEGORIES {
                assert!(!category_name(lang, id).is_empty());
            }
        }
        for lang in [Lang::It, Lang::De, Lang::En, Lang::Fr, Lang::Es] {
            let summary = summary_message(lang, 12, 4, 1, 0, "t");
            assert!(summary.details.contains("12") && summary.details.contains('4') && summary.details.contains("(1 "), "{lang:?}: {}", summary.details);
            let with_maybe = summary_message(lang, 12, 4, 1, 7, "t");
            assert!(with_maybe.details.starts_with(&summary.details[..summary.details.find(").").unwrap() + 2]), "{lang:?}");
            assert!(with_maybe.details.contains(" 7 ") && !summary.details.contains(" 7 "), "{lang:?}: {}", with_maybe.details);
        }
        assert_eq!(Lang::parse("xx"), Lang::En);
        assert_eq!(Lang::parse("DE"), Lang::De);
    }
}
