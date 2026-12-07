// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Salvatore Lombardo (TerraSource)
//! Second half of the copilot's decision chain (see ai_copilot.rs): the operating guides,
//! the lookup of a device by IP, the Laya System-One fast path and
//! finally the conversational engine, in Python's order.
//!
//! As in Python, a confident "keyboard shortcuts" intuition prepares no answer of its own
//! (Python builds one and forgets to return it) and goes on to the conversational engine
//! (the knowledge search needed an embedding model and is gone).

use crate::ai_conversation::conversational_response;
use crate::ai_copilot::{guide, has};
use crate::ai_guard::Intuition;
use crate::context::AppContext;
use crate::db_json::row_to_object;
use crate::generated_ai_texts::*;
use crate::py_compat::{py_str, truthy};
use regex::Regex;
use serde_json::{json, Value};
use std::sync::LazyLock;

static IP_IN_QUERY: LazyLock<Regex> = LazyLock::new(|| Regex::new(r"\b(?:\d{1,3}\.){3}\d{1,3}\b").expect("valid pattern"));

/// One question on its way through the chain.
pub struct Turn<'a> {
    pub raw_query: &'a str,
    /// `raw_query.lower()`
    pub query: String,
    /// The language Laya detected: it, de or en.
    pub lang: String,
    pub is_de: bool,
    pub is_it: bool,
    pub is_en: bool,
    pub laya: Intuition,
}

const INVENTORY: (&str, &str) = ("view_inventory", "inventario-hardware");
const SETTINGS: (&str, &str) = ("view_settings", "impostazioni-sistema");
const TOPOLOGY: (&str, &str) = ("view_topology", "monitor-struttura");

/// A guide with German and Italian texts (English questions get the Italian ones, as in Python).
struct Guide {
    intent: &'static str,
    titles: (&'static str, &'static str),
    answers: (&'static str, &'static str),
    action: (&'static str, &'static str),
    labels: (&'static str, &'static str),
}

impl Guide {
    fn answer(&self, de: bool) -> Value {
        let pick = |(a, b): (&'static str, &'static str)| if de { a } else { b };
        guide(self.intent, pick(self.titles), pick(self.answers), self.action.0, self.action.1, pick(self.labels))
    }
}

const fn g(intent: &'static str, titles: (&'static str, &'static str), answers: (&'static str, &'static str), action: (&'static str, &'static str), labels: (&'static str, &'static str)) -> Guide {
    Guide { intent, titles, answers, action, labels }
}

const INVENTORY_LABELS: (&str, &str) = ("Hardware-Inventar öffnen", "Apri Inventario Hardware");

/// The guides in Python's order, with the test that selects each.
fn matching_guide(q: &str) -> Option<Guide> {
    let any_of = |keys: &[&str]| has(q, keys);
    if any_of(&["caddy", "https", "tls", "ssl", "zertifikat", "certificato"]) {
        return Some(g("guide_https_caddy", ("🔒 HTTPS & TLS Konfiguration (Caddy Reverse-Proxy)", "🔒 Configurazione HTTPS & TLS (Reverse-Proxy Caddy)"),
            (HTTPS_DE, HTTPS_IT), SETTINGS, ("Einstellungen öffnen", "Apri Impostazioni")));
    }
    if any_of(&["smartphone", "handy", "byod", "vlan", "cellulare", "tablet"]) {
        return Some(g("guide_byod_filter", ("📱 Umgang mit Smartphones & BYOD-Geräten", "📱 Gestione Smartphone & BYOD in Rete"),
            (BYOD_DE, BYOD_IT), ("view_scanner", "scansione-rete"), ("LAN-Scanner öffnen", "Apri LAN-Scanner")));
    }
    if any_of(&["backup", "disaster", "wiederherstellung", "ripristino", "crontab"]) {
        return Some(g("guide_backup_restore", ("💾 Datensicherung & Disaster Recovery (SQLite WAL)", "💾 Backup e Disaster Recovery (SQLite WAL)"),
            (BACKUP_GUIDE_DE, BACKUP_GUIDE_IT), ("backup_rotate", "/api/ai/backup/rotate"), ("Backup jetzt erstellen", "Crea Backup Adesso")));
    }
    let delete = (any_of(&["löschen", "entfernen", "ausmustern", "deinstallieren"])
        && any_of(&["gerät", "terminal", "pc", "hardware", "drucker", "stapler", "rechner", "arbeitsplatz", "ausfallgerät"]))
        || q.contains("wie lösche")
        || q.contains("wie entferne")
        || (any_of(&["eliminare", "cancellare", "rimuovere", "disinstallare", "togliere"])
            && any_of(&["terminale", "pc", "hardware", "dispositivo", "stampante", "mezzo", "muletto", "computer", "postazione"]))
        || q.contains("come elimino")
        || q.contains("come cancello")
        || q.contains("come rimuovo");
    if delete {
        return Some(g("guide_hardware_delete", ("📦 Gerät oder Terminal löschen", "📦 Eliminare Terminale o Hardware"),
            (HW_DELETE_DE, HW_DELETE_IT), INVENTORY, INVENTORY_LABELS));
    }
    let user_topic = any_of(&["benutzer", "utente", "utenti", "rolle", "ruol", "account", "login", "passwort"]);
    let de_devices = ["gerät", "terminal", "pc", "hardware", "drucker", "stapler"];
    let it_devices = ["terminale", "pc", "hardware", "dispositivo", "stampante", "mezzo"];
    let add = !user_topic
        && ((any_of(&["hinzufügen", "anlegen", "erstellen", "neu registrieren"]) && any_of(&de_devices))
            || ((q.contains("wie lege ich") || q.contains("wie erstelle ich")) && any_of(&de_devices))
            || (any_of(&["aggiungere", "creare", "inserire", "registrare"]) && any_of(&it_devices))
            || ((q.contains("come aggiungo") || q.contains("come creo") || q.contains("come inserisco")) && any_of(&it_devices)));
    if add {
        return Some(g("guide_hardware_add", ("➕ Neues Gerät anlegen", "➕ Aggiungi Nuovo Dispositivo"), (HW_ADD_DE, HW_ADD_IT), INVENTORY, INVENTORY_LABELS));
    }
    if any_of(&["excel", "csv"]) && any_of(&["export", "exportieren", "esportare", "scaricare", "tabelle", "liste"]) {
        return Some(g("guide_export_excel", ("📊 Inventar nach Excel / CSV exportieren", "📊 Esportare Inventario in Excel / CSV"),
            (EXPORT_DE, EXPORT_IT), INVENTORY, INVENTORY_LABELS));
    }
    if any_of(&["kabel", "cavo", "cavi", "tdr", "doppelader", "dämpfung", "attenuazione", "switch-port", "porta switch", "loop"]) {
        return Some(g("guide_cable_diagnostics", ("📡 Kabeldiagnose & Switch-Integrität", "📡 Diagnostica Cavi e Switch"),
            (CABLE_DE, CABLE_IT), TOPOLOGY, ("Switch-Topologie öffnen", "Apri Topologia Switch")));
    }
    if any_of(&["wartung", "instandhaltung", "manutenzione", "prüfbericht", "audit", "checklist", "stapler", "muletto", "reparatur", "riparazione"]) {
        return Some(g("guide_maintenance", ("🛠️ Wartung & Instandhaltung", "🛠️ Gestione Manutenzioni & Audit"),
            (MAINTENANCE_DE, MAINTENANCE_IT), ("view_maintenance", "manutenzione"), ("Wartungs-Manager öffnen", "Apri Modulo Manutenzione")));
    }
    if any_of(&["verbindungsabbrüche", "disconnessioni", "downtime", "uptime", "sla", "mtbf", "ausfalldauer"]) {
        return Some(g("guide_disconnections", ("⚠️ Verbindungsabbrüche & Uptime", "⚠️ Registro Disconnessioni & Uptime"),
            (DISCONNECTIONS_DE, DISCONNECTIONS_IT), ("view_offline", "registro-disconnessioni"), ("Verbindungsabbrüche öffnen", "Apri Registro Disconnessioni")));
    }
    if any_of(&["power tool", "power-tool", "hotkey", "kurzbefehl", "scorciatoie", "tasti", "barcode", "handscanner", "pistola", "wedge", "ctrl+k", "alt+"]) {
        return Some(g("guide_power_tools", ("⚡ Power-Tools & Tastatur-Hotkeys", "⚡ Power-Tools & Scorciatoie da Tastiera"),
            (POWER_TOOLS_DE, POWER_TOOLS_IT), ("view_shortcuts", "power_tools"), ("Befehlspalette öffnen (Ctrl+K)", "Apri Palette Comandi (Ctrl+K)")));
    }
    if any_of(&["4 agenten", "4 agenti", "autonome agenten", "agenti autonomi", "sentinel", "network hunter", "self-healing engine", "backup keeper"]) {
        return Some(g("guide_autonomous_agents", ("🤖 Die 4 Autonomen KI-Agenten", "🤖 I 4 Agenti Autonomi di Omnia"),
            (FOUR_AGENTS_DE, FOUR_AGENTS_IT), ("view_monitor", "monitor-struttura"), ("Struktur-Monitor öffnen", "Apri Monitor Fabbrica")));
    }
    let edit_data = any_of(&["bearbeiten", "ändern", "modificare", "aggiornare", "cambiare", "come modifico"])
        && any_of(&["gerät", "terminal", "pc", "hardware", "ip", "reparto", "dispositivo", "scheda tecnica", "dati"])
        && !delete;
    if edit_data {
        return Some(g("guide_hardware_edit", ("✏️ Gerätedaten bearbeiten", "✏️ Modifica Scheda Tecnica Hardware"),
            (HW_DATA_EDIT_DE, HW_DATA_EDIT_IT), INVENTORY, INVENTORY_LABELS));
    }
    let install = any_of(&[
        "wie installiere ich", "come installo", "bereitstellung", "installazione", "installare omnia", "desktop-icon", "icona sul desktop", "avvia_omnia",
        "docker compose up", "pwa installieren", "installare la pwa",
    ]) || (q.contains("installieren") && q.contains("omnia"))
        || (q.contains("installare") && q.contains("omnia"));
    if install {
        return Some(g("guide_installation_pwa", ("🚀 Installation & PWA Desktop", "🚀 Installazione & App Desktop PWA"),
            (INSTALL_DE, INSTALL_IT), SETTINGS, ("System-Konfiguration öffnen", "Apri Configurazione")));
    }
    let multi = [
        "mehrfachauswahl", "shift+klick", "shift klick", "selezione multipla", "shift clic", "copiare tutti gli ip", "alle ip kopieren", "massenexport",
        "auswahl mehrere", "più righe",
    ];
    if any_of(&multi) {
        return Some(g("guide_multi_select", ("📋 Tabellen-Mehrfachauswahl (Shift+Klick)", "📋 Selezione Multipla (Shift+Clic)"),
            (MULTI_SELECT_DE, MULTI_SELECT_IT), INVENTORY, INVENTORY_LABELS));
    }
    if any_of(&["logo", "branding", "firmenname", "nome azienda", "personalizzare", "anpassen logo", "cambiare logo"]) {
        return Some(g("guide_branding", ("🏢 Firmenlogo & Anpassungspakete", "🏢 Logo aziendale e pacchetti di personalizzazione"),
            (BRANDING_DE, BRANDING_IT), SETTINGS, ("Konfiguration öffnen", "Apri Configurazione")));
    }
    if any_of(&["benutzer anlegen", "creare utente", "rollen", "ruoli", "permessi", "rechte", "session timer", "sitzungstimer", "gestione utenti"]) {
        return Some(g("guide_users_roles", ("👥 Benutzer & Rollenrechte", "👥 Gestione Utenti & Permessi"),
            (ROLES_DE, ROLES_IT), SETTINGS, ("Benutzerverwaltung öffnen", "Apri Gestione Utenti")));
    }
    let cache = any_of(&["cache leeren", "svuota cache", "svuotare la cache", "svuoto la cache", "pulire la cache", "pulire cache", "browser-cache", "ctrl+f5", "ctrl + f5"])
        || (q.contains("cache") && any_of(&["svuot", "pulir", "leer", "resett", "aggiorn"]));
    if cache {
        return Some(g("guide_cache_clear", ("🔄 Cache leeren & Aktualisieren", "🔄 Svuota Cache e Ricarica"),
            (CACHE_DE, CACHE_IT), SETTINGS, ("Konfiguration öffnen", "Apri Impostazioni")));
    }
    None
}

async fn device_lookup(ctx: &AppContext, t: &Turn<'_>) -> Result<Option<Value>, sqlx::Error> {
    let Some(ip) = IP_IN_QUERY.find(&t.query).map(|m| m.as_str().to_string()) else { return Ok(None) };
    let Some(row) = sqlx::query("SELECT * FROM Asset_Hardware WHERE IP_Address = ?").bind(&ip).fetch_optional(&ctx.pool).await? else {
        return Ok(None);
    };
    let d = row_to_object(&row);
    let get = |key: &str, default: &str| d.get(key).map_or(default.to_string(), py_str);
    let is_off = get("Stato_Connessione", "").to_lowercase().contains("off");
    let state = if is_off { "🔴 Offline" } else { "🟢 Online" };
    let note = |default: &str| d.get("Note").filter(|v| truthy(v)).map_or(default.to_string(), py_str);
    let name = get("Nome", "");
    let (title, answer, label) = if t.is_de {
        let answer = format!(device_lookup_de!(), name = name, kind = get("Tipo_Dispositivo", "N/A"), dept = get("Reparto", "Produktion"), state = state,
            mac = get("MAC_Address", "N/A"), latency = get("Latenza_ms", "N/A"), note = note("Keine besonderen Vorfälle verzeichnet."));
        (format!("Geräte-Diagnose: {name}"), answer, if is_off { "Self-Healing ausführen" } else { "Erneut anpingen" })
    } else {
        let answer = format!(device_lookup_it!(), name = name, kind = get("Tipo_Dispositivo", "N/A"), dept = get("Reparto", "Produzione"), state = state,
            mac = get("MAC_Address", "N/A"), latency = get("Latenza_ms", "N/A"), note = note("Nessuna anomalia segnalata."));
        (format!("Diagnosi Dispositivo: {name}"), answer, if is_off { "Avvia Self-Healing" } else { "Esegui Ping" })
    };
    Ok(Some(guide("device_lookup", title, answer, if is_off { "self_heal" } else { "ping" }, &ip, label)))
}

/// The Laya fast path: an answer for a confident intuition (`None` for the others).
fn laya_answer(t: &Turn<'_>) -> Option<Value> {
    let laya = &t.laya;
    if laya.confidence < 0.25 {
        return None;
    }
    let pick3 = |de: &str, en: &str, it: &str| (if t.is_de { de } else if t.is_en { en } else { it }).to_string();
    let q = t.query.as_str();
    let (intent, title, answer, label, action) = match laya.intent.as_str() {
        "TOPOLOGY_MAP" => (
            "laya_topology_map",
            pick3("🗺️ Struktur-Monitor & Topologie", "🗺️ Structure Monitor & Topology", "🗺️ Monitor Struttura & Topologia Rete"),
            pick3(LAYA_TOPOLOGY_DE, LAYA_TOPOLOGY_EN, LAYA_TOPOLOGY_IT),
            pick3("Struktur-Monitor öffnen", "Open Structure Monitor", "Apri Monitor Struttura"),
            None,
        ),
        "SECURITY_ALARM" => (
            "laya_security_alarm",
            pick3("🚨 Sicherheits-Center & Abwehr", "🚨 Security Center & Defense", "🚨 Centro Sicurezza & Allarmi"),
            pick3(LAYA_SECURITY_DE, LAYA_SECURITY_EN, LAYA_SECURITY_IT),
            pick3("Sicherheits-Center öffnen", "Open Security Center", "Apri Centro Sicurezza"),
            None,
        ),
        "MALWARE_RANSOMWARE_SCAN" => (
            "laya_malware_scan",
            pick3("🛡️ Malware, Ransomware & Payload Scanner", "🛡️ Malware, Ransomware & Payload Scanner", "🛡️ Scanner Malware, Ransomware & Payload"),
            pick3(LAYA_MALWARE_DE, LAYA_MALWARE_EN, LAYA_MALWARE_IT),
            pick3("Payload-Scanner öffnen", "Open Payload Scanner", "Apri Scanner Malware & File"),
            Some(("view_directory_scan", "directory-scan")),
        ),
        "BACKUP_DISASTER" => (
            "laya_backup_disaster",
            pick3("💾 Backup Keeper & Datentresor", "💾 Backup Keeper & Vault", "💾 Backup Keeper & Disaster Recovery"),
            pick3(LAYA_BACKUP_DE, LAYA_BACKUP_EN, LAYA_BACKUP_IT),
            pick3("Backup ausführen", "Create Backup", "Esegui Backup"),
            None,
        ),
        "LAN_SCANNER_CABLE" | "CABLE_DIAGNOSTICS" => {
            let (title, answer) = if has(q, &["scan", "scansion", "cerca", "trova", "ricerca", "scopri", "subnet", "durchsuch"]) {
                let in_order = |it: &str, de: &str, en: &str| (if t.is_it { it } else if t.is_de { de } else { en }).to_string();
                (
                    in_order("📡 Scanner LAN & Scansione Subnet Rete", "📡 LAN-Scanner & Subnetz-Erkennung", "📡 LAN Scanner & Subnet Discovery"),
                    in_order(LAYA_SCAN_IT, LAYA_SCAN_DE, LAYA_SCAN_EN),
                )
            } else {
                (
                    pick3("🔍 LAN-Scanner & Kabeldiagnose", "🔍 LAN Scanner & Cable Diagnostics", "🔍 Scanner LAN & Diagnostica Cavi"),
                    pick3(LAYA_CABLE_DE, LAYA_CABLE_EN, LAYA_CABLE_IT),
                )
            };
            ("laya_cable_diagnostics", title, answer, pick3("LAN-Scanner öffnen", "Open LAN Scanner", "Apri Scanner LAN"), None)
        }
        "SETTINGS_HTTPS" => (
            "laya_settings_https",
            pick3("🔒 HTTPS & Caddy Konfiguration", "🔒 HTTPS & Caddy Setup", "🔒 Configurazione HTTPS & Caddy"),
            pick3(LAYA_HTTPS_DE, LAYA_HTTPS_EN, LAYA_HTTPS_IT),
            pick3("Einstellungen öffnen", "Open Settings", "Apri Impostazioni"),
            None,
        ),
        "GENERAL_HELP" => {
            let raw_query = t.raw_query;
            let answer = if t.is_de {
                format!(general_help_de!(), raw_query = raw_query)
            } else if t.is_en {
                format!(general_help_en!(), raw_query = raw_query)
            } else {
                format!(general_help_it!(), raw_query = raw_query)
            };
            (
                "general_help",
                pick3("🤖 Omnia Assistent", "🤖 Omnia Assistant", "🤖 Omnia Assistente"),
                answer,
                pick3("Struktur-Monitor öffnen", "Open Structure Monitor", "Apri Monitor Struttura"),
                None,
            )
        }
        _ => return None,
    };
    let (suggested, target) = match action {
        Some((default_action, default_target)) => (
            if laya.suggested_action.is_empty() { default_action.to_string() } else { laya.suggested_action.clone() },
            if laya.action_target.is_empty() { default_target.to_string() } else { laya.action_target.clone() },
        ),
        None => (laya.suggested_action.clone(), laya.action_target.clone()),
    };
    Some(json!({
        "status": "success", "intent": intent, "title": title, "answer": answer,
        "suggested_action": suggested, "action_target": target, "action_label": label,
        "laya_confidence": laya.confidence, "latency_ms": laya.latency_ms,
    }))
}

pub async fn guides(ctx: &AppContext, t: &Turn<'_>) -> Result<Value, sqlx::Error> {
    if let Some(found) = matching_guide(&t.query) {
        return Ok(found.answer(t.is_de));
    }
    if let Some(answer) = device_lookup(ctx, t).await? {
        return Ok(answer);
    }
    if let Some(answer) = laya_answer(t) {
        return Ok(answer);
    }
    Ok(conversational_response(ctx, t.raw_query, &t.lang).await)
}
