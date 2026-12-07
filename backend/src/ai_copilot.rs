// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Salvatore Lombardo (TerraSource)
//! The copilot's decision chain, `_execute_copilot_logic` of src/routers/ai_agent.py: the
//! Laya-Guard and NeMo checks, then the first matching intent, in Python's order. This file
//! has the checks, the commands (SOC audit, follow-ups, diagnosis, scans) and the
//! inventory, printer and security answers; the operating guides, the device lookup, the Laya
//! fast path and the knowledge search follow in ai_copilot_guides.rs. Long texts come
//! verbatim from Python through generated_ai_texts.rs.

use crate::ai_conversation::fleet_counts;
use crate::ai_copilot_guides::{guides, Turn};
use crate::ai_diagnostics::run_osi_diagnostics;
use crate::ai_guard::{intuit_intent, laya_gate};
use crate::ai_memory::resolve_contextual;
use crate::ai_status_routes::soc_audit;
use crate::context::AppContext;
use crate::db_json::row_to_object;
use crate::generated_ai_texts::*;
use crate::py_compat::py_str;
use regex::Regex;
use serde_json::{json, Map, Value};
use std::sync::LazyLock;

const PROMPT_CLIENT_IP: &str = "127.0.0.1";

/// A copilot question (`CopilotQueryRequest`).
pub struct AskRequest {
    pub query: String,
    pub context_device_ip: Option<String>,
    pub lang: Option<String>,
}

static TIMER: LazyLock<[Regex; 2]> = LazyLock::new(|| {
    [
        Regex::new(r"(?:timer|ciclo|schedul|intervallo)?\s*(?:scansione|scan)?\s*(?:di\s+rete)?\s*ogni\s*(\d+)\s*(?:minut[io]|min)").expect("valid pattern"),
        Regex::new(r"scansiona\s*(?:la\s+rete)?\s*ogni\s*(\d+)\s*(?:minut[io]|min)").expect("valid pattern"),
    ]
});
static SCAN_ORDER: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"(?i)\b(scansion|scannerizz|ispezion|controlla|sweep)\w*\b.*\b(rete|subnet|sottoret|lan|dispositiv|ip|perimetro|nodi|flotta|apparati)\b")
        .expect("valid pattern")
});
static PORT: LazyLock<[Regex; 2]> = LazyLock::new(|| {
    [
        Regex::new(r"(?:porta|port)(?:\s+(?:la|il|del|al|numero|nr|n\.?))*\s*(\d+)").expect("valid pattern"),
        Regex::new(r"(\d+)\s*(?:porta|port)").expect("valid pattern"),
    ]
});
static IP_IN_QUERY: LazyLock<Regex> = LazyLock::new(|| Regex::new(r"\b(?:\d{1,3}\.){3}\d{1,3}\b").expect("valid pattern"));

pub(crate) fn has(text: &str, keys: &[&str]) -> bool {
    keys.iter().any(|k| text.contains(k))
}

/// The usual answer of a guide: status, intent, title, answer and the suggested action.
pub(crate) fn guide(intent: &str, title: impl Into<String>, answer: impl Into<String>, action: &str, target: &str, label: impl Into<String>) -> Value {
    json!({
        "status": "success", "intent": intent, "title": title.into(), "answer": answer.into(),
        "suggested_action": action, "action_target": target, "action_label": label.into(),
    })
}

/// A command answer, which carries its own spoken text.
fn spoken(intent: &str, title: impl Into<String>, answer: impl Into<String>, speech: impl Into<String>, action: &str, target: &str, label: impl Into<String>) -> Value {
    json!({
        "status": "success", "intent": intent, "title": title.into(), "answer": answer.into(), "spoken_response": speech.into(),
        "suggested_action": action, "action_target": target, "action_label": label.into(),
    })
}

/// `int(digits)` printed back: leading zeros dropped, any Unicode digit read as its value.
fn int_text(digits: &str) -> String {
    let ascii: String = digits.chars().map(|c| c.to_digit(10).map_or(c, |d| char::from(b'0' + d as u8))).collect();
    let trimmed = ascii.trim_start_matches('0');
    if trimmed.is_empty() { "0".into() } else { trimmed.into() }
}

fn blocked(title: &str, answer: String, guardrails: Value) -> Value {
    json!({
        "status": "blocked", "intent": "security_violation", "title": title, "answer": answer,
        "suggested_action": "view_security", "action_target": "infrastruttura-rete", "action_label": "Sicherheits-Center & Allarmi",
        "guardrails": guardrails,
    })
}

async fn troubleshoot_answer(t: &Turn<'_>, target_ip: &str) -> Value {
    let diag = run_osi_diagnostics(target_ip, vec![80, 443, 9100], &t.lang).await;
    let osi = &diag["osi_layers"];
    let online = diag["online"] == true;
    let layer = |key: &str| py_str(&osi[key]);
    let summary = py_str(&diag["summary"]);
    let (title, answer, label) = if t.is_it {
        let state = if online { "🟢 Online & Raggiungibile" } else { "🔴 Offline / Irraggiungibile" };
        let answer = format!(osi_answer_it!(), target_ip = target_ip, state = state, l3 = layer("L3_network"), l2 = layer("L2_datalink"),
            l4 = layer("L4_transport"), l7 = layer("L7_application"), summary = summary);
        (format!("🩺 Diagnosi OSI Network Troubleshooter ({target_ip})"), answer, "Diagnosi completata")
    } else if t.is_en {
        let state = if online { "🟢 Online & Reachable" } else { "🔴 Offline / Unreachable" };
        let answer = format!(osi_answer_en!(), target_ip = target_ip, state = state, l3 = layer("L3_network"), l2 = layer("L2_datalink"),
            l4 = layer("L4_transport"), l7 = layer("L7_application"), summary = summary);
        (format!("🩺 OSI Network Troubleshooter Report ({target_ip})"), answer, "Diagnosis completed")
    } else {
        let state = if online { "🟢 Online & Erreichbar" } else { "🔴 Offline / Nicht erreichbar" };
        let answer = format!(osi_answer_de!(), target_ip = target_ip, state = state, l3 = layer("L3_network"), l2 = layer("L2_datalink"),
            l4 = layer("L4_transport"), l7 = layer("L7_application"), summary = summary);
        (format!("🩺 OSI Network Troubleshooter Bericht ({target_ip})"), answer, "Diagnose abgeschlossen")
    };
    json!({
        "status": "success", "intent": "network_troubleshoot", "title": title, "answer": answer,
        "suggested_action": "troubleshoot_network", "action_target": target_ip, "action_label": label, "diagnostics": diag,
    })
}

fn port_service(port: &str) -> &'static str {
    match port.parse::<u64>() {
        Ok(21) => "FTP",
        Ok(22) => "SSH Secure Shell",
        Ok(23) => "Telnet",
        Ok(25) => "SMTP",
        Ok(53) => "DNS",
        Ok(80) => "HTTP Web",
        Ok(443) => "HTTPS SSL",
        Ok(9100) => "RAW JetDirect / Stampanti Zebra",
        _ => "Servizio TCP/UDP di rete",
    }
}

/// The first command-like intents: timers, scans, ping flow, port and subnet scans.
fn command_answer(t: &Turn<'_>) -> Option<Value> {
    let (q, is_it) = (t.query.as_str(), t.is_it);
    if let Some(m) = TIMER.iter().find_map(|re| re.captures(q)) {
        let minutes = int_text(&m[1]);
        let answer = if is_it { format!(timer_answer_it!(), minutes = minutes) } else { format!(timer_answer_de!(), minutes = minutes) };
        let speech = if is_it { format!(timer_spoken_it!(), minutes = minutes) } else { format!(timer_spoken_de!(), minutes = minutes) };
        return Some(spoken(
            "schedule_scan_timer",
            format!("⏱️ Timer Scansione ({minutes} min)"),
            answer,
            speech,
            "view_scanner",
            &format!("timer_{minutes}"),
            format!("Timer Scansione: {minutes}m"),
        ));
    }
    let scan_words = [
        "scansiona rete", "scansiona la rete", "scansiona", "scannerizza", "esegui scansione", "avvia scansione", "effettua scansione", "fai scansione",
        "fai una scansione", "lancia scansione", "parti scansione", "scansione di rete", "scansione lan", "scansione della rete", "scansione subnet",
        "scansione sottoreti",
    ];
    if SCAN_ORDER.is_match(q) || has(q, &scan_words) {
        let (answer, speech) = if is_it { (SCAN_ANSWER_IT, SCAN_SPOKEN_IT) } else { (SCAN_ANSWER_DE, SCAN_SPOKEN_DE) };
        return Some(spoken("network_scan", "🛡️ Omnia Sentinel • Scansione Rete", answer, speech, "view_scanner", "scansione-rete", "Scansione Rete Sentinel"));
    }
    let ping_words = ["flusso ping", "ping totale", "latenza totale", "latenza della rete", "come va la rete", "stato del ping", "velocità della rete", "traffico ping"];
    if has(q, &ping_words) {
        let (answer, speech) = if is_it { (PING_FLOW_ANSWER_IT, PING_FLOW_SPOKEN_IT) } else { (PING_FLOW_ANSWER_DE, PING_FLOW_SPOKEN_DE) };
        return Some(spoken("network_ping_flow", "⚡ Flusso Ping & Latenza", answer, speech, "view_monitor", "monitor-struttura", "Telemetria Ping"));
    }
    if let Some(m) = PORT.iter().find_map(|re| re.captures(q)) {
        if has(q, &["scan", "scansion", "cerca", "test", "controll", "verific", "esegu", "effettu"]) {
            let (port_num, svc_name) = (m[1].to_string(), port_service(&m[1]));
            let answer = if is_it {
                format!(port_answer_it!(), port_num = port_num, svc_name = svc_name)
            } else {
                format!(port_answer_de!(), port_num = port_num, svc_name = svc_name)
            };
            let speech = if is_it { format!(port_spoken_it!(), port_num = port_num) } else { format!(port_spoken_de!(), port_num = port_num) };
            return Some(spoken(
                "port_scan",
                format!("🔍 Scansione Porta {port_num}"),
                answer,
                speech,
                "view_scanner",
                "scansione-rete",
                format!("Scansione Porta {port_num}"),
            ));
        }
    }
    if has(q, &["sottoret", "subnet"]) && has(q, &["scan", "scansion", "analizz", "esegu", "cerca", "avvia", "lancia", "effettu"]) {
        let (answer, speech) = if is_it { (SUBNET_SCAN_ANSWER_IT, SUBNET_SCAN_SPOKEN_IT) } else { (SUBNET_SCAN_ANSWER_DE, SUBNET_SCAN_SPOKEN_DE) };
        return Some(spoken("subnet_scan", "📡 Scansione Subnet Rete", answer, speech, "view_scanner", "scansione-rete", "Scansione Subnet Rete"));
    }
    None
}

async fn fleet_statistics(ctx: &AppContext, is_de: bool) -> Result<Value, sqlx::Error> {
    let [tot, off, prn, pcs, trm, frk] = fleet_counts(ctx).await?;
    let on = tot - off;
    let (title, answer, speech, label) = if is_de {
        (
            format!("📊 Flottenübersicht ({tot} Geräte)"),
            format!(stats_answer_de!(), tot = tot, on = on, off = off, prn = prn, pcs = pcs, trm = trm, frk = frk),
            format!(stats_spoken_de!(), tot = tot, on = on, off = off),
            "Hardware-Inventar öffnen",
        )
    } else {
        (
            format!("📊 Panoramica Flotta ({tot} Dispositivi)"),
            format!(stats_answer_it!(), tot = tot, on = on, off = off, prn = prn, pcs = pcs, trm = trm, frk = frk),
            format!(stats_spoken_it!(), tot = tot, on = on, off = off),
            "Apri Inventario Hardware",
        )
    };
    Ok(spoken("hardware_stats", title, answer, speech, "view_inventory", "inventario-hardware", label))
}

fn sector_guide(t: &Turn<'_>) -> Value {
    let q = t.query.as_str();
    let add = has(q, &["crea", "creo", "nuov", "aggiung", "inserisc", "anleg", "erstell", "create", "new", "add"]);
    let delete = has(q, &["elimin", "cancell", "rimuov", "togl", "lösch", "entfern", "delet", "remov"]);
    let ((title, answer), label) = if t.is_de {
        let chosen = if add {
            ("➕ Neuen Bereich oder Büro anlegen", SECTOR_ADD_DE)
        } else if delete {
            ("🗑️ Bereich oder Büro löschen", SECTOR_DELETE_DE)
        } else {
            ("✏️ Büro- oder Bereichsnamen ändern", SECTOR_RENAME_DE)
        };
        (chosen, "Struktur-Monitor öffnen")
    } else if t.is_en {
        let chosen = if add {
            ("➕ Create New Office or Department", SECTOR_ADD_EN)
        } else if delete {
            ("🗑️ Delete Office or Department", SECTOR_DELETE_EN)
        } else {
            ("✏️ Rename Office or Department", SECTOR_RENAME_EN)
        };
        (chosen, "Open Struktur-Monitor")
    } else {
        let chosen = if add {
            ("➕ Crea Nuovo Ufficio o Reparto", SECTOR_ADD_IT)
        } else if delete {
            ("🗑️ Elimina Ufficio o Reparto", SECTOR_DELETE_IT)
        } else {
            ("✏️ Modifica Nome Ufficio o Reparto", SECTOR_RENAME_IT)
        };
        (chosen, "Apri Monitor Struttura")
    };
    guide("guide_sector_management", title, answer, "view_topology", "monitor-struttura", label)
}

fn user_guide(t: &Turn<'_>) -> Value {
    let (title, answer, label) = if t.is_de {
        ("👤 Benutzer & Passwörter verwalten", USER_MGMT_DE, "Systemeinstellungen öffnen")
    } else if t.is_en {
        ("👤 User & Password Management", USER_MGMT_EN, "Open System Settings")
    } else {
        ("👤 Gestione Utenti e Password", USER_MGMT_IT, "Apri Impostazioni di Sistema")
    };
    guide("guide_user_management", title, answer, "view_settings", "impostazioni-sistema", label)
}

fn is_edit_query(t: &Turn<'_>) -> bool {
    let q = t.query.as_str();
    t.laya.intent == "DEVICE_EDIT"
        || (has(q, &["modificare", "modifico", "rinominare", "rinomina", "cambiare nome", "cambio nome", "cambia nome", "rinomino", "modifica nome", "modificare il nome"])
            && has(q, &["stampante", "dispositivo", "hardware", "pc", "terminale", "apparato", "asset", "muletto", "scanner"]))
        || (has(q, &["bearbeiten", "umbenennen", "namen ändern", "name ändern", "umbenenne", "gerät umbenennen", "drucker umbenennen", "ändere", "aendere", "umbenenn"])
            && has(q, &["gerät", "gerat", "drucker", "pc", "terminal", "hardware", "stapler"]))
        || (has(q, &["rename", "change name", "edit name", "modify name"]) && has(q, &["printer", "device", "hardware", "pc", "terminal", "asset", "forklift"]))
}

fn device_edit_guide(t: &Turn<'_>) -> Value {
    let (title, answer, label) = if t.is_de {
        ("✏️ Gerätenamen ändern", DEVICE_EDIT_DE, "Hardware-Inventar öffnen")
    } else if t.is_en {
        ("✏️ Rename Printer or Device", DEVICE_EDIT_EN, "Open Hardware Inventory")
    } else {
        ("✏️ Modifica Nome Stampante o Dispositivo", DEVICE_EDIT_IT, "Apri Inventario Hardware")
    };
    guide("guide_hardware_edit", title, answer, "view_inventory", "inventario-hardware", label)
}

/// The printer guides (troubleshooting, RAW 9100, test label, workstation pairing).
fn printer_guide(t: &Turn<'_>, edit: bool) -> Option<Value> {
    let (q, de) = (t.query.as_str(), t.is_de);
    let pick = |a: &'static str, b: &'static str| if de { a } else { b };
    let printers = ("configure_printers", "printers", pick("Drucker-Manager öffnen", "Gestisci Stampanti"));
    let trouble_words = [
        "drucker druckt nicht", "drucker reagiert nicht", "nicht drucken", "non stampa", "stampante non funziona", "blocco stampa", "stampante bloccata",
        "etichette bloccate", "non escono le etichette",
    ];
    if !edit && (t.laya.intent == "PRINTER_TROUBLE" || has(q, &trouble_words)) {
        return Some(guide(
            "guide_printer_troubleshooting",
            pick("🖨️ Soforthilfe: Drucker druckt nicht", "🖨️ Risoluzione: Stampante Bloccata"),
            pick(PRINTER_TROUBLE_DE, PRINTER_TROUBLE_IT),
            // no fixed address: the person picks the printer in the printer manager
            printers.0,
            printers.1,
            printers.2,
        ));
    }
    if has(q, &["port 9100", "porta 9100", "raw port", "porta raw", "raw-socket", "socket raw"]) {
        let title = pick("🖨️ RAW Port 9100 & ZPL Direktdruck", "🖨️ Porta RAW 9100 e Stampa ZPL");
        return Some(guide("guide_zebra_raw_9100", title, pick(RAW_9100_DE, RAW_9100_IT), printers.0, printers.1, printers.2));
    }
    if has(q, &["testetikett", "testdruck", "test di stampa", "stampa di prova", "etichetta di prova"]) {
        let title = pick("🖨️ Testetikett drucken", "🖨️ Stampa Etichetta di Prova");
        return Some(guide("guide_printer_test", title, pick(TEST_LABEL_DE, TEST_LABEL_IT), printers.0, printers.1, printers.2));
    }
    let assignment = has(q, &["drucker zuweisen", "drucker koppeln", "associare stampante", "assegnare stampante", "ctrl+shift+p", "ctrl + shift + p"])
        || ((q.contains("weise") || q.contains("zuweisen")) && q.contains("drucker"))
        || ((q.contains("associo") || q.contains("associare") || q.contains("assegna")) && (q.contains("stampant") || q.contains("pc")));
    if assignment {
        let title = pick("🖨️ Drucker fest zuweisen (Ctrl+Shift+P)", "🖨️ Associa Stampante (Ctrl+Shift+P)");
        return Some(guide("guide_printer_assignment", title, pick(PRINTER_ASSIGN_DE, PRINTER_ASSIGN_IT), printers.0, printers.1, printers.2));
    }
    None
}

async fn rows(ctx: &AppContext, sql: &str) -> Result<Vec<Map<String, Value>>, sqlx::Error> {
    Ok(sqlx::query(sql).fetch_all(&ctx.pool).await?.iter().map(row_to_object).collect())
}

fn col(row: &Map<String, Value>, key: &str) -> String {
    py_str(row.get(key).unwrap_or(&Value::Null))
}

async fn offline_devices(ctx: &AppContext, de: bool) -> Result<Value, sqlx::Error> {
    let offline = rows(
        ctx,
        "SELECT ID, Nome, Tipo_Dispositivo, Reparto, IP_Address, MAC_Address, Note FROM Asset_Hardware \
         WHERE LOWER(Stato_Connessione) LIKE '%off%' ORDER BY Reparto ASC, Nome ASC",
    )
    .await?;
    if offline.is_empty() {
        return Ok(json!({
            "status": "success",
            "intent": "offline_devices",
            "title": if de { "✓ Alle Geräte erreichbar" } else { "✓ Tutti i dispositivi raggiungibili" },
            "answer": if de { OFFLINE_NONE_DE } else { OFFLINE_NONE_IT },
            "suggested_action": null,
        }));
    }
    let truthy_or = |row: &Map<String, Value>, key: &str, default: &str| {
        let value = row.get(key).unwrap_or(&Value::Null);
        if crate::py_compat::truthy(value) { py_str(value) } else { default.to_string() }
    };
    let dev_list = offline
        .iter()
        .take(5)
        .map(|d| format!("**{}** ({}, {})", col(d, "Nome"), truthy_or(d, "IP_Address", if de { "Keine IP" } else { "Nessun IP" }), truthy_or(d, "Reparto", "N/D")))
        .collect::<Vec<_>>()
        .join(", ");
    let n = offline.len();
    let more = if n > 5 { if de { format!(" und {} weitere...", n - 5) } else { format!(" e altri {}...", n - 5) } } else { String::new() };
    let (title, answer, label) = if de {
        (format!("⚠️ {n} Offline-Geräte erkannt"), format!(offline_answer_de!(), count = n, dev_list = dev_list, more = more), "Verbindungsabbrüche öffnen")
    } else {
        (format!("⚠️ {n} Dispositivi Offline rilevati"), format!(offline_answer_it!(), count = n, dev_list = dev_list, more = more), "Apri Registro Disconnessioni")
    };
    Ok(guide("offline_devices", title, answer, "view_offline", "registro-disconnessioni", label))
}

async fn printer_status(ctx: &AppContext, de: bool) -> Result<Value, sqlx::Error> {
    let printers = rows(
        ctx,
        "SELECT ID, Nome, Tipo_Dispositivo, Reparto, IP_Address, Stato_Connessione, Note FROM Asset_Hardware \
         WHERE LOWER(Tipo_Dispositivo) LIKE '%drucker%' OR LOWER(Tipo_Dispositivo) LIKE '%stampante%' \
         OR LOWER(Tipo_Dispositivo) LIKE '%zebra%' OR LOWER(Nome) LIKE '%zebra%' ORDER BY Nome ASC",
    )
    .await?;
    let off: Vec<&Map<String, Value>> = printers.iter().filter(|p| col(p, "Stato_Connessione").to_lowercase().contains("off")).collect();
    let (n, k) = (printers.len(), off.len());
    let Some(first) = off.first() else {
        let (title, answer, label) = if de {
            (format!("✓ Alle {n} Drucker betriebsbereit"), format!(printers_ok_de!(), total = n), "Drucker-Manager öffnen")
        } else {
            (format!("✓ Tutte le {n} stampanti operative"), format!(printers_ok_it!(), total = n), "Gestisci Stampanti")
        };
        return Ok(guide("printer_status", title, answer, "configure_printers", "printers", label));
    };
    let line = |p: &&Map<String, Value>| {
        if de {
            format!("• **{}** ({}) in *{}*", col(p, "Nome"), col(p, "IP_Address"), col(p, "Reparto"))
        } else {
            format!("• **{}** ({}) nel reparto *{}*", col(p, "Nome"), col(p, "IP_Address"), col(p, "Reparto"))
        }
    };
    let list = off.iter().map(line).collect::<Vec<_>>().join("\n");
    let name = col(first, "Nome");
    let (title, answer, label) = if de {
        (
            format!("🖨️ {n} Drucker ({k} mit Problemen)"),
            format!("{}{list}{PRINTERS_OFF_TAIL_DE}", format!(printers_off_head_de!(), total = n, offline = k)),
            format!("Self-Healing für {name} freigeben"),
        )
    } else {
        (
            format!("🖨️ {n} Stampanti ({k} offline)"),
            format!("{}{list}{PRINTERS_OFF_TAIL_IT}", format!(printers_off_head_it!(), total = n, offline = k)),
            format!("Avvia Self-Healing per {name}"),
        )
    };
    Ok(json!({
        "status": "success", "intent": "printer_status", "title": title, "answer": answer,
        "suggested_action": "self_heal", "action_target": first.get("IP_Address").cloned().unwrap_or(Value::Null), "action_label": label,
    }))
}

/// The canary decoys' latest hits (canary.rs), as dicts.
fn recent_canary_incidents() -> Vec<Map<String, Value>> {
    crate::canary::recent_incidents().into_iter().filter_map(|v| v.as_object().cloned()).collect()
}

async fn security_advisory(ctx: &AppContext, de: bool) -> Result<Value, sqlx::Error> {
    let threats = rows(
        ctx,
        "SELECT id, threat_type, source_ip, source_mac, hostname, vendor, switch_port, severity, details, status, defense_action, created_at, updated_at \
         FROM Network_Threats WHERE status = 'active' ORDER BY id DESC LIMIT 50;",
    )
    .await?;
    let canary = recent_canary_incidents();
    let Some(incident) = threats.first().or(canary.first()) else {
        let title = if de { "🛡️ Keine aktiven Sicherheitsallarme" } else { "🛡️ Nessuna Minaccia Attiva Rilevata" };
        let label = if de { "Tiefenscan ausführen" } else { "Avvia Scansione Preventiva" };
        return Ok(guide("security_threats", title, if de { NO_THREATS_DE } else { NO_THREATS_IT }, "scan_hotspots", "/api/security/scan-rogue-hotspots", label));
    };
    let explanation = crate::threat_explainer::explain_incident(&Value::Object(incident.clone()), if de { "de" } else { "it" });
    let get = |key: &str, default: &str| incident.get(key).cloned().unwrap_or_else(|| json!(default));
    let src_ip = py_str(&get("source_ip", "Unbekannt"));
    let threat_name = match incident.get("threat_type").filter(|v| crate::py_compat::truthy(v)) {
        Some(kind) => py_str(kind),
        None => py_str(&get("intent", "Sicherheitsvorfall")),
    };
    let severity = py_str(&get("severity", "HIGH"));
    let field = |key: &str| py_str(&explanation[key]);
    let (title, answer, label) = if de {
        (
            format!("🚨 Sicherheitslage: Vorfall von IP {src_ip}"),
            format!(incident_answer_de!(), threat_name = threat_name, severity = severity, src_ip = src_ip, summary = field("executive_summary"),
                impact = field("risk_impact"), action = field("recommended_action")),
            "Sicherheits-Center & Vorfall isolieren",
        )
    } else {
        (
            format!("🚨 Allarme Sicurezza: Rilevato da IP {src_ip}"),
            format!(incident_answer_it!(), threat_name = threat_name, severity = severity, src_ip = src_ip, summary = field("executive_summary"),
                impact = field("risk_impact"), action = field("recommended_action")),
            "Apri Centro Sicurezza & Isola",
        )
    };
    Ok(json!({
        "status": "success", "intent": "security_threats", "title": title, "answer": answer,
        "suggested_action": "view_security", "action_target": "infrastruttura-rete", "action_label": label,
        "incident_details": incident, "advisory": explanation,
    }))
}

/// `_execute_copilot_logic`. `operator` is who asks (recorded on a quarantine). `Err` where
/// Python's unguarded queries raise (HTTP 500).
pub async fn execute(ctx: &AppContext, req: &AskRequest, operator: &str) -> Result<Value, sqlx::Error> {
    let raw_query = req.query.trim();
    if let Some(gate) = laya_gate(raw_query) {
        let answer = format!(blocked_laya!(), reason = py_str(&gate["reason"]));
        return Ok(blocked("🚨 Richiesta bloccata da Laya-Guard", answer, gate));
    }
    // Python inspects with its default client address (blocked prompts are recorded from 127.0.0.1)
    let inspection = crate::guardrails::inspect_prompt_safety(ctx, raw_query, PROMPT_CLIENT_IP).await;
    if inspection["safe"] == false {
        let answer = format!(blocked_nemo!(), reason = py_str(&inspection["reason"]));
        return Ok(blocked("🚨 Richiesta bloccata dai controlli a regole di Omnia", answer, inspection));
    }
    let laya = intuit_intent(raw_query, req.lang.as_deref());
    let lang = laya.language.clone();
    let t = Turn { raw_query, query: raw_query.to_lowercase(), is_de: lang == "de", is_it: lang == "it", is_en: lang == "en", lang, laya };
    let q = t.query.as_str();

    let soc_words = [
        "soc", "threat hunting", "threat hunt", "report di sicurezza", "audit di sicurezza", "audit soc", "analisi forense", "caccia alle minacce",
        "report soc", "incident response", "mitre", "mitre att&ck", "analisi malware", "analisi virus", "sicurezza spietato", "sicurezza della rete",
        "falle di sicurezza", "falle strutturali",
    ];
    if has(q, &soc_words) {
        return Ok(soc_audit(ctx, &t.lang, Some(raw_query)).await);
    }
    if let Some(answer) = resolve_contextual(ctx, raw_query, req.lang.as_deref(), operator).await {
        return Ok(answer);
    }
    let troubleshoot_words = ["diagnos", "troubleshoot", "analizza rete", "verifica ip", "test osi", "analisi osi", "problema di rete", "perché non va", "non risponde"];
    if has(q, &troubleshoot_words) {
        let target = IP_IN_QUERY.find(raw_query).map(|m| m.as_str().to_string()).or_else(|| req.context_device_ip.clone().filter(|ip| !ip.is_empty()));
        if let Some(target) = target {
            return Ok(troubleshoot_answer(&t, &target).await);
        }
    }
    if let Some(answer) = command_answer(&t) {
        return Ok(answer);
    }
    let stat_words = [
        "wie viele", "quanti", "quante", "anzahl", "totale dispositivi", "totale pc", "flottenübersicht", "panoramica flotta", "conteggio", "quanti apparati",
        "gerätestatistik", "statistiche",
    ];
    if t.laya.intent == "FLEET_STATISTICS" || has(q, &stat_words) {
        return fleet_statistics(ctx, t.is_de).await;
    }
    let (de, pick) = (t.is_de, |a: &'static str, b: &'static str| if t.is_de { a } else { b });
    let red_area = (q.contains("bereich") && q.contains("rot"))
        || has(q, &["area rossa", "zona rossa", "capannone rosso", "tutti i dispositivi offline", "halle offline", "kaskadenausfall"]);
    if red_area {
        return Ok(guide(
            "guide_troubleshooting_red_area",
            pick("🚨 Soforthilfe: Sektor-Ausfall", "🚨 Risoluzione: Area Rossa nel Monitor Struttura"),
            pick(RED_AREA_DE, RED_AREA_IT),
            "view_topology",
            "monitor-struttura",
            pick("Struktur-Monitor öffnen", "Apri Monitor Struttura"),
        ));
    }
    if has(q, &["alarmglocke", "glocke bimmelt", "campana allarme", "campanella rossa", "suona l'allarme", "campana bimmelt", "rote glocke"]) {
        return Ok(guide(
            "guide_troubleshooting_alarm_bell",
            pick("🚨 Sicherheitsalarm & Notbremse", "🚨 Gestione Allarme di Sicurezza"),
            pick(ALARM_BELL_DE, ALARM_BELL_IT),
            "view_security",
            "infrastruttura-rete",
            pick("Sicherheits-Center öffnen", "Apri Centro Sicurezza"),
        ));
    }
    let sector_words = [
        "ufficio", "uffici", "reparto", "reparti", "settore", "settori", "corsia", "corsie", "büro", "buros", "abteilung", "abteilungen", "sektor",
        "sektoren", "staplergang", "office", "offices", "department", "departments", "sector", "sectors",
    ];
    if t.laya.intent == "SECTOR_DEPARTMENT_MANAGEMENT" || has(q, &sector_words) {
        return Ok(sector_guide(&t));
    }
    let user_words = [
        "nuovo utente", "crea utente", "creare utente", "modifica utente", "cambia password", "cambiare password", "reset password", "elimina utente",
        "ruolo utente", "permessi utente", "benutzer anlegen", "passwort ändern", "benutzer löschen", "new user", "create user", "change password",
    ];
    if t.laya.intent == "USER_ACCOUNT_MANAGEMENT" || has(q, &user_words) {
        return Ok(user_guide(&t));
    }
    let edit = is_edit_query(&t);
    if edit {
        return Ok(device_edit_guide(&t));
    }
    if let Some(answer) = printer_guide(&t, edit) {
        return Ok(answer);
    }
    if t.laya.intent == "OFFLINE_INCIDENTS" || has(q, &["offline", "ausfall", "nicht erreichbar", "rote", "spento", "irraggiungibile"]) {
        return offline_devices(ctx, de).await;
    }
    if !edit && (["PRINTER_TROUBLE", "SELF_HEALING_ACTION"].contains(&t.laya.intent.as_str()) || has(q, &["drucker", "printer", "zebra", "etikett", "stampante", "stampanti"])) {
        return printer_status(ctx, de).await;
    }
    let security_words = [
        "sicherheit", "security", "bedrohung", "hotspot", "tethering", "allarm", "alarm", "angriff", "sniffing", "spoofing", "attacco", "intrusione",
        "canary", "hacker", "minaccia",
    ];
    if has(q, &security_words) {
        return security_advisory(ctx, de).await;
    }
    guides(ctx, &t).await
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn numbers_print_like_python_int() {
        assert_eq!(int_text("0010"), "10");
        assert_eq!(int_text("000"), "0");
        assert_eq!(port_service("0022"), "SSH Secure Shell");
        assert_eq!(port_service("99999999999999999999999"), "Servizio TCP/UDP di rete");
    }

    #[test]
    fn command_patterns_capture_like_python() {
        let m = TIMER[0].captures("imposta timer scansione di rete ogni 15 minuti").unwrap();
        assert_eq!(&m[1], "15");
        let m = PORT[0].captures("scansiona la porta numero 22").unwrap();
        assert_eq!(&m[1], "22");
        assert!(SCAN_ORDER.is_match("controlla tutta la rete"));
        assert!(!SCAN_ORDER.is_match("controlla i dispositivi"));
    }
}
