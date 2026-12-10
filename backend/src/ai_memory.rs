// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Salvatore Lombardo (TerraSource)
//! The copilot's short-term memory, `OmniaSentinelMemory` of src/core/omnia_sentinel_memory.py:
//! the last target each answer pointed at, and the follow-up commands that act on it
//! ("resetta la stampante", "bloccalo", "sveglialo").
//!
//! Python ran those commands with helpers that act on any address and answered "done"
//! whatever happened. Here they go through the hardened tools of ai_tools_routes.rs (a
//! registered printer on a printer port, a quarantine through the firewall that refuses
//! protected nodes and the gateway, Wake-on-LAN only for a registered device) and a refusal is
//! answered as such, in the operator's language (it, de, en, fr, es), with the tool's code.
//!
//! Python's first follow-up ("quali sono offline?") reads tables Omnia never had
//! (`it_assets`, `disconnection_history`); it always failed and fell through to the next
//! check, so it is not repeated here. The memory lives in this process, like Python's; the
//! voice routes, which stay in Python, ask this copilot (COPILOT_URL), so there is one memory.

use crate::ai_tools_routes::{quarantine_host, reset_printer_socket, wake_device, ToolError};
use crate::context::AppContext;
use serde_json::{json, Value};
use std::sync::{LazyLock, Mutex};

const PRINTER_PORT: i64 = 9100;
const OPERATOR_REASON: &str = "Isolamento manuale operatore";

/// Python started from fixed addresses (a printer and a router of its own network); here a
/// follow-up acts only on a target an answer named, `None` until one did.
struct LastState {
    target_ip: Option<String>,
    action: String,
}

static LAST: LazyLock<Mutex<LastState>> = LazyLock::new(|| Mutex::new(LastState { target_ip: None, action: "network_scan".into() }));

fn last() -> std::sync::MutexGuard<'static, LastState> {
    LAST.lock().unwrap_or_else(|e| e.into_inner())
}

/// `record_turn`: an answer's target and action become the ones follow-ups refer to.
pub fn record_turn(target: &Value, action: &Value) {
    let mut state = last();
    if let Some(target) = target.as_str().filter(|t| !t.is_empty()) {
        state.target_ip = Some(target.to_string());
    }
    if let Some(action) = action.as_str().filter(|a| !a.is_empty()) {
        state.action = action.to_string();
    }
}

/// The words of a refused follow-up: (heading, "reason" label) for one language.
fn refusal_words(kind: Command, lang: &str) -> (&'static str, &'static str) {
    let reason = match lang {
        "de" => "Grund",
        "en" => "Reason",
        "fr" => "Motif",
        _ => "Motivo",
    };
    let heading = match (kind, lang) {
        (Command::PrinterReset, "de") => "Drucker-Reset nicht ausgeführt",
        (Command::PrinterReset, "en") => "Printer reset not performed",
        (Command::PrinterReset, "fr") => "Réinitialisation de l'imprimante non effectuée",
        (Command::PrinterReset, "es") => "Reinicio de la impresora no realizado",
        (Command::PrinterReset, _) => "Reset della stampante non eseguito",
        (Command::Quarantine, "de") => "Quarantäne nicht angewendet",
        (Command::Quarantine, "en") => "Quarantine not applied",
        (Command::Quarantine, "fr") => "Quarantaine non appliquée",
        (Command::Quarantine, "es") => "Cuarentena no aplicada",
        (Command::Quarantine, _) => "Quarantena non applicata",
        (Command::WakeOnLan, "de") => "Wake-on-LAN nicht gesendet",
        (Command::WakeOnLan, "en") => "Wake-on-LAN not sent",
        (Command::WakeOnLan, "fr") => "Wake-on-LAN non envoyé",
        (Command::WakeOnLan, "es") => "Wake-on-LAN no enviado",
        (Command::WakeOnLan, _) => "Wake-on-LAN non inviato",
    };
    (heading, reason)
}

#[derive(Clone, Copy)]
enum Command {
    PrinterReset,
    Quarantine,
    WakeOnLan,
}

/// The refusal of a follow-up when no answer has named a target yet.
fn no_target_error(lang: &str) -> ToolError {
    let message = match lang {
        "de" => "noch kein Gerät genannt: zuerst nach einem Gerät fragen, dann den Befehl wiederholen.",
        "en" => "no device named yet: ask about a device first, then repeat the command.",
        "fr" => "aucun appareil indiqué : interrogez d'abord un appareil, puis répétez la commande.",
        "es" => "ningún dispositivo indicado: pregunte primero por un dispositivo y repita la orden.",
        _ => "nessun dispositivo indicato: chiedere prima di un dispositivo, poi ripetere il comando.",
    };
    ToolError::Refused { status: axum::http::StatusCode::CONFLICT, code: "no_target", message: message.into() }
}

/// The two-letter UI language of the request, Italian (Python's follow-up language) otherwise.
fn reply_language(lang: Option<&str>) -> &'static str {
    let code: String = lang.unwrap_or_default().trim().to_lowercase().chars().take(2).collect();
    ["it", "de", "en", "fr", "es"].into_iter().find(|l| *l == code).unwrap_or("it")
}

fn refused_reply(kind: Command, intent: &str, target: &str, error: ToolError, lang: Option<&str>) -> Value {
    let (code, message) = match error {
        ToolError::Refused { code, message, .. } => (code, message),
        ToolError::Internal => ("tool_failed", "database error".to_string()),
    };
    let (heading, reason) = refusal_words(kind, reply_language(lang));
    json!({
        "status": "warning",
        "intent": intent,
        "title": format!("⚠️ {heading}"),
        "answer": format!("### ⚠️ {heading}\n\n• **Target:** `{target}`\n• **{reason}:** {message}"),
        "spoken_response": format!("{heading}: {message}"),
        "suggested_action": "view_security",
        "action_target": target,
        "action_label": heading,
        "code": code,
    })
}

/// `resolve_contextual_query`: the answer to a follow-up command, or `None`.
pub async fn resolve_contextual(ctx: &AppContext, query: &str, lang: Option<&str>, operator: &str) -> Option<Value> {
    let q = query.trim().to_lowercase();
    let has = |keys: &[&str]| keys.iter().any(|k| q.contains(k));

    let target = last().target_ip.clone();
    if has(&["riavviala", "riavvia quella", "resetta la stampante", "resetta socket", "riavvia socket"]) {
        let Some(ip) = target else {
            return Some(refused_reply(Command::PrinterReset, "contextual_printer_reset", "—", no_target_error(reply_language(lang)), lang));
        };
        let ip = ip.trim();
        return Some(match reset_printer_socket(ctx, ip, PRINTER_PORT).await {
            Ok(_) => json!({
                "status": "success",
                "intent": "contextual_printer_reset",
                "title": format!("🖨️ Reset Stampante {ip}"),
                "answer": format!("### 🖨️ Reset Socket Stampante Industriale Eseguito\n\n• **Target IP:** `{ip}` (Porta RAW 9100)\n• **Esito:** Buffer di stampa svuotato e socket reimpostato con successo."),
                "spoken_response": format!("Comando eseguito. Ho reimpostato il socket della stampante su {ip} e ripulito la coda di stampa. L'apparato è nuovamente pronto."),
                "suggested_action": "view_scanner",
                "action_target": ip,
                "action_label": "Verifica Stampante",
            }),
            Err(e) => refused_reply(Command::PrinterReset, "contextual_printer_reset", ip, e, lang),
        });
    }

    if has(&["mettilo in quarantena", "bloccalo", "isola questo ip", "isola l'ip", "quarantena"]) {
        let Some(ip) = target else {
            return Some(refused_reply(Command::Quarantine, "contextual_quarantine", "—", no_target_error(reply_language(lang)), lang));
        };
        return Some(match quarantine_host(ctx, ip.trim(), OPERATOR_REASON, operator).await {
            // traffic is said to be blocked only when the firewall rules are really in
            Ok(result) if result["isolation_details"]["firewall_applied"] == true => json!({
                "status": "success",
                "intent": "contextual_quarantine",
                "title": format!("🛡️ Quarantena IP {ip}"),
                "answer": format!("### 🛡️ Quarantena Applicata\n\n• **Host Isolato:** `{ip}`\n• **Stato:** Regola firewall attiva su questo server (catena OMNIA-INPUT). I dispositivi sullo stesso switch non sono bloccati da Omnia."),
                "spoken_response": format!("Ordine eseguito. Ho applicato le regole firewall per l'indirizzo IP {ip} su questo server."),
                "enforcement": "firewall",
                "suggested_action": "view_security",
                "action_target": ip,
                "action_label": "Gestisci Sicurezza",
            }),
            Ok(_) => json!({
                "status": "success",
                "intent": "contextual_quarantine",
                "title": format!("🛡️ Quarantena IP {ip}"),
                "answer": format!("### ⚠️ Quarantena Solo Registrata\n\n• **Host:** `{ip}`\n• **Stato:** Quarantena registrata, ma il firewall NON è stato applicato: il traffico non è bloccato. Bloccare il dispositivo sullo switch."),
                "spoken_response": format!("Ho registrato la quarantena per {ip}, ma non ho il permesso di applicare il firewall: il traffico non è bloccato."),
                "enforcement": "recorded_only",
                "suggested_action": "view_security",
                "action_target": ip,
                "action_label": "Gestisci Sicurezza",
            }),
            Err(e) => refused_reply(Command::Quarantine, "contextual_quarantine", &ip, e, lang),
        });
    }

    if has(&["sveglialo", "accendilo", "wake on lan", "invia wol", "invia magic packet"]) {
        let Some(ip) = target else {
            return Some(refused_reply(Command::WakeOnLan, "contextual_wake_on_lan", "—", no_target_error(reply_language(lang)), lang));
        };
        return Some(match wake_device(ctx, ip.trim()).await {
            Ok(result) if result["magic_packet_sent"] == true => {
                let mac = result["mac"].as_str().unwrap_or("FF:FF:FF:FF:FF:FF").to_string();
                json!({
                    "status": "success",
                    "intent": "contextual_wake_on_lan",
                    "title": format!("⚡ Wake-on-LAN {ip}"),
                    "answer": format!("### ⚡ Wake-on-LAN Inviato\n\n• **Target:** `{ip}`\n• **MAC Address:** `{mac}`\n• **Pacchetto:** Magic Packet UDP broadcast trasmesso."),
                    "spoken_response": format!("Ho trasmesso il Magic Packet Wake-on-LAN per risvegliare l'apparato su indirizzo {ip} con MAC {mac}."),
                    "suggested_action": "view_inventory",
                    "action_target": ip,
                    "action_label": "Stato Dispositivo",
                })
            }
            Ok(_) => {
                let error = ToolError::Refused {
                    status: axum::http::StatusCode::SERVICE_UNAVAILABLE,
                    code: "wol_not_sent",
                    message: "the magic packet could not be sent.".into(),
                };
                refused_reply(Command::WakeOnLan, "contextual_wake_on_lan", &ip, error, lang)
            }
            Err(e) => refused_reply(Command::WakeOnLan, "contextual_wake_on_lan", &ip, e, lang),
        });
    }
    None
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn reply_language_covers_the_ui_languages() {
        assert_eq!(reply_language(Some("FR")), "fr");
        assert_eq!(reply_language(Some("es-ES")), "es");
        assert_eq!(reply_language(Some("pt")), "it");
        assert_eq!(reply_language(None), "it");
        assert_eq!(refusal_words(Command::Quarantine, "de"), ("Quarantäne nicht angewendet", "Grund"));
    }

    #[test]
    fn without_a_named_target_a_follow_up_is_refused_not_aimed_at_a_fixed_address() {
        for lang in ["it", "de", "en", "fr", "es"] {
            let reply = refused_reply(Command::Quarantine, "contextual_quarantine", "—", no_target_error(lang), Some(lang));
            assert_eq!((reply["status"].as_str(), reply["code"].as_str(), reply["action_target"].as_str()), (Some("warning"), Some("no_target"), Some("—")));
            assert!(!reply["answer"].as_str().unwrap().contains("192.168."), "{lang}");
        }
    }
}
