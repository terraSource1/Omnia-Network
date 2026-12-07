// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Salvatore Lombardo (TerraSource)
//! `POST /api/security/threats/explain`, ported from src/routers/security_threats.py and
//! src/core/ai_threat_explainer.py: the deterministic MITRE texts explain the threat. Python
//! asked a local Qwen model first; Omnia has no local model any more, so the rule texts are
//! the only answer.
//!
//! Python's route passed a variable `data` that does not exist and always answered 500.
//! Fixed in both: the threat is the request model (`model_dump()`), and its null fields
//! take the explainer's defaults ("Sconosciuto", "HIGH", empty details).

use crate::validation::{parse_body, required, text, Field};
use axum::body::Bytes;
use axum::response::{IntoResponse, Response};
use axum::Json;
use serde_json::{json, Value};

const EXPLAIN_FIELDS: [Field; 6] = [
    required("threat_type").or("\"ARP Spoofing / MITM\""),
    // an RFC 5737 documentation address: an example never names a real home network (session 20c)
    required("source_ip").or("\"203.0.113.188\""),
    required("source_mac").or("\"00:11:22:33:44:55\"").nullable(),
    required("severity").or("\"CRITICAL\"").nullable(),
    required("details").or("\"Tentativo di spoofing sul gateway\"").nullable(),
    required("lang").or("\"it\"").nullable(),
];

struct Threat {
    threat_type: String,
    source_ip: String,
    source_mac: String,
    severity: String,
    details: String,
}

impl Threat {
    fn from_model(model: &Value) -> Self {
        let or = |field: &str, default: &str| model.get(field).and_then(Value::as_str).unwrap_or(default).to_string();
        Threat {
            threat_type: or("threat_type", "Attività di Rete Anomala"),
            source_ip: or("source_ip", "Sconosciuto"),
            source_mac: or("source_mac", "Sconosciuto"),
            severity: or("severity", "HIGH").to_uppercase(),
            details: or("details", ""),
        }
    }
}

fn explanation(source: &str, summary: String, impact: &str, action: String) -> Value {
    json!({ "source": source, "executive_summary": summary, "risk_impact": impact, "recommended_action": action })
}

/// `_mitre_heuristic_fallback`: the same texts, Italian for "it" and German otherwise.
fn mitre_fallback(t: &Threat, lang: &str) -> Value {
    let it = lang == "it";
    let (ip, mac, upper) = (&t.source_ip, &t.source_mac, t.threat_type.to_uppercase());
    if upper.contains("ARP") || upper.contains("MITM") {
        let source = "Omnia Security Engine (MITRE T1557)";
        return if it {
            explanation(source, format!("L'host {ip} ({mac}) sta trasmettendo risposte ARP illegittime nel tentativo di deviare il traffico verso la propria interfaccia di rete (Man-in-the-Middle)."),
                "Elevato rischio di intercettazione di credenziali non cifrate, sessioni web e manipolazione dei flussi di rete.",
                format!("Attivare la quarantena per l'IP {ip} o abilitare il Dynamic ARP Inspection (DAI) sullo switch."))
        } else {
            explanation(source, format!("Der Host {ip} ({mac}) sendet manipulierte ARP-Antworten aus, um Netzwerkverkehr auf sich umzuleiten (Man-in-the-Middle)."),
                "Hohes Risiko des Abhörens unverschlüsselter Anmeldedaten und Manipulation des internen Datenverkehrs.",
                format!("Quarantäne für IP {ip} aktivieren oder Dynamic ARP Inspection (DAI) am Switch erzwingen."))
        };
    }
    if upper.contains("SCAN") || upper.contains("SWEEP") {
        let source = "Omnia Security Engine (MITRE T1046)";
        return if it {
            explanation(source, format!("Rilevata ricognizione aggressiva di porte e servizi attivi proveniente dall'indirizzo {ip}."),
                "Mappatura preliminare delle vulnerabilità per individuare bersagli deboli o servizi esposti.",
                format!("Bloccare i pacchetti SYN in eccesso e verificare se il dispositivo {ip} appartiene a un utente autorizzato o è compromesso."))
        } else {
            explanation(source, format!("Aggressives Scannen von Ports und Diensten durch Host {ip} erkannt."),
                "Vorbereitung eines gezielten Angriffs durch Auffinden offener Ports und veralteter Software.",
                format!("SYN-Flood-Filter aktivieren und Gerät {ip} auf Malware prüfen."))
        };
    }
    if upper.contains("SNIFF") || upper.contains("PROMISCUOUS") {
        let source = "Omnia Security Engine (MITRE T1040)";
        return if it {
            explanation(source, format!("L'interfaccia di rete del dispositivo {ip} opera in modalità promiscua intercettando passivamente il traffico del segmento locale."),
                "Possibile presenza di strumenti di sniffing (Wireshark/tcpdump) non autorizzati sul computer di un dipendente.",
                format!("Verificare i processi attivi sull'host {ip} ed escluderlo dai segmenti con dati sensibili."))
        } else {
            explanation(source, format!("Die Netzwerkschnittstelle von {ip} arbeitet im Promiscuous-Modus und fängt Datenverkehr passiv ab."),
                "Mögliche Ausführung unautorisierter Netzwerkanalysetools auf dem Endgerät.",
                format!("Prozesse auf {ip} auditieren und den Netzwerkzugang isolieren."))
        };
    }
    let source = "Omnia Security Engine (Core Rulebook)";
    let (severity, details) = (&t.severity, &t.details);
    if it {
        explanation(source, format!("Rilevata anomalia di sicurezza di gravità {severity} originata dall'indirizzo {ip} ({details})."),
            "Potenziale violazione della politica di sicurezza perimetrale della rete.",
            "Analizzare il traffico del nodo coinvolto e applicare la restrizione firewall se non riconosciuto.".into())
    } else {
        explanation(source, format!("Sicherheitsanomalie mit Schweregrad {severity} von Host {ip} erkannt ({details})."),
            "Mögliche Verletzung der internen Sicherheitsrichtlinien.",
            "Verkehr des betroffenen Knotens analysieren und im Zweifelsfall blockieren.".into())
    }
}

/// `explain_threat` of a stored incident (a Network_Threats row or a canary hit), for the copilot.
pub(crate) fn explain_incident(incident: &Value, lang: &str) -> Value {
    mitre_fallback(&Threat::from_model(incident), lang)
}

pub async fn explain_threat(body: Bytes) -> Response {
    let model = match parse_body(&body, &EXPLAIN_FIELDS) {
        Ok(model) => model,
        Err(response) => return response,
    };
    let lang = Some(text(&model, "lang")).filter(|l| !l.is_empty()).unwrap_or_else(|| "it".into());
    let explanation = mitre_fallback(&Threat::from_model(&model), &lang);
    Json(json!({ "status": "success", "threat": model, "ai_explanation": explanation })).into_response()
}

#[cfg(test)]
mod tests {
    use super::*;

    fn threat(threat_type: &str) -> Threat {
        Threat::from_model(&json!({ "threat_type": threat_type, "source_ip": "10.0.0.7", "source_mac": null, "severity": "high", "details": null }))
    }

    #[test]
    fn nulls_take_the_explainer_defaults() {
        let t = threat("Port Scan");
        assert_eq!((t.source_mac.as_str(), t.severity.as_str(), t.details.as_str()), ("Sconosciuto", "HIGH", ""));
    }

    #[test]
    fn fallback_picks_the_mitre_technique() {
        assert_eq!(mitre_fallback(&threat("ARP Spoofing"), "it")["source"], "Omnia Security Engine (MITRE T1557)");
        assert_eq!(mitre_fallback(&threat("ping sweep"), "de")["source"], "Omnia Security Engine (MITRE T1046)");
        assert_eq!(mitre_fallback(&threat("Promiscuous NIC"), "en")["source"], "Omnia Security Engine (MITRE T1040)");
        let other = mitre_fallback(&threat("DGA"), "fr");
        assert_eq!(other["executive_summary"], "Sicherheitsanomalie mit Schweregrad HIGH von Host 10.0.0.7 erkannt ().");
    }
}
