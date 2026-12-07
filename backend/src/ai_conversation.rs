// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Salvatore Lombardo (TerraSource)
//! The copilot's conversational fallback, `_synthesize_conversational_response` of
//! src/routers/ai_agent.py: instant answers for small talk, fleet status and networking
//! concepts, then an adaptive answer (Omnia has no local chat model). Texts come from
//! generated_ai_texts.rs, i.e. verbatim from Python.

use crate::context::AppContext;
use crate::generated_ai_texts::*;
use crate::py_compat::py_str;
use regex::Regex;
use serde_json::{json, Value};
use std::collections::HashSet;
use std::sync::LazyLock;

const FLEET_COUNTS_SQL: &str = "
            SELECT
                COUNT(*) as total,
                SUM(CASE WHEN LOWER(Stato_Connessione) LIKE '%off%' THEN 1 ELSE 0 END) as offline_count,
                SUM(CASE WHEN LOWER(Tipo_Dispositivo) LIKE '%drucker%' OR LOWER(Tipo_Dispositivo) LIKE '%stampante%' OR LOWER(Tipo_Dispositivo) LIKE '%zebra%' THEN 1 ELSE 0 END) as printer_count,
                SUM(CASE WHEN LOWER(Tipo_Dispositivo) LIKE '%pc%' OR LOWER(Tipo_Dispositivo) LIKE '%computer%' OR LOWER(Tipo_Dispositivo) LIKE '%client%' THEN 1 ELSE 0 END) as pc_count,
                SUM(CASE WHEN LOWER(Tipo_Dispositivo) LIKE '%terminal%' OR LOWER(Tipo_Dispositivo) LIKE '%scanner%' THEN 1 ELSE 0 END) as terminal_count,
                SUM(CASE WHEN LOWER(Tipo_Dispositivo) LIKE '%stapler%' OR LOWER(Tipo_Dispositivo) LIKE '%muletto%' THEN 1 ELSE 0 END) as forklift_count
            FROM Asset_Hardware
        ";

static PUNCTUATION: LazyLock<Regex> = LazyLock::new(|| Regex::new(r"[^\w\s]").expect("valid pattern"));

/// Total, offline, printers, PCs, terminals and forklifts (`stats_row` in Python, `None` as 0).
pub(crate) async fn fleet_counts(ctx: &AppContext) -> Result<[i64; 6], sqlx::Error> {
    let row: (i64, Option<i64>, Option<i64>, Option<i64>, Option<i64>, Option<i64>) = sqlx::query_as(FLEET_COUNTS_SQL).fetch_one(&ctx.pool).await?;
    Ok([row.0, row.1.unwrap_or(0), row.2.unwrap_or(0), row.3.unwrap_or(0), row.4.unwrap_or(0), row.5.unwrap_or(0)])
}

/// The live figures the answers quote; Python keeps the defaults when a query fails.
struct Telemetry {
    total: i64,
    online: i64,
    offline: i64,
    breakdown: String,
    offline_items: Vec<(Value, Value)>,
}

async fn telemetry(ctx: &AppContext) -> Telemetry {
    // no invented figures: an empty inventory or a failed query reads as zero devices
    let mut t = Telemetry { total: 0, online: 0, offline: 0, breakdown: String::new(), offline_items: Vec::new() };
    let Ok(counts) = fleet_counts(ctx).await else { return t };
    if counts[0] != 0 {
        (t.total, t.offline) = (counts[0], counts[1]);
        t.online = t.total - t.offline;
    }
    let Ok(types) = sqlx::query_as::<_, (Option<String>, i64)>(
        "SELECT Tipo_Dispositivo, COUNT(*) FROM Asset_Hardware WHERE Tipo_Dispositivo IS NOT NULL AND Tipo_Dispositivo != '' GROUP BY Tipo_Dispositivo",
    )
    .fetch_all(&ctx.pool)
    .await
    else {
        return t;
    };
    t.breakdown = types.iter().map(|(kind, n)| format!("{n} {}", kind.clone().unwrap_or_default())).collect::<Vec<_>>().join(", ");
    if t.offline > 0 {
        // Python reads columns Asset_Hardware does not have, so this list stays empty
        let items = sqlx::query_as::<_, (Option<String>, Option<String>)>(
            "SELECT Nome_Dispositivo, IP FROM Asset_Hardware WHERE LOWER(Stato_Connessione) LIKE '%off%' LIMIT 3",
        )
        .fetch_all(&ctx.pool)
        .await;
        if let Ok(items) = items {
            t.offline_items = items.into_iter().map(|(n, ip)| (json!(n), json!(ip))).collect();
        }
    }
    t
}

fn reply(intent: &str, title: &str, answer: String, action: &str, target: &str, label: &str) -> Value {
    json!({
        "status": "success", "intent": intent, "title": title, "answer": answer,
        "suggested_action": action, "action_target": target, "action_label": label, "spoken_response": answer,
    })
}

/// A networking concept: its answer in the three languages and where it leads.
struct Concept {
    intent: &'static str,
    title: &'static str,
    texts: [&'static str; 3],
    action: (&'static str, &'static str, &'static str),
}

const MONITOR: (&str, &str, &str) = ("view_monitor", "monitor-struttura", "Topologia Rete");
const SECURITY: (&str, &str, &str) = ("view_security", "infrastruttura-rete", "Centro Sicurezza");

fn concept(q: &str, words: &HashSet<&str>) -> Option<Concept> {
    let w = |k: &str| words.contains(k);
    let has = |keys: &[&str]| keys.iter().any(|k| q.contains(k));
    let c = |intent, title, texts, action| Some(Concept { intent, title, texts, action });
    if w("subnet") || w("subnetmask") || has(&["subnet mask", "maschera di sottorete"]) {
        return c("tech_concept_subnet", "🗣️ Jarvis • Subnet Mask", [CONV_SUBNET_IT, CONV_SUBNET_EN, CONV_SUBNET_DE], MONITOR);
    }
    let ip_words = ["statico", "dinamico", "indirizzo", "address", "static", "dynamic"];
    if w("dhcp") || (w("ip") && ip_words.iter().any(|k| w(k))) || q.contains("indirizzo ip") {
        return c("tech_concept_ip", "🗣️ Jarvis • Indirizzi IP & DHCP", [CONV_IP_IT, CONV_IP_EN, CONV_IP_DE], MONITOR);
    }
    if (w("switch") && w("router")) || has(&["differenza tra switch e router", "switch e router"]) {
        return c("tech_concept_switch_router", "🗣️ Jarvis • Switch vs Router", [CONV_SWITCH_IT, CONV_SWITCH_EN, CONV_SWITCH_DE], MONITOR);
    }
    if w("gateway") || has(&["default gateway", "a cosa serve il gateway"]) {
        return c("tech_concept_gateway", "🗣️ Jarvis • Gateway", [CONV_GATEWAY_IT, CONV_GATEWAY_EN, CONV_GATEWAY_DE], MONITOR);
    }
    if w("dns") || has(&["cos è il dns", "server dns", "domain name", "nomi di dominio"]) {
        return c("tech_concept_dns", "🗣️ Jarvis • DNS", [CONV_DNS_IT, CONV_DNS_EN, CONV_DNS_DE], MONITOR);
    }
    if w("vlan") || has(&["lan virtuale", "virtual lan", "reti virtuali"]) {
        return c("tech_concept_vlan", "🗣️ Jarvis • VLAN", [CONV_VLAN_IT, CONV_VLAN_EN, CONV_VLAN_DE], MONITOR);
    }
    if (w("mac") && (w("address") || w("indirizzo") || w("fisico"))) || has(&["mac address", "indirizzo mac", "indirizzo fisico"]) {
        return c("tech_concept_mac", "🗣️ Jarvis • MAC Address", [CONV_MAC_IT, CONV_MAC_EN, CONV_MAC_DE], MONITOR);
    }
    if w("9100") || has(&["porta 9100", "perché si blocca la stampante", "raw socket", "perché la zebra non stampa", "coda zebra"]) {
        return c(
            "tech_concept_port9100",
            "🗣️ Jarvis • Porta 9100 Zebra",
            [CONV_PORT9100_IT, CONV_PORT9100_EN, CONV_PORT9100_DE],
            ("configure_printers", "printers", "Gestione Stampanti"),
        );
    }
    if w("ping") || w("latenza") || w("jitter") || has(&["cos è il ping", "packet loss", "perdita pacchetti"]) {
        return c("tech_concept_ping", "🗣️ Jarvis • Ping & Latenza", [CONV_PING_IT, CONV_PING_EN, CONV_PING_DE], MONITOR);
    }
    if w("poe") || has(&["power over ethernet", "alimentazione su cavo"]) {
        return c("tech_concept_poe", "🗣️ Jarvis • PoE", [CONV_POE_IT, CONV_POE_EN, CONV_POE_DE], MONITOR);
    }
    if w("tdr") || w("cat6") || w("cat5") || has(&["cavo ethernet", "cavi ethernet", "lunghezza cavo", "cavi schermati", "cavo di rete"]) {
        return c("tech_concept_tdr", "🗣️ Jarvis • Cavi Ethernet & TDR", [CONV_TDR_IT, CONV_TDR_EN, CONV_TDR_DE], MONITOR);
    }
    if w("firewall") || has(&["cos è un firewall", "a cosa serve il firewall"]) {
        return c("tech_concept_firewall", "🗣️ Jarvis • Firewall", [CONV_FIREWALL_IT, CONV_FIREWALL_EN, CONV_FIREWALL_DE], SECURITY);
    }
    if w("rogue") || has(&["rogue ap", "access point abusivo", "hotspot non autorizzato", "hotspot abusivo"]) {
        return c("tech_concept_rogue", "🗣️ Jarvis • Rogue AP", [CONV_ROGUE_IT, CONV_ROGUE_EN, CONV_ROGUE_DE], SECURITY);
    }
    if (q.contains("2.4") && q.contains('5')) || has(&["differenza tra 2.4 e 5 ghz", "wifi 2.4", "frequenze wifi", "frequenza wifi"]) {
        return c("tech_concept_wifi", "🗣️ Jarvis • Wi-Fi 2.4 vs 5 GHz", [CONV_WIFI_IT, CONV_WIFI_EN, CONV_WIFI_DE], MONITOR);
    }
    if w("modbus") || w("profinet") || w("plc") {
        return c("tech_concept_plc", "🗣️ Jarvis • Modbus & Profinet", [CONV_PLC_IT, CONV_PLC_EN, CONV_PLC_DE], MONITOR);
    }
    if w("arp") || has(&["cos è l arp", "cos è arp", "arp spoofing", "tabella arp"]) {
        return c("tech_concept_arp", "🗣️ Jarvis • Protocollo ARP", [CONV_ARP_IT, CONV_ARP_EN, CONV_ARP_DE], SECURITY);
    }
    None
}

/// `_synthesize_conversational_response`.
pub async fn conversational_response(ctx: &AppContext, raw_query: &str, lang: &str) -> Value {
    let (is_it, is_en) = (lang == "it", lang == "en");
    let pick = |it: &str, en: &str, de: &str| if is_it { it.to_string() } else if is_en { en.to_string() } else { de.to_string() };
    let t = telemetry(ctx).await;
    let (tot, on, off) = (t.total, t.online, t.offline);
    let q = raw_query.to_lowercase().trim().to_string();
    let q_norm = PUNCTUATION.replace_all(&q, " ").to_string();
    let words: HashSet<&str> = q_norm.split_whitespace().collect();
    let has = |keys: &[&str]| keys.iter().any(|k| q.contains(k));
    let overview = if is_it { "Panoramica Rete" } else { "Systemübersicht" };
    let small_talk = |intent: &str, title_it: &str, title_other: &str, answer: String| {
        reply(intent, if is_it { title_it } else { title_other }, answer, "view_monitor", "monitor-struttura", overview)
    };

    let greetings = ["ciao", "ehi", "buongiorno", "buonasera", "salve", "hallo", "guten tag", "hi", "hello", "hey", "hola"];
    if greetings.iter().any(|g| q.starts_with(g) || words.contains(g)) && words.len() <= 4 {
        let answer = pick(
            &format!(conv_greeting_it!(), on = on, tot = tot),
            &format!(conv_greeting_en!(), on = on, tot = tot),
            &format!(conv_greeting_de!(), on = on, tot = tot),
        );
        return small_talk("conversational_greeting", "🗣️ Jarvis • Saluto", "🗣️ Jarvis • Greeting", answer);
    }
    if has(&["grazie", "grazie mille", "bravo", "complimenti", "ottimo", "perfetto", "danke", "vielen dank", "thanks", "thank you", "good job", "super"]) {
        let answer = pick(CONV_THANKS_IT, CONV_THANKS_EN, CONV_THANKS_DE);
        return small_talk("conversational_politeness", "🗣️ Jarvis • Cortesia", "🗣️ Jarvis • Courtesy", answer);
    }
    if has(&["buonanotte", "a dopo", "ci vediamo", "a presto", "vai a dormire", "riposati", "gute nacht", "bis bald", "good night", "see you"]) {
        let answer = pick(CONV_BYE_IT, CONV_BYE_EN, CONV_BYE_DE);
        return small_talk("conversational_goodbye", "🗣️ Jarvis • Standby", "🗣️ Jarvis • Standby", answer);
    }
    if has(&["barzelletta", "qualcosa di divertente", "fai ridere", "racconta una barzelletta", "witz", "joke", "tell me a joke"]) {
        let answer = pick(CONV_JOKE_IT, CONV_JOKE_EN, CONV_JOKE_DE);
        return small_talk("conversational_humor", "🗣️ Jarvis • Umorismo", "🗣️ Jarvis • Humor", answer);
    }
    if has(&["hai fame", "ti piace la pizza", "cosa mangi", "sei vivo", "hai sentimenti", "quanti anni hai"]) {
        let answer = pick(CONV_PERSONA_IT, CONV_PERSONA_EN, CONV_PERSONA_DE);
        return small_talk("conversational_persona", "🗣️ Jarvis • Chat", "🗣️ Jarvis • Chat", answer);
    }
    if has(&["chi sei", "cosa fai", "come ti chiami", "cosa sai fare", "wer bist du", "was machst du", "who are you", "what can you do", "presentati"]) {
        let answer = pick(CONV_IDENTITY_IT, CONV_IDENTITY_EN, CONV_IDENTITY_DE);
        return small_talk("conversational_identity", "🗣️ Jarvis • Profilo", "🗣️ Jarvis • Profile", answer);
    }
    if has(&[
        "come stai", "tutto bene", "come va", "come butta", "ci sono problemi", "wie gehts", "wie geht es", "alles gut", "how are you",
        "any issues", "come siamo messi", "come andiamo", "ci sono casini", "qualcosa di rotto", "tutto a posto",
    ]) {
        let answer = if off == 0 {
            pick(
                &format!(conv_status_ok_it!(), on = on, tot = tot),
                &format!(conv_status_ok_en!(), on = on, tot = tot),
                &format!(conv_status_ok_de!(), on = on, tot = tot),
            )
        } else {
            pick(
                &format!(conv_status_warn_it!(), off = off, tot = tot),
                &format!(conv_status_warn_en!(), off = off, tot = tot),
                &format!(conv_status_warn_de!(), off = off, tot = tot),
            )
        };
        return small_talk("conversational_status", "🗣️ Jarvis • Stato Operativo", "🗣️ Jarvis • Operations", answer);
    }
    if has(&[
        "chi è offline", "chi è spento", "chi è caduto", "ci sono macchine spente", "dispositivi offline", "chi non risponde", "cosa non va",
        "chi è giù", "wer ist offline", "welche geräte sind offline", "who is offline", "offline devices",
    ]) {
        let (answer, target) = if off == 0 {
            let answer = pick(
                &format!(conv_offline_none_it!(), tot = tot),
                &format!(conv_offline_none_en!(), tot = tot),
                &format!(conv_offline_none_de!(), tot = tot),
            );
            (answer, "monitor-struttura")
        } else {
            let off_names = if t.offline_items.is_empty() {
                format!("{off} apparati")
            } else {
                t.offline_items.iter().map(|(name, ip)| format!("{} all'indirizzo {}", py_str(name), py_str(ip))).collect::<Vec<_>>().join(", ")
            };
            let answer = pick(
                &format!(conv_offline_some_it!(), off = off, off_names = off_names),
                &format!(conv_offline_some_en!(), off = off, off_names = off_names),
                &format!(conv_offline_some_de!(), off = off, off_names = off_names),
            );
            (answer, "registro-disconnessioni")
        };
        let title = if is_it { "🗣️ Jarvis • Dispositivi Offline" } else { "🗣️ Jarvis • Offline Devices" };
        let label = if is_it { "Registro Disconnessioni" } else { "Verbindungsabbrüche" };
        return reply("conversational_offline_check", title, answer, "view_offline", target, label);
    }
    if has(&[
        "quanti pc", "quante macchine", "quante stampanti", "quanti muletti", "quanti terminali", "quanti apparati", "quanti dispositivi",
        "conteggio", "quante etichettatrici", "wie viele", "how many devices", "how many pcs", "how many printers",
    ]) {
        let part = |prefix: &str| if t.breakdown.is_empty() { String::new() } else { format!(", {prefix} {}", t.breakdown) };
        let answer = pick(
            &format!(conv_fleet_it!(), tot = tot, breakdown_it = part("tra cui"), on = on),
            &format!(conv_fleet_en!(), tot = tot, breakdown_en = part("including"), on = on),
            &format!(conv_fleet_de!(), tot = tot, breakdown_de = part("darunter"), on = on),
        );
        let title = if is_it { "🗣️ Jarvis • Conteggio Flotta" } else { "🗣️ Jarvis • Fleet Count" };
        let label = if is_it { "Inventario Hardware" } else { "Hardware-Inventar" };
        return reply("conversational_fleet_count", title, answer, "view_inventory", "inventario-hardware", label);
    }
    if has(&[
        "attacchi", "hacker", "intrusioni", "access point abusivi", "rogue", "qualcuno sul wifi", "sicurezza", "hanno bucato la rete", "intruso",
        "sicherheitsstatus", "angriffe", "security status", "attacks",
    ]) {
        let answer = pick(CONV_SECURITY_IT, CONV_SECURITY_EN, CONV_SECURITY_DE);
        let title = if is_it { "🗣️ Jarvis • Sicurezza Perimetro" } else { "🗣️ Jarvis • Security" };
        let label = if is_it { "Centro Sicurezza" } else { "Sicherheits-Center" };
        return reply("conversational_security", title, answer, "view_security", "infrastruttura-rete", label);
    }
    if let Some(c) = concept(&q, &words) {
        let [it, en, de] = c.texts;
        return reply(c.intent, c.title, pick(it, en, de), c.action.0, c.action.1, c.action.2);
    }

    let answer = pick(
        &format!(conv_adaptive_it!(), raw_query = raw_query, on = on),
        &format!(conv_adaptive_en!(), raw_query = raw_query, on = on),
        &format!(conv_adaptive_de!(), raw_query = raw_query, on = on),
    );
    small_talk("conversational_adaptive", "🗣️ Jarvis • Assistente Rete", "🗣️ Jarvis • Network Assistant", answer)
}
