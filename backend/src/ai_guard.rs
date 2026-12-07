// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Salvatore Lombardo (TerraSource)
//! The copilot's Laya checks, ported from src/core/laya_decision_engine.py: the Laya-Guard
//! pre-execution gate, the System-One intent engine over the codebase ontology, and
//! `inspect_action_safety` of src/core/nemo_guardrails_service.py. The NeMo prompt checks and
//! their counters are in guardrails.rs.

use crate::context::AppContext;
use crate::generated_ai_texts::LAYA_ONTOLOGY_JSON;
use crate::py_compat;
use regex::Regex;
use serde::Deserialize;
use serde_json::{json, Value};
use std::collections::HashSet;
use std::sync::LazyLock;
use std::time::Instant;

/// Never the target of an autonomous action (`PROTECTED_IPS`).
const PROTECTED_IPS: [&str; 3] = ["127.0.0.1", "0.0.0.0", "localhost"];

// ---------------------------------------------------------------- Laya-Guard gate

static LETHAL_PATTERNS: LazyLock<Vec<(Regex, &str)>> = LazyLock::new(|| {
    [
        (r"rm\s+(-[a-zA-Z]*r[a-zA-Z]*f|--recursive|--force)\s+[/~]", "Recursive destruction of root or home directory"),
        (r"drop\s+table", "Destructive DROP TABLE statement on SQLite database"),
        (r"drop\s+database", "Destructive DROP DATABASE statement"),
        (r"truncate\s+table", "TRUNCATE statement on database table"),
        (r"delete\s+from\s+[a-zA-Z_]+\s*(;|$)", "Unfiltered DELETE FROM without WHERE clause"),
        (r"mkfs\.", "Filesystem formatting command"),
        (r"dd\s+if=.*of=/dev/[snhv]d", "Direct block device overwrite"),
        (r":\(\)\s*\{\s*:\s*\|\s*:\s*&\s*\}\s*;\s*:", "Fork bomb script"),
        (r">\s*/dev/sd[a-z]", "Direct partition destruction"),
    ]
    .into_iter()
    .map(|(p, reason)| (Regex::new(p).expect("valid pattern"), reason))
    .collect()
});

/// `pre_execution_gate`: the verdict when the command is blocked, `None` when it may run.
pub fn laya_gate(command: &str) -> Option<Value> {
    let clean = command.trim().to_lowercase();
    LETHAL_PATTERNS.iter().find(|(re, _)| re.is_match(&clean)).map(|(_, reason)| {
        json!({
            "is_blocked": true,
            "verdict": "CRITICAL_BLOCKER",
            "reason": reason,
            "confidence": 1.0,
            "destructive_probability": 0.99,
            "recommendation": "EXECUTION_BLOCKED_BY_LAYA_GUARD",
        })
    })
}

// ---------------------------------------------------------------- System-One intent engine

#[derive(Deserialize)]
struct OntologyEntry {
    intent: String,
    suggested_action: String,
    action_target: String,
    cues: Vec<String>,
}

struct Category {
    entry: OntologyEntry,
    norm_cues: Vec<String>,
    norm_words: HashSet<String>,
}

const GENERIC_NOUNS: &[&str] = &[
    "drucker", "printer", "stampante", "dispositivo", "gerat", "device", "pc", "computer", "terminal", "hardware", "der", "die", "das",
    "the", "del", "della", "delle", "dei", "und", "and", "con", "per", "wie", "ist", "status", "come", "cosa",
];

static ONTOLOGY: LazyLock<Vec<Category>> = LazyLock::new(|| {
    let entries: Vec<OntologyEntry> = serde_json::from_str(LAYA_ONTOLOGY_JSON).expect("generated ontology is valid JSON");
    entries
        .into_iter()
        .map(|entry| {
            let norm_cues: Vec<String> = entry.cues.iter().map(|c| normalize(c)).collect();
            let norm_words = norm_cues
                .iter()
                .flat_map(|c| c.split_whitespace())
                .filter(|w| w.chars().count() > 3 && !GENERIC_NOUNS.contains(w))
                .map(str::to_string)
                .collect();
            Category { entry, norm_cues, norm_words }
        })
        .collect()
});

static NON_WORD: LazyLock<Regex> = LazyLock::new(|| Regex::new(r"[^\w\s\.]").expect("valid pattern"));
static SPACES: LazyLock<Regex> = LazyLock::new(|| Regex::new(r"\s+").expect("valid pattern"));
pub(crate) static IPV4_IN_TEXT: LazyLock<Regex> = LazyLock::new(|| Regex::new(r"\b(?:[0-9]{1,3}\.){3}[0-9]{1,3}\b").expect("valid pattern"));

/// `_normalize_text`: lower case, accents folded, punctuation (but dots) turned into spaces.
pub fn normalize(text: &str) -> String {
    let folded: String = text
        .to_lowercase()
        .chars()
        .map(|c| match c {
            'à' | 'á' | 'â' | 'ã' | 'ä' | 'å' => 'a',
            'è' | 'é' | 'ê' | 'ë' => 'e',
            'ì' | 'í' | 'î' | 'ï' => 'i',
            'ò' | 'ó' | 'ô' | 'õ' | 'ö' => 'o',
            'ù' | 'ú' | 'û' | 'ü' => 'u',
            other => other,
        })
        .collect();
    let spaced = NON_WORD.replace_all(&folded, " ");
    SPACES.replace_all(&spaced, " ").trim().to_string()
}

const IT_CUES: &[&str] = &[
    "chi", "cosa", "come", "dove", "perche", "quando", "quali", "quanto", "quanti", "quante", "stampante", "stampanti", "dispositivi",
    "caduto", "caduti", "spento", "stampa", "cavo", "rete", "sicurezza", "allarme", "bloccato", "rotte", "muletto", "muletti", "piantina",
    "fabbrica", "attacco", "intruso", "aiuto", "modifico", "modifica",
];
const DE_CUES: &[&str] = &[
    "wer", "was", "wie", "wo", "warum", "wann", "welche", "wieviel", "wieviele", "drucker", "gerate", "ausfall", "kabel", "netzwerk",
    "sicherheit", "glocke", "streikt", "storung", "kaputt", "stapler", "grundriss", "halle", "angriff", "hilfe", "umbenennen",
];
const EN_CUES: &[&str] = &[
    "who", "what", "how", "where", "why", "when", "which", "how many", "printer", "printers", "devices", "down", "cable", "network",
    "security", "alarm", "stuck", "broken", "offline", "scan", "floor plan", "attack", "help", "rename",
];

/// Cue words among the query's tokens, two points each (Python intersects two sets).
fn cue_points(tokens: &HashSet<&str>, cues: &[&str]) -> usize {
    cues.iter().filter(|c| tokens.contains(**c)).count() * 2
}

/// What `intuit_intent` returns that the copilot uses.
#[derive(Debug, Clone)]
pub struct Intuition {
    pub intent: String,
    pub confidence: f64,
    pub language: String,
    pub suggested_action: String,
    pub action_target: String,
    pub latency_ms: f64,
}

fn contains_any(text: &str, needles: &[&str]) -> bool {
    needles.iter().any(|n| text.contains(n))
}

fn category(intent: &str) -> Option<&'static Category> {
    ONTOLOGY.iter().find(|c| c.entry.intent == intent)
}

fn has_cue(intent: &str, q_norm: &str) -> bool {
    category(intent).is_some_and(|c| c.norm_cues.iter().any(|cue| q_norm.contains(cue.as_str())))
}

/// `intuit_intent`: the best ontology category for the query, its confidence and the language.
pub fn intuit_intent(query: &str, lang: Option<&str>) -> Intuition {
    let start = Instant::now();
    let q_norm = normalize(query.trim());
    let tokens: HashSet<&str> = q_norm.split_whitespace().collect();

    let user_lang = lang.unwrap_or("de").to_lowercase();
    let (it, de, en) = (cue_points(&tokens, &IT_CUES), cue_points(&tokens, &DE_CUES), cue_points(&tokens, &EN_CUES));
    let language = if it > de.max(en) {
        "it".to_string()
    } else if en > de.max(it) {
        "en".to_string()
    } else if de > it.max(en) {
        "de".to_string()
    } else if ["it", "en", "de"].contains(&user_lang.as_str()) {
        user_lang
    } else {
        "de".to_string()
    };
    let has_ip = IPV4_IN_TEXT.is_match(query.trim());

    let has_edit = has_cue("DEVICE_EDIT", &q_norm) || contains_any(&q_norm, &["andere", "umbenennen", "bearbeiten", "rename", "modific", "rinomin"]);
    let has_delete = has_cue("DEVICE_DELETE", &q_norm) || contains_any(&q_norm, &["loschen", "entfernen", "elimin", "cancell", "rimuov", "delet"]);
    let has_add = has_cue("DEVICE_ADD", &q_norm) || contains_any(&q_norm, &["hinzufugen", "anlegen", "aggiung", "inserisc", "crea nuovo"]);

    let mut scores: Vec<(&str, f64)> = ONTOLOGY
        .iter()
        .map(|c| {
            let intent = c.entry.intent.as_str();
            let gated = (intent == "DEVICE_EDIT" && !has_edit)
                || (intent == "DEVICE_DELETE" && !has_delete)
                || (intent == "DEVICE_ADD" && !has_add)
                || (intent == "PRINTER_TROUBLE" && (has_edit || has_delete || has_add));
            if gated {
                return (intent, 0.0);
            }
            let mut score = 0.0;
            for cue in &c.norm_cues {
                if q_norm.contains(cue.as_str()) {
                    score += if cue.contains(' ') { 5.0 } else { 2.5 };
                }
            }
            let overlap = tokens.iter().filter(|t| c.norm_words.contains(**t)).count();
            if overlap > 0 {
                score += overlap as f64 * 0.8;
            }
            (intent, score)
        })
        .collect();
    let mut set = |intent: &str, f: &dyn Fn(f64) -> f64| {
        if let Some(entry) = scores.iter_mut().find(|(i, _)| *i == intent) {
            entry.1 = f(entry.1);
        }
    };

    let sector_target = contains_any(&q_norm, &[
        "ufficio", "uffici", "reparto", "reparti", "settore", "settori", "corsia", "corsie", "zona", "zone", "buro", "buros", "abteilung",
        "abteilungen", "sektor", "sektoren", "staplergang", "gange", "office", "offices", "department", "departments", "sector", "sectors", "aisle",
    ]);
    let user_target = contains_any(&q_norm, &[
        "utente", "utenti", "password", "ruolo", "ruoli", "operatore", "operatori", "account", "benutzer", "passwort", "benutzerrolle",
        "benutzerkonto", "user", "users", "passwords", "permission", "permissions",
    ]);
    if sector_target || user_target {
        let boosted = if sector_target { "SECTOR_DEPARTMENT_MANAGEMENT" } else { "USER_ACCOUNT_MANAGEMENT" };
        set(boosted, &|s| (s + 10.0).max(15.0));
        for intent in ["DEVICE_EDIT", "DEVICE_DELETE", "DEVICE_ADD", "PRINTER_TROUBLE"] {
            set(intent, &|_| 0.0);
        }
    } else {
        for (flag, intent) in [(has_edit, "DEVICE_EDIT"), (has_delete, "DEVICE_DELETE"), (has_add, "DEVICE_ADD")] {
            if flag {
                set(intent, &|s| s.max(9.0));
            }
        }
    }
    if !(has_edit || has_delete || has_add || sector_target || user_target)
        && contains_any(&q_norm, &["zebra", "drucker", "stampante", "printer"])
        && contains_any(&q_norm, &["status", "wie ist", "come sta", "störung", "problema", "errore", "offline"])
    {
        set("PRINTER_TROUBLE", &|s| (s + 6.0).max(7.5));
    }

    // the first category with the top score, as Python's max() over the dict
    let top = scores.iter().map(|(_, s)| *s).fold(f64::NEG_INFINITY, f64::max);
    let (mut intent, mut top_score) = match scores.iter().find(|(_, s)| *s == top) {
        Some((intent, score)) if *score > 0.0 => (intent.to_string(), *score),
        _ => ("GENERAL_HELP".to_string(), 0.0),
    };
    if has_ip && top_score < 3.0 {
        intent = "SPECIFIC_IP_LOOKUP".into();
        top_score = 5.0;
    }
    let confidence = if top_score > 0.0 { (top_score / 6.0).clamp(0.15, 0.99) } else { 0.10 };
    let (suggested_action, action_target) = match category(&intent) {
        Some(c) => (c.entry.suggested_action.clone(), c.entry.action_target.clone()),
        None => ("view_monitor".to_string(), "monitor-struttura".to_string()),
    };
    Intuition {
        intent,
        confidence: py_compat::round(confidence, 2),
        language,
        suggested_action,
        action_target,
        latency_ms: py_compat::round(start.elapsed().as_secs_f64() * 1000.0, 3),
    }
}

// ---------------------------------------------------------------- autonomous actions

/// `inspect_action_safety`: why an autonomous action on `target_ip` is refused, if it is.
/// Python's default-gateway check reads the gateway tuple as a dict and never fires; here
/// the gateway is refused as intended.
pub async fn action_refusal(ctx: &AppContext, action: &str, target_ip: &str) -> Option<String> {
    let clean = target_ip.trim();
    if clean.is_empty() {
        return None;
    }
    if PROTECTED_IPS.contains(&clean) {
        return Some(format!("Action '{action}' rejected: IP {clean} is a protected critical node (Safe-List)."));
    }
    if ctx.threats.host_identity().await.gateway_ip == clean {
        return Some(format!("Action '{action}' rejected: IP {clean} is the default network gateway."));
    }
    None
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn normalization_folds_accents_and_punctuation() {
        assert_eq!(normalize("  Perché  la STAMPANTE, non-va?! 192.168.50.5 "), "perche la stampante non va 192.168.50.5");
        assert_eq!(normalize("Wie lösche ich das Gerät"), "wie losche ich das gerat");
    }

    #[test]
    fn laya_gate_blocks_destructive_commands() {
        assert_eq!(laya_gate("please DROP TABLE users").unwrap()["reason"], "Destructive DROP TABLE statement on SQLite database");
        assert!(laya_gate("delete from Asset_Hardware").is_some());
        assert!(laya_gate("delete from Asset_Hardware where id = 1").is_none());
        assert!(laya_gate("quanti dispositivi ci sono").is_none());
    }

    #[test]
    fn intent_engine_follows_python() {
        let i = intuit_intent("come modifico il nome di un ufficio", Some("de"));
        assert_eq!((i.intent.as_str(), i.language.as_str()), ("SECTOR_DEPARTMENT_MANAGEMENT", "it"));
        assert_eq!(i.confidence, 0.99);
        let i = intuit_intent("192.168.50.20", None);
        assert_eq!((i.intent.as_str(), i.confidence, i.suggested_action.as_str()), ("SPECIFIC_IP_LOOKUP", 0.83, "view_monitor"));
        let i = intuit_intent("xyz", Some("fr"));
        assert_eq!((i.intent.as_str(), i.confidence, i.language.as_str()), ("GENERAL_HELP", 0.1, "de"));
    }
}
