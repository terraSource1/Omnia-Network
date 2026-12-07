// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Salvatore Lombardo (TerraSource)
//! The one-time copy of the old register `Valutazioni_Operative_Hardware` into
//! `maintenance_checks` (session 20a-man part C). The old table and its
//! `/api/fleet/maintenance/evaluations` routes stay as they are (parity tests).
//!
//! - Once: `system_settings.maintenance_checks_migrated` marks it done, so a migrated check an
//!   Admin deletes later never comes back. Idempotent: each copied row carries its old `ID` in
//!   `legacy_id` (unique), so two first requests at the same time never copy a row twice.
//! - `MAC_Address` becomes the key `it:<MAC>`; without a MAC the key is null and the device name
//!   goes into the notes as `[name]`.
//! - German/Italian state texts become state codes (`legacy_state`); a text no rule knows takes
//!   the state the old form derived from the score, and the text is kept in the notes as `[text]`.
//! - `Tipo_Asset` becomes a category code (`legacy_category`, unknown: `other`).
//! - The old form's forced default department "Logistik / Staplerbereich & Gänge" and the
//!   anonymous placeholders are not data: they become no area and no operator.
//! - Rows are read in batches of `BATCH` (bounded memory whatever the register's size).

use crate::privacy::{get_setting, set_setting, table_exists};
use serde_json::json;
use sqlx::SqlitePool;

pub const MARKER: &str = "maintenance_checks_migrated";
const OLD_TABLE: &str = "Valutazioni_Operative_Hardware";
const BATCH: i64 = 500;
/// The department the old form stored when none was chosen (a warehouse residue, not data).
const DEFAULT_DEPARTMENT: &str = "Logistik / Staplerbereich & Gänge";
/// Operator values of the old register that mean "nobody named" (see `report_routes`).
const ANONYMOUS: [&str; 5] = ["", "none", "anonimo", "anonym / vor-ort-bediener", "bediener vor ort"];

/// Words of the old state texts, checked in this order (lower case, substring).
const OUT_OF_SERVICE_WORDS: [&str; 9] =
    ["austausch", "reparatur", "instandsetzung", "außer betrieb", "ausser betrieb", "intervento", "fuori servizio", "guasto", "defekt"];
const CHECK_WORDS: [&str; 12] =
    ["prüf", "pruef", "empfohlen", "erforderlich", "controllo", "verific", "antenn", "kalibrier", "calibra", "batter", "check", "tausch"];
const OK_WORDS: [&str; 6] = ["einsatzbereit", "betriebsbereit", "operativo", "funzionante", "operational", "ok"];

/// Words of the old `Tipo_Asset` values and their category code, checked in this order.
const CATEGORY_WORDS: [(&str, &str); 22] = [
    ("rugged", "mobile"),
    ("handheld", "mobile"),
    ("palmare", "mobile"),
    ("smartphone", "mobile"),
    ("tablet", "mobile"),
    ("stampante", "printer"),
    ("printer", "printer"),
    ("drucker", "printer"),
    ("laptop", "laptop"),
    ("notebook", "laptop"),
    ("server", "server"),
    ("switch", "network"),
    ("router", "network"),
    ("access point", "network"),
    ("firewall", "network"),
    ("telecamera", "camera"),
    ("camera", "camera"),
    ("kamera", "camera"),
    ("pc", "computer"),
    ("computer", "computer"),
    ("desktop", "computer"),
    ("workstation", "computer"),
];

/// The state code of an old state text: `(code, known)`; an unknown or empty text takes the
/// state the old form derived from the score (5–4 ok, 3 check, 2–1 out of service).
pub fn legacy_state(text: &str, score: Option<i64>) -> (&'static str, bool) {
    let lower = text.trim().to_lowercase();
    if !lower.is_empty() {
        if OUT_OF_SERVICE_WORDS.iter().any(|w| lower.contains(w)) {
            return ("out_of_service", true);
        }
        if CHECK_WORDS.iter().any(|w| lower.contains(w)) {
            return ("check_recommended", true);
        }
        if OK_WORDS.iter().any(|w| lower == *w || (w.len() > 2 && lower.contains(w))) {
            return ("ok", true);
        }
    }
    let derived = match score {
        Some(s) if s >= 4 => "ok",
        Some(3) => "check_recommended",
        Some(s) if s >= 1 => "out_of_service",
        // nothing to go on: someone should look
        _ => "check_recommended",
    };
    (derived, lower.is_empty())
}

/// The category code of an old `Tipo_Asset` (unknown: `other`). "pc" counts only as a word.
pub fn legacy_category(text: &str) -> &'static str {
    let lower = text.trim().to_lowercase();
    let words: Vec<&str> = lower.split(|c: char| !c.is_alphanumeric()).filter(|w| !w.is_empty()).collect();
    CATEGORY_WORDS
        .iter()
        .find(|(needle, _)| if *needle == "pc" { words.contains(&"pc") } else { lower.contains(needle) })
        .map_or("other", |(_, code)| code)
}

fn trimmed(value: Option<String>) -> Option<String> {
    value.map(|v| v.trim().to_string()).filter(|v| !v.is_empty())
}

#[derive(Debug, sqlx::FromRow)]
struct OldRow {
    id: i64,
    mac: Option<String>,
    name: Option<String>,
    kind: Option<String>,
    operator: Option<String>,
    department: Option<String>,
    score: Option<i64>,
    note: Option<String>,
    state: Option<String>,
    at: Option<String>,
}

/// The fields of the new row for one old row.
#[derive(Debug, PartialEq, Eq)]
pub struct Copied {
    pub asset_key: Option<String>,
    pub state: &'static str,
    pub score: Option<i64>,
    pub category: &'static str,
    pub notes: Option<String>,
    pub operator: Option<String>,
    pub area: Option<String>,
    pub checked_on: String,
    pub updated_at: String,
}

fn copy_of(row: OldRow, today: &str) -> Copied {
    let score = row.score.filter(|s| (1..=5).contains(s));
    let mac = trimmed(row.mac);
    let state_text = trimmed(row.state).unwrap_or_default();
    let (state, known) = legacy_state(&state_text, score);
    let mut notes = Vec::new();
    if mac.is_none() {
        if let Some(name) = trimmed(row.name) {
            notes.push(format!("[{name}]"));
        }
    }
    if let Some(note) = trimmed(row.note) {
        notes.push(note);
    }
    if !known {
        notes.push(format!("[{state_text}]"));
    }
    let operator = trimmed(row.operator).filter(|o| !ANONYMOUS.contains(&o.to_lowercase().as_str()));
    let area = trimmed(row.department).filter(|d| d != DEFAULT_DEPARTMENT && !d.eq_ignore_ascii_case("all"));
    let at = trimmed(row.at);
    let checked_on = at
        .as_deref()
        .and_then(|a| a.get(..10))
        .filter(|d| chrono::NaiveDate::parse_from_str(d, "%Y-%m-%d").is_ok())
        .map_or_else(|| today.to_string(), str::to_string);
    Copied {
        asset_key: mac.map(|m| format!("it:{m}")),
        state,
        score,
        category: legacy_category(row.kind.as_deref().unwrap_or("")),
        notes: (!notes.is_empty()).then(|| notes.join("\n")),
        operator,
        area,
        // the old CURRENT_TIMESTAMP is UTC: written like the new rows' `updated_at`
        updated_at: at
            .map(|a| chrono::NaiveDateTime::parse_from_str(&a, "%Y-%m-%d %H:%M:%S").map_or(a, |t| t.format("%Y-%m-%dT%H:%M:%SZ").to_string()))
            .unwrap_or_else(|| checked_on.clone()),
        checked_on,
    }
}

/// Copies the old register once (see the module text). Needs `maintenance_checks` to exist.
pub async fn migrate(pool: &SqlitePool) -> Result<(), sqlx::Error> {
    if get_setting(pool, MARKER).await?.is_some() {
        return Ok(());
    }
    let mut copied: u64 = 0;
    if table_exists(pool, OLD_TABLE).await? {
        let today = chrono::Local::now().format("%Y-%m-%d").to_string();
        let mut last_id = 0i64;
        loop {
            let rows: Vec<OldRow> = sqlx::query_as(
                "SELECT ID AS id, CAST(MAC_Address AS TEXT) AS mac, CAST(Nome_Asset AS TEXT) AS name, CAST(Tipo_Asset AS TEXT) AS kind, \
                 CAST(Operatore AS TEXT) AS operator, CAST(Reparto AS TEXT) AS department, CAST(Punteggio_Stabilita AS INTEGER) AS score, \
                 CAST(Note_Problema AS TEXT) AS note, CAST(Stato_Manutenzione AS TEXT) AS state, CAST(Data_Valutazione AS TEXT) AS at \
                 FROM Valutazioni_Operative_Hardware WHERE ID > ? ORDER BY ID LIMIT ?",
            )
            .bind(last_id)
            .bind(BATCH)
            .fetch_all(pool)
            .await?;
            let Some(last) = rows.last() else { break };
            last_id = last.id;
            let mut tx = pool.begin().await?;
            for row in rows {
                let legacy_id = row.id;
                let c = copy_of(row, &today);
                copied += sqlx::query(
                    "INSERT OR IGNORE INTO maintenance_checks (asset_key, state, score, category, checklist_json, notes, operator, area, \
                     checked_on, updated_at, legacy_id) VALUES (?, ?, ?, ?, '[]', ?, ?, ?, ?, ?, ?)",
                )
                .bind(&c.asset_key)
                .bind(c.state)
                .bind(c.score)
                .bind(c.category)
                .bind(&c.notes)
                .bind(&c.operator)
                .bind(&c.area)
                .bind(&c.checked_on)
                .bind(&c.updated_at)
                .bind(legacy_id)
                .execute(&mut *tx)
                .await?
                .rows_affected();
            }
            tx.commit().await?;
        }
    }
    let at = chrono::Utc::now().to_rfc3339_opts(chrono::SecondsFormat::Secs, true);
    set_setting(pool, MARKER, &json!({ "at": at, "rows": copied }).to_string()).await?;
    if copied > 0 {
        tracing::info!("Maintenance: {copied} check(s) copied from the old register");
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn old_state_texts_become_codes() {
        for (text, code) in [
            ("Voll einsatzbereit", "ok"),
            ("Operativo", "ok"),
            ("Funzionante", "ok"),
            ("Prüfung empfohlen", "check_recommended"),
            ("Controllo Richiesto", "check_recommended"),
            ("Da Verificare Antenna", "check_recommended"),
            ("Richiesta Calibrazione Rete", "check_recommended"),
            ("Batteria da Sostituire", "check_recommended"),
            ("Hardware-Austausch / Reparatur erforderlich", "out_of_service"),
            ("Intervento Necessario", "out_of_service"),
        ] {
            assert_eq!(legacy_state(text, Some(5)), (code, true), "{text}");
        }
        assert_eq!(legacy_state("Something else", Some(2)), ("out_of_service", false));
        assert_eq!(legacy_state("", Some(3)), ("check_recommended", true));
        assert_eq!(legacy_state("", Some(4)), ("ok", true));
        assert_eq!(legacy_state("", None), ("check_recommended", true));
    }

    #[test]
    fn old_types_become_categories() {
        for (text, code) in [
            ("Terminale Rugged", "mobile"),
            ("Smartphone", "mobile"),
            ("PC Fisso", "computer"),
            ("PC Industriale", "computer"),
            ("Stampante", "printer"),
            ("Notebook", "laptop"),
            ("Access Point", "network"),
            ("all", "other"),
            ("", "other"),
            ("Topcon", "other"),
        ] {
            assert_eq!(legacy_category(text), code, "{text}");
        }
    }
}
