// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Salvatore Lombardo (TerraSource)
//! Part B: the biomedical inventory PDF (shared typst template, `pdf_render`) in the five
//! languages, grouped by area, department and room. A manual product says "manual, not
//! monitored" instead of a network address. At most `ROWS_MAX` products, so the typst layout
//! stays well inside the RAM budget; the rest is counted in the header.

use crate::pdf_render::{times, Cell, Column, Empty, Metric, Report};
use serde_json::Value;

pub const LANGS: [&str; 5] = ["it", "de", "en", "fr", "es"];
/// Products laid out at most in one PDF.
pub const ROWS_MAX: usize = 2000;

type T = [&'static str; 5];

pub fn lang_index(lang: &str) -> usize {
    LANGS.iter().position(|l| *l == lang).unwrap_or(0)
}

fn tr(lang: usize, texts: &T) -> &'static str {
    texts[lang.min(4)]
}

const TITLE: T = ["INVENTARIO BIOMEDICALE", "MEDIZINTECHNIK-INVENTAR", "BIOMEDICAL INVENTORY", "INVENTAIRE BIOMÉDICAL", "INVENTARIO BIOMÉDICO"];
const SUBTITLE: T = [
    "Apparecchiature biomediche per area, reparto e stanza",
    "Medizinprodukte nach Bereich, Abteilung und Raum",
    "Biomedical equipment by area, department and room",
    "Équipements biomédicaux par zone, service et salle",
    "Equipos biomédicos por área, servicio y sala",
];
const STAMP: T = ["DOCUMENTO DI INVENTARIO", "INVENTARDOKUMENT", "INVENTORY DOCUMENT", "DOCUMENT D'INVENTAIRE", "DOCUMENTO DE INVENTARIO"];
const SECTION: T = ["Elenco dei prodotti", "Produktliste", "Product list", "Liste des produits", "Lista de productos"];
const EMPTY: T = [
    "Nessun prodotto biomedicale registrato.",
    "Keine Medizinprodukte erfasst.",
    "No biomedical products registered.",
    "Aucun produit biomédical enregistré.",
    "No hay productos biomédicos registrados.",
];
const MANUAL: T = ["manuale, non monitorato", "manuell, nicht überwacht", "manual, not monitored", "manuel, non surveillé", "manual, no supervisado"];
const NO_DEVICE: T = ["dispositivo non trovato", "Gerät nicht gefunden", "device not found", "appareil introuvable", "dispositivo no encontrado"];
const NO_ROOM: T = ["senza stanza", "ohne Raum", "no room", "sans salle", "sin sala"];
const NO_DEPARTMENT: T = ["senza reparto", "ohne Abteilung", "no department", "sans service", "sin servicio"];
const METRIC_TOTAL: T = ["Prodotti", "Produkte", "Products", "Produits", "Productos"];
const METRIC_NETWORKED: T = ["In rete", "Im Netzwerk", "Networked", "En réseau", "En red"];
const METRIC_MANUAL: T = ["Manuali", "Manuell", "Manual", "Manuels", "Manuales"];
const METRIC_VULNS: T = ["Con vulnerabilità", "Mit Schwachstellen", "With vulnerabilities", "Avec vulnérabilités", "Con vulnerabilidades"];
const METRIC_DATE: T = ["Data", "Datum", "Date", "Date", "Fecha"];
const TRUNCATED: T = ["mostrati i primi {n}", "die ersten {n} gezeigt", "first {n} shown", "{n} premiers affichés", "primeros {n} mostrados"];

const COL_LOCATION: T = ["Reparto / stanza", "Abteilung / Raum", "Department / room", "Service / salle", "Servicio / sala"];
const COL_PRODUCT: T = ["Prodotto", "Produkt", "Product", "Produit", "Producto"];
const COL_SERIAL: T = ["N. di serie", "Seriennr.", "Serial", "N° de série", "N.º de serie"];
const COL_CODES: T = ["EMDN / UDI", "EMDN / UDI", "EMDN / UDI", "EMDN / UDI", "EMDN / UDI"];
const COL_STATUS: T = ["Stato", "Status", "Status", "État", "Estado"];
const COL_NETWORK: T = ["Rete", "Netzwerk", "Network", "Réseau", "Red"];
const COL_SOFTWARE: T = ["Firmware / SO", "Firmware / BS", "Firmware / OS", "Firmware / SE", "Firmware / SO"];
const COL_MAINTENANCE: T = ["Prossima manutenzione", "Nächste Wartung", "Next maintenance", "Prochaine maintenance", "Próximo mantenimiento"];
const COL_VULNS: T = ["Vulnerabilità", "Schwachstellen", "Vulnerabilities", "Vulnérabilités", "Vulnerabilidades"];

fn status_label(status: &str) -> &'static T {
    match status {
        "maintenance" => &["In manutenzione", "In Wartung", "In maintenance", "En maintenance", "En mantenimiento"],
        "retired" => &["Dismesso", "Ausgemustert", "Retired", "Réformé", "Dado de baja"],
        _ => &["Attivo", "Aktiv", "Active", "Actif", "Activo"],
    }
}

fn status_badge(status: &str) -> &'static str {
    match status {
        "maintenance" => "warning",
        "retired" => "danger",
        _ => "success",
    }
}

/// The area names of the hospital template (`db::AREAS`), "Other" for none.
pub fn area_label(area: &str) -> &'static T {
    match area {
        "emergency" => &["Emergenza-urgenza", "Notfallbereich", "Emergency", "Urgences", "Urgencias"],
        "wards" => &["Degenze", "Stationen", "Wards", "Hospitalisation", "Hospitalización"],
        "critical" => &["Area critica", "Intensivbereich", "Critical care", "Soins critiques", "Cuidados críticos"],
        "surgery" => &["Blocco operatorio", "OP-Bereich", "Surgery", "Bloc opératoire", "Bloque quirúrgico"],
        "diagnostics" => &["Servizi diagnostici", "Diagnostik", "Diagnostics", "Diagnostic", "Diagnóstico"],
        "outpatient" => &["Ambulatori", "Ambulanzen", "Outpatient", "Consultations externes", "Consultas externas"],
        "technical" => &["Servizi tecnici", "Technische Dienste", "Technical services", "Services techniques", "Servicios técnicos"],
        _ => &["Altro", "Sonstige", "Other", "Autre", "Otros"],
    }
}

fn s<'a>(item: &'a Value, key: &str) -> &'a str {
    item.get(key).and_then(Value::as_str).unwrap_or("")
}

fn dash(text: &str) -> String {
    if text.trim().is_empty() {
        "-".into()
    } else {
        text.to_string()
    }
}

fn area_rank(item: &Value) -> usize {
    let area = s(item, "area");
    super::db::AREAS.iter().position(|a| *a == area).unwrap_or(super::db::AREAS.len())
}

/// Products in report order: area (template order, "Other" last), department, room, name.
pub fn sort_for_report(items: &mut [Value]) {
    items.sort_by_cached_key(|i| (area_rank(i), s(i, "sector_name").to_lowercase(), s(i, "room_name").to_lowercase(), s(i, "name").to_lowercase()));
}

fn location_cell(lang: usize, item: &Value) -> Cell {
    let department = s(item, "sector_name");
    let room = s(item, "room_name");
    let text = format!(
        "{} / {}",
        if department.is_empty() { tr(lang, &NO_DEPARTMENT) } else { department },
        if room.is_empty() { tr(lang, &NO_ROOM) } else { room }
    );
    Cell::bold(text).with_sub(tr(lang, area_label(s(item, "area"))))
}

fn network_cell(lang: usize, item: &Value) -> Cell {
    if s(item, "kind") == "manual" {
        return Cell::text(tr(lang, &MANUAL)).colored("#64748b");
    }
    match item.get("device").filter(|d| !d.is_null()) {
        Some(device) => Cell::mono(dash(s(device, "ip"))).with_sub(s(device, "mac").to_string()),
        None => Cell::text(tr(lang, &NO_DEVICE)).colored("#dc2626"),
    }
}

fn row(lang: usize, item: &Value) -> Vec<Cell> {
    let product = [s(item, "vendor"), s(item, "model")].iter().filter(|p| !p.is_empty()).copied().collect::<Vec<_>>().join(" ");
    let software = [s(item, "firmware"), s(item, "os")].iter().filter(|p| !p.is_empty()).copied().collect::<Vec<_>>().join(" / ");
    let vulns = item.get("vuln").and_then(|v| v.get("count")).and_then(Value::as_i64).unwrap_or(0);
    let kev = item.get("vuln").and_then(|v| v.get("kev")).and_then(Value::as_i64).unwrap_or(0);
    let status = s(item, "status");
    vec![
        location_cell(lang, item),
        Cell::bold(s(item, "name")).with_sub(dash(&product)),
        Cell::mono(dash(s(item, "serial"))),
        Cell::text(dash(s(item, "emdn"))).with_sub(dash(s(item, "udi"))),
        Cell::badge(tr(lang, status_label(status)), status_badge(status)),
        network_cell(lang, item),
        Cell::text(dash(&software)),
        Cell::mono(dash(item.get("next_maintenance").and_then(Value::as_str).unwrap_or(""))),
        if vulns == 0 {
            Cell::text("0")
        } else {
            Cell::badge(if kev > 0 { format!("{vulns} (KEV {kev})") } else { vulns.to_string() }, if kev > 0 { "danger" } else { "warning" })
        },
    ]
}

/// The report of `items` (already in the caller's scope), `lang` one of `LANGS`.
pub fn build(company: &str, lang: &str, mut items: Vec<Value>) -> Report {
    let lang = lang_index(lang);
    sort_for_report(&mut items);
    let total = items.len();
    let manual = items.iter().filter(|i| s(i, "kind") == "manual").count();
    let vulnerable = items.iter().filter(|i| i.get("vuln").and_then(|v| v.get("count")).and_then(Value::as_i64).unwrap_or(0) > 0).count();
    let shown = total.min(ROWS_MAX);
    let (generated, footer_time) = times();
    Report {
        company: company.to_string(),
        subtitle: tr(lang, &SUBTITLE).into(),
        doc_title: tr(lang, &TITLE).into(),
        stamp: Some(tr(lang, &STAMP).into()),
        landscape: true,
        generated,
        footer_time,
        metrics: vec![
            Metric {
                label: tr(lang, &METRIC_TOTAL).into(),
                value: total.to_string(),
                accent: Some("#0284c7"),
                sub: (total > shown).then(|| tr(lang, &TRUNCATED).replace("{n}", &shown.to_string())),
                ..Default::default()
            },
            Metric { label: tr(lang, &METRIC_NETWORKED).into(), value: (total - manual).to_string(), accent: Some("#16a34a"), ..Default::default() },
            Metric { label: tr(lang, &METRIC_MANUAL).into(), value: manual.to_string(), accent: Some("#64748b"), ..Default::default() },
            Metric { label: tr(lang, &METRIC_VULNS).into(), value: vulnerable.to_string(), accent: Some("#dc2626"), ..Default::default() },
            Metric {
                label: tr(lang, &METRIC_DATE).into(),
                value: chrono::Local::now().format("%Y-%m-%d").to_string(),
                accent: Some("#6366f1"),
                size: Some(11.0),
                ..Default::default()
            },
        ],
        section_title: Some(tr(lang, &SECTION).into()),
        plain_columns: true,
        columns: vec![
            Column { title: tr(lang, &COL_LOCATION), width: 15.0, align: None },
            Column { title: tr(lang, &COL_PRODUCT), width: 16.0, align: None },
            Column { title: tr(lang, &COL_SERIAL), width: 9.0, align: None },
            Column { title: tr(lang, &COL_CODES), width: 11.0, align: None },
            Column { title: tr(lang, &COL_STATUS), width: 8.0, align: None },
            Column { title: tr(lang, &COL_NETWORK), width: 13.0, align: None },
            Column { title: tr(lang, &COL_SOFTWARE), width: 10.0, align: None },
            Column { title: tr(lang, &COL_MAINTENANCE), width: 9.0, align: None },
            Column { title: tr(lang, &COL_VULNS), width: 9.0, align: None },
        ],
        rows: items.iter().take(shown).map(|i| row(lang, i)).collect(),
        empty: Empty { text: tr(lang, &EMPTY).into(), color: "#64748b" },
        ..Default::default()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    fn product(name: &str, area: &str, kind: &str) -> Value {
        json!({ "name": name, "area": area, "kind": kind, "sector_name": "Radiologia", "room_name": "TAC 1", "status": "active",
                "device": if kind == "manual" { Value::Null } else { json!({ "ip": "10.140.24.50", "mac": "00:1A:2B:3C:4D:5E", "online": true }) },
                "vuln": { "count": 2, "kev": 1, "probable": 0 } })
    }

    #[test]
    fn grouped_by_area_in_template_order() {
        let mut items = vec![product("b", "", "manual"), product("a", "diagnostics", "networked"), product("c", "emergency", "manual")];
        sort_for_report(&mut items);
        let names: Vec<&str> = items.iter().map(|i| s(i, "name")).collect();
        assert_eq!(names, ["c", "a", "b"]);
    }

    #[test]
    fn manual_products_are_not_monitored_and_every_language_renders() {
        for lang in LANGS {
            let report = build("ACME <hospital>", lang, vec![product("CT", "diagnostics", "networked"), product("Pump", "critical", "manual")]);
            assert_eq!(report.rows.len(), 2);
            assert_eq!(report.columns.len(), report.rows[0].len());
            let manual = report.rows.iter().find(|r| r[1].text == "Pump").unwrap();
            assert_eq!(manual[5].text, tr(lang_index(lang), &MANUAL));
            let pdf = crate::pdf_render::render(&report).unwrap_or_else(|e| panic!("{lang}: {e}"));
            assert!(pdf.starts_with(b"%PDF"));
        }
        assert!(crate::pdf_render::render(&build("", "xx", Vec::new())).is_ok(), "empty and unknown language");
    }
}
