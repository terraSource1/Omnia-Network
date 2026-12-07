// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Salvatore Lombardo (TerraSource)
//! One catalogue of device types for every area (`GET /api/hardware/types`), built from the lists
//! that already exist, and the area and type Omnia proposes for a new device.
//!
//! - `it` / `printer` / `biomed` (an `Asset_Hardware` type, stored as `Tipo_Dispositivo`): the
//!   types of the fleet scanner's register window and of the quick register banner, then the
//!   device types of the sector presets (`generated_tables::VERTICAL_PRESETS_JSON`). A type naming
//!   a printer ("Stampante", as `printer_routes::PRINTER_MATCH` recognises printers) is `printer`;
//!   the hospital preset's medical devices are `biomed`. Text `hardware_type.<slug>`.
//! - `iot`: the IoT categories (`iot::CATEGORIES` counted as IoT), text `iot.category.<id>`.
//! - `ot`: the kinds of an industrial device (`iot::kinds::KINDS`), text `iot.kind.<id>`.
//! - `snmp` and `exception` have no type.

use crate::iot::{self, kinds, rules};
use serde_json::{json, Value};
use std::sync::LazyLock;

/// The types of the fleet scanner's register window (7) and of the quick register banner, in the
/// order those windows showed them, plus the plain printer; no vehicle of one kind of site among
/// these generic types (a stored "Carrello Elevatore" is still matched where devices are read).
const FLEET_TYPES: [&str; 9] =
    ["PC Fisso", "PC Industriale", "Terminale Rugged", "Stampante", "Stampante Etichette", "Access Point", "Terminale Fisso", "Smartphone", "Stampante Mobile"];
/// The proposal for a printer or a handheld whose kind is not known: generic types, not those of
/// one kind of site.
pub const GENERIC_PRINTER: &str = "Stampante";
const GENERIC_HANDHELD: &str = "Palmare Barcode";
/// Device types of the hospital preset that are not medical devices.
const HOSPITAL_IT_TYPES: [&str; 2] = ["Carrello Medico Mobile", "AP Medical Grade"];

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TypeEntry {
    pub key: String,
    pub area: &'static str,
    pub label_key: String,
    /// The sector presets (`healthcare`, `logistics`, ...) that list this type; the window puts
    /// them first for a department of that kind. Empty for the fleet types, IoT and OT.
    pub presets: Vec<String>,
}

/// `hardware_type.` + the key in lower case with every run of other characters as one `_`.
fn label_of(key: &str) -> String {
    let mut slug = String::new();
    for c in key.to_lowercase().chars() {
        if c.is_ascii_alphanumeric() {
            slug.push(c);
        } else if !slug.ends_with('_') && !slug.is_empty() {
            slug.push('_');
        }
    }
    format!("hardware_type.{}", slug.trim_end_matches('_'))
}

fn inventory_area(key: &str, preset: &str) -> &'static str {
    if key.contains("Stampante") {
        "printer"
    } else if preset == "healthcare" && !HOSPITAL_IT_TYPES.contains(&key) {
        "biomed"
    } else {
        "it"
    }
}

fn preset_types() -> Vec<(String, String)> {
    let presets: Value = serde_json::from_str(crate::generated_tables::VERTICAL_PRESETS_JSON).unwrap_or_default();
    let Some(presets) = presets.as_object() else { return Vec::new() };
    presets
        .iter()
        .flat_map(|(preset, body)| {
            body["device_types"].as_array().into_iter().flatten().filter_map(move |t| t["id"].as_str().map(|id| (preset.clone(), id.to_string())))
        })
        .collect()
}

fn ot_kinds() -> impl Iterator<Item = &'static str> {
    kinds::KINDS.iter().filter(|(category, ..)| *category == rules::INDUSTRIAL).map(|(_, kind, ..)| *kind)
}

static CATALOGUE: LazyLock<Vec<TypeEntry>> = LazyLock::new(|| {
    let mut entries: Vec<TypeEntry> = Vec::new();
    let inventory = FLEET_TYPES.iter().map(|t| (String::new(), t.to_string())).chain(preset_types());
    for (preset, key) in inventory {
        let index = match entries.iter().position(|e| e.key == key) {
            Some(index) => index,
            None => {
                entries.push(TypeEntry { area: inventory_area(&key, &preset), label_key: label_of(&key), key, presets: Vec::new() });
                entries.len() - 1
            }
        };
        if !preset.is_empty() && !entries[index].presets.contains(&preset) {
            entries[index].presets.push(preset);
        }
    }
    for category in iot::CATEGORIES.iter().filter(|c| iot::is_iot_category(c)) {
        entries.push(TypeEntry { key: category.to_string(), area: "iot", label_key: format!("iot.category.{category}"), presets: Vec::new() });
    }
    for kind in ot_kinds() {
        entries.push(TypeEntry { key: kind.to_string(), area: "ot", label_key: format!("iot.kind.{kind}"), presets: Vec::new() });
    }
    entries
});

pub fn catalogue() -> &'static [TypeEntry] {
    &CATALOGUE
}

pub fn catalogue_json() -> Value {
    let types: Vec<Value> = catalogue().iter().map(|e| json!({ "key": e.key, "area": e.area, "label_key": e.label_key, "presets": e.presets })).collect();
    json!({ "types": types })
}

/// Whether `key` is a type of `area` in the catalogue.
pub fn is_type_of(area: &str, key: &str) -> bool {
    catalogue().iter().any(|e| e.area == area && e.key == key)
}

/// Areas whose devices need a type from the catalogue (`snmp` and `exception` take none, `iot`
/// takes its category from part B's route and may send none).
pub fn type_required(area: &str) -> bool {
    matches!(area, "it" | "printer" | "biomed" | "ot")
}

/// What Omnia knows about a new device, for the proposal.
#[derive(Debug, Default, Clone)]
pub struct Known<'a> {
    /// The IoT category (the manual one when set), `None` when the classifier never saw it.
    pub category: Option<&'a str>,
    /// The kind of that category (`iot::kinds::kind`).
    pub kind: Option<&'a str>,
    /// The kind of a medical device (`iot::classify::medical_kind`).
    pub medical_kind: Option<&'a str>,
    /// The scanner's suggested type (`network_scanner::suggest_device_type_and_name`).
    pub suggested_type: &'a str,
}

fn known_type(area: &'static str, key: &str) -> (&'static str, String) {
    (area, if is_type_of(area, key) { key.to_string() } else { String::new() })
}

/// The proposed area and type (`""` when no type of the catalogue fits).
pub fn propose(k: &Known) -> (&'static str, String) {
    match k.category.unwrap_or("unknown") {
        rules::MEDICAL => {
            let kind = match k.medical_kind.unwrap_or("") {
                "patient_monitor" => "Monitor Parametrico",
                "infusion_pump" => "Pompa Infusionale",
                "lab_analyser" => "Analizzatore Laboratorio",
                "workstation" | "imaging" => "Workstation Radiologia",
                _ => "Elettromedicale",
            };
            known_type("biomed", kind)
        }
        rules::INDUSTRIAL => ("ot", k.kind.filter(|kind| is_type_of("ot", kind)).unwrap_or("plc").to_string()),
        "printer" => known_type(
            "printer",
            match k.kind.unwrap_or("") {
                "mobile_printer" => "Stampante Mobile",
                "label_printer" => "Stampante Etichette",
                "multifunction_printer" => "Stampante Multifunzione",
                _ => GENERIC_PRINTER,
            },
        ),
        category if iot::is_iot_category(category) => ("iot", category.to_string()),
        "logistics" => known_type(
            "it",
            match k.kind.unwrap_or("") {
                "forklift_terminal" => "Terminale Rugged",
                "industrial_scale" => "Bilancia Industriale",
                _ => GENERIC_HANDHELD,
            },
        ),
        "computer" => known_type("it", if k.kind == Some("laptop") { "Laptop Aziendale" } else { "PC Fisso" }),
        "phone_tablet" => known_type("it", "Smartphone"),
        "router_ap" => known_type("it", "Access Point"),
        "nas" => known_type("it", "Server Rack"),
        _ if k.suggested_type.contains("Stampante") => known_type("printer", k.suggested_type),
        _ => known_type("it", k.suggested_type),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn every_area_with_types_has_some_and_keys_are_unique_per_area() {
        for area in ["it", "printer", "biomed", "iot", "ot"] {
            assert!(catalogue().iter().any(|e| e.area == area), "{area}");
        }
        assert!(!catalogue().iter().any(|e| e.area == "snmp" || e.area == "exception"));
        for e in catalogue() {
            assert_eq!(catalogue().iter().filter(|o| o.area == e.area && o.key == e.key).count(), 1, "{e:?}");
            assert!(e.label_key.starts_with("hardware_type.") || e.label_key.starts_with("iot."), "{e:?}");
        }
    }

    #[test]
    fn existing_lists_land_in_their_area() {
        for (area, key) in [
            ("it", "PC Fisso"),
            ("printer", "Stampante"),
            ("printer", "Stampante Etichette"),
            ("printer", "Stampante Mobile"),
            ("printer", "Stampante Multifunzione"),
            ("it", "Workstation Desktop"),
            ("it", "PLC Siemens"),
            ("biomed", "Pompa Infusionale"),
            ("it", "AP Medical Grade"),
            ("iot", "camera"),
            ("ot", "plc"),
            ("ot", "hmi_panel"),
        ] {
            assert!(is_type_of(area, key), "{area} {key}");
        }
        // a PLC never becomes an IoT category (no "isolate it" advice for a line controller)
        assert!(!is_type_of("iot", "industrial") && !is_type_of("iot", "medical"));
        assert_eq!(label_of("Access Point Wi-Fi 6"), "hardware_type.access_point_wi_fi_6");
        assert_eq!(label_of("Stampante Etichette"), "hardware_type.stampante_etichette");
        assert_eq!(label_of("Stampante"), "hardware_type.stampante");
    }

    #[test]
    fn preset_types_name_their_sector_kind() {
        let presets = |key: &str| catalogue().iter().find(|e| e.key == key).map(|e| e.presets.clone()).unwrap_or_default();
        assert_eq!(presets("Pompa Infusionale"), ["healthcare"]);
        assert_eq!(presets("Palmare Barcode"), ["logistics"]);
        assert_eq!(presets("PLC Siemens"), ["manufacturing"]);
        assert_eq!(presets("Workstation Desktop"), ["corporate"]);
        // the fleet types and the IoT / OT entries belong to no sector kind
        assert!(presets("PC Fisso").is_empty() && presets("camera").is_empty() && presets("plc").is_empty());
        assert!(catalogue_json()["types"].as_array().unwrap().iter().all(|t| t["presets"].is_array()));
    }

    #[test]
    fn every_label_key_has_a_text() {
        let en: Value = serde_json::from_str(include_str!("../../../frontend/js/locales/en.json")).unwrap();
        let missing: Vec<&str> = catalogue().iter().map(|e| e.label_key.as_str()).filter(|k| en.get(*k).is_none()).collect();
        assert!(missing.is_empty(), "label keys without a text: {missing:?}");
    }

    #[test]
    fn proposals_follow_the_category_then_the_scanner() {
        let p = |category: Option<&'static str>, kind: Option<&'static str>, medical: Option<&'static str>, suggested: &'static str| {
            propose(&Known { category, kind, medical_kind: medical, suggested_type: suggested })
        };
        assert_eq!(p(Some("camera"), Some("ip_camera"), None, ""), ("iot", "camera".into()));
        assert_eq!(p(Some("industrial"), Some("hmi_panel"), None, ""), ("ot", "hmi_panel".into()));
        assert_eq!(p(Some("industrial"), None, None, ""), ("ot", "plc".into()));
        assert_eq!(p(Some("medical"), None, Some("infusion_pump"), ""), ("biomed", "Pompa Infusionale".into()));
        assert_eq!(p(Some("printer"), Some("label_printer"), None, ""), ("printer", "Stampante Etichette".into()));
        assert_eq!(p(Some("logistics"), Some("forklift_terminal"), None, ""), ("it", "Terminale Rugged".into()));
        // a kind Omnia does not know gets a generic type, never a warehouse one
        assert_eq!(p(Some("printer"), None, None, ""), ("printer", "Stampante".into()));
        assert_eq!(p(Some("printer"), Some("network_printer"), None, ""), ("printer", "Stampante".into()));
        assert_eq!(p(Some("printer"), Some("multifunction_printer"), None, ""), ("printer", "Stampante Multifunzione".into()), "only when the kind says so");
        assert_eq!(p(Some("logistics"), None, None, ""), ("it", "Palmare Barcode".into()));
        assert_eq!(p(Some("logistics"), Some("handheld_terminal"), None, ""), ("it", "Palmare Barcode".into()));
        assert!(!is_type_of("it", "Carrello Elevatore"), "no forklift among the offered generic types");
        assert_eq!(p(None, None, None, "Stampante Etichette"), ("printer", "Stampante Etichette".into()));
        assert_eq!(p(None, None, None, "Stampante"), ("printer", "Stampante".into()), "the scanner's generic printer");
        assert_eq!(p(Some("unknown"), None, None, "Access Point"), ("it", "Access Point".into()));
        assert_eq!(p(None, None, None, "Router / Gateway"), ("it", String::new()), "a type outside the catalogue is not proposed");
    }
}
