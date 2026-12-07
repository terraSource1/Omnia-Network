// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Salvatore Lombardo (TerraSource)
//! Part C (session 15): a PC's CPU model, BIOS and board -> candidates. The CPU becomes a hardware
//! name (part `h`, NVD style `intel:core_i7-8700`, `amd:ryzen_7_5800x`) with no version: a match
//! says the model is listed, so its findings are `probable`. The BIOS becomes the firmware of the
//! board vendor (part `o`, `dell:latitude_7420_firmware`) with the BIOS version. Every input is
//! what the PC says about itself (attacker data): only parsed into names looked up locally.

use super::identify::{Candidate, NO_VERSION, UNKNOWN_PRODUCT};
use super::version::{normalise, Scheme};
use regex::Regex;
use std::sync::LazyLock;

/// Label prefixes of the hardware items (shown in the "not identified" list of the PC).
pub const CPU_LABEL: &str = "[CPU] ";
pub const BIOS_LABEL: &str = "[BIOS] ";
/// The version of a CPU candidate: no digit, so any listed range of the model matches and the
/// finding is `probable`.
pub const ANY_VERSION: &str = "-";
const MAX_INPUT_CHARS: usize = 128;

/// Words of a CPU brand string that are not part of the model name.
const CPU_NOISE: &[&str] = &["cpu", "processor", "apu", "mobile", "gen", "radeon", "graphics", "intel", "amd", "genuine", "authentic"];

/// Board vendors as the lists name them (first match on a word of the lower-case vendor text).
const VENDORS: &[(&str, &str)] = &[
    ("dell", "dell"),
    ("hewlett-packard", "hp"),
    ("hp", "hp"),
    ("lenovo", "lenovo"),
    ("asustek", "asus"),
    ("asus", "asus"),
    ("micro-star", "msi"),
    ("msi", "msi"),
    ("gigabyte", "gigabyte"),
    ("asrock", "asrock"),
    ("acer", "acer"),
    ("fujitsu", "fujitsu"),
    ("supermicro", "supermicro"),
    ("intel", "intel"),
    ("microsoft", "microsoft"),
    ("toshiba", "toshiba"),
    ("dynabook", "dynabook"),
    ("samsung", "samsung"),
];

static FREQUENCY: LazyLock<Regex> = LazyLock::new(|| Regex::new(r"@.*$").expect("static regex"));
static CORES_OR_GEN: LazyLock<Regex> = LazyLock::new(|| Regex::new(r"^\d+-cores?$|^\d+(st|nd|rd|th)$").expect("static regex"));
static DOTTED: LazyLock<Regex> = LazyLock::new(|| Regex::new(r"\d+(?:\.\d+)+").expect("static regex"));
static IN_PARENS: LazyLock<Regex> = LazyLock::new(|| Regex::new(r"\(\s*(\d+(?:\.\d+)+)\s*\)").expect("static regex"));

/// One line without control, bidi or zero-width characters, cut to `MAX_INPUT_CHARS`.
fn short(text: &str) -> String {
    crate::iot::evidence::clean(text).chars().take(MAX_INPUT_CHARS).collect::<String>().trim().to_string()
}

/// (vendor, product) of an Intel or AMD CPU brand string.
pub fn cpu_pair(brand: &str) -> Option<(String, String)> {
    let lower = short(brand).to_ascii_lowercase().replace("(r)", " ").replace("(tm)", " ").replace(['®', '™'], " ");
    let vendor = if lower.contains("intel") {
        "intel"
    } else if lower.contains("amd") {
        "amd"
    } else {
        return None;
    };
    let lower = FREQUENCY.replace(&lower, "");
    let words: Vec<&str> = lower
        .split_whitespace()
        .take_while(|w| *w != "with")
        .filter(|w| !CPU_NOISE.contains(w) && !CORES_OR_GEN.is_match(w))
        .collect();
    if !words.iter().any(|w| w.bytes().any(|b| b.is_ascii_digit())) {
        return None;
    }
    Some((vendor.to_string(), words.join("_")))
}

fn vendor_name(raw: &str) -> Option<String> {
    let lower = short(raw).to_ascii_lowercase();
    let words: Vec<&str> = lower.split(|c: char| c.is_whitespace() || c == ',' || c == '.').filter(|w| !w.is_empty()).collect();
    if let Some((_, name)) = VENDORS.iter().find(|(key, _)| words.contains(key)) {
        return Some(name.to_string());
    }
    words.first().map(|w| w.to_string())
}

/// The board / system model as a list name, without the vendor word in front.
fn model_name(raw: &str, vendor: &str) -> Option<String> {
    let lower = short(raw).to_ascii_lowercase();
    let mut words: Vec<&str> = lower.split_whitespace().collect();
    if words.first().is_some_and(|w| *w == vendor) {
        words.remove(0);
    }
    (!words.is_empty()).then(|| words.join("_"))
}

/// The comparable part of a BIOS version: `R0ZET58W (1.36 )` -> `1.36`, `Q78 Ver. 01.09.01` ->
/// `01.09.01`, `1.21.0` and `4602` as they are.
pub fn bios_version(raw: &str) -> Option<String> {
    let text = short(raw);
    if let Some(caps) = IN_PARENS.captures(&text) {
        return normalise(&caps[1]);
    }
    if let Some(m) = DOTTED.find(&text) {
        return normalise(m.as_str());
    }
    normalise(text.split_whitespace().next().unwrap_or(""))
}

/// The hardware items of one agent PC: (label, candidate or "not identified" reason). A field the
/// agent did not send (older agents, macOS BIOS) gives no item. `board_model` is the model the
/// vendor lists its BIOS updates under (the caller passes the system model when there is one).
pub fn candidates(cpu_model: &str, bios_vendor: &str, bios_version: &str, board_vendor: &str, board_model: &str) -> Vec<(String, Result<Candidate, &'static str>)> {
    let mut items = Vec::new();
    let cpu = short(cpu_model);
    if !cpu.is_empty() {
        let candidate = cpu_pair(&cpu)
            .map(|pair| Candidate { part: "h", pairs: vec![pair], version: ANY_VERSION.into(), scheme: Scheme::Generic })
            .ok_or(UNKNOWN_PRODUCT);
        items.push((format!("{CPU_LABEL}{cpu}"), candidate));
    }
    let (bios_text, vendor_text, model_text) = (short(bios_version), short(board_vendor), short(board_model));
    if bios_text.is_empty() && vendor_text.is_empty() && model_text.is_empty() {
        return items;
    }
    let label = [short(bios_vendor), bios_text.clone()].into_iter().filter(|s| !s.is_empty()).collect::<Vec<_>>().join(" ");
    let vendor = vendor_name(&vendor_text);
    let model = vendor.as_deref().and_then(|v| model_name(&model_text, v));
    let candidate = match (vendor, model, self::bios_version(&bios_text)) {
        (Some(vendor), Some(model), Some(version)) => Ok(Candidate { part: "o", pairs: vec![(vendor, format!("{model}_firmware"))], version, scheme: Scheme::Generic }),
        (Some(_), Some(_), None) => Err(NO_VERSION),
        _ => Err(UNKNOWN_PRODUCT),
    };
    items.push((format!("{BIOS_LABEL}{label}"), candidate));
    items
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn cpu_brand_strings_become_list_names() {
        let p = |v: &str, m: &str| Some((v.to_string(), m.to_string()));
        assert_eq!(cpu_pair("Intel(R) Core(TM) i7-8700 CPU @ 3.20GHz"), p("intel", "core_i7-8700"));
        assert_eq!(cpu_pair("12th Gen Intel(R) Core(TM) i7-1265U"), p("intel", "core_i7-1265u"));
        assert_eq!(cpu_pair("Intel(R) Xeon(R) Gold 6248R CPU @ 3.00GHz"), p("intel", "xeon_gold_6248r"));
        assert_eq!(cpu_pair("Intel(R) Xeon(R) CPU E5-2620 v4 @ 2.10GHz"), p("intel", "xeon_e5-2620_v4"));
        assert_eq!(cpu_pair("Intel(R) Pentium(R) Silver N5000 CPU @ 1.10GHz"), p("intel", "pentium_silver_n5000"));
        assert_eq!(cpu_pair("Intel(R) Core(TM) Ultra 7 155H"), p("intel", "core_ultra_7_155h"));
        assert_eq!(cpu_pair("AMD Ryzen 7 PRO 5850U with Radeon Graphics"), p("amd", "ryzen_7_pro_5850u"));
        assert_eq!(cpu_pair("AMD Ryzen 9 7950X 16-Core Processor"), p("amd", "ryzen_9_7950x"));
        assert_eq!(cpu_pair("AMD EPYC 7763 64-Core Processor"), p("amd", "epyc_7763"));
        assert_eq!(cpu_pair("Apple M2"), None);
        assert_eq!(cpu_pair("Intel(R) Celeron(R) CPU"), None, "no model number");
        assert_eq!(cpu_pair(""), None);
    }

    #[test]
    fn bios_versions() {
        assert_eq!(bios_version("1.21.0").as_deref(), Some("1.21.0"));
        assert_eq!(bios_version("R0ZET58W (1.36 )").as_deref(), Some("1.36"));
        assert_eq!(bios_version("Q78 Ver. 01.09.01").as_deref(), Some("01.09.01"));
        assert_eq!(bios_version("4602").as_deref(), Some("4602"));
        assert_eq!(bios_version("  "), None);
        assert_eq!(bios_version("ALASKA"), None);
    }

    #[test]
    fn cpu_bios_and_board_become_candidates() {
        let items = candidates("Intel(R) Core(TM) i5-1145G7 @ 2.60GHz", "Dell Inc.", "1.21.0", "Dell Inc.", "Latitude 7420");
        assert_eq!(items.len(), 2);
        assert_eq!(items[0].0, "[CPU] Intel(R) Core(TM) i5-1145G7 @ 2.60GHz");
        let cpu = items[0].1.as_ref().unwrap();
        assert_eq!((cpu.part, cpu.pairs[0].1.as_str(), cpu.version.as_str()), ("h", "core_i5-1145g7", ANY_VERSION));
        assert_eq!(items[1].0, "[BIOS] Dell Inc. 1.21.0");
        let bios = items[1].1.as_ref().unwrap();
        assert_eq!((bios.part, bios.pairs[0].0.as_str(), bios.pairs[0].1.as_str(), bios.version.as_str()), ("o", "dell", "latitude_7420_firmware", "1.21.0"));

        let board = candidates("AMD Ryzen 5 3600 6-Core Processor", "American Megatrends Inc.", "4602", "ASUSTeK COMPUTER INC.", "PRIME B450M-A");
        assert_eq!(board[1].1.as_ref().unwrap().pairs[0], ("asus".to_string(), "prime_b450m-a_firmware".to_string()));
        let hp = candidates("", "HP", "Q78 Ver. 01.09.01", "HP", "HP EliteBook 840 G5");
        assert_eq!(hp.len(), 1, "no CPU model, no CPU item");
        assert_eq!(hp[0].1.as_ref().unwrap().pairs[0].1, "elitebook_840_g5_firmware");
        assert_eq!(hp[0].1.as_ref().unwrap().version, "01.09.01");
    }

    #[test]
    fn unknown_and_missing_parts_are_honest() {
        // an agent older than session 15: the CPU only
        assert_eq!(candidates("Apple M2", "", "", "", ""), vec![("[CPU] Apple M2".to_string(), Err(UNKNOWN_PRODUCT))]);
        assert_eq!(candidates("", "", "", "", ""), vec![]);
        assert_eq!(candidates("", "Dell Inc.", "", "Dell Inc.", "Latitude 7420")[0].1, Err(NO_VERSION));
        assert_eq!(candidates("", "AMI", "4602", "", "")[0].1, Err(UNKNOWN_PRODUCT));
        // control and bidi characters never reach a list name or a label
        let evil = candidates("Intel(R) Core(TM) i7-8700\u{202E} CPU\n", "", "", "", "");
        assert_eq!(evil[0].0, "[CPU] Intel(R) Core(TM) i7-8700 CPU");
        assert_eq!(evil[0].1.as_ref().unwrap().pairs[0].1, "core_i7-8700");
    }
}
