// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Salvatore Lombardo (TerraSource)
//! A recognised IoT device `(vendor, model, firmware)` -> a `Candidate` in the names the lists use
//! (session 15). With a readable firmware version the candidate is the firmware (part `o`, NVD's
//! `<model>_firmware` products and a few vendor operating systems); without one it is the hardware
//! (part `h`, every version), so its findings are only "probable — check the version".
//!
//! All three inputs come from the device itself (attacker data, already cleaned and capped): they
//! are only turned into candidate names looked up locally.

use super::identify::{Candidate, NO_VERSION, UNKNOWN_DEVICE};
use super::version::{normalise, Scheme};
use regex::Regex;
use std::sync::LazyLock;

/// Vendor names as shown by the classification (lower case, matched as a prefix) -> the vendor
/// names the lists use, and the vendor's own firmware/OS products (part `o`, any model).
const VENDORS: &[(&str, &[&str], &[&str])] = &[
    ("samsung", &["samsung"], &[]),
    ("lg", &["lg", "lge"], &[]),
    ("bosch", &["bsh", "bosch", "siemens"], &[]),
    ("miele", &["miele"], &[]),
    ("whirlpool", &["whirlpool"], &[]),
    ("xiaomi", &["xiaomi", "mi"], &[]),
    ("tuya", &["tuya"], &[]),
    ("shelly", &["shelly", "allterco"], &[]),
    ("sonoff", &["itead", "sonoff"], &[]),
    ("philips", &["philips", "signify"], &[]),
    ("ikea", &["ikea"], &[]),
    ("amazon", &["amazon"], &[]),
    ("google", &["google"], &[]),
    ("apple", &["apple"], &[]),
    ("sonos", &["sonos"], &[]),
    ("hikvision", &["hikvision"], &[]),
    ("dahua", &["dahuasecurity", "dahua"], &[]),
    ("reolink", &["reolink"], &[]),
    ("tp-link", &["tp-link"], &[]),
    ("ubiquiti", &["ui", "ubnt", "ubiquiti"], &[]),
    ("avm", &["avm"], &["fritz!os"]),
    ("synology", &["synology"], &["diskstation_manager"]),
    ("qnap", &["qnap"], &["qts"]),
    ("hp", &["hp"], &[]),
    ("brother", &["brother"], &[]),
    ("epson", &["epson"], &[]),
    ("canon", &["canon"], &[]),
    ("sony", &["sony"], &[]),
    ("microsoft", &["microsoft"], &[]),
    ("nintendo", &["nintendo"], &[]),
    ("yealink", &["yealink"], &[]),
    ("grandstream", &["grandstream"], &[]),
    ("snom", &["snom"], &[]),
];
/// Medical device and communication-module vendors (session 19b, biomedical products): the names
/// people write (lower case, matched as whole words at the start: "ge" takes "GE HealthCare" but
/// not "Getinge") -> the vendor names NVD uses in its CPE 2.3 names, unescaped and lower case as
/// `nvd::parse_cpe` stores them (`b\.braun` -> `b.braun`). Several names where NVD used more
/// than one over the years; a name the lists do not hold costs one indexed lookup. Checked before
/// `VENDORS`, longer names first, so "Canon Medical" does not fall to the printer vendor. Philips
/// is in `VENDORS` (`philips`, the medical name too).
const MEDICAL_VENDORS: &[(&str, &[&str])] = &[
    ("siemens healthineers", &["siemens", "siemens-healthineers", "siemens_healthineers"]),
    ("siemens healthcare", &["siemens", "siemens-healthineers", "siemens_healthineers"]),
    ("ge healthcare", &["ge", "gehealthcare", "ge_healthcare"]),
    ("gehealthcare", &["ge", "gehealthcare", "ge_healthcare"]),
    ("general electric", &["ge", "gehealthcare"]),
    ("ge", &["ge", "gehealthcare", "ge_healthcare"]),
    ("dräger", &["draeger", "drager"]),
    ("drägerwerk", &["draeger", "drager"]),
    ("draeger", &["draeger", "drager"]),
    ("draegerwerk", &["draeger", "drager"]),
    ("drager", &["draeger", "drager"]),
    ("mindray", &["mindray"]),
    ("b. braun", &["bbraun", "b.braun", "b_braun"]),
    ("b.braun", &["bbraun", "b.braun", "b_braun"]),
    ("b braun", &["bbraun", "b.braun", "b_braun"]),
    ("bbraun", &["bbraun", "b.braun", "b_braun"]),
    ("baxter", &["baxter"]),
    ("fresenius kabi", &["fresenius_kabi", "fresenius-kabi", "fresenius"]),
    ("fresenius medical care", &["fresenius_medical_care", "freseniusmedicalcare", "fresenius"]),
    ("fresenius", &["fresenius", "fresenius_kabi", "fresenius_medical_care"]),
    ("medtronic", &["medtronic"]),
    ("nihon kohden", &["nihonkohden", "nihon_kohden"]),
    ("nihonkohden", &["nihonkohden", "nihon_kohden"]),
    ("hamilton medical", &["hamilton-medical", "hamilton_medical", "hamiltonmedical"]),
    ("hamilton-medical", &["hamilton-medical", "hamilton_medical", "hamiltonmedical"]),
    ("getinge", &["getinge", "maquet"]),
    ("maquet", &["maquet", "getinge"]),
    ("stryker", &["stryker"]),
    ("zoll", &["zoll", "zollmedical", "zoll_medical"]),
    ("carestream", &["carestream"]),
    ("canon medical", &["canon", "canonmedical", "canon_medical_systems", "toshiba"]),
    ("toshiba medical", &["toshiba", "canon", "canonmedical"]),
    ("fujifilm", &["fujifilm"]),
    ("olympus", &["olympus"]),
    ("karl storz", &["karlstorz", "karl_storz", "storz"]),
    ("karlstorz", &["karlstorz", "karl_storz", "storz"]),
    ("storz", &["karlstorz", "karl_storz", "storz"]),
    ("hillrom", &["hillrom", "hill-rom", "welchallyn", "welch_allyn"]),
    ("hill-rom", &["hillrom", "hill-rom", "welchallyn", "welch_allyn"]),
    ("hill rom", &["hillrom", "hill-rom", "welchallyn", "welch_allyn"]),
    ("welch allyn", &["welchallyn", "welch_allyn", "hillrom"]),
    ("becton dickinson", &["bd", "becton_dickinson", "carefusion"]),
    ("becton, dickinson", &["bd", "becton_dickinson", "carefusion"]),
    ("bd", &["bd", "becton_dickinson", "carefusion"]),
    ("carefusion", &["carefusion", "bd"]),
    ("icu medical", &["icumed", "icu_medical", "icumedical"]),
    ("icumed", &["icumed", "icu_medical", "icumedical"]),
    ("smiths medical", &["smiths-medical", "smiths_medical", "smithsmedical"]),
    ("smiths-medical", &["smiths-medical", "smiths_medical", "smithsmedical"]),
    ("natus", &["natus"]),
    ("roche", &["roche"]),
    ("abbott", &["abbott"]),
    ("sysmex", &["sysmex"]),
    ("beckman coulter", &["beckman_coulter", "beckmancoulter", "beckman"]),
    ("beckman", &["beckman_coulter", "beckmancoulter", "beckman"]),
    // manufacturers common in the countries of Omnia's languages (IT, DE/AT/CH, FR, ES); several
    // have no CPE vendor name in NVD: they are still recognised (see `is_medical_vendor`)
    ("esaote", &["esaote"]),
    ("mortara", &["mortara", "hillrom", "welchallyn"]),
    ("gpi", &["gpi"]),
    ("givas", &["givas"]),
    ("bracco", &["bracco"]),
    ("löwenstein medical", &["loewenstein_medical", "lowenstein_medical", "loewenstein"]),
    ("löwenstein", &["loewenstein_medical", "lowenstein_medical", "loewenstein"]),
    ("loewenstein", &["loewenstein_medical", "lowenstein_medical", "loewenstein"]),
    ("lowenstein", &["loewenstein_medical", "lowenstein_medical", "loewenstein"]),
    ("weinmann", &["weinmann"]),
    ("ziehm imaging", &["ziehm", "ziehm_imaging", "ziehm-imaging"]),
    ("ziehm", &["ziehm", "ziehm_imaging", "ziehm-imaging"]),
    ("hamilton", &["hamilton-medical", "hamilton_medical", "hamiltonmedical"]),
    ("schiller", &["schiller"]),
    ("air liquide", &["air_liquide", "airliquide", "air_liquide_medical_systems"]),
    ("biomérieux", &["biomerieux"]),
    ("biomerieux", &["biomerieux"]),
    ("sebia", &["sebia"]),
    ("diagnostica stago", &["stago", "diagnostica_stago"]),
    ("stago", &["stago", "diagnostica_stago"]),
    ("guerbet", &["guerbet"]),
    ("dms imaging", &["dms_imaging", "dms"]),
    ("sedecal", &["sedecal"]),
    ("instrumentation laboratory", &["werfen", "instrumentation_laboratory"]),
    ("werfen", &["werfen", "instrumentation_laboratory"]),
    ("grifols", &["grifols"]),
    // communication modules: serial-to-network converters, embedded network and Wi-Fi modules
    ("lantronix", &["lantronix"]),
    ("moxa", &["moxa"]),
    ("digi international", &["digi", "digi_international"]),
    ("digi", &["digi", "digi_international"]),
    ("silex", &["silex", "silex_technology", "silextechnology"]),
    ("advantech", &["advantech"]),
];
/// Industrial automation vendors (session 19e, OT assets and industrial IoT devices): the names
/// people and devices write (lower case, whole words at the start) -> the vendor names NVD uses
/// in its CPE 2.3 names, as `nvd::parse_cpe` stores them. A name the lists do not hold costs one
/// indexed lookup; the vendor is still recognised (`is_known_vendor`).
const INDUSTRIAL_VENDORS: &[(&str, &[&str])] = &[
    ("siemens", &["siemens"]),
    ("rockwell automation", &["rockwellautomation"]),
    ("rockwell", &["rockwellautomation"]),
    ("allen-bradley", &["rockwellautomation"]),
    ("allen bradley", &["rockwellautomation"]),
    ("schneider electric", &["schneider-electric"]),
    ("schneider", &["schneider-electric"]),
    ("telemecanique", &["schneider-electric"]),
    ("modicon", &["schneider-electric"]),
    ("abb", &["abb"]),
    ("omron", &["omron"]),
    ("beckhoff", &["beckhoff"]),
    ("phoenix contact", &["phoenixcontact"]),
    ("phoenixcontact", &["phoenixcontact"]),
    ("wago", &["wago"]),
    ("mitsubishi electric", &["mitsubishielectric", "mitsubishi"]),
    ("mitsubishi", &["mitsubishielectric", "mitsubishi"]),
    ("b&r", &["br-automation"]),
    ("b & r", &["br-automation"]),
    ("bernecker", &["br-automation"]),
    ("pilz", &["pilz"]),
    ("sick", &["sick"]),
    ("festo", &["festo"]),
    ("bosch rexroth", &["boschrexroth", "bosch"]),
    ("rexroth", &["boschrexroth", "bosch"]),
    ("lenze", &["lenze"]),
    ("sew-eurodrive", &["sew-eurodrive"]),
    ("sew eurodrive", &["sew-eurodrive"]),
    ("sew", &["sew-eurodrive"]),
    ("kuka", &["kuka"]),
    ("fanuc", &["fanuc"]),
    ("yaskawa", &["yaskawa"]),
    ("hirschmann", &["belden", "hirschmann"]),
    ("belden", &["belden", "hirschmann"]),
    ("hms networks", &["hms-networks"]),
    ("hms industrial", &["hms-networks"]),
    ("hms", &["hms-networks"]),
    ("anybus", &["hms-networks"]),
    ("ewon", &["hms-networks", "ewon"]),
    ("weidmüller", &["weidmueller"]),
    ("weidmuller", &["weidmueller"]),
    ("weidmueller", &["weidmueller"]),
    ("turck", &["turck"]),
    ("ifm", &["ifm"]),
    ("keyence", &["keyence"]),
    ("cognex", &["cognex"]),
    ("datalogic", &["datalogic"]),
    ("circutor", &["circutor"]),
    ("fagor automation", &["fagorautomation", "fagor"]),
    ("fagor", &["fagorautomation", "fagor"]),
    ("legrand", &["legrand"]),
    ("honeywell", &["honeywell"]),
    ("emerson", &["emerson"]),
    ("yokogawa", &["yokogawa"]),
    ("danfoss", &["danfoss"]),
    ("delta electronics", &["deltaww"]),
    ("eaton", &["eaton"]),
    ("red lion", &["redlion"]),
    ("codesys", &["codesys"]),
    ("pepperl+fuchs", &["pepperl-fuchs"]),
    ("pepperl fuchs", &["pepperl-fuchs"]),
    ("endress+hauser", &["endress"]),
    ("endress", &["endress"]),
    ("hitachi energy", &["hitachienergy"]),
    ("westermo", &["westermo"]),
    ("unitronics", &["unitronics"]),
    ("keba", &["keba"]),
    ("murrelektronik", &["murrelektronik"]),
    ("balluff", &["balluff"]),
    ("helmholz", &["helmholz"]),
    ("gefran", &["gefran"]),
];
/// Logistics and office device vendors (session 19e, IoT-classified devices): same shape and
/// matching as `INDUSTRIAL_VENDORS`. Whole words, so "Cab" is not "Cabletron" and "HID" is not
/// "Hideaway". Vendors already in `VENDORS` (Yealink, Snom, Grandstream, AVM, Synology, QNAP,
/// Epson, Canon, Brother, HP, TP-Link, Ubiquiti) stay there.
const SITE_VENDORS: &[(&str, &[&str])] = &[
    // warehouses and logistics
    ("zebra", &["zebra"]),
    ("intermec", &["intermec", "honeywell"]),
    ("sato", &["sato"]),
    ("tsc", &["tscprinters", "tsc"]),
    ("bixolon", &["bixolon"]),
    ("cab", &["cab"]),
    ("jungheinrich", &["jungheinrich"]),
    ("still", &["still"]),
    ("linde material handling", &["linde-mh", "linde"]),
    ("linde mh", &["linde-mh", "linde"]),
    ("toyota material handling", &["toyota-forklifts", "toyota"]),
    ("toyota mh", &["toyota-forklifts", "toyota"]),
    ("mettler-toledo", &["mt", "mettler-toledo", "mettler_toledo"]),
    ("mettler toledo", &["mt", "mettler-toledo", "mettler_toledo"]),
    ("bizerba", &["bizerba"]),
    ("impinj", &["impinj"]),
    ("kathrein", &["kathrein"]),
    ("feig", &["feig"]),
    ("dlog", &["advantech", "dlog"]),
    // offices and campus
    ("poly", &["poly", "polycom", "hp"]),
    ("polycom", &["polycom", "poly"]),
    ("plantronics", &["plantronics", "poly"]),
    ("cisco", &["cisco"]),
    ("gigaset", &["gigaset"]),
    ("auerswald", &["auerswald"]),
    ("alcatel-lucent", &["al-enterprise", "alcatel-lucent"]),
    ("alcatel lucent", &["al-enterprise", "alcatel-lucent"]),
    ("mitel", &["mitel"]),
    ("aruba", &["arubanetworks", "hpe"]),
    ("hpe", &["hpe", "arubanetworks", "hp"]),
    ("hewlett packard enterprise", &["hpe", "arubanetworks", "hp"]),
    ("ruckus", &["ruckuswireless", "commscope"]),
    ("commscope", &["commscope", "ruckuswireless"]),
    ("hid", &["hidglobal"]),
    ("axis", &["axis"]),
    ("paxton", &["paxton-access", "paxton"]),
    ("urmet", &["urmet"]),
    ("comelit", &["comelit", "comelitgroup"]),
    ("bticino", &["bticino", "legrand"]),
    ("fermax", &["fermax"]),
    ("barco", &["barco"]),
    ("logitech", &["logitech"]),
    ("crestron", &["crestron"]),
    ("ricoh", &["ricoh"]),
    ("kyocera", &["kyocera"]),
    ("lexmark", &["lexmark"]),
    ("olivetti", &["olivetti"]),
    ("sagemcom", &["sagemcom"]),
];
/// Longest product name tried.
const MAX_PRODUCT_CHARS: usize = 64;

/// The first dotted version in a firmware string ("V5.4.5 build 170124" -> "5.4.5").
static VERSION: LazyLock<Option<Regex>> = LazyLock::new(|| Regex::new(r"(?i)\d+(?:\.\d+)+(?:[a-z]\d*)?").ok());

fn slug(text: &str) -> String {
    let lower = text.trim().to_ascii_lowercase();
    let joined: String = lower.split_whitespace().collect::<Vec<_>>().join("_");
    joined.chars().filter(|c| c.is_ascii_alphanumeric() || matches!(c, '_' | '-' | '.' | '+' | '!')).take(MAX_PRODUCT_CHARS).collect()
}

/// Whether `text` starts with the words of `name` (the next character, if any, is not a letter or digit).
fn starts_with_word(text: &str, name: &str) -> bool {
    text.strip_prefix(name).is_some_and(|rest| !rest.starts_with(|c: char| c.is_alphanumeric()))
}

/// Whether `vendor` is a medical or communication-module manufacturer Omnia knows by name
/// (`MEDICAL_VENDORS`, or Philips): a biomedical product of such a vendor that the lists do not
/// hold is recognised with no known vulnerability, not "not identified".
pub fn is_medical_vendor(vendor: &str) -> bool {
    let lower = vendor.trim().to_lowercase();
    starts_with_word(&lower, "philips") || MEDICAL_VENDORS.iter().any(|(name, _)| starts_with_word(&lower, name))
}

/// The entry of the sector tables (industrial, logistics, office) whose name `lower` starts with;
/// the longest name wins ("Bosch Rexroth" before a shorter name).
fn sector_vendor(lower: &str) -> Option<&'static [&'static str]> {
    INDUSTRIAL_VENDORS
        .iter()
        .chain(SITE_VENDORS)
        .filter(|(name, _)| starts_with_word(lower, name))
        .max_by_key(|(name, _)| name.len())
        .map(|(_, names)| *names)
}

/// Whether `vendor` is a manufacturer Omnia knows by name (any table here). An OT asset or a
/// recognised device of such a vendor whose model the lists do not hold (many industrial and
/// logistics vendors have no NVD entry) is identified with no known vulnerability, never "not
/// identified".
pub fn is_known_vendor(vendor: &str) -> bool {
    let lower = vendor.trim().to_lowercase();
    if lower.is_empty() {
        return false;
    }
    is_medical_vendor(vendor) || sector_vendor(&lower).is_some() || VENDORS.iter().any(|(prefix, _, _)| lower.starts_with(prefix))
}

/// The list vendor names of a shown vendor; an unknown vendor is tried by its first word.
fn vendor_names(vendor: &str) -> (Vec<String>, &'static [&'static str]) {
    let lower = vendor.trim().to_lowercase();
    if let Some((_, names)) = MEDICAL_VENDORS.iter().find(|(name, _)| starts_with_word(&lower, name)) {
        return (names.iter().map(|n| n.to_string()).collect(), &[]);
    }
    if let Some(names) = sector_vendor(&lower) {
        return (names.iter().map(|n| n.to_string()).collect(), &[]);
    }
    let lower = vendor.trim().to_ascii_lowercase();
    if let Some((_, names, os)) = VENDORS.iter().find(|(prefix, _, _)| lower.starts_with(prefix)) {
        return (names.iter().map(|n| n.to_string()).collect(), os);
    }
    let first = slug(lower.split(|c: char| c.is_whitespace() || c == ',').next().unwrap_or(""));
    (if first.is_empty() { Vec::new() } else { vec![first] }, &[])
}

/// Product names from a model: the whole name, then each word that holds a letter and a digit
/// ("Philips hue bridge 2015 BSB002" -> `philips_hue_bridge_2015_bsb002`, `bsb002`).
fn product_names(model: &str) -> Vec<String> {
    let mut out = Vec::new();
    let whole = slug(model);
    if !whole.is_empty() {
        out.push(whole);
    }
    for word in model.split_whitespace() {
        let w = slug(word);
        if w.bytes().any(|b| b.is_ascii_digit()) && w.bytes().any(|b| b.is_ascii_alphabetic()) && !out.contains(&w) {
            out.push(w);
        }
    }
    out
}

/// The firmware version of a firmware string, normalised.
pub(crate) fn firmware_version(firmware: &str) -> Option<String> {
    let found = VERSION.as_ref()?.find(firmware)?;
    normalise(found.as_str())
}

pub fn candidate(vendor: &str, model: &str, firmware: &str) -> Result<Candidate, &'static str> {
    let (vendors, os_products) = vendor_names(vendor);
    if vendors.is_empty() {
        return Err(UNKNOWN_DEVICE);
    }
    let products = product_names(model);
    let version = firmware_version(firmware);
    let pairs = |names: Vec<String>| -> Vec<(String, String)> { vendors.iter().flat_map(|v| names.iter().map(move |p| (v.clone(), p.clone()))).collect() };
    match version {
        Some(version) => {
            let mut names: Vec<String> = products.iter().map(|p| format!("{p}_firmware")).collect();
            names.extend(products.iter().cloned());
            names.extend(os_products.iter().map(|p| p.to_string()));
            if names.is_empty() {
                return Err(UNKNOWN_DEVICE);
            }
            Ok(Candidate { part: "o", pairs: pairs(names), version, scheme: Scheme::Generic })
        }
        None if products.is_empty() => Err(if firmware.trim().is_empty() { UNKNOWN_DEVICE } else { NO_VERSION }),
        // the product is known, its version is not: the hardware, every version ("probable")
        None => Ok(Candidate { part: "h", pairs: pairs(products), version: String::new(), scheme: Scheme::Generic }),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn firmware_gives_part_o_with_the_model_firmware_first() {
        let c = candidate("Hikvision", "DS-2CD2032-I", "V5.4.5 build 170124").unwrap();
        assert_eq!((c.part, c.version.as_str()), ("o", "5.4.5"));
        assert_eq!(c.pairs[0], ("hikvision".into(), "ds-2cd2032-i_firmware".into()));
        assert!(c.pairs.contains(&("hikvision".into(), "ds-2cd2032-i".into())));
    }

    #[test]
    fn vendor_operating_systems_are_tried_too() {
        let c = candidate("Synology", "DS920+", "DSM 7.1.1-42962").unwrap();
        assert!(c.pairs.contains(&("synology".into(), "diskstation_manager".into())));
        assert_eq!(c.version, "7.1.1");
        let c = candidate("AVM", "FRITZ!Box 7590", "154.07.57").unwrap();
        assert!(c.pairs.contains(&("avm".into(), "fritz!box_7590_firmware".into())));
        assert!(c.pairs.contains(&("avm".into(), "fritz!os".into())));
    }

    #[test]
    fn without_a_version_the_hardware_is_probable() {
        let c = candidate("Philips Hue", "Philips hue bridge 2015 BSB002", "").unwrap();
        assert_eq!((c.part, c.version.as_str()), ("h", ""));
        assert!(c.pairs.contains(&("signify".into(), "bsb002".into())));
        assert!(!c.pairs.iter().any(|(_, p)| p == "2015"));
    }

    #[test]
    fn medical_and_communication_vendors_use_the_nvd_names() {
        let vendors = |shown: &str| {
            let mut names: Vec<String> = Vec::new();
            for (v, _) in candidate(shown, "Model 7", "1.2").unwrap().pairs {
                if !names.contains(&v) {
                    names.push(v);
                }
            }
            names
        };
        assert!(vendors("Dräger").contains(&"draeger".to_string()));
        assert!(vendors("DRÄGERWERK AG").contains(&"draeger".to_string()));
        assert!(vendors("B. Braun Melsungen").contains(&"bbraun".to_string()));
        assert!(vendors("GE HealthCare").contains(&"gehealthcare".to_string()));
        assert!(vendors("Siemens Healthineers").contains(&"siemens".to_string()));
        assert!(vendors("Canon Medical Systems").contains(&"canonmedical".to_string()));
        assert!(vendors("Lantronix").contains(&"lantronix".to_string()));
        // whole words only: Getinge is not GE, Digitus is not Digi, a Canon printer stays Canon
        assert_eq!(vendors("Getinge")[0], "getinge");
        assert_eq!(vendors("Digitus"), ["digitus"]);
        assert_eq!(vendors("Canon"), ["canon"]);
        // the smart-home Philips keeps its two names
        assert_eq!(vendors("Philips"), ["philips", "signify"]);
        // national manufacturers, recognised by name
        assert!(vendors("Löwenstein Medical").contains(&"loewenstein_medical".to_string()));
        assert!(vendors("bioMérieux").contains(&"biomerieux".to_string()));
        assert!(vendors("Werfen").contains(&"werfen".to_string()));
        for known in ["Esaote", "Givas", "Air Liquide Medical Systems", "Sedecal", "Philips Medical", "Lantronix", "DRÄGER"] {
            assert!(is_medical_vendor(known), "{known}");
        }
        for unknown in ["Acme", "Getting Things", "Digitus", ""] {
            assert!(!is_medical_vendor(unknown), "{unknown}");
        }
    }

    fn list_vendors(shown: &str) -> Vec<String> {
        let mut names: Vec<String> = Vec::new();
        for (v, _) in candidate(shown, "Model 7", "1.2").unwrap().pairs {
            if !names.contains(&v) {
                names.push(v);
            }
        }
        names
    }

    #[test]
    fn industrial_vendors_use_the_nvd_names() {
        for (shown, nvd) in [
            ("Siemens AG", "siemens"),
            ("Rockwell Automation", "rockwellautomation"),
            ("Allen-Bradley", "rockwellautomation"),
            ("Schneider Electric", "schneider-electric"),
            ("Schneider", "schneider-electric"),
            ("ABB", "abb"),
            ("OMRON Corporation", "omron"),
            ("Beckhoff Automation", "beckhoff"),
            ("Phoenix Contact", "phoenixcontact"),
            ("WAGO Kontakttechnik GmbH", "wago"),
            ("Mitsubishi Electric", "mitsubishielectric"),
            ("B&R Industrial Automation", "br-automation"),
            ("Pilz GmbH", "pilz"),
            ("SICK AG", "sick"),
            ("Festo", "festo"),
            ("Bosch Rexroth AG", "boschrexroth"),
            ("Lenze", "lenze"),
            ("SEW-EURODRIVE", "sew-eurodrive"),
            ("KUKA", "kuka"),
            ("FANUC", "fanuc"),
            ("Yaskawa", "yaskawa"),
            ("Hirschmann Automation", "belden"),
            ("Belden", "hirschmann"),
            ("Moxa", "moxa"),
            ("HMS Industrial Networks", "hms-networks"),
            ("Weidmüller", "weidmueller"),
            ("Turck", "turck"),
            ("ifm electronic", "ifm"),
            ("Keyence", "keyence"),
            ("Cognex", "cognex"),
            ("Datalogic", "datalogic"),
            ("Circutor", "circutor"),
            ("Legrand", "legrand"),
        ] {
            assert!(list_vendors(shown).contains(&nvd.to_string()), "{shown} -> {nvd}: {:?}", list_vendors(shown));
            assert!(is_known_vendor(shown), "{shown}");
        }
        // the longest name wins, and the older tables keep their entries
        assert_eq!(list_vendors("Bosch Rexroth")[0], "boschrexroth");
        assert_eq!(list_vendors("Bosch")[0], "bsh", "the home appliance entry stays");
        assert_eq!(list_vendors("Siemens Healthineers"), ["siemens", "siemens-healthineers", "siemens_healthineers"]);
        // whole words only
        assert_eq!(list_vendors("Sickbay Systems"), ["sickbay"]);
        assert_eq!(list_vendors("Abbott"), ["abbott"], "the medical Abbott is not ABB");
        assert!(!is_known_vendor("Sickbay Systems") && !is_known_vendor("Acme") && !is_known_vendor(""));
    }

    #[test]
    fn logistics_and_office_vendors_use_the_nvd_names() {
        for (shown, nvd) in [
            ("Zebra Technologies", "zebra"),
            ("Honeywell", "honeywell"),
            ("Intermec", "intermec"),
            ("Datalogic", "datalogic"),
            ("SATO", "sato"),
            ("Yealink", "yealink"),
            ("Poly", "poly"),
            ("Polycom", "polycom"),
            ("Cisco Systems", "cisco"),
            ("Snom", "snom"),
            ("Grandstream", "grandstream"),
            ("Gigaset", "gigaset"),
            ("Auerswald", "auerswald"),
            ("AVM", "avm"),
            ("Alcatel-Lucent Enterprise", "al-enterprise"),
            ("Mitel", "mitel"),
            ("Ubiquiti", "ubnt"),
            ("Ubiquiti", "ui"),
            ("Aruba", "arubanetworks"),
            ("Ruckus Wireless", "ruckuswireless"),
            ("TP-Link", "tp-link"),
            ("Synology", "synology"),
            ("QNAP", "qnap"),
            ("HID Global", "hidglobal"),
            ("Axis Communications", "axis"),
            ("Paxton", "paxton-access"),
            ("Urmet", "urmet"),
            ("BTicino", "bticino"),
            ("Fermax", "fermax"),
            ("Epson", "epson"),
            ("Barco", "barco"),
            ("Logitech", "logitech"),
            ("Crestron", "crestron"),
            ("HP", "hp"),
            ("Canon", "canon"),
            ("Ricoh", "ricoh"),
            ("Kyocera", "kyocera"),
            ("Lexmark", "lexmark"),
            ("Brother", "brother"),
            ("Olivetti", "olivetti"),
            ("Sagemcom", "sagemcom"),
        ] {
            assert!(list_vendors(shown).contains(&nvd.to_string()), "{shown} -> {nvd}: {:?}", list_vendors(shown));
            assert!(is_known_vendor(shown), "{shown}");
        }
        // vendors the lists may not hold at all are still known by name
        for known in ["Jungheinrich", "STILL GmbH", "Linde Material Handling", "Toyota Material Handling", "Bizerba", "cab Produkttechnik", "TSC", "Bixolon", "Impinj", "Kathrein", "Feig Electronic", "Mettler-Toledo", "Comelit"] {
            assert!(is_known_vendor(known), "{known}");
        }
        // whole words only: Cabletron is not cab, Hideaway is not HID, Polytech is not Poly
        assert_eq!(list_vendors("Cabletron"), ["cabletron"]);
        assert_eq!(list_vendors("Hideaway"), ["hideaway"]);
        assert_eq!(list_vendors("Polytech"), ["polytech"]);
        // the operating systems of the older table are still tried
        assert!(candidate("Synology", "DS920+", "DSM 7.1.1").unwrap().pairs.contains(&("synology".into(), "diskstation_manager".into())));
    }

    #[test]
    fn nothing_to_look_up_is_not_identified() {
        assert_eq!(candidate("", "Model X", "1.0"), Err(UNKNOWN_DEVICE));
        assert_eq!(candidate("Samsung", "", ""), Err(UNKNOWN_DEVICE));
        assert_eq!(candidate("Samsung", "", "build abc"), Err(NO_VERSION));
        assert_eq!(candidate("Acme Gadgets Ltd", "Widget 3", "2.1").unwrap().pairs[0], ("acme".into(), "widget_3_firmware".into()));
    }
}
