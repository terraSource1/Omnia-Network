// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Salvatore Lombardo (TerraSource)
//! The kind of a recognised device (session 19e): the key of its device type in a sector catalogue
//! (`backend/rules/<sector>_template.json`, `equipment[].key`), so the scan results can suggest the
//! type and a department whose area fits. Like the category it is a label from fixed rules, never
//! an action: nothing is registered, assigned or created from it.
//!
//! Also here: whether an industrial device is proposed for the OT inventory (`ot_assets`). A
//! device classified `industrial` inside an industrial network is proposed, never added by itself;
//! an Admin adds it (`POST /api/iot/devices/:mac/ot-inventory`, through `ot_assets::add_discovered`).

use super::rules::{INDUSTRIAL, MEDICAL};
use regex::Regex;
use serde_json::Value;
use sqlx::SqlitePool;
use std::collections::HashSet;
use std::sync::LazyLock;

/// The sector catalogues a kind can come from (`GET /api/fleet/vertical-presets/<sector>/template`).
pub const SECTORS: [&str; 4] = ["hospital", "logistics", "manufacturing", "corporate"];

/// `(category, kind, sector, pattern)`: the first row of the device's category whose pattern
/// matches the most telling text (model, then the names that counted as evidence, then the vendor)
/// gives the kind. Rows of one category go from the most specific to the most general. Bare
/// abbreviations are fine here: a row only applies once the category is decided by other evidence.
pub const KINDS: &[(&str, &str, &str, &str)] = &[
    // factories
    (INDUSTRIAL, "safety_plc", "manufacturing", r"(?i)\b(pnoz ?m|pss ?4000|guardlogix|f-cpu|151[0-9]f|safety (plc|controller)|samos ?pro)"),
    (INDUSTRIAL, "cnc_controller", "manufacturing", r"(?i)\b(sinumerik|840d|828d|fanuc (series )?(0i|3[012]i)|cnc|heidenhain|tnc ?\d{3}|fagor (8055|8060|8065|8070)|mazatrol|osp-p\d{3})"),
    (INDUSTRIAL, "industrial_robot", "manufacturing", r"(?i)\b(kuka|kr ?c[2-5]|r-30i[ab]|motoman|yrc1000|dx200|irc5|omnicore|robot ?controller|universal robots|ur\d{1,2}e\b|cobot)"),
    (INDUSTRIAL, "hmi_panel", "manufacturing", r"(?i)\b(hmi|simatic (tp|kp|ktp|mtp)|ktp ?\d{3,4}|mtp ?\d{3,4}|tp ?\d{3,4} comfort|panelview|magelis|harmony gt|got ?2\d{3}|nb\d{1,2}w|touch ?panel|operator panel|bediengerät|pannello operatore)"),
    (INDUSTRIAL, "drive", "manufacturing", r"(?i)\b(sinamics|g120|s120|powerflex|altivar|atv ?\d{3}|acs ?\d{3}|movidrive|movimot|movi-?c|vlt|indradrive|frequency (converter|inverter)|frequenzumrichter|variateur|variador|inverter industriale|servo ?drive|vfd)"),
    (INDUSTRIAL, "fixed_code_reader", "manufacturing", r"(?i)\b(dataman|lector ?\d{3}|keyence sr-|sr-\d{4}|matrix ?\d{3}|fixed (mount )?(code|barcode) reader)"),
    (INDUSTRIAL, "vision_system", "manufacturing", r"(?i)\b(in-?sight|vision (system|sensor)|keyence (cv|xg|iv)|smart camera|sick inspector|cognex)"),
    (INDUSTRIAL, "io_link_master", "manufacturing", r"(?i)\b(io-link master|al1\d{3})"),
    (INDUSTRIAL, "remote_io", "manufacturing", r"(?i)\b(et ?200|im ?15[1-5]|750-3\d\d|flex ?i/?o|point ?i/?o|x20 ?bc|ek ?9\d{3}|bk ?9\d{3}|axl f bk|il pn bk|remote i/?o)"),
    (INDUSTRIAL, "industrial_firewall", "manufacturing", r"(?i)\b(mguard|scalance s\d{3}|eagle ?(20|30|40)|tofino|industrial firewall)"),
    (INDUSTRIAL, "remote_access_router", "manufacturing", r"(?i)\b(ewon|cosy ?\d{3}|flexy ?\d{3}|scalance m\d{3}|tosibox|insys icom|teleservice|remote access router)"),
    (INDUSTRIAL, "industrial_access_point", "manufacturing", r"(?i)\b(scalance w|bat ?\d{3}|bat-?r|awk-\d{4}|fl wlan|industrial (wireless|access point))"),
    (INDUSTRIAL, "industrial_switch", "manufacturing", r"(?i)\b(scalance x|mach ?\d{3,4}|grs ?\d{3,4}|rsp ?\d{2}|eds-[a-z0-9]{3}|iks-|stratix|fl switch|industrial (ethernet )?switch|hirschmann)"),
    (INDUSTRIAL, "industrial_gateway", "manufacturing", r"(?i)\b(anybus|mgate|netbiter|protocol (gateway|converter)|modbus gateway|profinet gateway|ixxat)"),
    (INDUSTRIAL, "iiot_gateway", "manufacturing", r"(?i)\b(iot20[45]0|simatic iot|ctrlx core|iiot|edge (gateway|device)|industrial edge|revolution pi|revpi)"),
    (INDUSTRIAL, "scada_server", "manufacturing", r"(?i)\b(scada|wincc|factorytalk|ignition gateway|citect|aveva|wonderware|intouch|zenon|movicon|ifix|cimplicity|kepserver|opc ?ua server)"),
    (INDUSTRIAL, "energy_meter", "manufacturing", r"(?i)\b(sentron|pac ?[34]\d{3}|pm ?5\d{3}\b|powerlogic|iem ?3\d{3}|circutor|cvm|janitza|umg ?\d{3}|diris|countis|energy (meter|analy[sz]er)|power (meter|analy[sz]er)|energiezähler|contatore di energia)"),
    (INDUSTRIAL, "industrial_pc", "manufacturing", r"(?i)\b(simatic (ipc|field ?pg)|ipc ?\d{3}|c6\d{3}|industrial pc|panel pc|box pc|uno-\d{4}|ark-\d{4}|tpc-\d{4})"),
    (INDUSTRIAL, "plc", "manufacturing", r"(?i)\b(s7-?(200|300|400|1200|1500)|simatic|cpu ?1[25]\d\d|(control|compact|micro)?logix|micro8\d\d|modicon|m2[45]\d|m340|m580|melsec|iq-[rf]|fx5u?|sysmac|nj\d{3}|nx1p|cp1[lh]|cx\d{4}|twincat|pfc ?[12]00|750-8\d\d|axc f|plcnext|x20 ?cp|ac500|pm5\d\d\b|plc|sps|automate programmable|aut[óo]mata|programmable (logic )?controller|speicherprogrammierbare)"),
    // warehouses
    (LOGISTICS, "ring_scanner", "logistics", r"(?i)\b(zebra rs\d|rs ?[56]\d{3}|ring ?scanner|8670)"),
    (LOGISTICS, "voice_picking_terminal", "logistics", r"(?i)\b(vocollect|talkman|voice picking|a7[03]0x)"),
    (LOGISTICS, "agv_amr", "logistics", r"(?i)\b(agv|amr|autonomous mobile robot|mir ?\d{3}|mobile industrial robots|ld-\d{2,3}|eks-agv|fahrerlos|navetta)"),
    (LOGISTICS, "forklift_terminal", "logistics", r"(?i)\b(vehicle[- ]mount|vc ?[5-8]\d{1,2}|thor|dlog|dlt-|forklift terminal|staplerterminal|fahrzeugterminal|terminale (muletto|carrello))"),
    (LOGISTICS, "forklift_telematics", "logistics", r"(?i)\b(jungheinrich|still (gmbh|italia|s\.?a\.?s|españa|espana|france)|linde (material handling|mh)|toyota (material handling|industries)|i_site|fleet ?manager|telematic)"),
    (LOGISTICS, "industrial_scale", "logistics", r"(?i)\b(mettler|toledo|ind ?\d{3}|bizerba|scale|waage|bilancia|balance|b[áa]scula|weighing|pesatura)"),
    (LOGISTICS, "rfid_reader", "logistics", r"(?i)\b(impinj|speedway|xarray|xspan|fx ?[79]\d{3}|atr7000|kathrein|feig|obid|rfid)"),
    (LOGISTICS, "barcode_scanner", "logistics", r"(?i)\b(ds ?[2-9]\d{3}|li ?[2-4]\d{3}|gryphon|powerscan|quickscan|heron|xenon|granit|voyager|barcode scanner|handscanner|lettore (barcode|codici))"),
    (LOGISTICS, "handheld_terminal", "logistics", r"(?i)\b(tc ?[2-7]\dx?|mc ?\d{4}|mc ?[2-9]\d|ct ?[3-6]0|ck ?6\d|eda ?\d{2}|cn ?80|memor|skorpio|falcon|joya|dolphin|handheld|mobile computer|terminale portatile|mde|pda)"),
    // printers: label printers belong to the warehouse catalogue, the others to the office
    ("printer", "mobile_printer", "logistics", r"(?i)\b(zq ?\d{3}|qln ?\d{3}|zr ?\d{3}|rp ?[24]\b|spp-r\d{3}|mobile printer|mobiler drucker)"),
    ("printer", "label_printer", "logistics", r"(?i)\b(zt ?\d{3}|zd ?\d{3}|gk ?420|gx ?4[23]0|105sl|xi4|zebra|sato|cl[46]nx|ct4-lx|tsc|ttp-|bixolon|xd5-|xt5-|cab |squix|pm4[2-5]|pc4[2-5]|pd45|label|etikett|etichette|[ée]tiquettes|etiquetas|zpl)"),
    ("printer", "multifunction_printer", "corporate", r"(?i)\b(mfp|mfc-|dcp-|multifunction|multifunzione|multifunktion|imagerunner|imageclass mf|i-sensys mf|ecosys m|taskalfa|bizhub|workcentre|versalink|altalink|im c?\d{3,4}|mp c?\d{3,4}|aficio|officejet|envy|smart tank|ecotank|workforce|pixma|maxify|d-copia|mx-\d{4})"),
    // offices
    ("voip", "ip_pbx", "corporate", r"(?i)\b(pbx|3cx|asterisk|freepbx|auerswald (compact|comtrexx|comander)|comtrexx|wildix|mivoice|omnipcx|centralino|telefonanlage|starface|swyx)"),
    ("voip", "dect_base", "corporate", r"(?i)\b(dect|n[568][17]0|w[5-9]\d ?b|m[3-9]00\b|base station|basisstation|stazione base)"),
    ("router_ap", "firewall", "corporate", r"(?i)\b(firewall|fortigate|fortinet|sophos (xg|sg|xgs|utm)|pfsense|opnsense|sonicwall|watchguard|zywall|securepoint)"),
    ("router_ap", "access_point", "corporate", r"(?i)\b(access point|uap-|u6-|u7-|unifi ap|eap ?\d{3}|omada|aruba|iap-|ruckus|zoneflex|meraki mr|lancom l-|repeater|wi-?fi extender)"),
    ("router_ap", "router", "corporate", r"(?i)\b(router|fritz|gateway|livebox|freebox|vodafone station|speedport|sagemcom|technicolor|archer|edgerouter|dream machine)"),
    ("camera", "nvr", "corporate", r"(?i)\b(nvr|dvr|ds-[79]\d{3}|recorder|videoregistratore)"),
    (ACCESS, "door_intercom", "corporate", r"(?i)\b(intercom|citofon|t(ü|ue)rsprech|door ?(station|phone|entry)|interphone|portero|2n ip|ip verso|ip force|ip style|comelit|urmet|bticino|fermax)"),
    (ACCESS, "time_clock", "corporate", r"(?i)\b(time ?clock|rilevazione presenze|rilevatore presenze|zeiterfassung|pointeuse|reloj (de )?fichar)"),
    (ACCESS, "access_controller", "corporate", r"(?i)\b(controller|vertx|edge evo|mercury|net2 (plus|io)|zutrittskontroll|controllo accessi|contr(ô|o)le d'acc(è|e)s|control de acceso)"),
    (ACCESS, "badge_reader", "corporate", r"(?i)\b(reader|lettore badge|leser|lecteur|lector|iclass|multiclass|signo|badge|hid global|paxton)"),
    (AV, "conference_system", "corporate", r"(?i)\b(clickshare|rally|meetup|room ?kit|webex|poly studio|studio x\d{2}|g7500|teams room|zoom room|conference|konferenz|videoconferen|visioconf|barco)"),
    (AV, "projector_display", "corporate", r"(?i)\b(projector|proiettore|beamer|projecteur|proyector|eb-[a-z0-9]{2,5}|powerlite|display|signage|interactive|whiteboard)"),
    (AV, "av_controller", "corporate", r"(?i)\b(crestron|cp[34]|dmps|extron|amx|netlinx|control processor)"),
    ("computer", "laptop", "corporate", r"(?i)\b(laptop|notebook|macbook|thinkpad|elitebook|probook|latitude|zenbook|vivobook|ideapad|surface (laptop|book|pro)|travelmate|portatile)"),
    ("computer", "desktop_pc", "corporate", r"(?i)\b(desktop|optiplex|prodesk|elitedesk|thinkcentre|imac|mac ?mini|macmini|mac studio|vostro|veriton)"),
    ("phone_tablet", "tablet", "corporate", r"(?i)\b(ipad|tablet|galaxy tab|surface go)"),
];

const LOGISTICS: &str = "logistics";
const ACCESS: &str = "access_control";
const AV: &str = "av_conference";

/// The kind of a category whose devices are all of one kind when no row tells more.
const DEFAULT_KINDS: &[(&str, &str, &str)] = &[
    ("printer", "network_printer", "corporate"),
    ("voip", "voip_phone", "corporate"),
    ("camera", "ip_camera", "corporate"),
    ("nas", "nas", "corporate"),
];

/// The medical kinds (`rules::MEDICAL_KINDS`) that are a device type of the hospital catalogue.
const MEDICAL_KEYS: &[(&str, &str)] = &[
    ("patient_monitor", "patient_monitor"),
    ("ventilator", "ventilator"),
    ("infusion_pump", "infusion_pump"),
    ("lab_analyser", "lab_analyser"),
    ("dialysis", "dialysis_machine"),
    ("workstation", "pacs_workstation"),
];

/// The catalogue a category belongs to when its kind is unknown.
fn default_sector(category: &str) -> Option<&'static str> {
    match category {
        MEDICAL => Some("hospital"),
        INDUSTRIAL => Some("manufacturing"),
        LOGISTICS => Some("logistics"),
        "unknown" => None,
        _ => Some("corporate"),
    }
}

static COMPILED: LazyLock<Vec<(&'static str, &'static str, &'static str, Regex)>> =
    LazyLock::new(|| KINDS.iter().filter_map(|(category, kind, sector, re)| Regex::new(re).ok().map(|re| (*category, *kind, *sector, re))).collect());

/// The kind of a device of `category` from `texts`, the most telling text first.
pub fn kind_of(category: &str, texts: &[&str]) -> Option<&'static str> {
    let rows: Vec<_> = COMPILED.iter().filter(|(c, _, _, _)| *c == category).collect();
    texts
        .iter()
        .filter(|t| !t.is_empty())
        .find_map(|text| rows.iter().find(|(_, _, _, re)| re.is_match(text)).map(|(_, kind, _, _)| *kind))
        .or_else(|| DEFAULT_KINDS.iter().find(|(c, _, _)| *c == category).map(|(_, kind, _)| *kind))
}

/// The kind of a stored device: its model, the names that counted as evidence, its vendor. For a
/// medical device the hospital key of its medical kind, when the catalogue has one.
pub fn kind(category: &str, vendor: &str, model: &str, evidence_json: &str) -> Option<&'static str> {
    if category == MEDICAL {
        let medical = super::classify::medical_kind(category, vendor, model, evidence_json)?;
        return MEDICAL_KEYS.iter().find(|(m, _)| *m == medical).map(|(_, key)| *key);
    }
    let evidence: Vec<Value> = serde_json::from_str(evidence_json).unwrap_or_default();
    let mut texts = vec![model];
    texts.extend(evidence.iter().filter_map(|used| used["value"].as_str()));
    texts.push(vendor);
    kind_of(category, &texts)
}

/// The sector catalogue to look the kind up in: the one of its row, else the category's.
pub fn sector(category: &str, kind: Option<&str>) -> Option<&'static str> {
    let from_row = kind.and_then(|k| COMPILED.iter().find(|(c, row_kind, _, _)| *c == category && *row_kind == k).map(|(_, _, sector, _)| *sector));
    let from_default = kind.and_then(|k| DEFAULT_KINDS.iter().find(|(c, row_kind, _)| *c == category && *row_kind == k).map(|(_, _, sector)| *sector));
    from_row.or(from_default).or_else(|| default_sector(category))
}

/// The industrial networks an Admin declared (the sensitive networks of kind `industrial`).
pub struct IndustrialNetworks(crate::sensitive_networks::SensitiveNets);

impl IndustrialNetworks {
    /// Whether `ip` lies in one of them.
    pub fn contains(&self, ip: &str) -> bool {
        self.0.is_industrial(ip)
    }
}

/// The industrial networks of this install, read once per request.
pub async fn industrial_networks(pool: &SqlitePool) -> IndustrialNetworks {
    IndustrialNetworks(crate::sensitive_networks::load(pool).await)
}

/// The addresses already in the OT inventory (empty while the table does not exist).
pub async fn ot_listed(pool: &SqlitePool) -> HashSet<String> {
    sqlx::query_scalar::<_, String>("SELECT ip FROM ot_assets").fetch_all(pool).await.unwrap_or_default().into_iter().collect()
}

/// A device's place in the OT inventory: `listed` when its address is there, `proposed` when it
/// is `industrial` inside an industrial network and not yet there, else none.
pub fn ot_inventory(category: &str, ip: &str, networks: &IndustrialNetworks, listed: &HashSet<String>) -> Option<&'static str> {
    if listed.contains(ip) {
        Some("listed")
    } else if category == INDUSTRIAL && networks.contains(ip) {
        Some("proposed")
    } else {
        None
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn every_pattern_compiles_and_names_a_known_category_and_sector() {
        assert_eq!(COMPILED.len(), KINDS.len());
        for (category, kind, sector, _) in KINDS {
            assert!(crate::iot::CATEGORIES.contains(category), "{kind}");
            assert!(SECTORS.contains(sector), "{kind}");
        }
        for (category, _, sector) in DEFAULT_KINDS {
            assert!(crate::iot::CATEGORIES.contains(category) && SECTORS.contains(sector));
        }
        let mut keys: Vec<(&str, &str)> = KINDS.iter().map(|(c, k, _, _)| (*c, *k)).collect();
        keys.sort();
        keys.dedup();
        assert_eq!(keys.len(), KINDS.len(), "a kind is listed once per category");
    }

    #[test]
    fn the_most_telling_text_decides_the_kind() {
        assert_eq!(kind_of(INDUSTRIAL, &["SIMATIC S7-1500", "Siemens"]), Some("plc"));
        assert_eq!(kind_of(INDUSTRIAL, &["SINAMICS G120", "Siemens"]), Some("drive"));
        assert_eq!(kind_of(INDUSTRIAL, &["", "Hirschmann"]), Some("industrial_switch"));
        assert_eq!(kind_of(INDUSTRIAL, &["", "Beckhoff"]), None, "a maker of many kinds says nothing");
        assert_eq!(kind_of("printer", &["ZT410", "Zebra"]), Some("label_printer"));
        assert_eq!(kind_of("printer", &["LaserJet Pro"]), Some("network_printer"));
        assert_eq!(kind_of("computer", &["MacBook Pro"]), Some("laptop"));
        assert_eq!(kind_of("computer", &[]), None);
        assert_eq!(kind_of("unknown", &["SIMATIC S7-1500"]), None);
    }

    #[test]
    fn sectors_follow_the_kind_then_the_category() {
        assert_eq!(sector("printer", Some("label_printer")), Some("logistics"));
        assert_eq!(sector("printer", Some("network_printer")), Some("corporate"));
        assert_eq!(sector(INDUSTRIAL, None), Some("manufacturing"));
        assert_eq!(sector("medical", Some("patient_monitor")), Some("hospital"));
        assert_eq!(sector("unknown", None), None);
    }

    #[test]
    fn only_an_industrial_device_inside_an_industrial_network_is_proposed() {
        use crate::sensitive_networks::{Kind, SensitiveNets};
        let none = IndustrialNetworks(SensitiveNets::default());
        let listed: HashSet<String> = ["10.0.0.5".to_string()].into();
        assert_eq!(ot_inventory(INDUSTRIAL, "10.0.0.5", &none, &listed), Some("listed"));
        assert_eq!(ot_inventory(INDUSTRIAL, "10.0.0.6", &none, &listed), None, "no industrial network declared");
        assert_eq!(ot_inventory("camera", "10.0.0.6", &none, &listed), None);
        let factory = IndustrialNetworks(SensitiveNets::of(Kind::Industrial, &["10.0.0.0/24"]));
        assert!(ot_inventory(INDUSTRIAL, "10.0.0.6", &factory, &listed).is_some(), "industrial device inside an industrial network is proposed");
        assert_eq!(ot_inventory("camera", "10.0.0.6", &factory, &listed), None, "only industrial devices");
        let ward = IndustrialNetworks(SensitiveNets::of(Kind::Medical, &["10.0.0.0/24"]));
        assert_eq!(ot_inventory(INDUSTRIAL, "10.0.0.6", &ward, &listed), None, "a medical range is not industrial");
    }
}
