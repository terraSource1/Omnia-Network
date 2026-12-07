// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Salvatore Lombardo (TerraSource)
//! The fixed rule tables of Omnia IoT: evidence key + pattern -> category / vendor / model / firmware,
//! each with a weight. No learning, no model: a device is what these tables say, with a confidence
//! that is the sum of the weights that agree (capped at 100) and the list of the evidence used.
//!
//! Every value matched here comes from the device itself (attacker data, already cleaned and capped
//! by `evidence::clean`). The tables only label a device; a label never decides an action alone.
//! The OUI vendor and the hostname are weak evidence: together they never add more than `WEAK_CAP`.

use super::evidence::{HTTP, MDNS, SSDP, TLS, UPNP};
use regex::Regex;
use std::sync::LazyLock;

/// Pseudo sources of the weak evidence (not probe answers: the OUI table and the scan's hostname).
pub const WEAK_OUI: &str = "oui";
pub const WEAK_HOSTNAME: &str = "hostname";
/// Pseudo source of the SNMP identity of a device an Admin monitors (`snmp_devices.sys_descr`,
/// `sys_object_id`): not a probe of the classifier, what the SNMP poller already read. Keys
/// `sys_descr` and `sys_object_id`. It is what the device says about itself: strong evidence.
pub const SNMP: &str = "snmp";
/// Most the weak evidence may add to a confidence.
pub const WEAK_CAP: u32 = 25;
/// Least score for a category other than `unknown`.
pub const MIN_CATEGORY_SCORE: u32 = 10;
/// Weight of a brand found in a probe answer (scaled by `key_strength`); its implied category gets half.
pub const BRAND_WEIGHT: u32 = 30;
/// Weight of a brand in the OUI vendor and in the hostname (weak evidence).
pub const BRAND_WEIGHT_OUI: u32 = 10;
pub const BRAND_WEIGHT_HOSTNAME: u32 = 5;
/// Weight of a product keyword in the hostname (weak evidence).
pub const HOSTNAME_CATEGORY_WEIGHT: u32 = 5;
/// What the OUI of a maker that builds only medical devices adds to the category `medical`: enough
/// for the label by itself (`MIN_CATEGORY_SCORE`), because medical devices rarely answer a probe and
/// none is sent inside medical networks. It stays weak evidence: the confidence is capped by
/// `WEAK_CAP`, and the label only proposes a biomedical card to a person.
pub const MEDICAL_OUI_CATEGORY_WEIGHT: u32 = 10;
/// The same for the makers of industrial automation only (Beckhoff, WAGO, Pilz...): PLCs answer no
/// probe and none is sent inside industrial networks. Weak evidence, capped by `WEAK_CAP`.
pub const INDUSTRIAL_OUI_CATEGORY_WEIGHT: u32 = 10;

/// The category of medical devices (`iot::CATEGORIES`).
pub const MEDICAL: &str = "medical";
/// The category of industrial devices (session 19e): PLCs, drives, HMIs, robots, OT network gear.
pub const INDUSTRIAL: &str = "industrial";
/// The categories the weak evidence alone may give (the OUI weights below): the devices of
/// medical and industrial networks, where no probe is ever sent. Only makers that build nothing
/// else imply one of them (a maker of many things implies no category).
pub const OUI_ONLY_CATEGORIES: [&str; 2] = [MEDICAL, INDUSTRIAL];

/// One row of the category table: `(source, key)` pairs + pattern -> category (and maybe a vendor).
/// A rule counts once per device, with its weight scaled by the strongest key it matched.
pub struct Rule {
    pub id: &'static str,
    pub keys: &'static [(&'static str, &'static str)],
    pub pattern: &'static str,
    pub category: &'static str,
    pub vendor: Option<&'static str>,
    pub weight: u32,
}

/// How much a key is worth, in percent of a rule's weight: what the device reports as its model
/// counts fully, a name its owner chose counts half.
pub fn key_strength(source: &str, key: &str) -> u32 {
    match (source, key) {
        (UPNP, "manufacturer" | "model_name" | "model_number" | "device_type") => 100,
        (UPNP, "model_description") => 80,
        (UPNP, "friendly_name") => 50,
        (MDNS, "service" | "md" | "model" | "ty" | "manufacturer") => 100,
        (MDNS, "fn" | "instance") => 50,
        (HTTP, "server") => 100,
        (HTTP, "title") => 80,
        (TLS, "subject_o") => 100,
        (TLS, "issuer_o" | "subject_cn") => 60,
        (SSDP, "st") => 100,
        (SSDP, "server" | "usn") => 80,
        (WEAK_OUI | WEAK_HOSTNAME, _) => 100,
        (SNMP, "sys_descr") => 100,
        _ => 0,
    }
}

/// Keys that may carry a brand name.
pub const NAME_KEYS: &[(&str, &str)] = &[
    (UPNP, "manufacturer"),
    (UPNP, "model_name"),
    (UPNP, "model_number"),
    (UPNP, "model_description"),
    (UPNP, "friendly_name"),
    (UPNP, "device_type"),
    (MDNS, "manufacturer"),
    (MDNS, "md"),
    (MDNS, "model"),
    (MDNS, "ty"),
    (MDNS, "fn"),
    (MDNS, "instance"),
    (HTTP, "server"),
    (HTTP, "title"),
    (TLS, "subject_o"),
    (TLS, "issuer_o"),
    (TLS, "subject_cn"),
    (SSDP, "server"),
    (SSDP, "st"),
    (SSDP, "usn"),
    (SNMP, "sys_descr"),
];
/// Keys that may carry a product name.
const MODEL_KEYS: &[(&str, &str)] = &[
    (UPNP, "model_name"),
    (UPNP, "model_number"),
    (UPNP, "model_description"),
    (UPNP, "friendly_name"),
    (MDNS, "md"),
    (MDNS, "model"),
    (MDNS, "ty"),
    (MDNS, "fn"),
    (MDNS, "instance"),
    (HTTP, "title"),
    (HTTP, "server"),
    (SNMP, "sys_descr"),
];
const TYPE_KEYS: &[(&str, &str)] = &[(UPNP, "device_type"), (SSDP, "st"), (SSDP, "usn")];
const SERVICE_KEYS: &[(&str, &str)] = &[(MDNS, "service")];
const SERVER_KEYS: &[(&str, &str)] = &[(HTTP, "server"), (SSDP, "server")];

/// Brands: (vendor shown, pattern, the category all its network products have, if any). A brand
/// that also makes phones or PCs (Samsung, LG, Apple, Google, Amazon, HP, Sony...) implies none.
pub const BRANDS: &[(&str, &str, Option<&str>)] = &[
    ("Samsung", r"(?i)\bsamsung\b", None),
    ("LG", r"(?i)\b(lg electronics|lge|lg webos)\b", None),
    ("Bosch/Siemens Home Connect", r"(?i)\b(bsh|home ?connect|bosch|siemens hausger)", Some("smart_appliance")),
    ("Miele", r"(?i)\bmiele\b", Some("smart_appliance")),
    ("Whirlpool", r"(?i)\bwhirlpool\b", Some("smart_appliance")),
    ("Xiaomi", r"(?i)\b(xiaomi|mi home|mijia|yeelight|roborock)\b", None),
    ("Tuya", r"(?i)\b(tuya|smart ?life)\b", Some("smart_plug_light")),
    ("Shelly", r"(?i)\b(shelly|allterco)", Some("smart_plug_light")),
    ("Sonoff", r"(?i)\b(sonoff|itead|ewelink)", Some("smart_plug_light")),
    ("Philips Hue", r"(?i)\b(philips hue|hue bridge|signify|philips lighting)\b", Some("smart_plug_light")),
    ("IKEA", r"(?i)\b(ikea|tradfri|dirigera)\b", Some("hub")),
    ("Amazon", r"(?i)\b(amazon|echo dot|kindle|fire ?tv)\b", None),
    ("Google", r"(?i)\b(google|chromecast|nest)\b", None),
    ("Apple", r"(?i)\b(apple|airport|homepod|appletv)\b|\b(macbook|imac|macmini|macpro|iphone|ipad)", None),
    ("Sonos", r"(?i)\bsonos\b", Some("speaker")),
    ("Hikvision", r"(?i)\b(hikvision|hik-?connect|dnvrs-webs)", Some("camera")),
    ("Dahua", r"(?i)\b(dahua|imou)\b", Some("camera")),
    ("Reolink", r"(?i)\breolink\b", Some("camera")),
    ("TP-Link", r"(?i)\b(tp-?link|tapo|kasa)\b", None),
    ("Ubiquiti", r"(?i)\b(ubiquiti|unifi|ubnt)\b", Some("router_ap")),
    ("AVM", r"(?i)\b(avm|fritz!?\s?box|fritz!?\s?repeater|fritz!?\s?os)", Some("router_ap")),
    ("Synology", r"(?i)\b(synology|diskstation|rackstation)\b", Some("nas")),
    ("QNAP", r"(?i)\bqnap\b", Some("nas")),
    ("HP", r"(?i)\b(hp|hewlett[- ]packard)\b", None),
    ("Brother", r"(?i)\bbrother\b", Some("printer")),
    ("Epson", r"(?i)\b(epson|seiko epson)\b", Some("printer")),
    ("Canon", r"(?i)\bcanon\b", Some("printer")),
    ("Sony", r"(?i)\b(sony|playstation|bravia)\b", None),
    ("Microsoft", r"(?i)\b(microsoft|xbox)\b", None),
    ("Nintendo", r"(?i)\bnintendo\b", Some("game_console")),
    ("Yealink", r"(?i)\byealink\b", Some("voip")),
    ("Grandstream", r"(?i)\bgrandstream\b", Some("voip")),
    ("Snom", r"(?i)\bsnom\b", Some("voip")),
    // Makers of medical devices (session 19b). A maker that also sells other network products
    // (Philips, Siemens, GE, Canon, Fujifilm, Olympus) counts only under its medical company name,
    // and one whose name is also a surname or a common word (Baxter, Abbott, Schiller, Zoll, Storz)
    // only with its company form.
    ("GE HealthCare", r"(?i)\b(ge ?healthcare|ge medical systems|general electric medical)", Some(MEDICAL)),
    ("Philips Healthcare", r"(?i)\bphilips (medical systems|healthcare|medizin ?systeme|patient monitoring)", Some(MEDICAL)),
    ("Dräger", r"(?i)\bdr(ä|ae|a)ger", Some(MEDICAL)),
    ("Mindray", r"(?i)\bmindray\b", Some(MEDICAL)),
    ("Siemens Healthineers", r"(?i)\bsiemens (healthineers|healthcare|medical)", Some(MEDICAL)),
    ("B. Braun", r"(?i)\bb\.?\s?braun\b", Some(MEDICAL)),
    ("Fresenius", r"(?i)\bfresenius\b", Some(MEDICAL)),
    ("Baxter", r"(?i)\bbaxter (international|healthcare|medical)|\b(hill-?rom|welch allyn|gambro)\b", Some(MEDICAL)),
    ("Nihon Kohden", r"(?i)\bnihon kohden\b", Some(MEDICAL)),
    ("Hamilton Medical", r"(?i)\bhamilton medical\b", Some(MEDICAL)),
    ("Getinge", r"(?i)\b(getinge|maquet)\b", Some(MEDICAL)),
    ("Zoll", r"(?i)\bzoll (medical|circulation|data)", Some(MEDICAL)),
    ("Stryker", r"(?i)\bstryker\b", Some(MEDICAL)),
    ("Carestream", r"(?i)\bcarestream\b", Some(MEDICAL)),
    ("Canon Medical", r"(?i)\b(canon|toshiba) medical\b", Some(MEDICAL)),
    ("Fujifilm Healthcare", r"(?i)\bfujifilm (healthcare|medical|sonosite)|\bsonosite\b", Some(MEDICAL)),
    ("Olympus Medical", r"(?i)\bolympus (medical|winter)", Some(MEDICAL)),
    ("Karl Storz", r"(?i)\bkarl storz\b", Some(MEDICAL)),
    ("BD", r"(?i)\b(becton,? dickinson|carefusion|bd alaris)\b", Some(MEDICAL)),
    ("ICU Medical", r"(?i)\bicu medical\b", Some(MEDICAL)),
    ("Roche Diagnostics", r"(?i)\broche (diagnostics|diabetes)", Some(MEDICAL)),
    ("Abbott", r"(?i)\babbott (laboratories|diagnostics|diabetes|point of care|medical|gmbh)", Some(MEDICAL)),
    ("Sysmex", r"(?i)\bsysmex\b", Some(MEDICAL)),
    ("Beckman Coulter", r"(?i)\bbeckman coulter\b", Some(MEDICAL)),
    ("Esaote", r"(?i)\besaote\b", Some(MEDICAL)),
    ("Ziehm", r"(?i)\bziehm\b", Some(MEDICAL)),
    ("Löwenstein Medical", r"(?i)\bl(ö|oe|o)wenstein medical|\bweinmann (medical|emergency)", Some(MEDICAL)),
    ("Schiller", r"(?i)\bschiller (ag|medical|medizintechnik)\b", Some(MEDICAL)),
    ("bioMérieux", r"(?i)\bbiom[ée]rieux\b", Some(MEDICAL)),
    ("Sebia", r"(?i)\bsebia\b", Some(MEDICAL)),
    ("Stago", r"(?i)\bstago\b", Some(MEDICAL)),
    ("Werfen", r"(?i)\b(werfen|instrumentation laboratory)\b", Some(MEDICAL)),
    ("Sedecal", r"(?i)\bsedecal\b", Some(MEDICAL)),
    // Serial-to-network converters often sit in front of a medical device, but the same boxes run
    // in factories and offices: the maker is named, the category is left to other evidence.
    ("Lantronix", r"(?i)\blantronix\b", None),
    ("Moxa", r"(?i)\bmoxa\b", None),
    ("Digi", r"(?i)\bdigi (international|connect|one)\b", None),
    ("Silex", r"(?i)\bsilex (technology|america)", None),
    // Makers of industrial automation (session 19e), with the makers common in Italy, the DACH
    // countries, France and Spain. Only makers that build nothing else imply `industrial`; a maker
    // whose name is also a word or a surname (SICK, Pilz, Schneider, ifm, B&R) counts only in its
    // company form, and a maker with home or office lines (Mitsubishi Electric air conditioners,
    // Legrand, Honeywell, Advantech) is named without a category.
    ("Siemens", r"(?i)\bsiemens\b", Some(INDUSTRIAL)),
    ("Rockwell Automation", r"(?i)\b(rockwell automation|allen[- ]?bradley)\b", Some(INDUSTRIAL)),
    ("Schneider Electric", r"(?i)\b(schneider (electric|automation)|modicon|telemecanique)\b", Some(INDUSTRIAL)),
    ("ABB", r"(?i)\babb\b", Some(INDUSTRIAL)),
    ("Omron", r"(?i)\bomron\b", Some(INDUSTRIAL)),
    ("Beckhoff", r"(?i)\bbeckhoff\b", Some(INDUSTRIAL)),
    ("Phoenix Contact", r"(?i)\bphoenix ?contact\b", Some(INDUSTRIAL)),
    ("WAGO", r"(?i)\bwago\b", Some(INDUSTRIAL)),
    ("Mitsubishi Electric", r"(?i)\bmitsubishi electric\b", None),
    ("B&R", r"(?i)\bb ?& ?r (industrial|industrie|automation)|\bbr-automation\b", Some(INDUSTRIAL)),
    ("Pilz", r"(?i)\bpilz (gmbh|ag|automation|italia|france|ib[ée]rica|schweiz)", Some(INDUSTRIAL)),
    ("SICK", r"(?i)\bsick (ag|gmbh|sensor intelligence|vertriebs)", Some(INDUSTRIAL)),
    ("Festo", r"(?i)\bfesto\b", Some(INDUSTRIAL)),
    ("Bosch Rexroth", r"(?i)\b(bosch )?rexroth\b", Some(INDUSTRIAL)),
    ("Lenze", r"(?i)\blenze\b", Some(INDUSTRIAL)),
    ("SEW-Eurodrive", r"(?i)\bsew[- ]?(eurodrive|usocome)\b", Some(INDUSTRIAL)),
    ("KUKA", r"(?i)\bkuka\b", Some(INDUSTRIAL)),
    ("FANUC", r"(?i)\bfanuc\b", Some(INDUSTRIAL)),
    ("Yaskawa", r"(?i)\byaskawa\b", Some(INDUSTRIAL)),
    ("Hirschmann", r"(?i)\b(hirschmann|belden)\b", Some(INDUSTRIAL)),
    ("HMS Networks", r"(?i)\b(hms (industrial )?networks|anybus|ixxat|ewon)\b", Some(INDUSTRIAL)),
    ("Weidmüller", r"(?i)\bweidm(ü|ue|u)ller\b", Some(INDUSTRIAL)),
    ("Turck", r"(?i)\bturck\b", Some(INDUSTRIAL)),
    ("ifm", r"(?i)\bifm (electronic|efector|ecomatic|prover)", Some(INDUSTRIAL)),
    ("Keyence", r"(?i)\bkeyence\b", Some(INDUSTRIAL)),
    ("Cognex", r"(?i)\bcognex\b", Some(INDUSTRIAL)),
    ("Circutor", r"(?i)\bcircutor\b", Some(INDUSTRIAL)),
    ("Fagor Automation", r"(?i)\bfagor (automation|arrasate)", Some(INDUSTRIAL)),
    ("Legrand", r"(?i)\blegrand\b", None),
    ("Yokogawa", r"(?i)\byokogawa\b", Some(INDUSTRIAL)),
    ("Red Lion", r"(?i)\bred lion controls\b", Some(INDUSTRIAL)),
    ("Balluff", r"(?i)\bballuff\b", Some(INDUSTRIAL)),
    ("Murrelektronik", r"(?i)\bmurrelektronik\b", Some(INDUSTRIAL)),
    // Logistics: mobile computers, scanners, label printers, forklifts, scales, RFID. Zebra, SATO,
    // Still, Linde, Toyota, TSC and cab are words or makers of other things: company forms only.
    ("Zebra", r"(?i)\bzebra (technologies|zt|zd|zq|zr|gk|gx|tc|mc|wt|et|ds|li|vc|fx)|\b(zebranet|link-os)\b", Some("logistics")),
    ("Honeywell", r"(?i)\bhoneywell\b", None),
    ("Intermec", r"(?i)\bintermec\b", Some("logistics")),
    ("Datalogic", r"(?i)\bdatalogic\b", Some("logistics")),
    ("SATO", r"(?i)\bsato (corporation|holdings|europe|america|auto-?id|iberia|italia|deutschland|france)", Some("printer")),
    ("TSC", r"(?i)\btsc (auto ?id|printronix)", Some("printer")),
    ("Bixolon", r"(?i)\bbixolon\b", Some("printer")),
    ("cab", r"(?i)\bcab[- ](produkttechnik|technology)", Some("printer")),
    ("Jungheinrich", r"(?i)\bjungheinrich\b", Some("logistics")),
    ("Still", r"(?i)\bstill (gmbh|italia|s\.?a\.?s|españa|espana|france)", Some("logistics")),
    ("Linde Material Handling", r"(?i)\blinde (material handling|mh)\b", Some("logistics")),
    ("Toyota Material Handling", r"(?i)\btoyota (material handling|industries)", Some("logistics")),
    ("Mettler-Toledo", r"(?i)\bmettler[- ]?toledo\b", Some("logistics")),
    ("Bizerba", r"(?i)\bbizerba\b", Some("logistics")),
    ("Impinj", r"(?i)\bimpinj\b", Some("logistics")),
    ("Kathrein", r"(?i)\bkathrein (solutions|rfid)", Some("logistics")),
    ("Feig", r"(?i)\bfeig electronic", Some("logistics")),
    ("Advantech", r"(?i)\badvantech\b", None),
    ("DLoG", r"(?i)\b(advantech[- ])?dlog\b", Some("logistics")),
    // Offices and campus. Words and surnames again only in their company form (Poly, Aruba,
    // Ruckus, HID, Axis, Paxton, Kyocera phones vs Kyocera printers).
    ("Poly", r"(?i)\b(polycom|poly (inc|studio|trio|ccx|vvx|edge|sync))\b", Some("voip")),
    ("Cisco", r"(?i)\bcisco\b", None),
    ("Gigaset", r"(?i)\bgigaset\b", Some("voip")),
    ("Auerswald", r"(?i)\bauerswald\b", Some("voip")),
    ("Alcatel-Lucent Enterprise", r"(?i)\balcatel[- ]lucent( enterprise)?\b|\bale international\b", None),
    ("Mitel", r"(?i)\bmitel\b", Some("voip")),
    ("Aruba", r"(?i)\baruba (networks|instant|os|central)|\baruba, a hewlett|\barubanetworks\b", Some("router_ap")),
    ("Ruckus", r"(?i)\bruckus (wireless|networks|unleashed|smartzone)|\bcommscope ruckus\b", Some("router_ap")),
    ("HID Global", r"(?i)\bhid (global|corporation)\b", Some("access_control")),
    ("Axis", r"(?i)\baxis (communications|[a-z]{1,2}\d{4})", Some("camera")),
    ("Paxton", r"(?i)\bpaxton (access|net2)", Some("access_control")),
    ("Urmet", r"(?i)\burmet\b", Some("access_control")),
    ("Comelit", r"(?i)\bcomelit\b", Some("access_control")),
    ("BTicino", r"(?i)\bbticino\b", Some("access_control")),
    ("Fermax", r"(?i)\bfermax\b", Some("access_control")),
    ("2N", r"(?i)\b2n (telekomunikace|ip )", Some("access_control")),
    ("Barco", r"(?i)\bbarco\b", Some("av_conference")),
    ("Logitech", r"(?i)\blogitech\b", None),
    ("Crestron", r"(?i)\bcrestron\b", Some("av_conference")),
    ("Ricoh", r"(?i)\bricoh\b", Some("printer")),
    ("Kyocera", r"(?i)\bkyocera (document|mita)", Some("printer")),
    ("Lexmark", r"(?i)\blexmark\b", Some("printer")),
    ("Olivetti", r"(?i)\bolivetti\b", Some("printer")),
    ("Sagemcom", r"(?i)\bsagemcom\b", Some("router_ap")),
];

/// SNMP enterprise numbers (`1.3.6.1.4.1.<n>` in sysObjectID) of makers whose numbers are sure:
/// the brand in `BRANDS` they name. Others are left to sysDescr.
pub const SNMP_ENTERPRISES: &[(u32, &str)] = &[(4329, "Siemens"), (8691, "Moxa"), (248, "Hirschmann"), (4346, "Phoenix Contact"), (13576, "WAGO"), (95, "Rockwell Automation")];

/// The brand an SNMP sysObjectID names, if its enterprise number is in `SNMP_ENTERPRISES`.
pub fn snmp_enterprise_brand(object_id: &str) -> Option<&'static str> {
    let rest = object_id.trim().trim_start_matches('.').strip_prefix("1.3.6.1.4.1.")?;
    let number: u32 = rest.split('.').next()?.parse().ok()?;
    SNMP_ENTERPRISES.iter().find(|(n, _)| *n == number).map(|(_, brand)| *brand)
}

/// Product families of industrial automation, as a device names itself (session 19e). Bare
/// abbreviations that mean other things on an office network ("PLC" is also a powerline adapter
/// in Italy, "HMI", "SPS") are left to the hostname, where they are weak evidence.
pub const INDUSTRIAL_PRODUCTS: &str = r"(?i)\b(simatic|s7-?(200|300|400|1200|1500)|et ?200|sinamics|sinumerik|scalance|controllogix|compactlogix|micrologix|guardlogix|logix ?5\d{3}|powerflex|panelview|stratix|factorytalk|modicon|altivar|magelis|harmony gt|melsec|iq-r|fx5u|got ?2000|sysmac|twincat|plcnext|axc f|mguard|pfc ?200|750-8\d\d|x20 ?cp|ac500|pnoz|movidrive|movimot|kr ?c[2-5]|yrc1000|motoman|irc5|omnicore|in-?sight|dataman|mgate|netbiter|ewon (flexy|cosy)|sentron|powerlogic|iot20[45]0|wincc|citect|wonderware|ignition gateway|programmable (logic )?controller|automate programmable|aut[óo]mata programable|speicherprogrammierbare|frequenzumrichter|variateur de (fréquence|vitesse)|eds-[0-9]{3}|edr-[0-9]{3}|iks-[0-9]|awk-[0-9]{4}|io-link master)";
/// Hostname habits of factories: the device role as a prefix (`PLC-L3`, `HMI_PRESSA2`, `SPS-01`).
/// Not `API-` (the French PLC, but also every web service) nor `ROB-` (a first name).
pub const INDUSTRIAL_HOSTNAME_PREFIXES: &str = r"(?i)^(plc|sps|hmi|scada|cnc|robot|vfd)[-_]";

/// Product families of medical devices, as a device names itself (model, title, announced name).
/// Words that also mean something else on a network are left out ("Ventilator" is a fan in German).
pub const MEDICAL_PRODUCTS: &str = r"(?i)\b(intellivue|efficia|carescape|benevision|beneview|infusomat|perfusor|spacecom|alaris|agilia|volumat|injectomat|evita|savina|babylog|oxylog|servo-[iunsu]|puritan bennett|somatom|magnetom|acuson|logiq|vivid[ -]?[a-z]{0,2}\d|voluson|aquilion|aplio|ingenia|epiq|affiniti|mobilett|cobas|alinity|atellica|multifiltrate|prismaflex|prismax|syngo|centricity|intellispace|patient monitor|infusion pump|syringe pump|ultrasound|dialysis|h(ä|ae)modialyse|dicom)(\b|[0-9_])";
/// Hostname habits of hospitals: the modality as a prefix (`CT-2`, `MR-01`, `US-ECO3`) and PACS.
pub const MEDICAL_HOSTNAME_PREFIXES: &str = r"(?i)^(ct|tac|mr|mri|us|xr|rx|pacs)[-_]|\bpacs\b";

/// The kind of a device already labelled `medical` (`iot.medical_kind.<id>` in the UI): the first
/// row whose pattern matches its model, the names that counted as evidence or its vendor.
pub const MEDICAL_KINDS: &[(&str, &str)] = &[
    ("dialysis", r"(?i)\b(multifiltrate|prismaflex|prismax|dialog\+|dialysis|dialyse|dialisi|crrt|gambro)"),
    ("infusion_pump", r"(?i)\b(infusomat|perfusor|spacecom|alaris|agilia|volumat|injectomat|infusion pump|syringe pump|icu medical)"),
    ("ventilator", r"(?i)\b(evita|savina|babylog|oxylog|servo-[iunsu]|puritan bennett|ventilator|hamilton medical|l(ö|oe|o)wenstein)"),
    ("patient_monitor", r"(?i)\b(intellivue|efficia|carescape|benevision|beneview|patient monitor|nihon kohden)"),
    ("lab_analyser", r"(?i)\b(cobas|alinity|atellica|sysmex|beckman|biom[ée]rieux|sebia|stago|werfen|roche diagnostics|analy[sz]er)"),
    (
        "imaging",
        r"(?i)\b(somatom|magnetom|acuson|logiq|vivid|voluson|aquilion|aplio|ingenia|epiq|affiniti|mobilett|ultrasound|esaote|ziehm|sedecal|carestream|sonosite)|^(ct|tac|mr|mri|us|xr|rx)[-_]",
    ),
    ("serial_converter", r"(?i)\b(lantronix|moxa|nport|xport|digi (international|connect|one)|portserver|silex|serial (device )?server)"),
    ("workstation", r"(?i)\b(syngo|centricity|intellispace|pacs|dicom|workstation)"),
];

const fn rule(id: &'static str, keys: &'static [(&'static str, &'static str)], pattern: &'static str, category: &'static str, vendor: Option<&'static str>, weight: u32) -> Rule {
    Rule { id, keys, pattern, category, vendor, weight }
}

/// What a device type, a service type, a server banner or a product name says about the category.
pub const CATEGORY_RULES: &[Rule] = &[
    // UPnP / SSDP device types
    rule("upnp_gateway", TYPE_KEYS, r"(?i)InternetGatewayDevice|WANDevice|WANConnectionDevice", "router_ap", None, 40),
    rule("upnp_printer", TYPE_KEYS, r"(?i):device:Printer", "printer", None, 40),
    rule("upnp_camera", TYPE_KEYS, r"(?i)NetworkVideo|DigitalSecurityCamera|:device:Camera", "camera", None, 35),
    rule("upnp_dial", TYPE_KEYS, r"(?i)dial-multiscreen-org:(device|service):dial", "tv_media", None, 30),
    rule("upnp_renderer", TYPE_KEYS, r"(?i)MediaRenderer", "tv_media", None, 15),
    rule("upnp_media_server", TYPE_KEYS, r"(?i)MediaServer", "nas", None, 10),
    rule("upnp_zone_player", TYPE_KEYS, r"(?i)ZonePlayer", "speaker", Some("Sonos"), 40),
    // mDNS / DNS-SD service types
    rule("mdns_googlecast", SERVICE_KEYS, r"(?i)_googlecast\.", "tv_media", None, 30),
    rule("mdns_airplay", SERVICE_KEYS, r"(?i)_airplay\.", "tv_media", None, 20),
    rule("mdns_raop", SERVICE_KEYS, r"(?i)_raop\.", "speaker", None, 15),
    rule("mdns_homekit", SERVICE_KEYS, r"(?i)_(hap|homekit)\.", "smart_plug_light", None, 15),
    rule("mdns_matter", SERVICE_KEYS, r"(?i)_matter\.", "smart_plug_light", None, 10),
    // TR-369 (USP) agents are the remote-management agents of ISP gateways (seen on a home router, 2026-11-09)
    rule("mdns_usp_agent", SERVICE_KEYS, r"(?i)_usp-agt-(mqtt|ws|coap|stomp)\.", "router_ap", None, 30),
    rule("mdns_printer", SERVICE_KEYS, r"(?i)_(ipp|ipps|printer|pdl-datastream)\.", "printer", None, 35),
    rule("mdns_hue", SERVICE_KEYS, r"(?i)_hue\.", "hub", Some("Philips Hue"), 40),
    rule("mdns_amazon", SERVICE_KEYS, r"(?i)_amzn-wplay\.", "speaker", Some("Amazon"), 25),
    rule("mdns_spotify", SERVICE_KEYS, r"(?i)_spotify-connect\.", "speaker", None, 15),
    rule("mdns_rtsp", SERVICE_KEYS, r"(?i)_rtsp\.", "camera", None, 25),
    rule("mdns_ewelink", SERVICE_KEYS, r"(?i)_ewelink\.", "smart_plug_light", Some("Sonoff"), 40),
    rule("mdns_shelly", SERVICE_KEYS, r"(?i)_shelly\.", "smart_plug_light", Some("Shelly"), 40),
    rule("mdns_esphome", SERVICE_KEYS, r"(?i)_esphomelib\.", "smart_plug_light", None, 30),
    rule("mdns_sonos", SERVICE_KEYS, r"(?i)_sonos\.", "speaker", Some("Sonos"), 40),
    rule("mdns_file_sharing", SERVICE_KEYS, r"(?i)_(smb|afpovertcp)\.", "computer", None, 10),
    rule("mdns_ssh", SERVICE_KEYS, r"(?i)_ssh\.", "computer", None, 5),
    // DICOM over DNS-SD (IANA service names `dicom`, `dicom-tls`, `dicom-iscl`, `acr-nema`)
    rule("mdns_dicom", SERVICE_KEYS, r"(?i)_(dicom|dicom-tls|dicom-iscl|acr-nema)\.", MEDICAL, None, 35),
    // web server banners
    rule("http_hikvision", SERVER_KEYS, r"(?i)\b(Hikvision-Webs|DNVRS-Webs|App-webs)", "camera", Some("Hikvision"), 30),
    rule("http_xiongmai", SERVER_KEYS, r"(?i)\buc-httpd\b", "camera", None, 25),
    rule("http_printer", SERVER_KEYS, r"(?i)\b(CUPS|HP HTTP Server|EPSON_Linux|Canon HTTP Server)\b", "printer", None, 30),
    rule("http_windows", SERVER_KEYS, r"(?i)\bMicrosoft-(IIS|HTTPAPI)\b", "computer", Some("Microsoft"), 20),
    // product names
    rule(
        "name_appliance",
        MODEL_KEYS,
        r"(?i)\b(refrigerator|fridge|freezer|washer|washing|dryer|dishwasher|oven|cooktop|coffee|microwave|air ?conditioner|robot ?vacuum|family ?hub|thinq)\b",
        "smart_appliance",
        None,
        35,
    ),
    rule("name_samsung_fridge", MODEL_KEYS, r"\bR[FS]\d{2}[A-Z]\d", "smart_appliance", None, 30),
    rule("name_camera", MODEL_KEYS, r"(?i)\b(ip ?cam(era)?|network camera|webcam|nvr|dvr|doorbell|ds-2cd|ds-7\d{3}|ipc-|tapo c\d+|rlc-\d+)", "camera", None, 35),
    rule(
        "name_tv",
        MODEL_KEYS,
        r"(?i)\b(smart ?tv|tv|television|bravia|webos|tizen|android ?tv|google ?tv|chromecast|fire ?tv|apple ?tv|appletv|roku)\b",
        "tv_media",
        None,
        30,
    ),
    rule("name_speaker", MODEL_KEYS, r"(?i)\b(homepod|echo( dot| studio)?|nest (mini|audio)|google home|soundbar|speaker)\b", "speaker", None, 30),
    rule(
        "name_plug_light",
        MODEL_KEYS,
        r"(?i)\b(smart ?plug|plug|socket|bulb|light ?strip|led strip|lamp|dimmer|shplg|kp\d{3}|hs1\d{2}|tapo p1\d{2})",
        "smart_plug_light",
        None,
        30,
    ),
    rule("name_hub", MODEL_KEYS, r"(?i)\b(bridge|hub|zigbee|dirigera|smartthings|homey)\b", "hub", None, 25),
    rule(
        "name_printer",
        MODEL_KEYS,
        r"(?i)\b(laserjet|officejet|deskjet|envy|pagewide|smart tank|mfc-|dcp-|hl-|ecotank|workforce|pixma|maxify|imageclass|imagerunner|ecosys|taskalfa|bizhub|aficio|workcentre|versalink|altalink|d-copia|i-sensys|printer|mfp)",
        "printer",
        None,
        35,
    ),
    rule("name_router", MODEL_KEYS, r"(?i)\b(fritz!?\s?box|router|access point|unifi|uap-|edgerouter|archer|deco|repeater|wi-?fi extender|airport|omada|eap ?\d{3}|iap-\d|zoneflex|fortigate|pfsense|opnsense|sonicwall|watchguard)", "router_ap", None, 30),
    rule("name_nas", MODEL_KEYS, r"(?i)\b(diskstation|rackstation|ds\d{3,4}\+?|rs\d{3,4}|ts-\d{3,4}|nas|readynas|my ?cloud)\b", "nas", None, 35),
    rule("name_voip", MODEL_KEYS, r"(?i)\b(sip-t\d+|gxp\d+|grp\d+|gxv\d+|ht8\d{2}|snom ?d?\d{3}|ip ?phone|voip|vvx ?\d{3}|ccx ?\d{3}|n[568][17]0 ip|comfortel|6[789]\d{2}i\b|ip-?pbx|3cx|centralino)", "voip", None, 35),
    rule("name_console", MODEL_KEYS, r"(?i)\b(playstation|ps[345]|xbox|nintendo)\b", "game_console", None, 35),
    rule("name_phone", MODEL_KEYS, r"(?i)\b(iphone|ipad|galaxy (s|a|z|tab|note)|pixel \d|smartphone|tablet)", "phone_tablet", None, 35),
    // not a `name_` rule: on a hostname these words count once, through `medical_hostname`
    rule("product_medical", MODEL_KEYS, MEDICAL_PRODUCTS, MEDICAL, None, 35),
    // session 19e: factories, warehouses, offices (product names a device gives itself)
    rule("product_industrial", MODEL_KEYS, INDUSTRIAL_PRODUCTS, INDUSTRIAL, None, 35),
    rule(
        "name_logistics",
        MODEL_KEYS,
        r"(?i)\b(zebra (tc|mc|wt|et|vc)\d|mc ?[39]\d{3}|tc ?[2-7]\dx?\b|ct ?[3-6]0\b|ck ?65|eda ?5\d|cn ?80\b|dolphin ?ct|memor ?\d|skorpio|vocollect|talkman|speedway r|xarray|xspan|ind ?[57]\d0\b|mir ?[1-9]\d{2}\b|agv|handheld terminal|mobile computer|vehicle[- ]mount|forklift|gabelstapler|carrello elevatore|chariot [ée]l[ée]vateur|carretilla)",
        "logistics",
        None,
        35,
    ),
    rule(
        "product_label_printer",
        MODEL_KEYS,
        r"(?i)\b(zt ?[2-6]\d{2}|zd ?[2-9]\d{2}|zq ?[3-6]\d{2}|gk ?420|gx ?4[23]0|105sl|cl[46]nx|ct4-lx|squix|ttp-\d{3}|xd5-|xt5-|pm4[2-5]|pc4[2-5]|pd45|label printer|etikettendrucker|stampante (di )?etichette|imprimante (d'|à )?[ée]tiquettes|impresora de etiquetas)",
        "printer",
        None,
        35,
    ),
    rule(
        "name_access_control",
        MODEL_KEYS,
        r"(?i)\b(vertx|edge evo|net2|ip verso|ip force|ip style|door ?station|t(ü|ue)rsprech|videocitofono|citofono|interphone|videoportero|access control(ler)?|zutrittskontroll|controllo accessi|contr(ô|o)le d'acc(è|e)s|control de acceso|badge reader)",
        "access_control",
        None,
        35,
    ),
    rule(
        "name_av_conference",
        MODEL_KEYS,
        r"(?i)\b(clickshare|room ?kit|webex (room|board|desk)|poly studio|studio x\d{2}|g7500|teams room|logitech (rally|meetup|tap|roommate)|projector|proiettore|beamer|projecteur|proyector|epson eb-|powerlite|videoconferen|visioconf|interactive (display|whiteboard)|lavagna interattiva|digital signage)",
        "av_conference",
        None,
        35,
    ),
    rule(
        "name_computer",
        MODEL_KEYS,
        r"(?i)\b(macbook|imac|macmini|mac ?mini|macpro|mac studio|desktop-|laptop-|workstation|thinkpad|optiplex|elitebook)",
        "computer",
        None,
        30,
    ),
];

/// Open ports that hint at a category (the probe's own TCP connect).
pub const PORT_RULES: &[(u16, &str, u32)] = &[(554, "camera", 20), (9100, "printer", 25), (8008, "tv_media", 15), (8009, "tv_media", 15), (7547, "router_ap", 10)];

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Field {
    Model,
    Firmware,
}

/// Model and firmware, in order of preference (the first key present wins), and what having it adds.
pub const FIELD_RULES: &[(&str, &str, Field, u32)] = &[
    (UPNP, "model_name", Field::Model, 10),
    (MDNS, "md", Field::Model, 10),
    (MDNS, "model", Field::Model, 10),
    (MDNS, "ty", Field::Model, 10),
    (UPNP, "firmware", Field::Firmware, 5),
    (MDNS, "fv", Field::Firmware, 5),
    // last: what an SNMP-monitored device says it is (a long line, cut like every name)
    (SNMP, "sys_descr", Field::Model, 10),
];

/// Exposure names of the probed ports (`exposure` in the API, `iot.exposure.<id>` in the UI).
pub const EXPOSURE_PORTS: &[(u16, &str)] = &[
    (23, "telnet"),
    (2323, "telnet"),
    (7547, "tr069"),
    (49152, "upnp"),
    (554, "rtsp"),
    (1883, "mqtt"),
    (8883, "mqtts"),
    (8008, "cast"),
    (8009, "cast"),
    (9100, "printing"),
    (80, "http"),
    (8080, "http"),
    (443, "https"),
];

/// The compiled tables, built once on first use.
pub struct Compiled {
    pub brands: Vec<(&'static str, Regex, Option<&'static str>)>,
    pub categories: Vec<(&'static Rule, Regex)>,
    /// What makes a hostname a (weak) hint of a medical device: a product family or a modality prefix.
    pub medical_hostname: Option<Regex>,
    /// The same for an industrial device: a product family or a role prefix.
    pub industrial_hostname: Option<Regex>,
    pub medical_kinds: Vec<(&'static str, Regex)>,
}

pub static COMPILED: LazyLock<Compiled> = LazyLock::new(|| Compiled {
    brands: BRANDS.iter().filter_map(|(name, re, cat)| Regex::new(re).ok().map(|re| (*name, re, *cat))).collect(),
    categories: CATEGORY_RULES.iter().filter_map(|r| Regex::new(r.pattern).ok().map(|re| (r, re))).collect(),
    medical_hostname: Regex::new(&format!("{MEDICAL_PRODUCTS}|{MEDICAL_HOSTNAME_PREFIXES}")).ok(),
    industrial_hostname: Regex::new(&format!("{INDUSTRIAL_PRODUCTS}|{INDUSTRIAL_HOSTNAME_PREFIXES}")).ok(),
    medical_kinds: MEDICAL_KINDS.iter().filter_map(|(kind, re)| Regex::new(re).ok().map(|re| (*kind, re))).collect(),
});

/// The kind of a medical device from `texts`, the most telling text first (see `MEDICAL_KINDS`).
pub fn medical_kind(texts: &[&str]) -> Option<&'static str> {
    texts.iter().filter(|t| !t.is_empty()).find_map(|text| COMPILED.medical_kinds.iter().find(|(_, re)| re.is_match(text)).map(|(kind, _)| *kind))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn every_pattern_compiles_and_names_a_known_category() {
        assert_eq!(COMPILED.brands.len(), BRANDS.len());
        assert_eq!(COMPILED.categories.len(), CATEGORY_RULES.len());
        assert!(COMPILED.medical_hostname.is_some());
        assert!(COMPILED.industrial_hostname.is_some());
        assert!(SNMP_ENTERPRISES.iter().all(|(_, b)| BRANDS.iter().any(|(name, _, _)| name == b)));
        assert_eq!(COMPILED.medical_kinds.len(), MEDICAL_KINDS.len());
        let known = |c: &str| crate::iot::CATEGORIES.contains(&c);
        assert!(BRANDS.iter().all(|(_, _, cat)| cat.map_or(true, known)));
        for rule in CATEGORY_RULES {
            assert!(known(rule.category), "{}", rule.id);
            assert!(rule.keys.iter().all(|(s, k)| key_strength(s, k) > 0), "{}", rule.id);
            assert!(rule.vendor.map_or(true, |v| BRANDS.iter().any(|(b, _, _)| *b == v)), "{}", rule.id);
        }
        // the SNMP identity is not stored by a probe: it is read from `snmp_devices`
        assert!(NAME_KEYS.iter().all(|(s, k)| key_strength(s, k) > 0 && (*s == SNMP || crate::iot::evidence::is_known_key(s, k))));
        let probed = crate::iot::evidence::PROBE_PORTS;
        assert!(PORT_RULES.iter().all(|(p, c, _)| known(c) && probed.contains(p)));
        assert!(EXPOSURE_PORTS.iter().all(|(p, _)| probed.contains(p)));
    }

    #[test]
    fn medical_kinds_come_from_the_most_telling_text() {
        assert_eq!(medical_kind(&["Infusomat Space", "B. Braun"]), Some("infusion_pump"));
        assert_eq!(medical_kind(&["", "CT-02", "Siemens Healthineers"]), Some("imaging"));
        assert_eq!(medical_kind(&["", "Sysmex"]), Some("lab_analyser"));
        assert_eq!(medical_kind(&["NPort 5110", "Moxa"]), Some("serial_converter"));
        assert_eq!(medical_kind(&["", "Dräger"]), None, "a maker of many kinds says nothing");
        assert_eq!(medical_kind(&[]), None);
    }

    #[test]
    fn snmp_enterprise_numbers_name_their_brand() {
        assert_eq!(snmp_enterprise_brand("1.3.6.1.4.1.4329.6.1.2"), Some("Siemens"));
        assert_eq!(snmp_enterprise_brand(".1.3.6.1.4.1.8691.7.1"), Some("Moxa"));
        assert_eq!(snmp_enterprise_brand("1.3.6.1.4.1.43290.1"), None, "a longer number is another maker");
        assert_eq!(snmp_enterprise_brand("1.3.6.1.4.1.9.1.1208"), None);
        assert_eq!(snmp_enterprise_brand("garbage"), None);
    }

    #[test]
    fn rule_ids_are_unique() {
        let mut ids: Vec<&str> = CATEGORY_RULES.iter().map(|r| r.id).collect();
        ids.sort();
        ids.dedup();
        assert_eq!(ids.len(), CATEGORY_RULES.len());
    }
}
