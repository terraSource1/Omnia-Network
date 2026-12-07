// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Salvatore Lombardo (TerraSource)
use super::catalogue::{self, parse, parse_port, FALLBACK_MEASURE, TEXT_PARTS};
use super::exposure::{reachable, Observed};
use super::{priority, MeasureKind};
use std::collections::HashSet;

const GOOD_MEASURES: &str = r#"{"measures": [
  {"id": "smb_restrict", "kind": "restrict_port", "ports": ["tcp/445"], "refs": ["https://example.org/smb"]},
  {"id": "generic_monitor", "kind": "monitor_only", "ports": [], "refs": ["https://example.org/kev"]}
]}"#;
const GOOD_CVES: &str = r#"{"entries": [{"cve": "CVE-2017-0144", "measures": ["smb_restrict"], "refs": ["https://nvd.nist.gov/vuln/detail/CVE-2017-0144"]}]}"#;
const GOOD_PRODUCTS: &str = r#"{"entries": [{"product": "samba:samba", "measures": ["smb_restrict"]}]}"#;
const GOOD_SERVICES: &str = r#"{"entries": [{"id": "smb", "port": "tcp/445", "measures": ["smb_restrict"]}]}"#;

fn measures_with(measure: &str) -> String {
    format!(r#"{{"measures": [{measure}, {{"id": "generic_monitor", "kind": "monitor_only", "ports": [], "refs": ["https://example.org/kev"]}}]}}"#)
}

#[test]
fn the_builtin_catalogue_is_valid() {
    let c = catalogue::builtin().expect("built-in catalogue");
    assert!(c.measures.len() >= 20 && c.entries.len() >= 60, "{} measures, {} entries", c.measures.len(), c.entries.len());
    assert!(c.measure(FALLBACK_MEASURE).is_some());
    // every measure is used by an entry, except the fallback which is used when nothing matches
    let used: HashSet<&str> = c.entries.iter().flat_map(|e| e.measures.iter().map(String::as_str)).collect();
    for m in &c.measures {
        assert!(used.contains(m.id.as_str()) || m.id == FALLBACK_MEASURE, "unused measure {}", m.id);
    }
}

#[test]
fn every_measure_has_its_texts_in_the_five_locales() {
    let c = catalogue::builtin().unwrap();
    let dir = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("../frontend/js/locales");
    for lang in ["it", "de", "en", "fr", "es"] {
        let text = std::fs::read_to_string(dir.join(format!("{lang}.json"))).unwrap();
        let dict: serde_json::Value = serde_json::from_str(&text).unwrap();
        for m in &c.measures {
            for part in TEXT_PARTS {
                let key = format!("{}.{part}", m.text_key);
                assert!(dict[&key].as_str().is_some_and(|t| !t.trim().is_empty()), "{lang}: {key} missing");
            }
        }
    }
}

#[test]
fn good_files_parse() {
    let c = parse(GOOD_MEASURES, GOOD_CVES, GOOD_PRODUCTS, GOOD_SERVICES).unwrap();
    assert_eq!(c.measures[0].kind, MeasureKind::RestrictPort);
    assert_eq!(c.measures[0].ports, vec![("tcp".to_string(), 445)]);
    assert_eq!(c.measures[0].text_key, "shield.catalogue.smb_restrict");
    assert_eq!(c.entries.len(), 3);
}

#[test]
fn bad_measures_are_refused() {
    let m = |body: &str| parse(&measures_with(body), r#"{"entries": []}"#, r#"{"entries": []}"#, r#"{"entries": []}"#);
    let base = |kind: &str, ports: &str, refs: &str| format!(r#"{{"id": "x_one", "kind": "{kind}", "ports": [{ports}], "refs": [{refs}]}}"#);
    assert!(m(&base("restrict_port", r#""tcp/22""#, r#""https://example.org/a""#)).is_ok());
    for (kind, ports, refs, why) in [
        ("open_everything", r#""tcp/22""#, r#""https://example.org/a""#, "unknown kind"),
        ("restrict_port", "", r#""https://example.org/a""#, "restrict without ports"),
        ("block_port", r#""tcp/0""#, r#""https://example.org/a""#, "port 0"),
        ("block_port", r#""tcp/65536""#, r#""https://example.org/a""#, "port too big"),
        ("block_port", r#""tcp/080""#, r#""https://example.org/a""#, "leading zero"),
        ("block_port", r#""sctp/22""#, r#""https://example.org/a""#, "protocol"),
        ("block_port", r#""tcp/22", "tcp/22""#, r#""https://example.org/a""#, "duplicate port"),
        ("block_port", r#""tcp/22""#, r#""http://example.org/a""#, "plain http"),
        ("block_port", r#""tcp/22""#, r#""javascript:alert(1)""#, "script"),
        ("block_port", r#""tcp/22""#, r#""https://user:pw@example.org/""#, "credentials"),
        ("block_port", r#""tcp/22""#, r#""https://exa mple.org/""#, "space"),
        ("block_port", r#""tcp/22""#, "", "no reference"),
    ] {
        assert!(m(&base(kind, ports, refs)).is_err(), "{why} accepted");
    }
    assert!(m(r#"{"id": "x_one", "kind": "block_port", "ports": ["tcp/22"], "refs": ["https://e.org"], "shell": "rm"}"#).is_err(), "unknown field");
    assert!(m(r#"{"id": "Bad-Id", "kind": "block_port", "ports": ["tcp/22"], "refs": ["https://e.org"]}"#).is_err(), "bad id");
    assert!(m(r#"{"id": "generic_monitor", "kind": "block_port", "ports": ["tcp/22"], "refs": ["https://e.org"]}"#).is_err(), "duplicate id");
    let no_fallback = r#"{"measures": [{"id": "x_one", "kind": "block_port", "ports": ["tcp/22"], "refs": ["https://e.org"]}]}"#;
    assert!(parse(no_fallback, r#"{"entries": []}"#, r#"{"entries": []}"#, r#"{"entries": []}"#).is_err(), "fallback missing");
    assert!(parse("not json", GOOD_CVES, GOOD_PRODUCTS, GOOD_SERVICES).is_err());
}

#[test]
fn bad_entries_are_refused() {
    let cves = |body: &str| parse(GOOD_MEASURES, &format!(r#"{{"entries": [{body}]}}"#), GOOD_PRODUCTS, GOOD_SERVICES);
    assert!(cves(r#"{"cve": "cve-2017-0144", "measures": ["smb_restrict"]}"#).is_err(), "lower case CVE");
    assert!(cves(r#"{"cve": "CVE-17-0144", "measures": ["smb_restrict"]}"#).is_err(), "not a CVE");
    assert!(cves(r#"{"cve": "CVE-2017-0144", "measures": ["nope"]}"#).is_err(), "unknown measure");
    assert!(cves(r#"{"cve": "CVE-2017-0145", "measures": []}"#).is_err(), "no measure");
    assert!(cves(r#"{"cve": "CVE-2017-0145", "measures": ["smb_restrict", "smb_restrict"]}"#).is_err(), "measure twice");
    assert!(cves(r#"{"cve": "CVE-2017-0145", "measures": ["smb_restrict"], "refs": ["ftp://x.org"]}"#).is_err(), "bad ref");
    assert!(cves(r#"{"cve": "CVE-2017-0144", "measures": ["smb_restrict"]}, {"cve": "CVE-2017-0144", "measures": ["smb_restrict"]}"#).is_err(), "duplicate");
    let products = |body: &str| parse(GOOD_MEASURES, GOOD_CVES, &format!(r#"{{"entries": [{body}]}}"#), GOOD_SERVICES);
    assert!(products(r#"{"product": "samba", "measures": ["smb_restrict"]}"#).is_err(), "no vendor");
    assert!(products(r#"{"product": "Samba:Samba", "measures": ["smb_restrict"]}"#).is_err(), "upper case");
    assert!(products(r#"{"product": "samba:sam ba", "measures": ["smb_restrict"]}"#).is_err(), "space");
    let services = |body: &str| parse(GOOD_MEASURES, GOOD_CVES, GOOD_PRODUCTS, &format!(r#"{{"entries": [{body}]}}"#));
    assert!(services(r#"{"id": "smb", "port": "445", "measures": ["smb_restrict"]}"#).is_err(), "no protocol");
    assert!(services(r#"{"id": "smb", "port": "tcp/445", "measures": ["smb_restrict"]}, {"id": "smb2", "port": "tcp/445", "measures": ["smb_restrict"]}"#).is_err(), "port twice");
}

#[test]
fn ports_parse_strictly() {
    assert_eq!(parse_port("udp/161").unwrap(), ("udp".to_string(), 161));
    assert_eq!(parse_port("tcp/65535").unwrap().1, 65535);
    for bad in ["tcp/", "tcp/-1", "tcp/+1", "TCP/22", "tcp/22 ", "tcp/1e3", "22", "tcp/99999"] {
        assert!(parse_port(bad).is_err(), "{bad}");
    }
}

#[test]
fn measures_come_from_the_cve_then_the_product_else_the_fallback() {
    let c = catalogue::builtin().unwrap();
    let ids = |cve: &str, product: &str| c.measures_for(cve, product).into_iter().map(|m| m.id).collect::<Vec<_>>();
    assert_eq!(ids("CVE-2017-0144", "microsoft windows_7"), ["smbv1_disable", "smb_restrict"]);
    assert_eq!(ids("CVE-2099-0001", "openbsd openssh"), ["ssh_restrict"]);
    assert_eq!(ids("CVE-2023-20198", "cisco ios_xe"), ["mgmt_web_restrict", "ssh_restrict", "snmp_restrict"], "no duplicate");
    assert_eq!(ids("CVE-2099-0001", "acme tool"), [FALLBACK_MEASURE]);
    assert_eq!(c.measures_for_port("tcp", 23).into_iter().map(|m| m.id).collect::<Vec<_>>(), ["telnet_block"]);
    assert_eq!(c.measures_for_port("tcp", 502)[0].kind, MeasureKind::Segment);
    assert!(c.measures_for_port("udp", 23).is_empty());
}

#[test]
fn reachability_is_open_closed_or_unknown() {
    let port = |p: u16| ("tcp".to_string(), p);
    let mut seen = Observed::default();
    seen.open.insert(port(80));
    seen.checked.extend([port(80), port(9100)]);
    assert_eq!(reachable(Some(&seen), &[port(80), port(443)]), Some(true));
    assert_eq!(reachable(Some(&seen), &[port(9100)]), Some(false), "checked and closed");
    assert_eq!(reachable(Some(&seen), &[port(9100), port(445)]), None, "445 never checked");
    assert_eq!(reachable(Some(&seen), &[]), None, "no port to look at");
    assert_eq!(reachable(None, &[port(80)]), None, "no data about the device");
}

#[test]
fn priority_is_kev_then_reachable_then_cvss() {
    assert!(priority(true, Some(false), Some(0.0)) > priority(false, Some(true), Some(10.0)));
    assert!(priority(false, Some(true), Some(0.0)) > priority(false, None, Some(10.0)));
    assert!(priority(false, None, Some(0.0)) > priority(false, Some(false), Some(10.0)));
    assert!(priority(false, None, Some(9.8)) > priority(false, None, Some(5.0)));
    assert_eq!(priority(true, Some(true), Some(10.0)), 222);
    assert_eq!(priority(false, Some(false), Some(f64::NAN)), 0);
    assert_eq!(priority(false, Some(false), Some(99.0)), 30, "CVSS is capped");
}
