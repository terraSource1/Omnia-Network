// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Salvatore Lombardo (TerraSource)
use super::logs::parse_netfilter;
use super::store::threat_for;
use super::targets::{build, parse_allowed, Net, Protection, Vulnerable};
use super::*;
use std::collections::HashSet;

fn ip(s: &str) -> IpAddr {
    s.parse().unwrap()
}

fn flow(src: &str, sp: u16, dst: &str, dp: u16, proto: u8) -> FlowRecord {
    FlowRecord { src: ip(src), dst: ip(dst), src_port: sp, dst_port: dp, proto, bytes: 100, packets: 1 }
}

fn vulnerable(asset_id: i64, address: &str, cve: &str, kev: bool, ports: &[(&str, u8, u16)]) -> Vulnerable {
    Vulnerable {
        asset_kind: "agent".into(),
        asset_id,
        ip: Some(address.into()),
        cve: cve.into(),
        kev,
        ports: ports.iter().map(|(m, p, port)| (m.to_string(), *p, *port)).collect(),
    }
}

#[test]
fn allowed_sources_parse_addresses_and_networks_only() {
    let list = parse_allowed(r#"["10.0.0.0/24", "192.168.1.5", "evil; rm -rf /", "10.1.0.0/33", "fe80::1"]"#);
    assert_eq!(list.len(), 3);
    assert!(list[0].contains(ip("10.0.0.200")));
    assert!(!list[0].contains(ip("10.0.1.1")));
    assert!(list[1].contains(ip("192.168.1.5")));
    assert!(list[2].contains(ip("fe80::1")));
    assert_eq!(parse_allowed("10.0.0.1, 10.0.0.2;10.0.0.3 10.0.0.4").len(), 4);
    assert!(parse_allowed("").is_empty());
    assert_eq!(Net::parse("0.0.0.0/0").map(|n| n.contains(ip("8.8.8.8"))), Some(true));
    // an IPv4-mapped IPv6 address is the IPv4 address
    assert!(Net::parse("10.0.0.7").unwrap().contains(ip("::ffff:10.0.0.7")));
}

#[test]
fn targets_come_from_protections_and_unprotected_kev_findings() {
    let vulns = [
        vulnerable(1, "10.0.0.10", "CVE-2017-0144", true, &[("smb_restrict", TCP, 445), ("rdp_block", TCP, 3389)]),
        vulnerable(2, "10.0.0.11", "CVE-2020-0001", false, &[("m", TCP, 80)]),
        vulnerable(3, "10.0.0.12", "CVE-2021-0002", false, &[("modbus", TCP, 502)]),
        vulnerable(4, "not an address", "CVE-2021-0003", true, &[("m", TCP, 22)]),
    ];
    let protections = [Protection {
        id: 7,
        asset_kind: "agent".into(),
        asset_id: 3,
        cve: "cve-2021-0002".into(),
        measure_id: "modbus".into(),
        ip: None,
        ports: vec![],
        allowed: parse_allowed("10.0.5.0/24"),
    }];
    let t = build(&vulns, &protections, HashSet::from([ip("10.0.0.50")]));
    let keys = t.keys();
    // KEV without protection: every port of its measures; non-KEV without protection: nothing
    assert!(keys.contains(&(ip("10.0.0.10"), TCP, 445)) && keys.contains(&(ip("10.0.0.10"), TCP, 3389)));
    assert!(!keys.iter().any(|(a, _, _)| *a == ip("10.0.0.11")));
    assert_eq!(t.by_key[&(ip("10.0.0.12"), TCP, 502)][0].protection_id, Some(7));
    assert_eq!(keys.len(), 3);
    let kev = &t.by_key[&(ip("10.0.0.10"), TCP, 445)][0];
    assert!(kev.is_outside(ip("10.9.9.9"), &t.registered));
    assert!(!kev.is_outside(ip("10.0.0.50"), &t.registered));
    let protected = &t.by_key[&(ip("10.0.0.12"), TCP, 502)][0];
    assert!(!protected.is_outside(ip("10.0.5.9"), &t.registered));
    // the protection's list decides, not the inventory
    assert!(protected.is_outside(ip("10.0.0.50"), &t.registered));
}

#[test]
fn a_protection_without_allowed_sources_allows_nobody() {
    let vulns = [vulnerable(1, "10.0.0.10", "CVE-1", false, &[("block", UDP, 161)])];
    let protections = [Protection { id: 1, asset_kind: "agent".into(), asset_id: 1, cve: "CVE-1".into(), measure_id: "other".into(), ip: None, ports: vec![], allowed: vec![] }];
    let t = build(&vulns, &protections, HashSet::new());
    // the measure names no port of the finding: every port of the finding is watched
    let target = &t.by_key[&(ip("10.0.0.10"), UDP, 161)][0];
    assert!(target.is_outside(ip("10.0.0.1"), &t.registered));
}

#[test]
fn a_protection_is_watched_on_its_own_address_and_ports_and_hides_the_kev_rule() {
    let vulns = [vulnerable(1, "10.0.0.10", "CVE-1", true, &[("smb", TCP, 445), ("rdp", TCP, 3389)])];
    let protections = [
        Protection { id: 3, asset_kind: "agent".into(), asset_id: 1, cve: "CVE-1".into(), measure_id: "smb".into(), ip: Some(ip("10.0.0.99")), ports: vec![(TCP, 139)], allowed: vec![] },
        // a protection whose finding is not (or no longer) a candidate is still watched
        Protection { id: 4, asset_kind: "snmp".into(), asset_id: 8, cve: "CVE-2".into(), measure_id: "m".into(), ip: Some(ip("10.0.0.20")), ports: vec![(UDP, 161)], allowed: vec![] },
        // nothing to watch: no address anywhere
        Protection { id: 5, asset_kind: "snmp".into(), asset_id: 9, cve: "CVE-3".into(), measure_id: "m".into(), ip: None, ports: vec![(UDP, 161)], allowed: vec![] },
    ];
    let t = build(&vulns, &protections, HashSet::new());
    assert_eq!(t.keys(), HashSet::from([(ip("10.0.0.99"), TCP, 139), (ip("10.0.0.20"), UDP, 161)]));
    let protected = &t.by_key[&(ip("10.0.0.99"), TCP, 139)][0];
    assert!(protected.kev && protected.protection_id == Some(3));
    assert!(!t.by_key[&(ip("10.0.0.20"), UDP, 161)][0].kev);
}

#[test]
fn flows_are_noted_only_on_watched_services_in_both_directions() {
    let w = Watch::default();
    w.observe_flows(&[flow("10.9.0.1", 50000, "10.0.0.10", 445, TCP)], 100);
    assert!(w.take().is_empty(), "nothing is watched: nothing kept");
    w.set_keys(HashSet::from([(ip("10.0.0.10"), TCP, 445)]));
    w.observe_flows(
        &[
            flow("10.9.0.1", 50000, "10.0.0.10", 445, TCP),
            flow("10.9.0.1", 50001, "10.0.0.10", 445, TCP),
            // the answer: the client is the destination
            flow("10.0.0.10", 445, "10.9.0.2", 50002, TCP),
            // another port, another protocol
            flow("10.9.0.1", 50000, "10.0.0.10", 3389, TCP),
            flow("10.9.0.1", 50000, "10.0.0.10", 445, UDP),
        ],
        100,
    );
    let mut seen = w.take();
    seen.sort_by_key(|(s, _)| s.src);
    assert_eq!(seen.len(), 2);
    assert_eq!(seen[0].0, Sighting { src: ip("10.9.0.1"), dst: ip("10.0.0.10"), proto: TCP, port: 445, via: Via::Flow });
    assert_eq!(seen[0].1.count, 2);
    assert_eq!(seen[1].0.src, ip("10.9.0.2"));
    assert!(w.take().is_empty());
}

#[test]
fn pending_sightings_are_capped() {
    let w = Watch::default();
    w.set_keys(HashSet::from([(ip("10.0.0.10"), TCP, 445)]));
    for n in 0..(MAX_PENDING as u32 + 10) {
        let src = IpAddr::V4(std::net::Ipv4Addr::from(0x0b00_0000 + n));
        w.note(Sighting { src, dst: ip("10.0.0.10"), proto: TCP, port: 445, via: Via::Flow }, 1);
    }
    assert_eq!(w.take().len(), MAX_PENDING);
    assert_eq!(w.dropped.load(Ordering::Relaxed), 10);
    w.set_keys(HashSet::new());
    assert!(!w.is_armed());
}

#[test]
fn netfilter_lines_give_only_addresses_protocol_and_port() {
    let line = "kernel: [UFW BLOCK] IN=eth0 OUT= MAC=aa SRC=10.9.0.1 DST=10.0.0.10 LEN=60 PROTO=TCP SPT=51515 DPT=445 WINDOW=64240 SYN";
    assert_eq!(parse_netfilter(line), Some((ip("10.9.0.1"), ip("10.0.0.10"), TCP, 445)));
    assert_eq!(parse_netfilter("SRC=10.9.0.1 DST=10.0.0.10 PROTO=UDP DPT=161").map(|p| p.2), Some(UDP));
    assert_eq!(parse_netfilter("SRC=10.9.0.1 DST=10.0.0.10 PROTO=ICMP TYPE=8"), None);
    assert_eq!(parse_netfilter("SRC=<script> DST=10.0.0.10 PROTO=TCP DPT=445"), None);
    assert_eq!(parse_netfilter("SRC=10.9.0.1 DST=10.0.0.10 PROTO=TCP DPT=0"), None);
    assert_eq!(parse_netfilter(&format!("SRC=10.9.0.1 DST=10.0.0.10 PROTO=TCP DPT=445 {}", "x".repeat(4096))), None);
}

#[test]
fn the_rate_limit_allows_a_fixed_number_per_hour() {
    let mut rate = RateLimit::default();
    for _ in 0..MAX_ALERTS_PER_HOUR {
        assert!(rate.allow(1000.0));
    }
    assert!(!rate.allow(1500.0));
    assert!(rate.allow(1000.0 + 3600.0));
}

#[test]
fn the_threat_is_high_never_escalated_and_names_the_vulnerabilities() {
    let vulns: Vec<Vulnerable> = (0..7).map(|n| vulnerable(1, "10.0.0.10", &format!("CVE-2024-000{n}"), true, &[("m", TCP, 445)])).collect();
    let t = build(&vulns, &[], HashSet::new());
    let hits: Vec<&targets::Target> = t.by_key[&(ip("10.0.0.10"), TCP, 445)].iter().collect();
    let s = Sighting { src: ip("10.9.0.1"), dst: ip("10.0.0.10"), proto: TCP, port: 445, via: Via::Log };
    let threat = threat_for(&s, 3, &hits);
    assert_eq!(threat.threat_type, THREAT_TYPE);
    assert_eq!(threat.severity, "HIGH");
    assert!(threat.no_cti_escalation);
    assert_eq!(threat.source_ip, "10.9.0.1");
    let msg = threat.details_msg.unwrap().to_value();
    assert_eq!(msg["code"], "shield.attempt_kev");
    assert_eq!(msg["params"]["cve"], "CVE-2024-0000, CVE-2024-0001, CVE-2024-0002, CVE-2024-0003, CVE-2024-0004 (+2)");
    assert_eq!(msg["params"]["port"], 445);
    assert_eq!(msg["params"]["via"]["code"], "shield.via_log");
    assert!(threat.details.contains("nothing was blocked"));
}
