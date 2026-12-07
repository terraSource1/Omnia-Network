// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Salvatore Lombardo (TerraSource)
//! The fixed table on recorded data (`tests/fixtures/service_discovery/`: `ss -tulpn` and the
//! package list of a public server, the network report of a Windows agent) and on hostile input.

use super::*;
use crate::host_inventory::parse::{listening, packages};
use crate::service_checks::{CheckInput, Kind};

macro_rules! fixture {
    ($name:literal) => {
        include_str!(concat!(env!("CARGO_MANIFEST_DIR"), "/tests/fixtures/service_discovery/", $name))
    };
}

fn public_server(address: &str) -> HostFacts {
    let installed = packages(fixture!("dpkg_public.txt"), "dpkg", 3000).items.into_iter().map(|p| Installed { name: p.name, origin: "package" }).collect();
    HostFacts { name: "vps-1".into(), address: address.into(), ports: listening(fixture!("ss_listen_public.txt"), 500).items, installed }
}

fn windows_agent() -> HostFacts {
    let report: Value = serde_json::from_str(fixture!("agent_windows_network.json")).unwrap();
    let ports = report["ports"]
        .as_array()
        .unwrap()
        .iter()
        .map(|p| ListeningPort {
            proto: p["proto"].as_str().unwrap().into(),
            addr: p["addr"].as_str().unwrap().into(),
            port: p["port"].as_u64().unwrap() as u16,
            process: p["process"].as_str().map(str::to_string),
            pid: None,
        })
        .collect();
    HostFacts { name: "WIN-SRV".into(), address: "10.20.0.7".into(), ports, installed: vec![Installed { name: "termservice".into(), origin: "service" }] }
}

fn ids(found: &[Found]) -> Vec<(&str, Option<u16>)> {
    found.iter().map(|f| (f.rule.id, f.port)).collect()
}

fn get<'a>(found: &'a [Found], id: &str, port: Option<u16>) -> &'a Found {
    found.iter().find(|f| f.rule.id == id && f.port == port).unwrap_or_else(|| panic!("{id} {port:?} not found"))
}

fn checks_of(f: &Found) -> Vec<(&str, &str, u16)> {
    f.proposals.iter().map(|p| (p.kind, p.host.as_str(), p.port)).collect()
}

#[test]
fn installed_names_match_with_a_version_or_an_instance_only() {
    for (name, base) in [("nginx", "nginx"), ("postgresql-16", "postgresql"), ("postgresql@16-main", "postgresql"), ("mysql80", "mysql"), ("wireguardtunnel$wg0", "wireguardtunnel")] {
        assert!(name_matches(name, base), "{name} {base}");
    }
    for (name, base) in [("postgresql-client-16", "postgresql"), ("docker-compose-plugin", "docker"), ("nginx-common", "nginx"), ("mysql-common", "mysql"), ("ngin", "nginx"), ("dockerx", "docker")] {
        assert!(!name_matches(name, base), "{name} {base}");
    }
    assert_eq!(process_key(" C:\\Windows\\System32\\svchost.EXE "), "svchost");
    assert_eq!(process_key("/usr/sbin/sshd"), "sshd");
}

#[test]
fn a_public_server_from_its_recorded_ports_and_packages() {
    let found = discover(&public_server("203.0.113.10"));
    assert_eq!(
        ids(&found),
        vec![
            ("nginx", Some(80)),
            ("nginx", Some(443)),
            ("caddy", Some(2019)),
            ("mysql", Some(3306)),
            ("postgresql", Some(5432)),
            ("redis", Some(6379)),
            ("docker", None),
            ("ssh", Some(22)),
            ("smtp", Some(25)),
            ("imap", Some(993)),
            ("wireguard", Some(51820)),
        ],
        "docker-proxy on 8080 is no web server; apache2 was removed (rc); 53 is nothing of the table"
    );
    assert_eq!(checks_of(get(&found, "nginx", Some(80))), vec![("http", "203.0.113.10", 80)]);
    let https = get(&found, "nginx", Some(443));
    assert_eq!(https.binds, vec!["0.0.0.0".to_string(), "::".to_string()], "IPv4 and IPv6 sockets are one service");
    assert_eq!(checks_of(https), vec![("https", "203.0.113.10", 443), ("tls", "203.0.113.10", 443)]);
    assert_eq!((https.proposals[0].name.as_str(), https.proposals[1].name.as_str()), ("nginx vps-1:443", "nginx vps-1:443 TLS"));
    assert_eq!((https.proposals[0].interval_minutes, https.proposals[1].interval_minutes), (CHECK_INTERVAL_MINUTES, TLS_INTERVAL_MINUTES));

    let caddy = get(&found, "caddy", Some(2019));
    assert_eq!((caddy.note, caddy.proposals.len(), caddy.evidence), (Some(NOTE_LOCAL_ONLY), 0, "process"));
    // no process visible: MariaDB is installed, so 3306 is it; bound to a private address, checked there
    let mysql = get(&found, "mysql", Some(3306));
    assert_eq!((mysql.evidence, mysql.exposed), ("package", false));
    assert_eq!(checks_of(mysql), vec![("tcp", "10.0.0.5", 3306)]);
    // PostgreSQL on every address of a public server: the warning, no check
    let pg = get(&found, "postgresql", Some(5432));
    assert_eq!((pg.exposed, pg.note, pg.proposals.len()), (true, Some(NOTE_EXPOSED), 0));
    let redis = get(&found, "redis", Some(6379));
    assert_eq!((redis.exposed, redis.note), (false, Some(NOTE_LOCAL_ONLY)));
    let docker = get(&found, "docker", None);
    assert_eq!((docker.note, docker.evidence, docker.proto), (Some(NOTE_NOT_LISTENING), "package", None));
    assert_eq!(checks_of(get(&found, "ssh", Some(22))), vec![("tcp", "203.0.113.10", 22)]);
    assert_eq!(get(&found, "smtp", Some(25)).seen_as.as_deref(), Some("master"));
    assert_eq!(checks_of(get(&found, "imap", Some(993))), vec![("tcp", "203.0.113.10", 993), ("tls", "203.0.113.10", 993)]);
    let wg = get(&found, "wireguard", Some(51820));
    assert_eq!((wg.proto, wg.note, wg.proposals.len()), (Some("udp"), Some(NOTE_NOT_CHECKABLE), 0));
    assert_eq!(found.iter().filter(|f| f.exposed).count(), 1);
}

#[test]
fn the_same_server_on_the_lan_gets_a_database_check_and_no_warning() {
    let found = discover(&public_server("192.168.10.5"));
    let pg = get(&found, "postgresql", Some(5432));
    assert_eq!((pg.exposed, pg.note), (false, None));
    assert_eq!(checks_of(pg), vec![("tcp", "192.168.10.5", 5432)]);
    assert!(found.iter().all(|f| !f.exposed));
    // without a known address a wildcard bind has no target
    let found = discover(&public_server(""));
    assert_eq!(get(&found, "ssh", Some(22)).note, Some(NOTE_NO_ADDRESS));
    assert_eq!(checks_of(get(&found, "mysql", Some(3306))), vec![("tcp", "10.0.0.5", 3306)], "a bound address needs no host address");
}

#[test]
fn a_windows_agent_from_its_recorded_report() {
    let found = discover(&windows_agent());
    assert_eq!(ids(&found), vec![("apache", Some(80)), ("mysql", Some(3306)), ("ssh", Some(22)), ("rdp", Some(3389)), ("smb", Some(445))], "svchost on 135 and SQL Server are not in the table");
    assert_eq!(checks_of(get(&found, "rdp", Some(3389))), vec![("tcp", "10.20.0.7", 3389)]);
    assert_eq!(get(&found, "smb", Some(445)).seen_as.as_deref(), Some("System"));
    assert_eq!(checks_of(get(&found, "mysql", Some(3306))), vec![("tcp", "10.20.0.7", 3306)]);
}

#[test]
fn generic_processes_count_on_their_port_only_and_unknown_processes_never() {
    let rdp = RULES.iter().find(|r| r.id == "rdp").unwrap();
    assert_eq!(socket_evidence(rdp, false, 3389, Some("svchost.exe"), &[]), Some("process"));
    assert_eq!(socket_evidence(rdp, false, 135, Some("svchost.exe"), &[]), None);
    let ssh = RULES.iter().find(|r| r.id == "ssh").unwrap();
    assert_eq!(socket_evidence(ssh, false, 2222, Some("sshd"), &[]), Some("process"), "a distinctive process on another port");
    assert_eq!(socket_evidence(ssh, false, 22, Some("<img src=x onerror=alert(1)>"), &[]), None);
    assert_eq!(socket_evidence(ssh, false, 22, None, &[]), None, "a bare port is no guess");
    let installed = [Installed { name: "openssh-server".into(), origin: "package" }];
    assert_eq!(socket_evidence(ssh, false, 22, None, &installed), Some("package"));
    assert_eq!(socket_evidence(ssh, true, 22, None, &installed), None, "udp is not the rule's protocol");
}

#[test]
fn hostile_addresses_never_become_a_target() {
    for binds in [vec!["127.0.0.1".to_string()], vec!["::1".into()], vec!["fe80::1%eth0".into()], vec!["169.254.169.254".into()], vec!["not-an-ip".into()]] {
        assert_eq!(target(&binds, "203.0.113.10"), Err(NOTE_LOCAL_ONLY), "{binds:?}");
    }
    assert_eq!(target(&["::ffff:192.168.10.5".to_string()], ""), Ok("192.168.10.5".into()));
    assert_eq!(target(&["0.0.0.0".to_string()], "127.0.0.1"), Err(NOTE_LOCAL_ONLY));
    assert_eq!(target(&["*".to_string()], "Web-1.Example.org"), Ok("web-1.example.org".into()));
    let rule = RULES.iter().find(|r| r.id == "nginx").unwrap();
    let long = "x".repeat(300);
    let names = proposals(rule, &format!("{long}\n"), "10.0.0.1", 80);
    assert!(names[0].name.chars().count() <= service_checks::MAX_NAME_CHARS && !names[0].name.contains('\n'));
}

#[test]
fn every_proposal_is_a_valid_check_body() {
    let mut all: Vec<Proposal> = discover(&public_server("203.0.113.10")).into_iter().flat_map(|f| f.proposals).collect();
    all.extend(discover(&windows_agent()).into_iter().flat_map(|f| f.proposals));
    assert!(all.len() >= 10);
    for p in all {
        let body = serde_json::to_value(&p).unwrap();
        let parsed = service_checks::parse_input(body.as_object().unwrap()).unwrap_or_else(|e| panic!("{body}: {e}"));
        assert_eq!((parsed.kind.as_str(), parsed.host.as_str(), parsed.port, parsed.interval_minutes), (p.kind, p.host.as_str(), p.port, p.interval_minutes));
    }
}

fn stored(id: i64, kind: Kind, host: &str, port: u16) -> StoredCheck {
    let input = CheckInput { name: format!("c{id}"), kind, host: host.into(), port, path: "/".into(), keyword: String::new(), expect_status: 0, interval_minutes: 5, enabled: true };
    StoredCheck { id, input, last_checked_at: None, last: None }
}

#[test]
fn already_monitored_by_port_kind_and_a_host_naming_the_server() {
    let mut found = discover(&public_server("203.0.113.10"));
    let checks = [stored(7, Kind::Https, "vps-1.example.org", 443), stored(8, Kind::Tls, "203.0.113.10", 22), stored(9, Kind::Http, "10.0.0.99", 80), stored(10, Kind::Tcp, "10.0.0.5", 3306)];
    mark_monitored(&mut found, &checks, &["vps-1".to_string(), "203.0.113.10".to_string()]);
    let https = get(&found, "nginx", Some(443));
    assert_eq!((https.proposals[0].monitored_by, https.proposals[1].monitored_by), (Some(7), None), "an HTTPS check does not read the certificate");
    assert_eq!(get(&found, "ssh", Some(22)).proposals[0].monitored_by, Some(8), "any check of the port covers a TCP proposal");
    assert_eq!(get(&found, "nginx", Some(80)).proposals[0].monitored_by, None, "another host");
    let mysql = get(&found, "mysql", Some(3306));
    assert_eq!(mysql.proposals[0].monitored_by, Some(10), "the bound address names it too");
    assert_eq!(mysql.to_json()["monitored"], true);
    assert_eq!(https.to_json()["monitored"], false);
    assert_eq!(get(&found, "redis", Some(6379)).to_json()["monitored"], false, "nothing to monitor is not monitored");
}

#[test]
fn web_servers_from_the_scan_banner() {
    let found = discover_banner("192.168.1.20", "nginx/1.24.0", &[80, 443, 9100]);
    assert_eq!(ids(&found), vec![("nginx", Some(80)), ("nginx", Some(443))]);
    assert_eq!(checks_of(&found[1]), vec![("https", "192.168.1.20", 443), ("tls", "192.168.1.20", 443)]);
    assert_eq!(found[0].evidence, "banner");
    assert_eq!(discover_banner("192.168.1.21", "Apache/2.4.62 (Debian)", &[8080])[0].rule.id, "apache");
    assert_eq!(discover_banner("192.168.1.22", "Caddy", &[443]).len(), 1);
    for (ip, banner) in [("192.168.1.23", "Microsoft-IIS/10.0"), ("192.168.1.24", "nginxx"), ("127.0.0.1", "nginx"), ("169.254.169.254", "nginx"), ("x", "nginx")] {
        assert!(discover_banner(ip, banner, &[80]).is_empty(), "{ip} {banner}");
    }
}

#[test]
fn the_table_is_consistent() {
    for (i, rule) in RULES.iter().enumerate() {
        assert!(RULES.iter().skip(i + 1).all(|r| r.id != rule.id), "{} twice", rule.id);
        let lower = |list: &[&str]| list.iter().all(|n| *n == n.to_ascii_lowercase());
        assert!(lower(rule.processes) && lower(rule.port_processes) && lower(rule.names), "{}", rule.id);
        assert!(rule.presence || !rule.tcp_ports.is_empty() || !rule.udp_ports.is_empty(), "{}", rule.id);
    }
    assert!(package_globs().iter().all(|g| g.ends_with('*') && !g.contains('\'')));
}
