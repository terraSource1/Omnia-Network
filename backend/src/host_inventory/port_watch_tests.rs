// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Salvatore Lombardo (TerraSource)
//! The port comparison: which ports count, the baseline, the events, the re-alert window.

use super::*;

fn port(proto: &str, addr: &str, port: u16, process: Option<&str>) -> ListeningPort {
    ListeningPort { proto: proto.into(), addr: addr.into(), port, process: process.map(String::from), pid: None }
}

fn listing(items: Vec<ListeningPort>) -> Listing<ListeningPort> {
    Listing { items, truncated: false, skipped: 0 }
}

fn server() -> Server {
    Server { kind: "ssh", id: 3, name: "web-1".into(), ip: "192.0.2.10".into(), windows: false }
}

fn key(proto: &str, port: u16) -> PortKey {
    (proto.to_string(), port)
}

#[test]
fn loopback_sockets_are_not_reachable_from_outside() {
    for addr in ["0.0.0.0", "*", "::", "[::]", "192.0.2.10", "fe80::1%eth0", "", "[2001:db8::1]"] {
        assert!(externally_reachable(addr), "{addr}");
    }
    for addr in ["127.0.0.1", "127.0.0.53%lo", "::1", "[::1]", "localhost", "::ffff:127.0.0.1"] {
        assert!(!externally_reachable(addr), "{addr}");
    }
}

#[test]
fn ports_are_folded_by_family_and_keep_the_first_process_name() {
    let items = vec![
        port("tcp", "0.0.0.0", 22, Some("sshd")),
        port("tcp6", "::", 22, Some("sshd6")),
        port("udp6", "::", 5353, None),
        port("udp", "0.0.0.0", 5353, Some("avahi")),
        port("tcp", "127.0.0.1", 5432, Some("postgres")),
        port("raw", "0.0.0.0", 1, None),
        port("tcp", "0.0.0.0", 0, None),
    ];
    let ports = external_ports(&items);
    assert_eq!(ports.len(), 2);
    assert_eq!(ports.get(&key("tcp", 22)), Some(&Some("sshd".to_string())));
    assert_eq!(ports.get(&key("udp", 5353)), Some(&Some("avahi".to_string())));
}

#[test]
fn the_threat_names_the_server_and_the_ports() {
    let change = Change {
        baseline: false,
        opened: vec![(key("tcp", 8080), Some("node".into())), (key("udp", 161), None)],
        closed: vec![],
        alerted: vec![key("tcp", 8080), key("udp", 161)],
    };
    let t = threat(&server(), &change).unwrap();
    assert_eq!(t.threat_type, THREAT_TYPE);
    assert_eq!(t.source_ip, "192.0.2.10");
    assert_eq!(t.details, "New open port on server web-1: tcp/8080 (node), udp/161");
    assert!(t.scan_finding && t.broadcast.is_none(), "goes out through the alert channels like every threat");
    let msg = t.details_msg.unwrap();
    assert_eq!(msg.code, "server_extras.new_port");
    assert_eq!(msg.params["ports"], "tcp/8080 (node), udp/161");
    // nothing alerted, no threat
    assert!(threat(&server(), &Change { alerted: vec![], ..change.clone() }).is_none());
    // many ports: ten named, the rest counted
    let many: Vec<PortKey> = (1..=15).map(|p| key("tcp", 1000 + p)).collect();
    let big = Change { baseline: false, opened: many.iter().map(|k| (k.clone(), None)).collect(), closed: vec![], alerted: many };
    assert!(threat(&server(), &big).unwrap().details.ends_with("tcp/1010 +5"));
}

#[test]
fn only_an_ip_address_is_a_source_address() {
    assert_eq!(ip_of("192.0.2.4"), "192.0.2.4");
    assert_eq!(ip_of("[2001:db8::1]"), "2001:db8::1");
    assert_eq!(ip_of("web.example.org"), "");
}

#[tokio::test]
async fn first_reading_is_the_baseline_then_new_and_closed_ports_are_events() {
    let pool = SqlitePool::connect("sqlite::memory:").await.unwrap();
    let s = server();
    let first = compare_and_store(&pool, &s, &listing(vec![port("tcp", "0.0.0.0", 22, Some("sshd")), port("tcp", "0.0.0.0", 80, None)])).await.unwrap().unwrap();
    assert!(first.baseline && first.alerted.is_empty());
    let events: i64 = sqlx::query_scalar("SELECT COUNT(*) FROM host_port_events").fetch_one(&pool).await.unwrap();
    assert_eq!(events, 0, "a server seen for the first time has nothing new");

    // 80 closed, 3306 opened on every address, 6379 opened on loopback only (not counted)
    let second = listing(vec![port("tcp", "0.0.0.0", 22, Some("sshd")), port("tcp", "::", 3306, Some("mysqld")), port("tcp", "127.0.0.1", 6379, None)]);
    let change = compare_and_store(&pool, &s, &second).await.unwrap().unwrap();
    assert_eq!(change.opened, vec![(key("tcp", 3306), Some("mysqld".to_string()))]);
    assert_eq!(change.closed, vec![key("tcp", 80)]);
    assert_eq!(change.alerted, vec![key("tcp", 3306)]);

    // the same reading again: nothing changes
    let same = compare_and_store(&pool, &s, &second).await.unwrap().unwrap();
    assert!(same.opened.is_empty() && same.closed.is_empty() && same.alerted.is_empty());

    // 3306 closes and opens again within a day: an event, but no second alert
    compare_and_store(&pool, &s, &listing(vec![port("tcp", "0.0.0.0", 22, None)])).await.unwrap();
    let again = compare_and_store(&pool, &s, &second).await.unwrap().unwrap();
    assert_eq!(again.opened.len(), 1);
    assert!(again.alerted.is_empty(), "the same port is alerted at most once a day");

    let rows: Vec<(String, i64, String, bool)> =
        sqlx::query_as("SELECT proto, port, event, alerted FROM host_port_events WHERE source_kind = 'ssh' AND source_id = 3 ORDER BY id").fetch_all(&pool).await.unwrap();
    assert_eq!(
        rows,
        vec![
            ("tcp".into(), 3306, OPENED.into(), true),
            ("tcp".into(), 80, CLOSED.into(), false),
            ("tcp".into(), 3306, CLOSED.into(), false),
            ("tcp".into(), 3306, OPENED.into(), false),
        ]
    );
}

#[tokio::test]
async fn a_cut_listing_is_not_compared_and_another_server_has_its_own_set() {
    let pool = SqlitePool::connect("sqlite::memory:").await.unwrap();
    let s = server();
    compare_and_store(&pool, &s, &listing(vec![port("tcp", "0.0.0.0", 22, None)])).await.unwrap();
    let cut = Listing { items: vec![], truncated: true, skipped: 0 };
    assert_eq!(compare_and_store(&pool, &s, &cut).await.unwrap(), None);
    let stored: String = sqlx::query_scalar("SELECT ports FROM host_port_watch WHERE source_id = 3").fetch_one(&pool).await.unwrap();
    assert_eq!(stored, r#"["tcp/22"]"#, "the cut listing did not replace the set");
    let agent = Server { kind: "agent", id: 3, name: "pc".into(), ip: String::new(), windows: false };
    let first = compare_and_store(&pool, &agent, &listing(vec![port("tcp", "0.0.0.0", 445, None)])).await.unwrap().unwrap();
    assert!(first.baseline, "same id, other source: its own baseline");

    let mut conn = pool.acquire().await.unwrap();
    forget(&mut conn, "ssh", 3).await.unwrap();
    drop(conn);
    let left: i64 = sqlx::query_scalar("SELECT COUNT(*) FROM host_port_watch").fetch_one(&pool).await.unwrap();
    assert_eq!(left, 1);
}

#[tokio::test]
async fn events_are_capped_per_server() {
    let pool = SqlitePool::connect("sqlite::memory:").await.unwrap();
    let s = server();
    compare_and_store(&pool, &s, &listing(vec![])).await.unwrap();
    for round in 0..3u16 {
        let items: Vec<ListeningPort> = (1..=150u16).map(|p| port("tcp", "0.0.0.0", round * 1000 + p, None)).collect();
        compare_and_store(&pool, &s, &listing(items)).await.unwrap();
    }
    let count: i64 = sqlx::query_scalar("SELECT COUNT(*) FROM host_port_events").fetch_one(&pool).await.unwrap();
    assert_eq!(count, MAX_EVENTS_PER_HOST);
}

fn windows_server() -> Server {
    Server { kind: "agent", id: 17, name: "WIN-EXAMPLE0001".into(), ip: "192.168.50.253".into(), windows: true }
}

/// What a Windows Server 2025 listens on after a boot: fixed services, RPC endpoints of the system
/// processes in the dynamic range, UDP client sockets.
fn windows_boot(rpc: u16, udp: [u16; 2]) -> Vec<ListeningPort> {
    vec![
        port("tcp", "0.0.0.0", 135, Some("svchost.exe")),
        port("tcp", "0.0.0.0", 445, Some("System")),
        port("tcp", "0.0.0.0", 5985, Some("System")),
        port("tcp", "0.0.0.0", rpc, Some("services.exe")),
        port("tcp", "0.0.0.0", rpc + 1, Some("lsass.exe")),
        port("tcp6", "::", rpc + 2, Some("wininit.exe")),
        port("tcp", "0.0.0.0", rpc + 3, Some("spoolsv.exe")),
        port("tcp", "0.0.0.0", rpc + 4, Some(r"C:\Windows\System32\svchost.exe")),
        port("udp", "0.0.0.0", 546, Some("svchost.exe")),
        port("udp6", "::", 5353, Some("svchost.exe")),
        port("udp", "0.0.0.0", 5355, Some("svchost.exe")),
        port("udp", "0.0.0.0", udp[0], Some("svchost.exe")),
        port("udp", "0.0.0.0", udp[1], Some("svchost.exe")),
    ]
}

#[test]
fn windows_boot_time_ports_are_not_watched() {
    assert!(windows_transient("tcp", 49674, Some("services.exe")));
    assert!(windows_transient("tcp", 65535, Some("SVCHOST.EXE")));
    assert!(windows_transient("tcp", 49152, Some("System")));
    assert!(windows_transient("udp", 57165, Some("svchost.exe")));
    assert!(windows_transient("udp", 60250, None), "a UDP socket in the dynamic range is a client socket");
    for client in WINDOWS_UDP_CLIENT_PORTS {
        assert!(windows_transient("udp", client, Some("svchost.exe")));
    }
    assert!(!windows_transient("tcp", 49151, Some("svchost.exe")), "below the dynamic range the number counts");
    assert!(!windows_transient("tcp", 3389, Some("svchost.exe")));
    assert!(!windows_transient("tcp", 50123, Some("unknown.exe")), "another process in the dynamic range is watched");
    assert!(!windows_transient("tcp", 50123, None), "a dynamic port without a process name is watched");
    assert!(!windows_transient("udp", 161, Some("snmp.exe")));
    let watched = watched_ports(&windows_boot(49674, [57165, 60250]), true);
    assert_eq!(watched.keys().cloned().collect::<Vec<_>>(), vec![key("tcp", 135), key("tcp", 445), key("tcp", 5985)]);
    // Linux keeps every reachable port
    assert_eq!(watched_ports(&windows_boot(49674, [57165, 60250]), false).len(), 13);
}

#[tokio::test]
async fn a_windows_reboot_raises_no_new_port_alert() {
    let pool = SqlitePool::connect("sqlite::memory:").await.unwrap();
    let s = windows_server();
    let mut before = windows_boot(49674, [57165, 60250]);
    before.push(port("tcp", "0.0.0.0", 49700, Some("backupagent.exe")));
    assert!(compare_and_store(&pool, &s, &listing(before)).await.unwrap().unwrap().baseline);
    // after the reboot every dynamic port moved, the backup agent included
    let mut after = windows_boot(49690, [61001, 62002]);
    after.push(port("tcp", "0.0.0.0", 51234, Some("BackupAgent.exe")));
    let change = compare_and_store(&pool, &s, &listing(after.clone())).await.unwrap().unwrap();
    assert_eq!(change, Change::default(), "nothing opened, nothing closed, nothing alerted");
    assert!(threat(&s, &change).is_none());
    let stored: String = sqlx::query_scalar("SELECT ports FROM host_port_watch WHERE source_id = 17").fetch_one(&pool).await.unwrap();
    assert_eq!(stored, r#"["tcp/135","tcp/445","tcp/5985","tcp/51234@backupagent.exe"]"#);
    let events: i64 = sqlx::query_scalar("SELECT COUNT(*) FROM host_port_events").fetch_one(&pool).await.unwrap();
    assert_eq!(events, 0);

    // genuinely new listeners still alert: nc.exe on 4444, an unknown process in the dynamic
    // range, Remote Desktop newly opened by svchost.exe on its fixed port
    let mut attacked = after;
    attacked.push(port("tcp", "0.0.0.0", 4444, Some("nc.exe")));
    attacked.push(port("tcp", "0.0.0.0", 50123, Some("unknown.exe")));
    attacked.push(port("tcp", "0.0.0.0", 3389, Some("svchost.exe")));
    let change = compare_and_store(&pool, &s, &listing(attacked)).await.unwrap().unwrap();
    assert_eq!(change.alerted, vec![key("tcp", 3389), key("tcp", 4444), key("tcp", 50123)]);
    let t = threat(&s, &change).unwrap();
    assert_eq!(t.details, "New open port on server WIN-EXAMPLE0001: tcp/3389 (svchost.exe), tcp/4444 (nc.exe), tcp/50123 (unknown.exe)");
}

#[tokio::test]
async fn a_windows_set_stored_before_the_filter_raises_no_alert() {
    // the set of an older version holds the boot-time ports by number: they close quietly
    let pool = SqlitePool::connect("sqlite::memory:").await.unwrap();
    ensure_tables(&pool).await.unwrap();
    sqlx::query("INSERT INTO host_port_watch (source_kind, source_id, ports, updated_at) VALUES ('agent', 17, ?, 'x')")
        .bind(r#"["tcp/135","tcp/445","tcp/5985","tcp/49674","udp/546","udp/57165","tcp/49700"]"#)
        .execute(&pool)
        .await
        .unwrap();
    let mut now = windows_boot(49690, [61001, 62002]);
    now.push(port("tcp", "0.0.0.0", 49700, Some("backupagent.exe")));
    let change = compare_and_store(&pool, &windows_server(), &listing(now)).await.unwrap().unwrap();
    assert!(change.opened.is_empty() && change.alerted.is_empty(), "{change:?}");
    assert_eq!(change.closed, vec![key("tcp", 49674), key("udp", 546), key("udp", 57165)]);
}

#[test]
fn stored_texts_read_back() {
    assert_eq!(parse_key("tcp/22"), Some((key("tcp", 22), None)));
    assert_eq!(parse_key("tcp/50123@unknown.exe"), Some((key("tcp", 50123), Some("unknown.exe".into()))));
    assert_eq!(parse_key("tcp6/50123@"), Some((key("tcp", 50123), None)));
    assert_eq!(parse_key("tcp/x@y"), None);
    assert_eq!(stored_text(&key("tcp", 50123), Some(r"C:\Tools\Unknown.EXE"), true), "tcp/50123@unknown.exe");
    assert_eq!(stored_text(&key("tcp", 50123), Some("unknown.exe"), false), "tcp/50123", "Linux compares by number");
    assert_eq!(stored_text(&key("tcp", 3389), Some("svchost.exe"), true), "tcp/3389");
}
