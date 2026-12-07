// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Salvatore Lombardo (TerraSource)
//! Ports and connections parsers on `/proc/net` and `lsof -F` output as the OS prints it.

use super::*;

const PROC_TCP: &str = "  sl  local_address rem_address   st tx_queue rx_queue tr tm->when retrnsmt   uid  timeout inode
   0: 3500007F:0035 00000000:0000 0A 00000000:00000000 00:00000000 00000000   101        0 20325 1 0000000000000000 100 0 0 10 0
   1: 00000000:0016 00000000:0000 0A 00000000:00000000 00:00000000 00000000     0        0 31337 1 0000000000000000 100 0 0 10 0
   2: 0500000A:0016 0900000A:C3AB 01 00000000:00000000 02:000A7B1D 00000000     0        0 44444 4 0000000000000000 20 4 29 10 -1
   3: 0500000A:A1B2 2E01A8C0:01BB 06 00000000:00000000 03:00000B6E 00000000     0        0 0 3 0000000000000000
";

const PROC_TCP6: &str = "  sl  local_address                         remote_address                        st tx_queue rx_queue tr tm->when retrnsmt   uid  timeout inode
   0: 00000000000000000000000000000000:0016 00000000000000000000000000000000:0000 0A 00000000:00000000 00:00000000 00000000     0        0 31338 1 0000000000000000 100 0 0 10 0
   1: 00000000000000000000000001000000:0277 00000000000000000000000000000000:0000 0A 00000000:00000000 00:00000000 00000000     0        0 55555 1 0000000000000000 100 0 0 10 0
   2: 0000000000000000FFFF00000500000A:0016 0000000000000000FFFF00000900000A:D431 01 00000000:00000000 02:00093A80 00000000     0        0 66666 2 0000000000000000 20 4 30 10 -1
";

const PROC_UDP: &str = "   sl  local_address rem_address   st tx_queue rx_queue tr tm->when retrnsmt   uid  timeout inode ref pointer drops
  100: 3500007F:0035 00000000:0000 07 00000000:00000000 00:00000000 00000000   101        0 20324 2 0000000000000000 0
  200: 00000000:14E9 00000000:0000 07 00000000:00000000 00:00000000 00000000   104        0 77777 2 0000000000000000 0
  300: 0500000A:B0C1 08080808:0035 01 00000000:00000000 00:00000000 00000000  1000        0 88888 2 0000000000000000 0
";

fn parse(text: &str, proto: &'static str) -> Vec<Socket> {
    text.lines().filter_map(|l| parse_proc_line(l, proto)).collect()
}

#[test]
fn proc_net_tcp_listening_and_established() {
    let tcp = parse(PROC_TCP, "tcp");
    assert_eq!(tcp.len(), 3, "the header and the TIME_WAIT line are skipped");
    assert_eq!((tcp[0].local_addr.as_str(), tcp[0].local_port, tcp[0].listening, tcp[0].inode), ("127.0.0.53", 53, true, 20325));
    assert_eq!((tcp[1].local_addr.as_str(), tcp[1].local_port), ("0.0.0.0", 22));
    let est = &tcp[2];
    assert!(!est.listening);
    assert_eq!((est.local_addr.as_str(), est.local_port, est.remote_addr.as_str(), est.remote_port), ("10.0.0.5", 22, "10.0.0.9", 50091));
    assert_eq!((est.pid, est.process.as_deref()), (None, None), "the owner comes from /proc/<pid>/fd, never from the table");
}

#[test]
fn proc_net_tcp6_addresses() {
    let tcp6 = parse(PROC_TCP6, "tcp6");
    assert_eq!(tcp6.len(), 3);
    assert_eq!((tcp6[0].local_addr.as_str(), tcp6[0].local_port), ("::", 22));
    assert_eq!((tcp6[1].local_addr.as_str(), tcp6[1].local_port), ("::1", 631));
    assert_eq!((tcp6[2].local_addr.as_str(), tcp6[2].remote_addr.as_str(), tcp6[2].remote_port), ("::ffff:10.0.0.5", "::ffff:10.0.0.9", 54321));
}

#[test]
fn proc_net_udp_only_unconnected_sockets() {
    let udp = parse(PROC_UDP, "udp");
    assert_eq!(udp.iter().map(|s| (s.local_port, s.listening)).collect::<Vec<_>>(), vec![(53, true), (5353, true)]);
}

#[test]
fn hostile_proc_lines_are_skipped() {
    for line in [
        "",
        "0:",
        "   0: ZZZZZZZZ:0016 00000000:0000 0A 0 0 0 0 0 1",
        "   0: 00000000:10000 00000000:0000 0A 0 0 0 0 0 1",
        "   0: 0000:0016 00000000:0000 0A 0 0 0 0 0 1",
        "   0: 00000000:0016 00000000:0000 0A 0 0 0 0 0 notanumber",
        "   0: 0000000000000000000000000000000ü:0016 00000000:0000 0A 0 0 0 0 0 1",
        "   0: 00000000:0016 00000000:0000 0A",
    ] {
        assert_eq!(parse_proc_line(line, "tcp"), None, "{line}");
    }
    assert_eq!(parse_proc_line(&"0: ".repeat(100_000), "tcp"), None);
}

#[test]
fn socket_links_and_os_release() {
    assert_eq!(socket_inode("socket:[31337]"), Some(31337));
    assert_eq!(socket_inode("pipe:[31337]"), None);
    assert_eq!(socket_inode("/dev/null"), None);
    assert_eq!(socket_inode("socket:[]"), None);
    let os = parse_os_release("PRETTY_NAME=\"Ubuntu 24.04.1 LTS\"\nNAME=\"Ubuntu\"\nVERSION_ID=\"24.04\"\nID=ubuntu\nID_LIKE=debian\n");
    assert_eq!(os, OsRelease { id: "ubuntu".into(), version_id: "24.04".into(), name: "Ubuntu 24.04.1 LTS".into() });
    assert_eq!(parse_os_release("NAME=Alpine Linux\nID=alpine\n").name, "Alpine Linux");
    assert_eq!(parse_os_release(""), OsRelease::default());
}

const LSOF_LISTEN: &str = "p1\ncl\u{e4}unchd\nf7\ntIPv6\nPTCP\nn*:22\nf8\ntIPv4\nPTCP\nn*:22\np412\ncCUPS daemon\nf5\ntIPv6\nPTCP\nn[::1]:631\nf6\ntIPv4\nPTCP\nn127.0.0.1:631\n";
const LSOF_UDP: &str = "p400\ncmDNSResponder\nf8\ntIPv4\nPUDP\nn*:5353\nf9\ntIPv6\nPUDP\nn[fe80::1%lo0]:123\nf10\ntIPv4\nPUDP\nn192.168.1.5:50000->8.8.8.8:53\nf11\ntIPv4\nPUDP\nn*:*\n";
const LSOF_EST: &str = "p5000\ncSafari\nf30\ntIPv4\nPTCP\nn192.168.1.5:50123->17.1.2.3:443\nf31\ntIPv6\nPTCP\nn[2001:db8::5]:50124->[2001:db8::9]:443\n";

#[test]
fn lsof_field_output() {
    let listen = parse_lsof(LSOF_LISTEN, true);
    assert_eq!(
        listen.iter().map(|s| (s.proto, s.local_addr.as_str(), s.local_port, s.pid, s.process.as_deref())).collect::<Vec<_>>(),
        vec![
            ("tcp6", "::", 22, Some(1), Some("l\u{e4}unchd")),
            ("tcp", "0.0.0.0", 22, Some(1), Some("l\u{e4}unchd")),
            ("tcp6", "::1", 631, Some(412), Some("CUPS daemon")),
            ("tcp", "127.0.0.1", 631, Some(412), Some("CUPS daemon")),
        ]
    );
    let udp = parse_lsof(LSOF_UDP, true);
    assert_eq!(udp.iter().map(|s| (s.proto, s.local_addr.as_str(), s.local_port)).collect::<Vec<_>>(), vec![("udp", "0.0.0.0", 5353), ("udp6", "fe80::1%lo0", 123)]);
    let est = parse_lsof(LSOF_EST, false);
    assert_eq!(est.len(), 2);
    assert_eq!((est[0].remote_addr.as_str(), est[0].remote_port, est[0].listening), ("17.1.2.3", 443, false));
    assert_eq!((est[1].proto, est[1].local_addr.as_str(), est[1].remote_addr.as_str()), ("tcp6", "2001:db8::5", "2001:db8::9"));
    // a listening listing never yields connections and the other way round
    assert!(parse_lsof(LSOF_EST, true).is_empty());
    assert!(parse_lsof(LSOF_LISTEN, false).is_empty());
    for junk in ["n", "p\nn:", "pabc\nn*:99999", "\u{fffd}\n\u{0}", "n->"] {
        let _ = parse_lsof(junk, true);
        let _ = parse_lsof(junk, false);
    }
}

fn listening(port: u16, pid: Option<u32>) -> Socket {
    Socket { proto: "tcp", local_addr: "0.0.0.0".into(), local_port: port, remote_addr: "0.0.0.0".into(), remote_port: 0, listening: true, inode: 1, pid, process: None }
}

#[test]
fn caps_dedup_and_the_message_shape() {
    let mut g = Gathered::default();
    for port in (0..600).rev() {
        g.push(listening(port, Some(7)));
    }
    g.push(listening(599, Some(7)));
    assert!(g.ports_truncated);
    assert_eq!(g.ports.len(), MAX_PORTS);
    let mut small = Gathered::default();
    small.push(listening(80, Some(7)));
    small.push(listening(80, Some(7)));
    small.push(listening(80, Some(8)));
    small.push(Socket { listening: false, remote_addr: "10.0.0.9".into(), remote_port: 443, ..listening(50000, None) });
    let net = small.into_network(None, Some((vec![], false)), 42.0);
    assert_eq!(net.ports.len(), 2, "the same port of the same process once, another process kept");
    assert_eq!(net.connections[0].state, "ESTABLISHED");
    let json = serde_json::to_value(&net).unwrap();
    assert!(json.get("os").is_none(), "no OS outside Linux");
    assert_eq!(json["ports"][0], serde_json::json!({ "proto": "tcp", "addr": "0.0.0.0", "port": 80, "process": null, "pid": 7 }));
    for key in ["ports_truncated", "connections", "connections_truncated", "security_updates", "security_updates_truncated", "collected_at"] {
        assert!(json.get(key).is_some(), "{key}");
    }
    let without = Gathered::default().into_network(None, None, 1.0);
    assert_eq!(serde_json::to_value(&without).unwrap()["security_updates"], serde_json::Value::Null, "null keeps the server's list");
}

#[cfg(target_os = "linux")]
#[test]
fn this_machine_is_read_within_the_caps() {
    let net = collect(None, 1.0);
    assert!(net.ports.len() <= MAX_PORTS && net.connections.len() <= MAX_CONNECTIONS);
    assert!(net.ports.iter().all(|p| ["tcp", "tcp6", "udp", "udp6"].contains(&p.proto.as_str())));
    assert!(net.os.is_some());
}
