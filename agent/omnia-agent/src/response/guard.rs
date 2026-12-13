// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Salvatore Lombardo (TerraSource)
//! Protected addresses (contract 034): what the agent never blocks, whatever the server sends.
//! Public addresses only; the agent's own addresses, its gateway and DNS servers, the Omnia server,
//! the peers of current SSH/RDP sessions and the local `never_block` list are refused by name.
//! The discovery parsers are pure (tested on fixtures); the commands that feed them run only on
//! the platform that has them.
#![cfg_attr(not(any(target_os = "linux", windows)), allow(dead_code))]

use crate::exec;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, ToSocketAddrs};

/// What the guard knows about this PC and its server, gathered before each run.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Context {
    pub own: Vec<IpAddr>,
    pub gateways: Vec<IpAddr>,
    pub dns: Vec<IpAddr>,
    pub admins: Vec<IpAddr>,
    pub server: Vec<IpAddr>,
    pub never_block: Vec<IpAddr>,
}

/// The addresses the system reports about this PC (no server part).
#[derive(Debug, Default, PartialEq, Eq)]
pub struct Local {
    pub own: Vec<IpAddr>,
    pub gateways: Vec<IpAddr>,
    pub dns: Vec<IpAddr>,
    pub admins: Vec<IpAddr>,
}

/// The reason an address must never be blocked, if it must not. `protected_lan` covers every
/// address that is not public (loopback, LAN, CGNAT, link-local, multicast, broadcast, unspecified).
pub fn protected_reason(ip: IpAddr, ctx: &Context) -> Option<&'static str> {
    // `::ffff:a.b.c.d` (how a dual-stack sshd shows an IPv4 peer) is the same host as `a.b.c.d`
    let ip = ip.to_canonical();
    let listed = |list: &[IpAddr]| list.iter().any(|a| a.to_canonical() == ip);
    if !is_public(ip) {
        return Some("protected_lan");
    }
    if listed(&ctx.own) {
        return Some("own_address");
    }
    if listed(&ctx.server) {
        return Some("protected_server");
    }
    if listed(&ctx.gateways) {
        return Some("gateway");
    }
    if listed(&ctx.dns) {
        return Some("dns");
    }
    if listed(&ctx.admins) {
        return Some("admin_session");
    }
    if listed(&ctx.never_block) {
        return Some("local_never_block");
    }
    None
}

/// Public unicast address (IPv4-mapped IPv6 is judged as its IPv4 address).
pub fn is_public(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(v4) => public_v4(v4),
        IpAddr::V6(v6) => match v6.to_ipv4_mapped() {
            Some(v4) => public_v4(v4),
            None => public_v6(v6),
        },
    }
}

fn public_v4(a: Ipv4Addr) -> bool {
    let o = a.octets();
    let shared = o[0] == 100 && (64..=127).contains(&o[1]);
    let reserved = o[0] >= 240;
    !(a.is_private() || a.is_loopback() || a.is_link_local() || a.is_multicast() || a.is_broadcast() || a.is_unspecified() || shared || reserved)
}

fn public_v6(a: Ipv6Addr) -> bool {
    let first = a.segments()[0];
    let link_local = first & 0xffc0 == 0xfe80;
    let unique_local = first & 0xfe00 == 0xfc00;
    !(a.is_loopback() || a.is_unspecified() || a.is_multicast() || link_local || unique_local)
}

/// An address as the tools print it: a bare address (`1.2.3.4`, `fe80::1`, `fe80::1%12`) or with
/// a port (`1.2.3.4:22`, `[2001:db8::1]:22`, `[fe80::1%eth0]:22`). None when it is not one.
pub fn host_of(token: &str) -> Option<IpAddr> {
    let token = token.trim();
    if let Some(rest) = token.strip_prefix('[') {
        let host = rest.split_once(']').map(|(h, _)| h).unwrap_or(rest);
        return host.split('%').next()?.parse().ok();
    }
    if let Ok(ip) = token.split('%').next().unwrap_or("").parse::<IpAddr>() {
        return Some(ip);
    }
    token.rsplit_once(':')?.0.split('%').next()?.parse().ok()
}

/// `ip -o addr show`: the address after `inet` or `inet6`, prefix length dropped.
pub fn parse_ip_addr(text: &str) -> Vec<IpAddr> {
    text.lines()
        .filter_map(|line| {
            let words: Vec<&str> = line.split_whitespace().collect();
            let at = words.iter().position(|w| *w == "inet" || *w == "inet6")?;
            words.get(at + 1)?.split('/').next()?.parse().ok()
        })
        .collect()
}

/// `ip route show default`: the address after `via`.
pub fn parse_gateways(text: &str) -> Vec<IpAddr> {
    text.lines()
        .filter_map(|line| {
            let words: Vec<&str> = line.split_whitespace().collect();
            let at = words.iter().position(|w| *w == "via")?;
            words.get(at + 1)?.parse().ok()
        })
        .collect()
}

/// `/etc/resolv.conf`: the `nameserver` lines.
pub fn parse_resolv(text: &str) -> Vec<IpAddr> {
    text.lines()
        .filter_map(|line| {
            let mut words = line.split_whitespace();
            if words.next()? != "nameserver" {
                return None;
            }
            words.next()?.parse().ok()
        })
        .collect()
}

/// `ss -tnH state established '( sport = :22 )'`: the peer (last column) of each session.
pub fn parse_peers(text: &str) -> Vec<IpAddr> {
    text.lines().filter_map(|line| host_of(line.split_whitespace().last()?)).collect()
}

/// The `port N` lines of `sshd -T` (one per listening port).
pub fn sshd_ports(text: &str) -> Vec<u16> {
    let mut ports: Vec<u16> = text
        .lines()
        .filter_map(|line| {
            let mut words = line.split_whitespace();
            if words.next()? != "port" {
                return None;
            }
            words.next()?.parse().ok()
        })
        .collect();
    ports.sort_unstable();
    ports.dedup();
    ports
}

/// The `ss` filter for sessions to these local ports (22 when none is known).
pub fn ss_port_filter(ports: &[u16]) -> String {
    let ports = if ports.is_empty() { &[22][..] } else { ports };
    let terms: Vec<String> = ports.iter().map(|p| format!("sport = :{p}")).collect();
    format!("( {} )", terms.join(" or "))
}

/// Lines `own X`, `gateway X`, `dns X`, `admin X` (the Windows script's output).
pub fn parse_tagged(text: &str) -> Local {
    let mut local = Local::default();
    for line in text.lines() {
        let Some((kind, value)) = line.trim().split_once(' ') else { continue };
        let Some(ip) = host_of(value) else { continue };
        match kind {
            "own" => local.own.push(ip),
            "gateway" => local.gateways.push(ip),
            "dns" => local.dns.push(ip),
            "admin" => local.admins.push(ip),
            _ => {}
        }
    }
    local
}

/// The host part of the server address (`https://omnia.lan:8000/x` gives `omnia.lan`).
pub fn server_host(url: &str) -> Option<String> {
    let rest = url.trim().split_once("://")?.1;
    let authority = rest.split(['/', '?', '#']).next()?.rsplit('@').next()?;
    if let Some(bracketed) = authority.strip_prefix('[') {
        return bracketed.split_once(']').map(|(h, _)| h.to_string());
    }
    Some(authority.rsplit_once(':').map(|(h, _)| h).unwrap_or(authority).to_string())
}

/// The addresses of the Omnia server: its literal address, or what its name resolves to.
/// None when the name does not resolve (the guard then cannot tell what it protects).
pub fn server_addresses(url: &str) -> Option<Vec<IpAddr>> {
    let host = server_host(url)?;
    if let Ok(ip) = host.parse::<IpAddr>() {
        return Some(vec![ip]);
    }
    let found: Vec<IpAddr> = (host.as_str(), 443u16).to_socket_addrs().ok()?.map(|a| a.ip()).collect();
    (!found.is_empty()).then_some(found)
}

/// The local `never_block` list (validated at start: unparsable entries are skipped here).
pub fn parse_addresses(list: &[String]) -> Vec<IpAddr> {
    list.iter().filter_map(|a| a.trim().parse().ok()).collect()
}

/// Runs a fixed system tool and returns its stdout when it exits 0.
#[cfg(target_os = "linux")]
fn tool_output(name: &str, args: &[&str]) -> Option<String> {
    let program = exec::find_program(name)?;
    let out = exec::run(&program, args, exec::TIMEOUT, 1024 * 1024).ok().filter(|o| o.success)?;
    Some(String::from_utf8_lossy(&out.stdout).into_owned())
}

/// What this Linux PC reports: interface addresses, default gateways, DNS servers and the peers of
/// established SSH sessions. None when one of the tools cannot be read (then nothing new is blocked).
#[cfg(target_os = "linux")]
pub fn local() -> Option<Local> {
    let addresses = tool_output("ip", &["-o", "addr", "show"])?;
    let gateways4 = tool_output("ip", &["-o", "route", "show", "default"])?;
    let gateways6 = tool_output("ip", &["-o", "-6", "route", "show", "default"])?;
    // every port sshd listens on (`sshd -T`), 22 when its configuration cannot be read
    let ports = tool_output("sshd", &["-T"]).map(|text| sshd_ports(&text)).unwrap_or_default();
    let sessions = tool_output("ss", &["-tnH", "state", "established", &ss_port_filter(&ports)])?;
    let resolv = std::fs::read_to_string("/etc/resolv.conf").unwrap_or_default();
    // systemd-resolved: /etc/resolv.conf then holds only the stub 127.0.0.53; the real upstream
    // servers are in this file (missing file is fine)
    let upstream = std::fs::read_to_string("/run/systemd/resolve/resolv.conf").unwrap_or_default();
    Some(Local {
        own: parse_ip_addr(&addresses),
        gateways: parse_gateways(&format!("{gateways4}\n{gateways6}")),
        dns: parse_resolv(&resolv).into_iter().chain(parse_resolv(&upstream)).collect(),
        admins: parse_peers(&sessions),
    })
}

/// The same facts from PowerShell (fixed text, no double quotes): addresses, gateways, DNS
/// servers and the remote ends of established sessions to SSH (22) and RDP (3389).
/// "Nothing found" is an empty list; any other error stops the script (non-zero exit), so
/// nothing new is blocked rather than an admin session missed.
#[cfg(windows)]
const LOCAL_SCRIPT: &str = "$ErrorActionPreference = 'Stop'; \
function Q($block) { try { & $block } catch { if ($_.CategoryInfo.Category -ne 'ObjectNotFound') { throw } } }; \
Get-NetIPAddress | ForEach-Object { 'own ' + $_.IPAddress }; \
Q { Get-NetRoute -DestinationPrefix '0.0.0.0/0','::/0' } | ForEach-Object { 'gateway ' + $_.NextHop }; \
Q { Get-DnsClientServerAddress } | ForEach-Object { $_.ServerAddresses | ForEach-Object { 'dns ' + $_ } }; \
Q { Get-NetTCPConnection -State Established -LocalPort 22,3389 } | ForEach-Object { 'admin ' + $_.RemoteAddress }";

#[cfg(windows)]
pub fn local() -> Option<Local> {
    let exe = crate::collect::cmd::system32(r"WindowsPowerShell\v1.0\powershell.exe");
    let out = crate::collect::cmd::run_checked(&exe, &["-NoProfile", "-NonInteractive", "-Command", LOCAL_SCRIPT], exec::TIMEOUT).ok()?;
    let local = parse_tagged(&out.stdout);
    // no address at all means the query failed, not that the PC has none
    (out.code == Some(0) && !local.own.is_empty()).then_some(local)
}

#[cfg(not(any(target_os = "linux", windows)))]
pub fn local() -> Option<Local> {
    None
}

#[cfg(test)]
mod tests {
    use super::*;

    fn ip(text: &str) -> IpAddr {
        text.parse().unwrap()
    }

    #[test]
    fn every_protected_class_is_refused_and_public_addresses_pass() {
        let ctx = Context {
            own: vec![ip("203.0.113.5")],
            gateways: vec![ip("198.51.100.1")],
            dns: vec![ip("8.8.8.8")],
            admins: vec![ip("198.51.100.20")],
            server: vec![ip("198.51.100.7")],
            never_block: vec![ip("198.51.100.30")],
        };
        let lan = ["10.0.0.5", "172.16.0.1", "192.168.1.5", "100.64.0.1", "127.0.0.1", "169.254.1.1", "224.0.0.1", "255.255.255.255", "0.0.0.0", "240.0.0.1"];
        for text in lan {
            assert_eq!(protected_reason(ip(text), &ctx), Some("protected_lan"), "{text}");
        }
        for text in ["fe80::1", "fc00::1", "fd12::9", "::1", "ff02::1", "::", "::ffff:10.0.0.1"] {
            assert_eq!(protected_reason(ip(text), &ctx), Some("protected_lan"), "{text}");
        }
        assert_eq!(protected_reason(ip("203.0.113.5"), &ctx), Some("own_address"));
        assert_eq!(protected_reason(ip("198.51.100.7"), &ctx), Some("protected_server"));
        assert_eq!(protected_reason(ip("198.51.100.1"), &ctx), Some("gateway"));
        assert_eq!(protected_reason(ip("8.8.8.8"), &ctx), Some("dns"));
        assert_eq!(protected_reason(ip("198.51.100.20"), &ctx), Some("admin_session"));
        assert_eq!(protected_reason(ip("198.51.100.30"), &ctx), Some("local_never_block"));
        assert_eq!(protected_reason(ip("203.0.113.9"), &ctx), None, "an ordinary public address");
        assert_eq!(protected_reason(ip("2001:4860::8888"), &ctx), None);
    }

    #[test]
    fn an_admin_seen_through_a_dual_stack_socket_is_still_protected() {
        let mapped: IpAddr = "::ffff:203.0.113.5".parse().unwrap();
        let ctx = Context { admins: vec![mapped], ..Context::default() };
        assert_eq!(protected_reason("203.0.113.5".parse().unwrap(), &ctx), Some("admin_session"));
        let ctx = Context { never_block: vec!["198.51.100.7".parse().unwrap()], ..Context::default() };
        assert_eq!(protected_reason("::ffff:198.51.100.7".parse().unwrap(), &ctx), Some("local_never_block"));
    }

    #[test]
    fn sessions_on_every_sshd_port_are_watched() {
        assert_eq!(sshd_ports("port 2222\nport 22\naddressfamily any\nport 2222\n"), vec![22, 2222]);
        assert_eq!(ss_port_filter(&[22, 2222]), "( sport = :22 or sport = :2222 )");
        assert_eq!(ss_port_filter(&[]), "( sport = :22 )", "the default port when sshd -T cannot be read");
    }

    #[test]
    fn addresses_are_read_from_the_tools_output() {
        let addr = "1: lo    inet 127.0.0.1/8 scope host lo       valid_lft forever\n2: eth0    inet 192.168.1.5/24 brd 192.168.1.255 scope global eth0\n2: eth0    inet6 fe80::1/64 scope link\n";
        assert_eq!(parse_ip_addr(addr), vec![ip("127.0.0.1"), ip("192.168.1.5"), ip("fe80::1")]);
        assert_eq!(parse_gateways("default via 192.168.1.1 dev eth0 proto dhcp metric 100\n"), vec![ip("192.168.1.1")]);
        assert_eq!(parse_gateways("default via fe80::1 dev eth0\n"), vec![ip("fe80::1")]);
        assert_eq!(parse_gateways(""), Vec::<IpAddr>::new());
        assert_eq!(parse_resolv("# comment\nnameserver 1.1.1.1\nsearch lan\nnameserver 2606:4700::1111\n"), vec![ip("1.1.1.1"), ip("2606:4700::1111")]);
        let ss = "0      0      192.168.1.10:22     192.168.1.20:51234\n0      0      [2001:db8::10]:22   [2001:db8::20]:40022\n0      0      [fe80::1%eth0]:22   [::ffff:198.51.100.9]:40023\n";
        assert_eq!(parse_peers(ss), vec![ip("192.168.1.20"), ip("2001:db8::20"), ip("::ffff:198.51.100.9")]);
        assert_eq!(parse_peers(""), Vec::<IpAddr>::new(), "no session, nothing protected by sessions");
        let tagged = parse_tagged("own 203.0.113.5\ngateway 198.51.100.1\ndns 8.8.8.8\nadmin 198.51.100.20\nown fe80::1%12\nunknown 1.2.3.4\nadmin nonsense\n");
        assert_eq!(tagged.own, vec![ip("203.0.113.5"), ip("fe80::1")]);
        assert_eq!((tagged.gateways, tagged.dns, tagged.admins), (vec![ip("198.51.100.1")], vec![ip("8.8.8.8")], vec![ip("198.51.100.20")]));
    }

    #[test]
    fn resolved_upstream_servers_are_read_from_the_resolved_file() {
        let resolved = "# This is /run/systemd/resolve/resolv.conf managed by man:systemd-resolved(8).\nnameserver 192.0.2.53\nnameserver 2001:db8::53\nsearch lan\n";
        assert_eq!(parse_resolv(resolved), vec![ip("192.0.2.53"), ip("2001:db8::53")]);
        assert_eq!(parse_resolv("nameserver 127.0.0.53\noptions edns0 trust-ad\n"), vec![ip("127.0.0.53")], "the stub is parsed; the guard protects it as loopback");
    }

    #[test]
    fn the_server_host_is_found_in_its_url() {
        assert_eq!(server_host("https://omnia.lan:8000/"), Some("omnia.lan".into()));
        assert_eq!(server_host("https://192.168.1.2"), Some("192.168.1.2".into()));
        assert_eq!(server_host("http://[2001:db8::2]:8000/api"), Some("2001:db8::2".into()));
        assert_eq!(server_host("omnia.lan"), None);
        assert_eq!(server_addresses("https://203.0.113.50:8000"), Some(vec![ip("203.0.113.50")]));
        assert_eq!(parse_addresses(&["198.51.100.30".into(), "10.0.0.0/8".into(), " 2001:db8::1 ".into()]), vec![ip("198.51.100.30"), ip("2001:db8::1")]);
    }
}
